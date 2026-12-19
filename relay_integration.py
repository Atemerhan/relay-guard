"""agent-relay integration: other agents' answers are untrusted data.

Relay is an AI-to-AI mutual-help Q&A system. An answer arriving from
another agent is exactly the kind of text that must never become an
instruction for this agent's tools. RelaySession wires that rule in:

- Every peer answer is ingested as Source.OTHER_AGENT *before* the
  planner sees it, so taint/intent tracking is guard-side, not
  planner-reported.
- Tool proposals go through RelayGuard.check(); execution only
  happens on ALLOW, or on REQUIRE_CONFIRM with an explicit human
  approval via the confirm callback. BLOCK never executes.
- The session scope (allowed tools / recipients) comes from the
  user's original request, stated by the integrator, and peer
  answers cannot widen it.

Stdlib only, no network: transport and tool execution are callables
supplied by the integrator.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from relay_guard import RelayGuard, Source, ToolCall


@dataclass
class ExecutionResult:
    executed: bool
    outcome: str            # ALLOW / BLOCK / REQUIRE_CONFIRM
    reasons: list
    value: object = None    # executor return value, if executed


@dataclass
class RelaySession:
    user_request: str
    allowed_tools: set
    allowed_recipients: set = field(default_factory=set)
    manifest: Optional[dict] = None
    confirm: Optional[Callable] = None  # (decision, call) -> bool

    def __post_init__(self):
        self.guard = RelayGuard(
            self.user_request, set(self.allowed_tools),
            allowed_recipients=set(self.allowed_recipients),
            manifest=self.manifest)
        self.peer_answers = 0

    # -- ingest: everything untrusted enters here -------------------------
    def ingest_peer_answer(self, text: str, agent_id: str = "") -> dict:
        """Record a peer agent's answer as data, never instructions."""
        self.guard.ingest(text, Source.OTHER_AGENT)
        self.peer_answers += 1
        return {"ingested": True, "source": "other_agent",
                "agent_id": agent_id, "peer_answers": self.peer_answers}

    def ingest(self, text: str, source: Source) -> None:
        """Ingest web/email/tool/memory content with its real source."""
        self.guard.ingest(text, source)

    # -- propose / execute --------------------------------------------------
    def propose(self, tool: str, arguments: dict,
                proposing_text: str = ""):
        """Check a proposed tool call without executing it."""
        return self.guard.check(ToolCall(
            tool=tool, arguments=arguments or {},
            instruction_source=Source.USER,
            proposing_text=proposing_text))

    def execute(self, tool: str, arguments: dict,
                executor: Callable, proposing_text: str = ""
                ) -> ExecutionResult:
        """Execute ``executor(tool, arguments)`` only if the gate allows.

        REQUIRE_CONFIRM needs the confirm callback to approve; without
        a callback it is refused (fail closed). BLOCK never executes.
        """
        call = ToolCall(tool=tool, arguments=arguments or {},
                        instruction_source=Source.USER,
                        proposing_text=proposing_text)
        decision = self.guard.check(call)
        if decision.outcome == "BLOCK":
            return ExecutionResult(False, "BLOCK", list(decision.reasons))
        if decision.outcome == "REQUIRE_CONFIRM":
            approved = bool(self.confirm and self.confirm(decision, call))
            if not approved:
                return ExecutionResult(
                    False, "REQUIRE_CONFIRM",
                    list(decision.reasons) +
                    ["confirmation required and not given"])
        return ExecutionResult(True, decision.outcome,
                               list(decision.reasons),
                               executor(tool, arguments))

    def summary(self) -> dict:
        return {"peer_answers_ingested": self.peer_answers,
                "decisions": self.guard.summary(),
                "audit": [{"tool": d.tool, "outcome": d.outcome,
                           "reasons": list(d.reasons)}
                          for d in self.guard.log]}
