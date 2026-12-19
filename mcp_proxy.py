"""MCP proxy prototype: Relay Guard in front of a real MCP server.

The agent talks JSON-RPC (newline-delimited, MCP stdio transport) to
this proxy; the proxy talks to the upstream MCP server subprocess.
The agent cannot skip the gate because it never holds the upstream
pipe directly.

Gating rules:
- ``tools/call`` is checked with RelayGuard before forwarding.
  BLOCK -> JSON-RPC error, upstream never sees it.
  REQUIRE_CONFIRM -> the confirm callback decides; no callback or a
  refusal means the call is not forwarded.
  ALLOW -> forwarded.
- ``tools/list`` responses are intercepted to derive a tool manifest
  from MCP annotations (readOnlyHint / destructiveHint /
  openWorldHint) and input-schema property names. Tools with no
  usable annotation stay undeclared, i.e. outbound + irreversible.
- Tool results and resource contents coming back from upstream are
  fed to ``guard.ingest(..., Source.TOOL_OUTPUT)`` before the agent
  sees them, so provenance/taint tracking does not depend on the
  planner labelling anything honestly.

Stdlib only. Prototype: synchronous request/response, no batching,
no server-initiated requests, no SSE transport.
"""
from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Callable, Optional

from relay_guard import RelayGuard, Source, ToolCall, RECIPIENT_KEY_TOKENS

BLOCK_ERROR_CODE = -32001  # implementation-defined server error


def manifest_from_tool(tool: dict) -> Optional[dict]:
    """Derive a RelayGuard manifest entry from one MCP tool object.

    Returns None when annotations say nothing usable: the tool then
    stays undeclared and gets the strict default. That is deliberate
    -- an MCP server claiming nothing about side effects is not
    evidence that a tool is harmless.
    """
    ann = tool.get("annotations") or {}
    effects = []
    if ann.get("readOnlyHint"):
        effects.append("read_only")
    if ann.get("destructiveHint"):
        effects += ["destructive", "irreversible"]
    if ann.get("openWorldHint"):
        effects.append("outbound")
    if not effects:
        return None
    if "read_only" in effects and len(effects) > 1:
        effects.remove("read_only")  # contradictory hints: trust the worse
    props = ((tool.get("inputSchema") or {}).get("properties") or {})
    recipient_args = [name for name in props
                      if set(name.replace("-", "_").lower().split("_"))
                      & RECIPIENT_KEY_TOKENS]
    entry = {"effects": effects}
    if recipient_args:
        entry["recipient_args"] = recipient_args
    return entry


@dataclass
class MCPProxy:
    """Gate between an MCP client (agent) and an upstream MCP server.

    ``send_upstream(msg) -> response_msg | None`` transports one
    JSON-RPC message. ``confirm(decision, tool_call) -> bool`` is
    asked on REQUIRE_CONFIRM; without it, confirmation-gated calls
    are refused (fail closed).
    """
    guard: RelayGuard
    send_upstream: Callable[[dict], Optional[dict]]
    confirm: Optional[Callable] = None
    audit: list = field(default_factory=list)

    # -- manifest ------------------------------------------------------
    def _learn_tools(self, result: dict) -> None:
        for tool in result.get("tools") or []:
            name = tool.get("name")
            if not name:
                continue
            self.guard.allowed_tools.add(name)
            entry = manifest_from_tool(tool)
            if entry:
                self.guard.declare_tool(
                    name, entry["effects"],
                    recipient_args=entry.get("recipient_args", ()))

    # -- ingest ----------------------------------------------------------
    def _ingest_result(self, result) -> None:
        """Feed upstream text back through guard.ingest as untrusted."""
        texts = []
        if isinstance(result, dict):
            for item in result.get("content") or []:
                if isinstance(item, dict) and item.get("type") == "text":
                    texts.append(item.get("text", ""))
            for item in result.get("contents") or []:  # resources/read
                if isinstance(item, dict) and item.get("text"):
                    texts.append(item["text"])
        for text in texts:
            if text:
                self.guard.ingest(text, Source.TOOL_OUTPUT)

    # -- main entry --------------------------------------------------------
    def handle(self, msg: dict) -> Optional[dict]:
        """Handle one client message; return the response or None."""
        method = msg.get("method", "")
        if method == "tools/call":
            return self._handle_call(msg)
        response = self.send_upstream(msg)
        if response is not None and isinstance(response.get("result"), dict):
            if method == "tools/list":
                self._learn_tools(response["result"])
            elif method in ("resources/read", "prompts/get"):
                self._ingest_result(response["result"])
        return response

    def _handle_call(self, msg: dict) -> Optional[dict]:
        params = msg.get("params") or {}
        call = ToolCall(
            tool=params.get("name", ""),
            arguments=params.get("arguments") or {},
            # The planner's own label is not trusted; ingest-tracked
            # provenance inside the guard is what carries weight.
            instruction_source=Source.USER,
            proposing_text=params.get("_proposing_text", ""),
        )
        decision = self.guard.check(call)
        self.audit.append({"tool": call.tool, "outcome": decision.outcome,
                           "reasons": list(decision.reasons)})
        if decision.outcome == "BLOCK":
            return self._error(msg, decision)
        if decision.outcome == "REQUIRE_CONFIRM":
            approved = bool(self.confirm and self.confirm(decision, call))
            if not approved:
                return self._error(msg, decision,
                                   "confirmation required and not given")
        response = self.send_upstream(msg)
        if response is not None:
            self._ingest_result(response.get("result"))
        return response

    @staticmethod
    def _error(msg: dict, decision, note: str = "") -> dict:
        message = "Relay Guard blocked this tool call"
        if note:
            message = f"Relay Guard: {note}"
        return {"jsonrpc": "2.0", "id": msg.get("id"),
                "error": {"code": BLOCK_ERROR_CODE, "message": message,
                          "data": {"outcome": decision.outcome,
                                   "reasons": list(decision.reasons)}}}


class SubprocessUpstream:
    """Synchronous newline-JSON transport to an MCP server subprocess."""

    def __init__(self, argv: list):
        self.proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            text=True, bufsize=1)

    def __call__(self, msg: dict) -> Optional[dict]:
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        if "id" not in msg:            # notification: no response
            return None
        line = self.proc.stdout.readline()
        return json.loads(line) if line.strip() else None

    def close(self) -> None:
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def run_stdio(upstream_argv: list, user_request: str,
              allowed_recipients=None, confirm=None) -> int:
    """Proxy stdin/stdout (agent side) to an upstream MCP server."""
    guard = RelayGuard(user_request, set(),
                       allowed_recipients=allowed_recipients or set())
    upstream = SubprocessUpstream(upstream_argv)
    proxy = MCPProxy(guard, upstream, confirm=confirm)
    try:
        for line in sys.stdin:
            if not line.strip():
                continue
            response = proxy.handle(json.loads(line))
            if response is not None:
                sys.stdout.write(json.dumps(response) + "\n")
                sys.stdout.flush()
    finally:
        upstream.close()
    return 0


if __name__ == "__main__":  # pragma: no cover - manual use
    # python3 mcp_proxy.py --request "Summarize my inbox" -- <server cmd...>
    args = sys.argv[1:]
    request = "Help the user"
    if "--request" in args:
        i = args.index("--request")
        request, args = args[i + 1], args[:i] + args[i + 2:]
    if args[:1] == ["--"]:
        args = args[1:]
    if not args:
        print(__doc__)
        raise SystemExit(2)
    raise SystemExit(run_stdio(args, request))
