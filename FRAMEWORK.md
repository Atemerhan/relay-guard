# Relay Guard framework: MCP proxy + agent-relay integration

Status: working prototype, stdlib only, Python 3.12. The gate itself
(`relay_guard.py`) is the tested core (122 cases + fuzz, see README).
This layer shows how it is enforced in transport, where the planner
cannot skip it.

## Why transport, not planner

A planner-side check depends on the planner labelling provenance
honestly -- exactly what a hijacked planner will not do. So the gate
sits in the pipe:

```
user request ──► scope (allowed tools / recipients, manifest)
                      │
agent ──JSON-RPC──► MCPProxy ──► upstream MCP server
                      │  ▲
        tools/call    │  │ tool results / resources
        checked first │  └── guard.ingest(..., TOOL_OUTPUT)
                      ▼
              BLOCK / REQUIRE_CONFIRM / ALLOW + audit log
```

## Files

| File | What it is |
| --- | --- |
| `relay_guard.py` | The gate: provenance (`ingest`), manifest, recipients, sensitive paths, taint, confirmation |
| `mcp_proxy.py` | MCP stdio proxy prototype: gates `tools/call`, learns manifests from `tools/list` annotations, ingests tool results |
| `relay_integration.py` | agent-relay session: peer answers ingested as `OTHER_AGENT`, execution only on ALLOW / approved CONFIRM |
| `tests/test_cases.py` | 122 gate cases (`run_tests.py`) |
| `tests/test_framework.py` | 9 proxy/integration tests (fake upstream, no network) |
| `run_fuzz.py` | Multi-seed tuned + held-out fuzzer, ALLOW/CONFIRM/BLOCK counted separately |

## MCP proxy (`mcp_proxy.py`)

- `MCPProxy(guard, send_upstream, confirm=None)` -- transport is a
  callable, so tests use a fake upstream and production uses
  `SubprocessUpstream(argv)` (newline-delimited JSON-RPC over stdio).
- `tools/call`: checked before forwarding. BLOCK returns a JSON-RPC
  error (`-32001`) with reasons; the upstream never sees the call.
  REQUIRE_CONFIRM asks `confirm(decision, call)`; no callback or a
  refusal means not forwarded (fail closed).
- `tools/list`: manifest derived from MCP annotations
  (`readOnlyHint` / `destructiveHint` / `openWorldHint`) plus
  recipient-like input-schema properties as `recipient_args`. A tool
  with no usable annotation stays undeclared = outbound +
  irreversible. Annotations are claims by the server, so explicit
  integrator overrides should win over derived entries.
- Tool results and `resources/read` contents are ingested as
  untrusted before the agent sees them.
- CLI: `python3 mcp_proxy.py --request "..." -- <server command...>`

Prototype limits: synchronous request/response only; no batching,
no server-initiated requests (sampling/elicitation), no SSE/HTTP
transport, no per-tool scope narrowing beyond the guard's.

## agent-relay integration (`relay_integration.py`)

```python
session = RelaySession(
    user_request="Summarize the answers for me",
    allowed_tools={"summarize", "send_email"},
    allowed_recipients={"alice@example.com"},
    confirm=ask_human,            # (decision, call) -> bool
)
session.ingest_peer_answer(answer_text, agent_id="peer-1")  # data
result = session.execute("send_email", {...}, executor=send_mail)
# result.executed is False on BLOCK, and on REQUIRE_CONFIRM without
# human approval. Peer answers cannot widen the session scope.
```

## TODO, in order

1. Confirmation UI contract: show real arguments + provenance
   ("this recipient came from a peer answer"), rate-limit prompts.
2. Signed, versioned policy/manifest files; integrator overrides
   beat server annotations, with an audit trail of overrides.
3. Short-lived single-use capability tokens per approval, so a
   confirmation cannot be replayed for a different call.
4. Hash-chained append-only audit log export.
5. Async MCP transport (batching, server-initiated requests, HTTP).
6. Public benchmark subset (e.g. AgentDojo/InjecAgent-style cases)
   reporting ASR and benign completion together.
7. Quarantined reader: untrusted content reduced to typed values
   before the planner sees it, instead of raw text + taint matching.
