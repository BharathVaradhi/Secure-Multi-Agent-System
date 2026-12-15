# Phases 2.3–2.5: Input, Memory, and Tool Boundaries

This document describes the current in-process security controls added around
the Phase 1 workflow and Phase 2.1/2.2 identity, policy, enforcement, and message
components. These controls reduce specific risks; they do not establish that the
whole system is secure.

## Phase 2.3: Secure input gateway

`InputGateway` normalizes Unicode text (NFKC), normalizes newlines, rejects
unsupported control characters, and checks UTF-8 byte limits before a request
is turned into an `AgentRequest`. Current limits are 32 KiB each for query and
context and 64 KiB combined. Existing schema character limits remain in force.

The retrieval document-store adapter screens each text result before returning
it to the Retrieval Agent. Each document is limited to 64 KiB, each result set
to 20 documents, and the combined document text to 128 KiB. A future upload
handler must call `InputGateway.require_document` before storing or otherwise
using uploaded text. There is no upload endpoint in this repository today.

The same gateway is also the first LangGraph node, so directly invoking a compiled
graph does not skip request screening. The replaceable injection detector uses a small set of deterministic patterns.
It returns `ACCEPT`, `FLAG`, or `REJECT`; flagged content is stopped before
automatic agent processing. A detector error also stops processing. The
patterns are only a baseline: they can miss attacks and can flag ordinary
security research text. The detector does not authorize any operation, and it
does not use an LLM. A detector interface allows a future classifier to be
plugged in, but no model or ML dependency is included because this project has
no training data or model artifacts.

## Phase 2.4: Workflow memory and provenance

The project has no long-term or vector memory. Its only memory is transient
LangGraph request state. `initial_state` creates a fresh `WorkflowMemory` for
each run. The Retrieval Agent writes the normalized user request once; the
Analysis Agent reads it through `WorkflowMemoryGateway`. Both operations go
through the existing PEP/PDP using exact `memory:user_request` permissions.
Stored values retain `source=user_request` and `trust=untrusted`; the write path
screens them again and entries cannot be replaced through the gateway.

Retrieved documents remain untrusted evidence and use the existing validated
handoff. The memory object is removed from the public result. No data survives
the graph invocation, and no database, vector store, or cross-request cache is
used. Python code in the same process is not an isolation boundary; this does
not protect against arbitrary compromised code that can inspect objects.

## Phase 2.5: Tool gateway

`ToolRegistry` is a fixed allowlist of injected local callables with exact
argument names and types. `ToolGateway` rejects unknown tools, malformed or
oversized arguments, excessive per-request calls, oversized results, and
handler failures. It executes a registered callable only after the PEP verifies
the caller and the PDP allows `execute_tool` on the exact `tool:<name>` resource.
Only the separate `tool_executor` service role can be configured for such
permissions; it has no default execution grants. Each tool accepts at most its
configured calls per request ID in a one-hour window, with at most 1,024 request
IDs tracked at a time. The Action Agent has no tool permission and remains
proposal-only.

There are no real tools registered or wired to the agent graph. Offline tests
use injected fake callables only. The in-process gateway does not sandbox a tool
or impose a hard runtime timeout. Before adding external, side-effecting, or
untrusted tools, the project needs an independent approval flow, narrowly
scoped policy, process isolation/sandboxing where appropriate, and operational
timeouts. No such external operation is enabled here.

## Verification commands

From the repository root in PowerShell:

```powershell
backend\.venv\Scripts\python.exe -m unittest discover -s tests -v
backend\.venv\Scripts\python.exe -m compileall -q backend tests
```

The tests use fake providers and fake tools. They do not require Gemini
credentials or make network calls. The live Gemini smoke test remains a separate
opt-in command documented in `phase1-architecture.md`.
