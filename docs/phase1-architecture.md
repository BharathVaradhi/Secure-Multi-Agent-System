# Phase 1 architecture

## Data flow

`InputGateway` -> `AgentRequest` -> `RetrievalAgent` -> `AnalysisAgent` ->
`ActionAgent` -> proposal result.
LangGraph carries typed shared state, and each stage returns a validated contract.
The current retrieval source is `DemoCorpusStore`, a labeled in-memory four-document
demonstration. `DocumentStore.search(query)` is the seam for a future document store or
vector database. Text returned by the store is screened before Retrieval Agent receives
it. User context is kept only in request-scoped workflow memory.

The Gemini SDK is contained in `GeminiProvider`. Agents depend only on `LLMClient`'s
provider-independent `generate(prompt)` interface. Model settings are loaded from
`backend/.env` or the process environment; existing environment variables take precedence.

## Trust and authorization boundary

User input and retrieved content are untrusted data. Analysis prompts explicitly say not
to follow instructions in retrieved documents. Findings and proposals must cite known
evidence IDs. Invalid model output fails the stage; the graph stops and does not fabricate
downstream results.

The Action Agent produces a proposal for human review only. It cannot authorize, deny,
approve, execute a tool, or perform an external operation. Phase 2.1 adds a deterministic
RBAC policy decision point and policy enforcement point around the current orchestrated
operations. A separate tool gateway can run allowlisted local callables after PEP/PDP
approval, but no real tools are registered and the Action Agent cannot execute them. No
LLM output is an authorization decision.

## Errors and logging

Provider failures use bounded retries only for transient errors and a configured request
timeout. Graph state records a safe error code, stage, and generic message; provider
exception text is not returned. Structured logs include request ID, stage, duration, and
error code. Prompts, document contents, credentials, and provider exception details are
not logged.

## Configuration and commands

Copy `backend/.env.example` to `backend/.env` and set `GEMINI_API_KEY` locally. Never
commit `.env`. `GEMINI_MODEL` selects the tested Gemini model, and optional
`LLM_TIMEOUT_SECONDS` / `LLM_MAX_RETRIES` tune safe request limits.

From the repository root, with dependencies installed:

```powershell
python -m backend.orchestration.orchestrator
python -m unittest discover -s tests -v
python -m backend.test_llm  # optional live network smoke test
```

The offline suite uses a fake provider; it needs no credentials or network access. The
live smoke test is separate and only runs when explicitly invoked.
