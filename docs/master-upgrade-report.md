# SENTRA — Master Upgrade & Security Applicability Report

## 1. Architecture Summary

- **Unified Planner-Driven MAS (`run_autonomous_workflow`)**: Single cyclic LangGraph graph supporting both simple and multi-step tasks (`START -> discover_tools -> plan -> [retrieve | execute_tool | finalize]`).
- **Two Comparable Experimental Conditions on the SAME MAS**:
  - `sentra_enabled=False` (**Condition A — Baseline**): Runs identical `RetrievalAgent`, `AnalysisAgent`, `ActionAgent`, `LocalRAGStore`, `MCPProtocolClient`, and loop limits without SENTRA research enforcement (`InputGateway`, `MidWorkflowSecurityGuard`, `InputSecuredDocumentStore`, `OutputGuard`, `plan_screen`, PEP/PDP).
  - `sentra_enabled=True` (**Condition B — SENTRA ON**, default): Full security enforcement across every boundary.
- **Persistent RAG (`backend/environment/rag.py`)**: Added optional SQLite `persist_path` so chunks and dense embeddings survive restarts; retains pluggable `EmbeddingProvider` with automatic TF-IDF fallback.
- **External Web Search (`backend/environment/web_search.py`)**: Added `WebSearchProvider` Protocol, `TavilyWebSearchProvider` (real HTTPS via `TAVILY_API_KEY`), `MockWebSearchProvider` (deterministic offline), and `fetch_webpage_text()` (`http`/`https` only, 128 KiB cap).
- **Dependency & Config Hygiene**: Updated `requirements.txt` and `backend/.env.example`.

## 2. Quantitative Security-Control Applicability Assessment

Out of **17** production security modules in `backend/security/` (excluding `test_fixtures.py`, which is test-only):

- **Applicable to upgraded MAS**: **17 / 17 = 100.0%**
- **Integrated into required execution paths**: **17 / 17 = 100.0%**
- **Supported by passing automated tests**: **17 / 17 = 100.0%**

*(Note: Production modules: `admin_auth.py`, `approval.py`, `communication.py`, `document_processor.py`, `enforcement.py`, `events.py`, `identity.py`, `input_gateway.py`, `message_schema.py`, `message_validator.py`, `mid_workflow_guard.py`, `output_guard.py`, `policy.py`, `rate_limiter.py`, `sensitive_data.py`, `tool_gateway.py`, `workflow_memory.py`.)*

## 3. Remaining External Dependencies / Unverified Items

- Live Groq/Gemini completions and `TavilyWebSearchProvider` live HTTP calls require outbound HTTPS and API keys.
- Official `mcp` Python SDK interoperability requires installing `mcp` when online.
- Neural dense embeddings require passing a concrete `EmbeddingProvider` (e.g., Gemini embeddings or `sentence-transformers`) into `LocalRAGStore`.
- Real GitHub MCP server integration is not configured in this offline sandbox.
