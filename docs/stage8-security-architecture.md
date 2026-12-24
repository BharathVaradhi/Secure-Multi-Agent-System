# Stage 8 — Security Architecture

## End-to-End Enforcement Boundaries

1. **Client → FastAPI (`workflows.py`)**: `RequestRateLimiter` enforces sliding-window budgets (HTTP 429 on excess). `WorkflowRequest` validates field lengths and `Literal` `test_mode`.
2. **Document Ingestion (`DocumentProcessor`)**: Validates `.txt`/`.md`/`.pdf` extension, 2 MiB raw cap, `%PDF-` magic header, extracts text via `pypdf`, labels `trust="untrusted"`, and applies `ALLOW` / `FILTER` (quarantine) / `DENY`.
3. **Input Security Gateway (`InputGateway`)**: NFKC normalization, control-char rejection, UTF-8 byte caps, and 7 deterministic injection rules.
4. **Retrieval Agent (`ProtectedDocumentStore`)**: PEP-gated `read_documents` and `submit_evidence`, write-once `WorkflowMemory` with SHA-256 `content_digest`.
5. **Mid-Workflow Security Enforcement (`MidWorkflowSecurityGuard`)**: Validates `EvidenceHandoff` envelope via `validate_message()` and screens untrusted evidence before Analysis Agent; enforces PEP/PDP `DENY` on tainted content.
6. **Communication Gateway (`CommunicationGateway`)**: Verifies HMAC-SHA256 `integrity_digest` (`message_tampered`) and bounded nonce replay cache (`message_replayed`).
7. **Analysis & Action Agents**: Schema-validated outputs; `ActionAgent` remains strictly proposal-only.
8. **Output Guard (`OutputGuard`)**: Redacts leaked secrets, PII, and internal instruction markers (`LLM02`/`LLM08`) before returning `WorkflowResponse` with `security_events[]`.
