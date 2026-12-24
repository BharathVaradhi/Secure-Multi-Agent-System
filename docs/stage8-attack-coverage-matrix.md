# Stage 8 — Attack Coverage Matrix

| # | Category | Status | Implemented Controls | Key Boundaries / Gaps |
|---|---|---|---|---|
| 1 | **LLM01: Prompt Injection** | Partial (Strengthened) | `InputGateway` (7 deterministic rules incl. tag/goal/escalation), `MidWorkflowSecurityGuard`, `DocumentProcessor` (`.txt`/`.md`/`.pdf` quarantine `FILTER`/`DENY`) | No ML semantic classifier; paraphrased attacks can evade regex rules |
| 2 | **LLM02: Sensitive Info Disclosure** | Implemented (In-Process) | `SensitiveDataFilter`, `OutputGuard` redaction, `JsonFormatter` log sanitization, `repr=False` secrets, safe error codes | Pattern-based DLP; no external enterprise DLP integration |
| 3 | **LLM03: Excessive Agency** | Implemented | `ActionAgent` proposal-only (`ALLOWED_TYPES`), zero tool grants in `DEFAULT_ROLE_PERMISSIONS`, PEP/PDP enforcement | Human approval UI for future live tools not yet needed |
| 4 | **ASI01: Agent Goal Hijack** | Partial (Strengthened) | `goal_hijack_directive` / `role_override` rules, structural JSON data framing, immutable `AgentRequest` | No semantic intent-drift classifier |
| 5 | **ASI02: Tool Misuse & Exploitation** | Implemented (In-Process) | `ToolRegistry` allowlist, flat arg types, 16 KiB caps, per-request budgets, `ToolGateway` output injection/secret screening | No real external tools wired; no OS container sandbox |
| 6 | **ASI03: Identity & Privilege Abuse** | Implemented (In-Process) | Sealed `AgentIdentityRegistry` capabilities, revocation on status change, default-deny `PolicyDecisionPoint` (`phase2.1.rbac.v1`) | Process-local only; not distributed mTLS/PKI |
| 7 | **ASI06: Memory & Context Poisoning** | Implemented (Transient) | Ephemeral per-run `WorkflowMemory`, write-once `user_request`, SHA-256 `content_digest` tamper check, provenance validation | Transient only; no persistent/vector DB in repo |
| 8 | **ASI07: Insecure Inter-Agent Comm** | Implemented (In-Process) | `CommunicationGateway` route/schema/size checks, ephemeral HMAC-SHA256 `integrity_digest`, bounded `(request_id, message_id)` replay cache | Ephemeral per-process HMAC key; not distributed PKI |
| 9 | **LLM06: Unbounded Consumption** | Partial (Strengthened) | `RequestRateLimiter` (HTTP 429), UTF-8 byte caps, `max_retries` (0–3), LLM timeout, `workflow_lock` | No hard interruptible OS timeout for synchronous calls |
| 10 | **LLM08: Hidden Context Exposure** | Partial (Strengthened) | `OutputGuard` + `HIDDEN_CONTEXT_PATTERNS` redacting system instruction/state leaks, internal memory stripped | Pattern-based detection; no semantic prompt-leakage verifier |
