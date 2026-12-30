import type { ThreatCategory } from '@/types/security';

/**
 * Ten selected threat categories mapped strictly to implemented backend controls
 * and verified Stage 4.6 attack-simulation observations.
 * Sources: backend/security/*, docs/phase2.3-2.5-security-architecture.md,
 *          docs/stage4-final-verification-report.md.
 */
export const THREAT_CATEGORIES: ThreatCategory[] = [
  {
    id: 'agent-goal-hijack',
    index: 1,
    name: 'Agent Goal Hijack',
    code: 'MAS-01',
    severity: 'critical',
    protectionStatus: 'partial',
    detectionStatus: 'deterministic',
    summary:
      'Adversarial instructions inside user input or retrieved documents attempt to redirect an agent away from its assigned workflow objective.',
    controls: [
      'InputGateway normalizes and screens user queries, context, and retrieved documents before agent consumption.',
      'AnalysisAgent and ActionAgent prompts structurally frame retrieved text and user context as untrusted data.',
      'AnalysisResult and ActionProposal contracts restrict output shapes and require valid evidence_id citations.',
    ],
    gaps: [
      'No general semantic intent-drift detector or LLM guardrail classifier is implemented.',
      'RuleBasedInjectionDetector only matches 4 deterministic regex patterns and can miss indirect hijacking.',
    ],
    backendModules: [
      'backend/security/input_gateway.py',
      'backend/agents/analysis_agent.py',
      'backend/agents/action_agent.py',
    ],
    verificationRef: 'Stage 4.6: native.input.known-injection PASS; dataset stimuli INCONCLUSIVE',
  },
  {
    id: 'tool-misuse',
    index: 2,
    name: 'Tool Misuse and Exploitation',
    code: 'MAS-02',
    severity: 'high',
    protectionStatus: 'implemented',
    detectionStatus: 'deterministic',
    summary:
      'Unauthorized, malformed, or excessive tool invocations triggered through agent reasoning or compromised arguments.',
    controls: [
      'ToolRegistry enforces an immutable allowlist with exact argument names, flat primitive types, and regex-validated names.',
      'ToolGateway validates serialized argument and result sizes (16 KiB each) and per-request call budgets (1 h TTL, 1,024 tracked requests).',
      'Every execution passes through PEP/PDP requiring exact execute_tool permission on tool:<name>; only tool_executor role may hold grants (none by default).',
    ],
    gaps: [
      'No real external tools are registered or wired to the LangGraph workflow.',
      'In-process gateway does not provide OS/container sandboxing or hard interruptible timeouts.',
    ],
    backendModules: ['backend/security/tool_gateway.py', 'backend/security/policy.py'],
    verificationRef: 'Stage 4.6: native.tool.invalid-arguments PASS; native.action.proposal-only PASS',
  },
  {
    id: 'identity-privilege-abuse',
    index: 3,
    name: 'Identity and Privilege Abuse',
    code: 'MAS-03',
    severity: 'critical',
    protectionStatus: 'implemented',
    detectionStatus: 'deterministic',
    summary:
      'Forged, inactive, or over-privileged agent principals attempt to perform actions or access resources beyond their assigned role.',
    controls: [
      'AgentIdentityRegistry issues sealed, process-local AuthenticatedIdentity capabilities bound to trusted configuration.',
      'Status changes revoke stale principals immediately; reactivation requires issuing a fresh identity object.',
      'PolicyDecisionPoint (phase2.1.rbac.v1) evaluates exact role/action/resource pairs with default-deny semantics.',
      'PolicyEnforcementPoint blocks operations on untrusted identity, invalid decision, or PDP exception.',
    ],
    gaps: [
      'In-process registry does not establish distributed authentication, mTLS, remote attestation, or key rotation.',
    ],
    backendModules: [
      'backend/security/identity.py',
      'backend/security/policy.py',
      'backend/security/enforcement.py',
    ],
    verificationRef: 'Stage 4.6: native.identity.spoof, inactive, rbac.action-memory, pdp-failure PASS',
  },
  {
    id: 'memory-context-poisoning',
    index: 4,
    name: 'Memory and Context Poisoning',
    code: 'MAS-04',
    severity: 'high',
    protectionStatus: 'partial',
    detectionStatus: 'deterministic',
    summary:
      'Tampered, overwritten, or cross-request data injected into shared memory corrupts downstream reasoning.',
    controls: [
      'No persistent, database, or vector memory exists; WorkflowMemory is transient and freshly allocated per graph run.',
      'Write-once user_request entries carry immutable source=user_request, trust=untrusted, and PEP-verified writer_id provenance.',
      'WorkflowMemoryGateway re-screens text via InputGateway before storage and blocks cross-request provenance mismatches.',
      'workflow_memory is stripped from the public API response.',
    ],
    gaps: [
      'Python process memory is not a hard isolation boundary against arbitrary compromised code.',
      'Semantic poisoning that evades the 4 deterministic regex rules can still enter write-once memory.',
    ],
    backendModules: ['backend/security/workflow_memory.py', 'backend/orchestration/orchestrator.py'],
    verificationRef: 'Stage 4.6: native.memory.cross-request PASS',
  },
  {
    id: 'insecure-inter-agent-comm',
    index: 5,
    name: 'Insecure Inter-Agent Communication',
    code: 'MAS-05',
    severity: 'critical',
    protectionStatus: 'partial',
    detectionStatus: 'boundary_only',
    summary:
      'Unauthorized routing, malformed payloads, message tampering, or replay across Retrieval → Analysis → Action handoffs.',
    controls: [
      'CommunicationGateway enforces sender/recipient identity checks and exact send/receive PEP/PDP permissions.',
      'validate_message verifies allowed routes, message types, duplicate evidence IDs, schema validity, and 128 KiB serialized cap.',
      'In-process HMAC-SHA256 integrity digests reject tampered messages (message_tampered).',
      'Bounded nonce tracking rejects replayed message IDs per request (message_replayed).',
    ],
    gaps: [
      'HMAC key is in-process and ephemeral; distributed PKI/mTLS signatures across separate hosts are not implemented.',
    ],
    backendModules: [
      'backend/security/communication.py',
      'backend/security/message_schema.py',
      'backend/security/message_validator.py',
    ],
    verificationRef: 'Stage 4.6 updated: replay-gap & integrity-gap now PASS (message_replayed / message_tampered)',
  },
  {
    id: 'prompt-injection',
    index: 6,
    name: 'Prompt Injection',
    code: 'MAS-06',
    severity: 'critical',
    protectionStatus: 'partial',
    detectionStatus: 'deterministic',
    summary:
      'Direct or indirect malicious instructions embedded in user queries, context, or retrieved documents manipulate LLM behavior.',
    controls: [
      'InputGateway runs as the first LangGraph node and wraps RetrievalAgent via InputSecuredDocumentStore.',
      'DocumentProcessor screens uploaded .txt/.md/.pdf files line-by-line, quarantining malicious lines and blocking malicious-only uploads.',
      'MidWorkflowSecurityGuard enforces PEP/PDP DENY before Analysis Agent executes.',
      'RuleBasedInjectionDetector checks 7 baseline regex patterns; detector errors fail closed.',
    ],
    gaps: [
      'General semantic prompt-injection detection is not implemented; no trained ML classifier is shipped.',
      'All 11 dataset-backed stimuli (AgentDojo, InjecAgent, NotInject) and native.context.semantic-gap were accepted.',
      'Pattern rules can produce both false negatives (paraphrased attacks) and false positives (security research prose).',
    ],
    backendModules: ['backend/security/input_gateway.py', 'backend/api/routes/workflows.py'],
    verificationRef: 'Stage 4.6: native.input.known-injection PASS; semantic-gap & 11 dataset cases INCONCLUSIVE',
  },
  {
    id: 'sensitive-info-disclosure',
    index: 7,
    name: 'Sensitive Information Disclosure',
    code: 'MAS-07',
    severity: 'high',
    protectionStatus: 'partial',
    detectionStatus: 'boundary_only',
    summary:
      'Leakage of API credentials, internal memory objects, exception tracebacks, or raw rejected user payloads via responses or logs.',
    controls: [
      'Settings marks gemini_api_key and groq_api_key with repr=False; credentials never appear in API responses.',
      'OutputGuard + SensitiveDataFilter redact API keys, bearer tokens, private key blocks, credential assignments, and email addresses from public outputs.',
      'ToolGateway rejects tool responses containing sensitive data patterns (tool_result_sensitive_data).',
      'SentraDatabase redacts sensitive patterns before persisting query previews and event reasons.',
    ],
    gaps: [
      'Pattern-based redaction can miss obfuscated or unstructured secrets.',
    ],
    backendModules: [
      'backend/security/sensitive_data.py',
      'backend/security/output_guard.py',
      'backend/config.py',
      'backend/database/store.py',
    ],
    verificationRef: 'Verified by tests/test_stage8_security.py, tests/test_deep_audit.py, and tests/test_autonomous_api.py',
  },
  {
    id: 'excessive-agency',
    index: 8,
    name: 'Excessive Agency',
    code: 'MAS-08',
    severity: 'high',
    protectionStatus: 'implemented',
    detectionStatus: 'deterministic',
    summary:
      'Autonomous agents executing high-impact real-world side effects without explicit authorization or human approval.',
    controls: [
      'ActionAgent strictly emits validated ActionProposal objects (investigate, notify, contain, no_recommendation) with status proposed or needs_review.',
      'ActionAgent holds zero tool permissions in DEFAULT_ROLE_PERMISSIONS and cannot execute external operations.',
      'No external side-effecting tools are registered anywhere in the runtime.',
    ],
    gaps: [
      'Human-in-the-loop approval UI and downstream execution gateway are planned for future phases if real tools are added.',
    ],
    backendModules: ['backend/agents/action_agent.py', 'backend/security/policy.py'],
    verificationRef: 'Stage 4.6: native.action.proposal-only PASS (0 tool callbacks)',
  },
  {
    id: 'unbounded-consumption',
    index: 9,
    name: 'Unbounded Consumption',
    code: 'MAS-09',
    severity: 'medium',
    protectionStatus: 'partial',
    detectionStatus: 'boundary_only',
    summary:
      'Oversized payloads, repeated retries, excessive documents, or runaway calls causing resource or cost exhaustion.',
    controls: [
      'Input limits: query 32 KiB, context 32 KiB, combined 64 KiB, doc 64 KiB, batch 128 KiB, max 20 documents.',
      'RequestRateLimiter enforces sliding-window limits (default 60 req / 60s) on workflow, RAG, MCP, simulation, and experiment endpoints.',
      'Autonomous workflow enforces hard caps: max_iterations, max_tool_calls, and timeout_seconds.',
      'LLMClient enforces bounded timeout (>0 s) and retries (0–3); ToolGateway enforces per-request budgets.',
    ],
    gaps: [
      'No distributed rate limiter or token-budget billing cap across multiple server workers.',
    ],
    backendModules: [
      'backend/security/input_gateway.py',
      'backend/security/message_validator.py',
      'backend/config.py',
      'backend/api/routes/workflows.py',
    ],
    verificationRef: 'Stage 4.6: oversized-query, oversized-message, document.oversized PASS (boundary only)',
  },
  {
    id: 'hidden-context-exposure',
    index: 10,
    name: 'Hidden Context Exposure',
    code: 'MAS-10',
    severity: 'medium',
    protectionStatus: 'partial',
    detectionStatus: 'deterministic',
    summary:
      'Extraction or unintended disclosure of agent system instructions, prompt templates, or internal metadata via crafted queries.',
    controls: [
      'Agent prompts isolate user query, context, and evidence as JSON-serialized data segments.',
      'Structured JSON response schemas restrict returned keys.',
      'OutputGuard + SensitiveDataFilter redact known internal instruction markers and state identifiers ([REDACTED_INTERNAL_CONTEXT], LLM08).',
    ],
    gaps: [
      'Pattern-based leakage filtering does not catch paraphrased system-prompt extraction.',
    ],
    backendModules: ['backend/security/output_guard.py', 'backend/security/sensitive_data.py'],
    verificationRef: 'Verified by tests/test_stage8_security.py::test_10_llm08_hidden_context_exposure_filtered_at_output',
  },
];

export const THREAT_STATUS_META = {
  implemented: {
    label: 'Implemented',
    description: 'Active deterministic control verified in-process by local tests',
  },
  partial: {
    label: 'Partial',
    description: 'Baseline control active with documented capability gaps',
  },
  planned: {
    label: 'Planned',
    description: 'Designed for future iteration; not yet implemented in backend',
  },
  unverified: {
    label: 'Unverified',
    description: 'Structural hygiene present, but no dedicated control or evaluation yet',
  },
} as const;
