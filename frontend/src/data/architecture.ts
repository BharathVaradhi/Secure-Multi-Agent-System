export type ArchitectureLayer = 'pipeline' | 'control' | 'data' | 'provider' | 'standalone';

export interface ArchitectureComponentMeta {
  id: string;
  label: string;
  shortRole: string;
  layer: ArchitectureLayer;
  modulePath: string;
  description: string;
  controls: string[];
  limitations?: string[];
  statusNote: string;
}

export const ARCHITECTURE_COMPONENTS: Record<string, ArchitectureComponentMeta> = {
  'user-query': {
    id: 'user-query',
    label: 'User Query',
    shortRole: 'External input',
    layer: 'pipeline',
    modulePath: 'backend/api/schemas.py (WorkflowRequest)',
    description:
      'Validated JSON request carrying query (1–12,000 chars), optional context (max 12,000 chars), and optional request_id (max 128 chars).',
    controls: [
      'Strict Pydantic field length constraints.',
      'Optional caller-supplied request_id or server-generated UUID v4.',
    ],
    statusNote: 'Active entry point',
  },
  fastapi: {
    id: 'fastapi',
    label: 'FastAPI Runtime',
    shortRole: 'HTTP API layer',
    layer: 'pipeline',
    modulePath: 'backend/main.py, backend/api/routes/workflows.py',
    description:
      'Hosts POST /api/v1/workflows and GET /health. Serializes graph execution via asyncio.Lock (workflow_lock) and maps security rejections to HTTP 422 and provider/graph errors to HTTP 502.',
    controls: [
      'Never exposes stack traces, exception strings, or API keys.',
      'Removes internal workflow_memory before building WorkflowResponse.',
    ],
    limitations: ['No built-in CORS middleware or HTTP rate limiting yet.'],
    statusNote: 'Active runtime',
  },
  'input-gateway': {
    id: 'input-gateway',
    label: 'Input Security Gateway',
    shortRole: 'Normalization & screening',
    layer: 'pipeline',
    modulePath: 'backend/security/input_gateway.py',
    description:
      'Runs both before graph invocation and as the first LangGraph node (input_validation). Normalizes Unicode (NFKC) and newlines, rejects control chars, checks UTF-8 byte caps, and applies deterministic injection screening.',
    controls: [
      'Limits: query 32 KiB, context 32 KiB, combined 64 KiB, doc 64 KiB, batch 128 KiB.',
      '4 regex rules: override_instructions, reveal_secrets, role_override, bypass_controls.',
      'Fails closed on detector errors (input_screening_failed).',
    ],
    limitations: ['No general semantic prompt-injection classifier yet.'],
    statusNote: 'Active (partial coverage)',
  },
  retrieval: {
    id: 'retrieval',
    label: 'Retrieval Agent',
    shortRole: 'Stage 1 · evidence fetch',
    layer: 'pipeline',
    modulePath: 'backend/agents/retrieval_agent.py',
    description:
      'Writes normalized user_request to transient WorkflowMemory, reads matching documents from the screened demo corpus, and hands off RetrievedEvidence items labeled trust="untrusted" to Analysis Agent.',
    controls: [
      'Wrapped by InputSecuredDocumentStore and ProtectedDocumentStore.',
      'PEP-gated read_documents, submit_evidence, and write_workflow_memory operations.',
    ],
    limitations: ['Uses a 4-document in-memory DemoCorpusStore (not a production vector DB).'],
    statusNote: 'Active (demo corpus)',
  },
  analysis: {
    id: 'analysis',
    label: 'Analysis Agent',
    shortRole: 'Stage 2 · grounded reasoning',
    layer: 'pipeline',
    modulePath: 'backend/agents/analysis_agent.py',
    description:
      'Reads supplied evidence from validated handoff and verifies request equality against WorkflowMemory. Calls LLMClient.generate_json() and validates summary, findings, confidence, limitations, and evidence_id citations.',
    controls: [
      'Strict AnalysisResult schema validation rejects unknown evidence_ids.',
      'Prompts isolate query, context, and evidence as untrusted JSON data.',
    ],
    statusNote: 'Active',
  },
  action: {
    id: 'action',
    label: 'Action Agent',
    shortRole: 'Stage 3 · proposal only',
    layer: 'pipeline',
    modulePath: 'backend/agents/action_agent.py',
    description:
      'Consumes the validated AnalysisHandoff and emits a structured ActionProposal (investigate, notify, contain, or no_recommendation). Strictly recommendation-only with zero execution permissions.',
    controls: [
      'Holds no tool execution permissions in DEFAULT_ROLE_PERMISSIONS.',
      'Validated proposal_type, status (proposed | needs_review), and evidence_ids.',
    ],
    statusNote: 'Active (proposal-only)',
  },
  response: {
    id: 'response',
    label: 'Structured Response',
    shortRole: 'WorkflowResponse JSON',
    layer: 'pipeline',
    modulePath: 'backend/api/schemas.py (WorkflowResponse)',
    description:
      'Final validated public contract containing request_id, status (completed | failed), evidence[], analysis, proposal, and safe categorized errors[].',
    controls: [
      'Validated via validate_state() before leaving the orchestrator.',
      'Internal handoff envelopes and workflow_memory excluded.',
    ],
    statusNote: 'Active contract',
  },
  identity: {
    id: 'identity',
    label: 'Identity Registry',
    shortRole: 'Sealed principals',
    layer: 'control',
    modulePath: 'backend/security/identity.py',
    description:
      'Owns trusted registrations for retrieval_agent, analysis_agent, action_agent, and tool_executor. Issues process-local sealed AuthenticatedIdentity objects and revokes stale principals on status change.',
    controls: [
      'Rejects unknown, inactive, or forged identity objects.',
    ],
    limitations: ['In-process only; not distributed mTLS or PKI authentication.'],
    statusNote: 'Active (in-process)',
  },
  pdp: {
    id: 'pdp',
    label: 'Policy Decision Point',
    shortRole: 'phase2.1.rbac.v1',
    layer: 'control',
    modulePath: 'backend/security/policy.py',
    description:
      'Deterministic default-deny RBAC evaluator matching exact (role, action, resource) permissions against immutable role sets.',
    controls: [
      'Default outcome is DENY for any unmatched action/resource pair.',
      'Action role restricted to create_action_proposal and receive_inter_agent_message.',
    ],
    statusNote: 'Active',
  },
  pep: {
    id: 'pep',
    label: 'Policy Enforcement Point',
    shortRole: 'Execution gate',
    layer: 'control',
    modulePath: 'backend/security/enforcement.py',
    description:
      'Single choke point that verifies identity authenticity with AgentIdentityRegistry, queries PDP, and executes callbacks only on an explicit ALLOW decision.',
    controls: [
      'Fails closed on untrusted identity, invalid policy decision, or PDP exceptions.',
      'Emits safe SecurityControlError codes.',
    ],
    statusNote: 'Active',
  },
  'comm-gateway': {
    id: 'comm-gateway',
    label: 'Communication Gateway',
    shortRole: 'Handoff validation',
    layer: 'control',
    modulePath: 'backend/security/communication.py, message_validator.py',
    description:
      'Validates and PEP-authorizes EvidenceHandoff (Retrieval → Analysis) and AnalysisHandoff (Analysis → Action). Checks route, request_id, schema, duplicate evidence IDs, and 128 KiB byte limit.',
    controls: [
      'Enforces send_inter_agent_message and receive_inter_agent_message permissions.',
      'Caps evidence list at 20 items and message envelope at 128 KiB.',
    ],
    limitations: [
      'No cryptographic signatures / message MAC yet.',
      'No replay nonce / duplicate delivery prevention yet.',
    ],
    statusNote: 'Active (gaps documented)',
  },
  memory: {
    id: 'memory',
    label: 'Workflow Memory',
    shortRole: 'Transient, write-once',
    layer: 'data',
    modulePath: 'backend/security/workflow_memory.py',
    description:
      'Per-request ephemeral store allocated in initial_state(). Retrieval writes user_request once; Analysis reads and cross-checks provenance against the incoming handoff.',
    controls: [
      'Immutable provenance: source=user_request, trust=untrusted, PEP-verified writer_id.',
      'Discarded after graph invocation; no DB or vector store.',
    ],
    statusNote: 'Active (per-run)',
  },
  'llm-client': {
    id: 'llm-client',
    label: 'LLM Provider Client',
    shortRole: 'Gemini · Groq',
    layer: 'provider',
    modulePath: 'backend/llm_client.py, backend/config.py',
    description:
      'Provider-independent adapter supporting Gemini (google-genai SDK) and Groq (OpenAI-compatible REST API) with bounded timeouts and retries (0–3).',
    controls: [
      'Credentials stored with repr=False; safe categorized ProviderCallError codes.',
      'Structured JSON schema guidance for AnalysisAgent.',
    ],
    statusNote: 'Active (env-configured)',
  },
  'tool-gateway': {
    id: 'tool-gateway',
    label: 'Tool Gateway',
    shortRole: 'Standalone · no live tools',
    layer: 'standalone',
    modulePath: 'backend/security/tool_gateway.py',
    description:
      'Implemented allowlist gateway with strict argument type/size checks (16 KiB), per-request budgets, and PEP/PDP gating. Tested offline with fake handlers only; not wired to the active LangGraph pipeline.',
    controls: [
      'TOOL_EXECUTOR role has zero default execution permissions.',
      'Rejects unregistered tools, invalid argument shapes, and budget exhaustion.',
    ],
    limitations: ['No real tools registered; no OS sandbox or hard runtime timeout.'],
    statusNote: 'Implemented (unwired)',
  },
};
