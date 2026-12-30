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
      'Hosts /health, /api/v1/workflows, /api/v1/documents/workflow, /api/v1/workflows/autonomous, /mcp (JSON-RPC 2.0 Streamable HTTP), and platform telemetry/evaluation routes. Applies rate limiting and optional admin API-key authentication.',
    controls: [
      'Sliding-window RequestRateLimiter (60 req / 60s default) and asyncio.Lock serialization.',
      'require_admin_auth enforces SENTRA_ADMIN_API_KEY (or loopback-only in local dev).',
      'Never exposes stack traces, exception strings, or API keys.',
    ],
    limitations: ['No built-in CORS middleware enabled by default (use Vite proxy in dev).'],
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
      '7 regex rules in RuleBasedInjectionDetector; fails closed on detector errors.',
    ],
    limitations: ['Rule-based only; does not collapse repeated internal spaces or detect semantic injections.'],
    statusNote: 'Active (rule-based)',
  },
  retrieval: {
    id: 'retrieval',
    label: 'Retrieval Agent',
    shortRole: 'Stage 1 · evidence fetch',
    layer: 'pipeline',
    modulePath: 'backend/agents/retrieval_agent.py, backend/environment/rag.py',
    description:
      'Writes normalized user_request to transient WorkflowMemory, retrieves ranked chunks from LocalRAGStore (TF-IDF lexical default with pluggable EmbeddingProvider fallback), and tags evidence trust="untrusted".',
    controls: [
      'Wrapped by InputSecuredDocumentStore and ProtectedDocumentStore.',
      'PEP-gated read_documents, submit_evidence, and write_workflow_memory operations.',
    ],
    limitations: ['No neural embedding model installed by default; falls back to TF-IDF cosine retrieval.'],
    statusNote: 'Active (LocalRAGStore)',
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
      'In-process HMAC-SHA256 integrity digests and bounded nonce replay protection.',
      'Caps evidence list at 20 items and message envelope at 128 KiB.',
    ],
    limitations: [
      'Ephemeral in-process HMAC key; not distributed PKI/mTLS across separate hosts.',
    ],
    statusNote: 'Active (HMAC + replay)',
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
    layer: 'control',
    modulePath: 'backend/security/tool_gateway.py, backend/environment/mcp_hub.py, backend/environment/mcp_protocol.py',
    description:
      'Enforces allowlisted tool invocation, argument/result validation, injection & secret screening, and HumanApprovalGate for high-risk actions. Exposed over local MCP JSON-RPC 2.0 Streamable HTTP (/mcp) with bearer token authentication.',
    controls: [
      'TOOL_EXECUTOR and ACTION roles have zero default execute_tool permissions.',
      'Pre-token RBAC checks prevent unauthorized callers from burning valid approval tokens.',
      'Single-use, scoped (request_id, agent_id, tool_name), expiring HumanApprovalGate tokens.',
    ],
    limitations: ['Simulated local services only; official mcp Python SDK interop not tested offline.'],
    statusNote: 'Active (MCP + Approval)',
  },
};
