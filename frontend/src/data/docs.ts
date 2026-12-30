export interface DocSection {
  id: string;
  title: string;
  summary: string;
}

export const DOC_SECTIONS: DocSection[] = [
  { id: 'overview', title: 'Project Introduction', summary: 'Scope and architectural principles' },
  { id: 'getting-started', title: 'Getting Started', summary: 'Prerequisites and local launch' },
  { id: 'configuration', title: 'Configuration & Env', summary: 'Backend and frontend settings' },
  { id: 'api-reference', title: 'API Reference', summary: 'Health and workflow endpoints' },
  { id: 'security-architecture', title: 'Security Architecture', summary: 'Control plane and RBAC policy' },
  { id: 'threat-model', title: 'Threat Categories', summary: '10 selected threat categories' },
  { id: 'troubleshooting', title: 'Troubleshooting', summary: 'Common errors and safe recovery' },
];

export const ENV_VARIABLES = [
  { name: 'LLM_PROVIDER', scope: 'Backend', defaultValue: 'gemini', description: 'Active model provider: gemini or groq.' },
  { name: 'GEMINI_API_KEY', scope: 'Backend', defaultValue: '(required for gemini)', description: 'Server-side credential for GeminiProvider. Never expose in frontend.' },
  { name: 'GEMINI_MODEL', scope: 'Backend', defaultValue: 'gemini-3.5-flash-lite', description: 'Gemini model identifier used for Analysis and Action stages.' },
  { name: 'GROQ_API_KEY', scope: 'Backend', defaultValue: '(required for groq)', description: 'Server-side credential for GroqProvider. Never expose in frontend.' },
  { name: 'GROQ_MODEL', scope: 'Backend', defaultValue: 'qwen/qwen3.8-27b', description: 'Groq model identifier (configured in backend/config.py).' },
  { name: 'LLM_TIMEOUT_SECONDS', scope: 'Backend', defaultValue: '30', description: 'Positive HTTP timeout applied to provider requests.' },
  { name: 'LLM_MAX_RETRIES', scope: 'Backend', defaultValue: '2', description: 'Bounded retry count for transient failures (safe range: 0–3).' },
  { name: 'RATE_LIMIT_MAX_REQUESTS', scope: 'Backend', defaultValue: '60', description: 'Sliding-window max requests per client host.' },
  { name: 'RATE_LIMIT_WINDOW_SECONDS', scope: 'Backend', defaultValue: '60', description: 'Sliding-window duration in seconds.' },
  { name: 'SENTRA_ADMIN_API_KEY', scope: 'Backend', defaultValue: '(optional local dev)', description: 'When set, required via Bearer or X-Sentra-Admin-Key on telemetry/simulation endpoints.' },
  { name: 'SENTRA_ADMIN_AUTH_REQUIRED', scope: 'Backend', defaultValue: 'false', description: 'When true, admin endpoints fail closed (HTTP 503) if SENTRA_ADMIN_API_KEY is unset.' },
  { name: 'SENTRA_MCP_URL', scope: 'Backend', defaultValue: '(in-process adapter)', description: 'Optional external MCP server base URL for Streamable HTTP client.' },
  { name: 'VITE_BACKEND_URL', scope: 'Frontend', defaultValue: 'http://127.0.0.1:8000', description: 'Vite dev proxy target for /api and /health requests.' },
  { name: 'VITE_API_BASE_URL', scope: 'Frontend', defaultValue: '(empty → proxy)', description: 'Optional explicit API origin for separate-host deployments.' },
  { name: 'VITE_BRAND_NAME', scope: 'Frontend', defaultValue: 'SENTRA', description: 'Configurable product name displayed in header, hero, and footer.' },
];

export const API_EXAMPLE_REQUEST = `{
  "query": "Explain secure communication between agents.",
  "context": "Optional untrusted background context.",
  "request_id": "frontend-test-001"
}`;

export const API_EXAMPLE_CURL = `curl -X POST http://127.0.0.1:8000/api/v1/workflows \\
  -H "Content-Type: application/json" \\
  -d '{
    "query": "Explain secure communication between agents.",
    "request_id": "frontend-test-001"
  }'`;

export const API_EXAMPLE_RESPONSE = `{
  "request_id": "frontend-test-001",
  "status": "completed",
  "evidence": [
    {
      "evidence_id": "demo-2",
      "text": "Multi-agent systems use agents to perform different tasks.",
      "source": "demo://four-document-corpus/demo-2",
      "trust": "untrusted"
    }
  ],
  "analysis": {
    "summary": "Evidence-grounded summary referencing supplied evidence IDs.",
    "findings": [
      {
        "finding": "Validated finding statement.",
        "evidence_ids": ["demo-2"],
        "confidence": "medium"
      }
    ],
    "limitations": [
      "Only matching documents from the demo corpus were supplied."
    ]
  },
  "proposal": {
    "proposal_type": "investigate",
    "rationale": "Proposal-only recommendation without execution authority.",
    "evidence_ids": ["demo-2"],
    "status": "proposed"
  },
  "errors": []
}`;

export const RBAC_MATRIX = [
  { role: 'retrieval', permissions: ['read_documents → documents:demo', 'submit_evidence → workflow:evidence', 'send_inter_agent_message → agent:analysis_agent', 'write_workflow_memory → memory:user_request'] },
  { role: 'analysis', permissions: ['read_supplied_evidence → workflow:evidence', 'produce_analysis → workflow:analysis', 'receive_inter_agent_message → agent:retrieval_agent', 'send_inter_agent_message → agent:action_agent', 'read_workflow_memory → memory:user_request'] },
  { role: 'action', permissions: ['create_action_proposal → workflow:proposal', 'receive_inter_agent_message → agent:analysis_agent'] },
  { role: 'tool_executor', permissions: ['(none granted by default)'] },
];
