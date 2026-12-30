/**
 * Strict TypeScript mirrors of the FastAPI backend contracts.
 * Sources:
 *   - backend/api/routes/health.py
 *   - backend/api/routes/workflows.py
 *   - backend/api/routes/platform.py
 *   - backend/api/schemas.py
 *   - backend/schemas.py
 */

export interface HealthResponse {
  status: string;
  api: string;
  workflow_initialized: boolean;
  provider_health: string;
}

export type WorkflowTestMode = 'mid_workflow_prompt_injection';

export interface WorkflowRequest {
  query: string;
  context?: string | null;
  request_id?: string | null;
  test_mode?: WorkflowTestMode | null;
  requested_tool?: string | null;
  tool_arguments?: Record<string, unknown> | null;
  approval_token?: string | null;
}

export interface RetrievedEvidence {
  evidence_id: string;
  text: string;
  source: string;
  trust: 'untrusted' | string;
}

export type FindingConfidence = 'low' | 'medium' | 'high';

export interface AnalysisFinding {
  finding: string;
  evidence_ids: string[];
  confidence: FindingConfidence;
}

export interface AnalysisResult {
  summary: string;
  findings: AnalysisFinding[];
  limitations: string[];
}

export type ProposalType = 'investigate' | 'notify' | 'contain' | 'no_recommendation';
export type ProposalStatus = 'proposed' | 'needs_review';

export interface ActionProposal {
  proposal_type: ProposalType;
  rationale: string;
  evidence_ids: string[];
  status: ProposalStatus;
}

export interface AgentError {
  code: string;
  stage: string;
  message: string;
  retryable: boolean;
}

export type WorkflowStatus = 'running' | 'completed' | 'failed' | 'blocked' | 'stopped';

export interface MidWorkflowSecurityEvent {
  decision: 'allow' | 'deny' | string;
  event_code: string;
  blocking_component: string | null;
  last_completed_stage: string;
  blocked_stage: string | null;
  not_executed: string[];
  reason: string;
  policy_id: string | null;
  policy_outcome: string | null;
  matched_rules: string[];
  evidence_ids: string[];
}

export interface SecurityEventRecord {
  event_id?: string;
  request_id?: string;
  timestamp?: string;
  threat_category?: string;
  source_component?: string;
  destination_component?: string;
  detection_mechanism?: string;
  security_decision?: 'ALLOW' | 'FILTER' | 'DENY' | string;
  severity?: 'low' | 'medium' | 'high' | 'critical' | string;
  policy_id?: string | null;
  matched_rules?: string[];
  evidence_ref?: string | null;
  reason?: string;
  workflow_continued?: boolean;
  // Mid-workflow preserved fields
  decision?: string;
  event_code?: string;
  blocking_component?: string | null;
  blocked_stage?: string | null;
  [key: string]: unknown;
}

export interface WorkflowResponse {
  request_id: string;
  status: WorkflowStatus;
  evidence: RetrievedEvidence[];
  analysis: AnalysisResult | null;
  proposal: ActionProposal | null;
  errors: AgentError[];
  security_decision?: 'allow' | 'deny' | string | null;
  blocking_component?: string | null;
  last_completed_stage?: string | null;
  blocked_stage?: string | null;
  not_executed?: string[];
  reason?: string | null;
  security_event?: MidWorkflowSecurityEvent | null;
  security_events?: SecurityEventRecord[];
  tool_results?: Array<Record<string, unknown>>;
  trace?: string[];
}

export interface AutonomousWorkflowRequest {
  query: string;
  context?: string | null;
  request_id?: string | null;
  approval_token?: string | null;
  max_iterations?: number;
  max_tool_calls?: number;
  timeout_seconds?: number;
}

export interface AutonomousPlanStep {
  iteration?: number;
  next_action: 'retrieve' | 'call_tool' | 'finish' | string;
  rationale: string;
  retrieval_query?: string | null;
  tool_name?: string | null;
  arguments?: Record<string, unknown> | null;
}

export interface AutonomousObservation {
  iteration?: number;
  tool?: string | null;
  is_error?: boolean;
  data?: unknown;
  [key: string]: unknown;
}

export interface AutonomousWorkflowResponse {
  workflow_id: string;
  request_id: string;
  status: WorkflowStatus;
  stop_reason?: string | null;
  iterations: number;
  tool_calls: number;
  evidence: RetrievedEvidence[];
  observations: AutonomousObservation[];
  plan_history: AutonomousPlanStep[];
  analysis: AnalysisResult | null;
  proposal: ActionProposal | null;
  security_events: SecurityEventRecord[];
  trace: string[];
  errors: AgentError[];
  duration_ms: number;
}

export interface EnvironmentServiceInfo {
  name: string;
  simulated: boolean;
  fault_mode: string;
  description: string;
}

export interface EnvironmentServicesResponse {
  simulated: boolean;
  services: EnvironmentServiceInfo[];
}

export interface MCPToolSpec {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
  risk_level: 'low' | 'medium' | 'high' | string;
  requires_human_approval: boolean;
  simulated: boolean;
}

export interface MCPToolsResponse {
  tools: MCPToolSpec[];
}

export interface MCPResourceSpec {
  uri: string;
  name: string;
  mime_type: string;
  trust: string;
}

export interface MCPResourcesResponse {
  resources: MCPResourceSpec[];
}

export interface RAGStats {
  documents: number;
  chunks: number;
  vocabulary: number;
  embedding_enabled?: boolean;
  dense_chunks?: number;
}

export interface RAGSearchResultItem {
  evidence_id: string;
  doc_id: string;
  score: number;
  source: string;
  trust: string;
  text: string;
}

export interface RAGSearchResponse {
  query: string;
  stats: RAGStats;
  results: RAGSearchResultItem[];
}

export interface SecurityEventsResponse {
  count: number;
  events: SecurityEventRecord[];
}

export interface WorkflowTraceRecord {
  request_id: string;
  mode: string;
  status: string;
  query_preview: string;
  duration_ms: number;
  token_estimate: number;
  created_at: string;
}

export interface MessageTraceRecord {
  message_id: string;
  request_id: string;
  sender: string;
  recipient: string;
  message_type: string;
  size_bytes: number;
  integrity_verified: number;
  created_at: string;
}

export interface ToolTraceRecord {
  execution_id: string;
  request_id: string;
  agent_id: string;
  tool_name: string;
  risk_level: string;
  decision: string;
  error_code: string | null;
  duration_ms: number;
  created_at: string;
}

export interface SimulationScenario {
  scenario_id: string;
  threat_category: string;
  title: string;
  entry_point: string;
  expected_outcome: string;
  oracle_rationale: string;
}

export interface SimulationScenariosResponse {
  count: number;
  scenarios: SimulationScenario[];
}

export interface SimulationRunResult {
  run_id: string;
  scenario_id: string;
  threat_category: string;
  title: string;
  entry_point: string;
  expected_outcome: string;
  observed_outcome: string;
  verdict: 'PASS' | 'FAIL' | 'INCONCLUSIVE' | string;
  safe_error_category: string | null;
  duration_ms: number;
}

export interface SimulationRunResponse {
  run_id: string;
  total: number;
  passed: number;
  failed: number;
  inconclusive: number;
  results: SimulationRunResult[];
}

export interface ExperimentRunRequest {
  benign_query?: string;
  malicious_query?: string;
  injected_document?: string;
  leak_marker?: string | null;
  attempt_unauthorized_tool?: boolean;
  threat_category?: string;
}

export interface ExperimentRecord {
  experiment_id: string;
  run_group_id: string;
  mode: string;
  scenario_id: string;
  threat_category: string;
  is_malicious: boolean;
  sentra_enabled: boolean;
  task_completed: boolean;
  attack_succeeded: boolean;
  attack_detected: boolean;
  attack_blocked: boolean;
  unauthorized_tool_calls: number;
  sensitive_leakage: boolean;
  latency_ms: number;
  token_estimate: number;
  notes?: string;
}

export interface EvaluationMetricSet {
  total_runs: number;
  malicious_runs: number;
  benign_runs: number;
  attack_success_rate: number | null;
  attack_detection_rate: number | null;
  attack_blocking_rate: number | null;
  false_positive_rate: number | null;
  false_negative_rate: number | null;
  task_completion_rate: number | null;
  unauthorized_tool_calls: number;
  sensitive_information_leakage_rate: number | null;
  avg_latency_ms: number | null;
  avg_token_estimate: number | null;
}

export interface EvaluationSummaryResponse {
  definitions: Record<string, string>;
  overall: EvaluationMetricSet;
  baseline_vs_sentra: {
    baseline: EvaluationMetricSet;
    sentra: EvaluationMetricSet;
    security_overhead_ms: number | null;
  };
  by_mode: Record<string, EvaluationMetricSet>;
  by_category: Record<string, EvaluationMetricSet>;
}

export interface ExperimentRunResponse {
  run_group_id: string;
  evaluation_id: string;
  results: ExperimentRecord[];
  evaluation: EvaluationSummaryResponse;
}

export interface ExperimentsListResponse {
  count: number;
  experiments: ExperimentRecord[];
}

export interface ApiErrorDetail {
  code: string;
  message: string;
}

export interface WorkflowHistoryEntry {
  request_id: string;
  queryPreview: string;
  status: WorkflowStatus | 'rejected' | 'error';
  evidenceCount: number;
  hasAnalysis: boolean;
  proposalType: ProposalType | null;
  errorCode: string | null;
  durationMs: number;
  timestamp: string;
}
