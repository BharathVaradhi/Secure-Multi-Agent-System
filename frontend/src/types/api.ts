/**
 * Strict TypeScript mirrors of the FastAPI backend contracts.
 * Sources:
 *   - backend/api/routes/health.py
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

export type WorkflowStatus = 'running' | 'completed' | 'failed' | 'blocked';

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
  security_events?: Array<Record<string, unknown>>;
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
