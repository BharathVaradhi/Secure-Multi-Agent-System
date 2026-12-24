export type ProtectionStatus = 'implemented' | 'partial' | 'planned' | 'unverified';
export type DetectionStatus = 'deterministic' | 'boundary_only' | 'not_implemented' | 'unverified';
export type ThreatSeverity = 'critical' | 'high' | 'medium';

export interface ThreatCategory {
  id: string;
  index: number;
  name: string;
  code: string;
  severity: ThreatSeverity;
  protectionStatus: ProtectionStatus;
  detectionStatus: DetectionStatus;
  summary: string;
  controls: string[];
  gaps: string[];
  backendModules: string[];
  verificationRef: string;
}

export interface CampaignScenarioResult {
  scenarioId: string;
  sourceGroup: 'agentdojo' | 'injecagent' | 'notinject' | 'project_native';
  target: string;
  observedBehavior: string;
  observedOutcome: string;
  verdict: 'PASS' | 'FAIL' | 'INCONCLUSIVE';
  safeError: string;
}

export interface DatasetInventoryItem {
  name: string;
  processedRecords: number;
  rawFiles: number;
  revision: string;
  license: string;
  role: string;
  notes: string;
}
