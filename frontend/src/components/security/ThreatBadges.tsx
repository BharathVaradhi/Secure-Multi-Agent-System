import { Badge } from '@/components/ui/badge';
import type { DetectionStatus, ProtectionStatus, ThreatSeverity } from '@/types/security';

export function ProtectionBadge({ status }: { status: ProtectionStatus }) {
  switch (status) {
    case 'implemented':
      return <Badge variant="success">Implemented</Badge>;
    case 'partial':
      return <Badge variant="warning">Partial</Badge>;
    case 'planned':
      return <Badge variant="info">Planned</Badge>;
    case 'unverified':
      return <Badge variant="neutral">Unverified</Badge>;
  }
}

export function DetectionBadge({ status }: { status: DetectionStatus }) {
  switch (status) {
    case 'deterministic':
      return <Badge variant="info">Deterministic</Badge>;
    case 'boundary_only':
      return <Badge variant="warning">Boundary Only</Badge>;
    case 'not_implemented':
      return <Badge variant="error">Not Implemented</Badge>;
    case 'unverified':
      return <Badge variant="neutral">Unverified</Badge>;
  }
}

export function SeverityBadge({ severity }: { severity: ThreatSeverity }) {
  switch (severity) {
    case 'critical':
      return <Badge variant="error">Critical</Badge>;
    case 'high':
      return <Badge variant="warning">High</Badge>;
    case 'medium':
      return <Badge variant="default">Medium</Badge>;
  }
}
