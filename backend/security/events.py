"""Unified structured security event model for SENTRA."""

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple


@dataclass(frozen=True)
class SecurityEvent:
    """Content-safe security telemetry record emitted at enforcement boundaries."""

    request_id: str
    threat_category: str
    source_component: str
    destination_component: str
    detection_mechanism: str
    security_decision: str  # "ALLOW" | "FILTER" | "DENY"
    severity: str  # "low" | "medium" | "high" | "critical"
    workflow_continued: bool
    policy_id: Optional[str] = None
    matched_rules: Tuple[str, ...] = field(default_factory=tuple)
    evidence_ref: Optional[str] = None
    reason: str = ""
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """Serialize event metadata without exposing raw credentials or prompts."""
        return {
            "event_id": self.event_id,
            "request_id": self.request_id,
            "timestamp": self.timestamp,
            "threat_category": self.threat_category,
            "source_component": self.source_component,
            "destination_component": self.destination_component,
            "detection_mechanism": self.detection_mechanism,
            "policy_id": self.policy_id,
            "security_decision": self.security_decision,
            "severity": self.severity,
            "matched_rules": list(self.matched_rules),
            "evidence_ref": self.evidence_ref,
            "reason": self.reason,
            "workflow_continued": self.workflow_continued,
        }
