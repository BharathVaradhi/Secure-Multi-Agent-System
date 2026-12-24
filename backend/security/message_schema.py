"""Typed, in-process messages passed between workflow agents."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional, Tuple
import uuid

from backend.security.identity import AuthenticatedIdentity


class MessageType(str, Enum):
    """Names the two approved workflow handoffs."""

    EVIDENCE_HANDOFF = "evidence_handoff"
    ANALYSIS_HANDOFF = "analysis_handoff"


@dataclass(frozen=True)
class EvidenceHandoff:
    """Carry a validated request and its retrieved evidence to analysis."""

    request: Any
    evidence: Tuple[Any, ...]


@dataclass(frozen=True)
class AnalysisHandoff:
    """Carry validated analysis and evidence references to the action agent."""

    analysis: Any
    evidence_ids: Tuple[str, ...]


@dataclass(frozen=True)
class AgentMessage:
    """Bind a typed payload to registry-issued sender and recipient identities."""

    request_id: str
    message_type: MessageType
    sender: AuthenticatedIdentity
    recipient: AuthenticatedIdentity
    payload: Any
    message_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    integrity_digest: Optional[str] = None
