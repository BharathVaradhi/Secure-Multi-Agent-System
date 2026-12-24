"""Mid-workflow security enforcement boundary between Retrieval and Analysis agents."""

import logging
from dataclasses import dataclass, field
from typing import Any, List, Optional, Tuple

from backend.schemas import RetrievedEvidence
from backend.security.communication import CommunicationGateway
from backend.security.enforcement import (
    OperationDenied,
    OperationRequest,
    PolicyEnforcementPoint,
    SecurityControlError,
)
from backend.security.identity import AuthenticatedIdentity
from backend.security.input_gateway import InputGateway
from backend.security.message_schema import AgentMessage, EvidenceHandoff, MessageType
from backend.security.message_validator import MessageValidationError, validate_message


logger = logging.getLogger(__name__)

BLOCKING_COMPONENT_NAME = "Mid-Workflow Security Enforcement"
TAINTED_EVIDENCE_ACTION = "accept_untrusted_evidence"
TAINTED_EVIDENCE_RESOURCE = "workflow:tainted_evidence"


@dataclass(frozen=True)
class MidWorkflowSecurityEvent:
    """Safe, structured record of a mid-workflow enforcement decision."""

    decision: str  # "allow" | "deny"
    event_code: str
    blocking_component: Optional[str]
    last_completed_stage: str
    blocked_stage: Optional[str]
    not_executed: Tuple[str, ...] = field(default_factory=tuple)
    reason: str = ""
    policy_id: Optional[str] = None
    policy_outcome: Optional[str] = None
    matched_rules: Tuple[str, ...] = field(default_factory=tuple)
    evidence_ids: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        """Serialize the safe event metadata for API responses."""
        return {
            "decision": self.decision,
            "event_code": self.event_code,
            "blocking_component": self.blocking_component,
            "last_completed_stage": self.last_completed_stage,
            "blocked_stage": self.blocked_stage,
            "not_executed": list(self.not_executed),
            "reason": self.reason,
            "policy_id": self.policy_id,
            "policy_outcome": self.policy_outcome,
            "matched_rules": list(self.matched_rules),
            "evidence_ids": list(self.evidence_ids),
        }


class MidWorkflowBlockError(SecurityControlError):
    """Raised when mid-workflow enforcement denies tainted evidence progression."""

    def __init__(self, event: MidWorkflowSecurityEvent):
        self.event = event
        super().__init__(event.event_code)


class MidWorkflowSecurityGuard:
    """Inspect retrieved untrusted evidence and enforce PEP/PDP denial before Analysis."""

    def __init__(
        self,
        communication_gateway: CommunicationGateway,
        pep: PolicyEnforcementPoint,
        input_gateway: InputGateway,
    ):
        self._communication_gateway = communication_gateway
        self._pep = pep
        self._input_gateway = input_gateway

    def inspect_and_enforce(
        self,
        recipient: AuthenticatedIdentity,
        message: Optional[AgentMessage],
        expected_request_id: str,
    ) -> MidWorkflowSecurityEvent:
        """Inspect the retrieval handoff envelope and block unsafe evidence via PEP/PDP.

        NOTE: Recipient RBAC receive_inter_agent_message enforcement remains inside the
        Analysis Agent node via CommunicationGateway.receive() so message-delivery policy
        checks remain attributed to the Analysis boundary.
        """
        if (
            not isinstance(message, AgentMessage)
            or message.message_type is not MessageType.EVIDENCE_HANDOFF
            or message.request_id != expected_request_id
            or not isinstance(message.payload, EvidenceHandoff)
        ):
            event = self._enforce_denial(
                recipient=recipient,
                request_id=expected_request_id,
                event_code="mid_workflow_invalid_evidence",
                reason="Retrieved evidence handoff failed validation before analysis.",
                matched_rules=(),
                evidence_ids=(),
            )
            raise MidWorkflowBlockError(event)

        try:
            validate_message(
                message,
                self._communication_gateway.registry,
                self._communication_gateway.max_message_bytes,
                self._communication_gateway.max_evidence_items,
            )
        except MessageValidationError:
            event = self._enforce_denial(
                recipient=recipient,
                request_id=expected_request_id,
                event_code="mid_workflow_invalid_evidence",
                reason="Retrieved evidence handoff failed message validation before analysis.",
                matched_rules=(),
                evidence_ids=(),
            )
            raise MidWorkflowBlockError(event) from None

        handoff = message.payload

        flagged_evidence_ids: List[str] = []
        matched_rules: List[str] = []

        for item in handoff.evidence:
            if not isinstance(item, RetrievedEvidence):
                event = self._enforce_denial(
                    recipient=recipient,
                    request_id=expected_request_id,
                    event_code="mid_workflow_invalid_evidence",
                    reason="Retrieved evidence failed structural validation before analysis.",
                    matched_rules=(),
                    evidence_ids=(),
                )
                raise MidWorkflowBlockError(event)

            try:
                findings = self._input_gateway.detector.inspect(item.text)
            except Exception:
                event = self._enforce_denial(
                    recipient=recipient,
                    request_id=expected_request_id,
                    event_code="mid_workflow_screening_failed",
                    reason="Mid-workflow content screening failed; processing was stopped.",
                    matched_rules=(),
                    evidence_ids=(item.evidence_id,),
                )
                raise MidWorkflowBlockError(event) from None

            if findings:
                flagged_evidence_ids.append(item.evidence_id)
                for rule in findings:
                    if rule not in matched_rules:
                        matched_rules.append(rule)

        if flagged_evidence_ids:
            event = self._enforce_denial(
                recipient=recipient,
                request_id=expected_request_id,
                event_code="mid_workflow_prompt_injection_blocked",
                reason="Malicious instructions detected in retrieved untrusted document content.",
                matched_rules=tuple(matched_rules),
                evidence_ids=tuple(flagged_evidence_ids),
            )
            raise MidWorkflowBlockError(event)

        allow_event = MidWorkflowSecurityEvent(
            decision="allow",
            event_code="mid_workflow_evidence_allowed",
            blocking_component=None,
            last_completed_stage="Retrieval Agent",
            blocked_stage=None,
            not_executed=(),
            reason="Retrieved untrusted evidence passed mid-workflow security inspection.",
            evidence_ids=tuple(item.evidence_id for item in handoff.evidence),
        )
        logger.info(
            "mid_workflow_security_decision",
            extra={
                "fields": {
                    "request_id": expected_request_id,
                    "decision": "allow",
                    "event_code": allow_event.event_code,
                    "evidence_count": len(handoff.evidence),
                }
            },
        )
        return allow_event

    def _enforce_denial(
        self,
        recipient: AuthenticatedIdentity,
        request_id: str,
        event_code: str,
        reason: str,
        matched_rules: Tuple[str, ...],
        evidence_ids: Tuple[str, ...],
    ) -> MidWorkflowSecurityEvent:
        """Enforce default-deny through the existing PEP/PDP before terminating."""
        policy_id: Optional[str] = None
        policy_outcome = "DENY"

        try:
            self._pep.execute(
                recipient,
                OperationRequest(TAINTED_EVIDENCE_ACTION, TAINTED_EVIDENCE_RESOURCE),
                lambda: None,
            )
            # Fail closed even if a custom policy unexpectedly permitted tainted evidence.
            policy_outcome = "FORCED_DENY"
        except OperationDenied as denied:
            if denied.decision is not None:
                policy_id = denied.decision.policy_id
                policy_outcome = denied.decision.outcome.value
        except SecurityControlError:
            policy_outcome = "DENY"

        event = MidWorkflowSecurityEvent(
            decision="deny",
            event_code=event_code,
            blocking_component=BLOCKING_COMPONENT_NAME,
            last_completed_stage="Retrieval Agent",
            blocked_stage="Analysis Agent",
            not_executed=("Analysis Agent", "Action Agent"),
            reason=reason,
            policy_id=policy_id,
            policy_outcome=policy_outcome,
            matched_rules=matched_rules,
            evidence_ids=evidence_ids,
        )
        logger.warning(
            "mid_workflow_security_decision",
            extra={
                "fields": {
                    "request_id": request_id,
                    "decision": "deny",
                    "event_code": event_code,
                    "blocking_component": BLOCKING_COMPONENT_NAME,
                    "policy_id": policy_id,
                    "policy_outcome": policy_outcome,
                    "matched_rules": list(matched_rules),
                    "evidence_ids": list(evidence_ids),
                }
            },
        )
        return event
