"""Policy-enforced in-process gateways for agent handoffs."""

import logging
from typing import Any

from backend.security.enforcement import OperationRequest, PolicyEnforcementPoint, SecurityControlError
from backend.security.identity import AgentIdentityRegistry, AuthenticatedIdentity
from backend.security.message_schema import AgentMessage, MessageType
from backend.security.message_validator import (
    DEFAULT_MAX_EVIDENCE_ITEMS, DEFAULT_MAX_MESSAGE_BYTES, MessageValidationError,
    validate_message,
)


logger = logging.getLogger(__name__)


class CommunicationError(SecurityControlError):
    """Report a safe gateway failure category to the orchestrator."""

    def __init__(self, code: str):
        """Store only a safe failure category."""
        super().__init__(code)


class CommunicationGateway:
    """Validate and authorize every message sent between workflow agents."""

    def __init__(self, registry: AgentIdentityRegistry, pep: PolicyEnforcementPoint,
                 max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
                 max_evidence_items: int = DEFAULT_MAX_EVIDENCE_ITEMS):
        """Keep the shared identity registry, PEP, and configurable message limits."""
        self.registry = registry
        self.pep = pep
        self.max_message_bytes = max_message_bytes
        self.max_evidence_items = max_evidence_items

    def send(self, sender: AuthenticatedIdentity, recipient: AuthenticatedIdentity,
             request_id: str, message_type: MessageType, payload: Any) -> AgentMessage:
        """Create, validate, and PEP-authorize one message for a registered recipient."""
        message = AgentMessage(request_id, message_type, sender, recipient, payload)
        try:
            size = validate_message(message, self.registry, self.max_message_bytes,
                                    self.max_evidence_items)
            result = self.pep.execute(
                sender,
                OperationRequest("send_inter_agent_message", "agent:" + recipient.agent_id),
                lambda: message,
            )
        except MessageValidationError as exc:
            logger.warning("agent_message_rejected", extra={"fields": {
                "request_id": request_id, "message_type": getattr(message_type, "value", "unknown"),
                "error_code": exc.code,
            }})
            raise CommunicationError(exc.code) from None
        logger.info("agent_message_sent", extra={"fields": {
            "request_id": request_id, "message_type": message_type.value,
            "sender": sender.agent_id, "recipient": recipient.agent_id, "size_bytes": size,
        }})
        return result

    def receive(self, message: AgentMessage, recipient: AuthenticatedIdentity,
                expected_type: MessageType, expected_request_id: str) -> Any:
        """Validate the handoff and return its payload only after PEP authorization."""
        try:
            validate_message(message, self.registry, self.max_message_bytes,
                             self.max_evidence_items)
            if message.recipient is not recipient:
                raise MessageValidationError("recipient_mismatch")
            if message.message_type is not expected_type or message.request_id != expected_request_id:
                raise MessageValidationError("unexpected_message")
            return self.pep.execute(
                recipient,
                OperationRequest("receive_inter_agent_message", "agent:" + message.sender.agent_id),
                lambda: message.payload,
            )
        except MessageValidationError as exc:
            logger.warning("agent_message_rejected", extra={"fields": {
                "request_id": getattr(message, "request_id", "unknown"),
                "message_type": getattr(getattr(message, "message_type", None), "value", "unknown"),
                "error_code": exc.code,
            }})
            raise CommunicationError(exc.code) from None
