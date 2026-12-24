"""Policy-enforced in-process gateways for agent handoffs."""

from collections import OrderedDict
import hashlib
import hmac
import json
import logging
import secrets
import threading
from typing import Any

from backend.security.enforcement import OperationRequest, PolicyEnforcementPoint, SecurityControlError
from backend.security.identity import AgentIdentityRegistry, AuthenticatedIdentity
from backend.security.message_schema import AgentMessage, MessageType
from backend.security.message_validator import (
    DEFAULT_MAX_EVIDENCE_ITEMS, DEFAULT_MAX_MESSAGE_BYTES, MessageValidationError,
    _message_data, validate_message,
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
                 max_evidence_items: int = DEFAULT_MAX_EVIDENCE_ITEMS,
                 max_tracked_nonces: int = 4096):
        """Keep the shared identity registry, PEP, and configurable message limits."""
        self.registry = registry
        self.pep = pep
        self.max_message_bytes = max_message_bytes
        self.max_evidence_items = max_evidence_items
        self._hmac_key = secrets.token_bytes(32)
        self._seen_messages: OrderedDict[tuple, bool] = OrderedDict()
        self._max_tracked_nonces = max_tracked_nonces
        self._lock = threading.Lock()

    def _compute_digest(self, message: AgentMessage) -> str:
        """Compute an in-process HMAC-SHA256 digest over the canonical message envelope."""
        canonical = json.dumps(
            {
                "message_id": message.message_id,
                **_message_data(message),
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._hmac_key, canonical, hashlib.sha256).hexdigest()

    def send(self, sender: AuthenticatedIdentity, recipient: AuthenticatedIdentity,
             request_id: str, message_type: MessageType, payload: Any) -> AgentMessage:
        """Create, validate, sign, and PEP-authorize one message for a registered recipient."""
        unsigned = AgentMessage(request_id, message_type, sender, recipient, payload)
        try:
            size = validate_message(unsigned, self.registry, self.max_message_bytes,
                                    self.max_evidence_items)
            signed = AgentMessage(
                request_id=unsigned.request_id,
                message_type=unsigned.message_type,
                sender=unsigned.sender,
                recipient=unsigned.recipient,
                payload=unsigned.payload,
                message_id=unsigned.message_id,
                integrity_digest=self._compute_digest(unsigned),
            )
            result = self.pep.execute(
                sender,
                OperationRequest("send_inter_agent_message", "agent:" + recipient.agent_id),
                lambda: signed,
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
            if not message.integrity_digest or not hmac.compare_digest(
                message.integrity_digest, self._compute_digest(message)
            ):
                raise MessageValidationError("message_tampered")
            nonce_key = (message.request_id, message.message_id)
            with self._lock:
                if nonce_key in self._seen_messages:
                    raise MessageValidationError("message_replayed")
                self._seen_messages[nonce_key] = True
                while len(self._seen_messages) > self._max_tracked_nonces:
                    self._seen_messages.popitem(last=False)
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
