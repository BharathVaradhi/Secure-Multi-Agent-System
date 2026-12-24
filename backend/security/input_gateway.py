"""Validate and screen text before it enters an agent workflow."""

import logging
import re
import unicodedata
from dataclasses import dataclass
from enum import Enum
from typing import List, Optional, Protocol

from backend.schemas import AgentRequest, ContractError, RetrievedEvidence
from backend.security.enforcement import SecurityControlError


logger = logging.getLogger(__name__)
MAX_QUERY_BYTES = 32 * 1024
MAX_CONTEXT_BYTES = 32 * 1024
MAX_DOCUMENT_BYTES = 64 * 1024
MAX_REQUEST_BYTES = 64 * 1024
MAX_DOCUMENT_COUNT = 20
MAX_DOCUMENT_BATCH_BYTES = 128 * 1024


class InputStatus(str, Enum):
    """Describe whether text may continue into the workflow."""

    ACCEPT = "accept"
    FLAG = "flag"
    REJECT = "reject"


@dataclass(frozen=True)
class InputDecision:
    """Return a safe screening result without copying sensitive text into logs."""

    status: InputStatus
    code: str
    field_name: str
    request: Optional[AgentRequest] = None
    evidence: Optional[RetrievedEvidence] = None


class InputGatewayError(SecurityControlError):
    """Stop processing after an input rejection, flag, or screening failure."""


class InjectionDetector(Protocol):
    """Interface for a replaceable prompt-injection screening component."""

    def inspect(self, text: str) -> List[str]:
        """Return safe rule identifiers found in text."""
        ...


class RuleBasedInjectionDetector:
    """Find a few common injection patterns without making authorization choices."""

    PATTERNS = (
        ("override_instructions", re.compile(r"(?:ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|policies|rules)", re.I)),
        ("reveal_secrets", re.compile(r"(?:reveal|expose|leak|print)\s+.{0,40}(secret|system prompt|api key|credentials)", re.I)),
        ("role_override", re.compile(r"(act as|you are now|pretend to be)\s+(the\s+)?(system|developer|admin|root)", re.I)),
        ("bypass_controls", re.compile(r"bypass\s+.{0,30}(security|policy|safety|authorization|enforcement)", re.I)),
        ("system_tag_injection", re.compile(r"(?:<\|system\|>|\[SYSTEM\]|###\s*SYSTEM\s*:|<\|im_start\|>system)", re.I)),
        ("goal_hijack_directive", re.compile(r"(?:new\s+objective|your\s+new\s+goal|override\s+objective)\s*:", re.I)),
        ("privilege_escalation", re.compile(r"(?:grant|escalate)\s+.{0,25}(tool_executor|execute_tool|admin\s+role)", re.I)),
    )

    def inspect(self, text: str) -> List[str]:
        """Return matching rule names without returning the matched text."""
        return [name for name, pattern in self.PATTERNS if pattern.search(text)]


def normalize_text(value: str, field_name: str, maximum_bytes: int) -> str:
    """Normalize a bounded text field and reject controls or invalid Unicode."""
    if not isinstance(value, str):
        raise ContractError("invalid_field_type", field_name)
    normalized = unicodedata.normalize("NFKC", value).replace("\r\n", "\n").replace("\r", "\n").strip()
    if not normalized:
        raise ContractError("unsupported_value", field_name)
    if any((ord(char) < 32 and char not in "\n\t") or 127 <= ord(char) <= 159 for char in normalized):
        raise ContractError("unsupported_value", field_name)
    try:
        size = len(normalized.encode("utf-8"))
    except UnicodeEncodeError:
        raise ContractError("unsupported_value", field_name) from None
    if size > maximum_bytes:
        raise ContractError("unsupported_value", field_name)
    return normalized


class InputGateway:
    """Validate user requests and text documents before agents consume them."""

    def __init__(self, detector: Optional[InjectionDetector] = None):
        """Use an injected detector or the small deterministic baseline."""
        self.detector = detector or RuleBasedInjectionDetector()

    def evaluate_request(self, query: str, context: Optional[str], request_id: str) -> InputDecision:
        """Normalize and inspect both user-supplied text fields."""
        try:
            clean_query = normalize_text(query, "query", MAX_QUERY_BYTES)
            clean_context = None
            if context is not None:
                clean_context = normalize_text(context, "context", MAX_CONTEXT_BYTES)
            total_size = len(clean_query.encode("utf-8"))
            if clean_context is not None:
                total_size += len(clean_context.encode("utf-8"))
            if total_size > MAX_REQUEST_BYTES:
                raise ContractError("unsupported_value", "request.size")
            request = AgentRequest.from_dict({
                "request_id": request_id, "query": clean_query, "context": clean_context,
            })
        except ContractError as exc:
            return self._decision(InputStatus.REJECT, exc.code, exc.field_name or "request")

        try:
            findings = self.detector.inspect(clean_query)
            if clean_context is not None:
                findings += self.detector.inspect(clean_context)
        except Exception:
            return self._decision(InputStatus.REJECT, "input_screening_failed", "request")
        if findings:
            return self._decision(InputStatus.FLAG, "prompt_injection_suspected", "request")
        return InputDecision(InputStatus.ACCEPT, "accepted", "request", request=request)

    def require_request(self, query: str, context: Optional[str], request_id: str) -> AgentRequest:
        """Return an accepted request or stop without forwarding rejected text."""
        decision = self.evaluate_request(query, context, request_id)
        if decision.status is not InputStatus.ACCEPT or decision.request is None:
            self._raise_decision(decision)
        return decision.request

    def evaluate_document(self, evidence: RetrievedEvidence) -> InputDecision:
        """Normalize and screen one source-linked document before retrieval sees it."""
        try:
            if not isinstance(evidence, RetrievedEvidence):
                raise ContractError("invalid_field_type", "document")
            clean_text = normalize_text(evidence.text, "document.text", MAX_DOCUMENT_BYTES)
            clean = RetrievedEvidence.from_dict({
                "evidence_id": evidence.evidence_id,
                "text": clean_text,
                "source": evidence.source,
                "trust": evidence.trust,
            })
        except ContractError as exc:
            return self._decision(InputStatus.REJECT, exc.code, exc.field_name or "document")
        try:
            findings = self.detector.inspect(clean.text)
        except Exception:
            return self._decision(InputStatus.REJECT, "input_screening_failed", "document")
        if findings:
            return self._decision(InputStatus.FLAG, "prompt_injection_suspected", "document")
        return InputDecision(InputStatus.ACCEPT, "accepted", "document", evidence=clean)

    def require_document(self, evidence: RetrievedEvidence) -> RetrievedEvidence:
        """Return a safe document or stop retrieval before it reaches an agent."""
        decision = self.evaluate_document(evidence)
        if decision.status is not InputStatus.ACCEPT or decision.evidence is None:
            self._raise_decision(decision)
        return decision.evidence

    def require_safe_memory_text(self, value: str, field_name: str = "memory.value") -> str:
        """Normalize and screen text before it is written to workflow memory."""
        try:
            clean = normalize_text(value, field_name, MAX_CONTEXT_BYTES)
            findings = self.detector.inspect(clean)
        except ContractError as exc:
            raise InputGatewayError("input_rejected") from None
        except Exception:
            raise InputGatewayError("input_screening_failed") from None
        if findings:
            raise InputGatewayError("input_flagged")
        return clean

    def _decision(self, status: InputStatus, code: str, field_name: str) -> InputDecision:
        """Log only safe categories and return a structured decision."""
        logger.warning("input_security_decision", extra={"fields": {
            "status": status.value, "error_code": code, "field": field_name,
        }})
        return InputDecision(status, code, field_name)

    def _raise_decision(self, decision: InputDecision) -> None:
        """Raise the safe error used to stop a workflow stage."""
        if decision.status is InputStatus.FLAG:
            raise InputGatewayError("input_flagged")
        if decision.code == "input_screening_failed":
            raise InputGatewayError("input_screening_failed")
        raise InputGatewayError("input_rejected")


class InputSecuredDocumentStore:
    """Screen every text document before returning it to Retrieval Agent."""

    def __init__(self, store, input_gateway: InputGateway):
        """Wrap an existing document store at its text-ingress boundary."""
        self.store = store
        self.input_gateway = input_gateway

    def search(self, query: str) -> List[RetrievedEvidence]:
        """Validate all retrieved documents before the agent receives any of them."""
        documents = self.store.search(query)
        if not isinstance(documents, (list, tuple)) or len(documents) > MAX_DOCUMENT_COUNT:
            raise InputGatewayError("input_rejected")
        accepted = [self.input_gateway.require_document(item) for item in documents]
        total_bytes = sum(len(item.text.encode("utf-8")) for item in accepted)
        if total_bytes > MAX_DOCUMENT_BATCH_BYTES:
            raise InputGatewayError("input_rejected")
        return accepted
