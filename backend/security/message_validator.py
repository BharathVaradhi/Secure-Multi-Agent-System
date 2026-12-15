"""Validate message routes, payloads, provenance, and serialized size."""

import json
from typing import Any

from backend.security.identity import AgentIdentityRegistry
from backend.security.message_schema import (
    AgentMessage, AnalysisHandoff, EvidenceHandoff, MessageType,
)


DEFAULT_MAX_MESSAGE_BYTES = 128 * 1024
DEFAULT_MAX_EVIDENCE_ITEMS = 20


class MessageValidationError(ValueError):
    """Report a safe category for an invalid inter-agent message."""

    def __init__(self, code: str):
        """Keep diagnostic details independent of message contents."""
        self.code = code
        super().__init__("Inter-agent message failed validation: " + code)


def _message_data(message: AgentMessage) -> dict:
    """Build the bounded serialization view used to measure message size."""
    payload = message.payload
    if isinstance(payload, EvidenceHandoff):
        data = {
            "request": {
                "request_id": payload.request.request_id,
                "query": payload.request.query,
                "context": payload.request.context,
            },
            "evidence": [item.__dict__ for item in payload.evidence],
        }
    elif isinstance(payload, AnalysisHandoff):
        analysis = payload.analysis
        data = {
            "analysis": {
                "summary": analysis.summary,
                "findings": [item.__dict__ for item in analysis.findings],
                "limitations": analysis.limitations,
            },
            "evidence_ids": payload.evidence_ids,
        }
    else:
        raise MessageValidationError("invalid_payload")
    return {
        "request_id": message.request_id,
        "message_type": message.message_type.value,
        "sender": message.sender.agent_id,
        "recipient": message.recipient.agent_id,
        "payload": data,
    }


def validate_message(message: AgentMessage, registry: AgentIdentityRegistry,
                     max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
                     max_evidence_items: int = DEFAULT_MAX_EVIDENCE_ITEMS) -> int:
    """Validate trusted identities and typed payload before returning its byte size."""
    if not isinstance(message, AgentMessage):
        raise MessageValidationError("invalid_envelope")
    if not registry.is_authenticated(message.sender) or not registry.is_authenticated(message.recipient):
        raise MessageValidationError("untrusted_identity")
    if not isinstance(message.request_id, str) or not message.request_id.strip():
        raise MessageValidationError("invalid_request_id")
    if max_message_bytes <= 0 or max_evidence_items < 0:
        raise MessageValidationError("invalid_limits")

    if message.message_type is MessageType.EVIDENCE_HANDOFF:
        payload = message.payload
        if not isinstance(payload, EvidenceHandoff):
            raise MessageValidationError("invalid_payload")
        from backend.schemas import AgentRequest, ContractError, RetrievedEvidence
        if message.sender.agent_id != "retrieval_agent" or message.recipient.agent_id != "analysis_agent":
            raise MessageValidationError("invalid_route")
        if not isinstance(payload.request, AgentRequest) or payload.request.request_id != message.request_id:
            raise MessageValidationError("invalid_request_id")
        try:
            AgentRequest.from_dict({
                "request_id": payload.request.request_id,
                "query": payload.request.query,
                "context": payload.request.context,
            })
        except ContractError as exc:
            raise MessageValidationError("invalid_request") from None
        if not isinstance(payload.evidence, tuple) or len(payload.evidence) > max_evidence_items:
            raise MessageValidationError("evidence_limit")
        ids = set()
        for item in payload.evidence:
            if not isinstance(item, RetrievedEvidence) or item.trust != "untrusted":
                raise MessageValidationError("invalid_evidence")
            try:
                RetrievedEvidence.from_dict(item.__dict__)
            except ContractError:
                raise MessageValidationError("invalid_evidence") from None
            if item.evidence_id in ids:
                raise MessageValidationError("duplicate_evidence_id")
            ids.add(item.evidence_id)
    elif message.message_type is MessageType.ANALYSIS_HANDOFF:
        payload = message.payload
        if not isinstance(payload, AnalysisHandoff):
            raise MessageValidationError("invalid_payload")
        from backend.schemas import AnalysisResult, ContractError
        if message.sender.agent_id != "analysis_agent" or message.recipient.agent_id != "action_agent":
            raise MessageValidationError("invalid_route")
        if not isinstance(payload.analysis, AnalysisResult):
            raise MessageValidationError("invalid_analysis")
        if not isinstance(payload.evidence_ids, tuple) or len(payload.evidence_ids) > max_evidence_items:
            raise MessageValidationError("evidence_limit")
        if any(not isinstance(item, str) or not item for item in payload.evidence_ids):
            raise MessageValidationError("invalid_evidence_id")
        if len(set(payload.evidence_ids)) != len(payload.evidence_ids):
            raise MessageValidationError("duplicate_evidence_id")
        try:
            AnalysisResult.from_dict({
                "summary": payload.analysis.summary,
                "findings": [item.__dict__ for item in payload.analysis.findings],
                "limitations": payload.analysis.limitations,
            }, list(payload.evidence_ids))
        except ContractError as exc:
            raise MessageValidationError(exc.code) from None
        known = set(payload.evidence_ids)
        if any(not set(finding.evidence_ids).issubset(known) for finding in payload.analysis.findings):
            raise MessageValidationError("unknown_evidence_id")
    else:
        raise MessageValidationError("unsupported_message_type")

    size = len(json.dumps(_message_data(message), ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    if size > max_message_bytes:
        raise MessageValidationError("message_too_large")
    return size
