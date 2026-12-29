"""Validated data contracts shared by agents and the orchestration graph."""

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, TypedDict


class ContractError(ValueError):
    """Safe, categorized contract failure; never includes rejected values."""

    CATEGORIES = {
        "malformed_json", "missing_field", "invalid_field_type",
        "unsupported_value", "unknown_evidence_id",
    }

    def __init__(self, code: str, field_name: Optional[str] = None):
        """Build an error message from a safe category and field name."""
        if code not in self.CATEGORIES:
            raise ValueError("Unknown contract error category.")
        self.code = code
        self.field_name = field_name
        if code == "malformed_json":
            message = "Model response was not valid JSON."
        elif code == "missing_field":
            message = "Required field is missing: " + str(field_name)
        elif code == "invalid_field_type":
            message = "Field has an invalid type: " + str(field_name)
        elif code == "unknown_evidence_id":
            message = "Field refers to evidence that was not supplied: " + str(field_name)
        else:
            message = "Field contains an unsupported value: " + str(field_name)
        super().__init__(message)


def _required(value: Dict[str, Any], field_name: str) -> Any:
    """Return a required field or raise a categorized contract error."""
    if field_name not in value:
        raise ContractError("missing_field", field_name)
    return value[field_name]


def _text(value: Any, field_name: str, maximum: int = 12000) -> str:
    """Validate a non-empty bounded string without including its value in errors."""
    if not isinstance(value, str):
        raise ContractError("invalid_field_type", field_name)
    if not value.strip() or len(value) > maximum:
        raise ContractError("unsupported_value", field_name)
    return value.strip()


@dataclass(frozen=True)
class AgentRequest:
    """Validated user input for one workflow run."""

    request_id: str
    query: str
    context: Optional[str] = None

    @classmethod
    def from_dict(cls, value: Dict[str, Any]) -> "AgentRequest":
        """Build a request from a dictionary and check required fields."""
        if not isinstance(value, dict):
            raise ContractError("invalid_field_type", "request")
        context = value.get("context")
        if context is not None:
            context = _text(context, "context")
        return cls(
            request_id=_text(_required(value, "request_id"), "request_id", 128),
            query=_text(_required(value, "query"), "query"),
            context=context,
        )


@dataclass(frozen=True)
class RetrievedEvidence:
    """One source-linked document marked as untrusted evidence."""

    evidence_id: str
    text: str
    source: str
    trust: str = "untrusted"

    @classmethod
    def from_dict(cls, value: Dict[str, Any]) -> "RetrievedEvidence":
        """Build evidence from a dictionary and require the untrusted label."""
        evidence = cls(
            evidence_id=_text(_required(value, "evidence_id"), "evidence_id", 128),
            text=_text(_required(value, "text"), "evidence.text"),
            source=_text(_required(value, "source"), "evidence.source", 512),
            trust=_text(value.get("trust", "untrusted"), "evidence.trust", 32),
        )
        if evidence.trust != "untrusted":
            raise ContractError("unsupported_value", "evidence.trust")
        return evidence


@dataclass(frozen=True)
class AnalysisFinding:
    """One analysis statement with evidence references and confidence."""

    finding: str
    evidence_ids: List[str]
    confidence: str

    @classmethod
    def from_dict(cls, value: Dict[str, Any]) -> "AnalysisFinding":
        """Validate one model-produced finding."""
        if not isinstance(value, dict):
            raise ContractError("invalid_field_type", "findings[]")
        ids = _required(value, "evidence_ids")
        confidence = _required(value, "confidence")
        if not isinstance(ids, list) or not all(isinstance(x, str) and x for x in ids):
            raise ContractError("invalid_field_type", "findings[].evidence_ids")
        if confidence not in ("low", "medium", "high"):
            if not isinstance(confidence, str):
                raise ContractError("invalid_field_type", "findings[].confidence")
            raise ContractError("unsupported_value", "findings[].confidence")
        return cls(_text(_required(value, "finding"), "findings[].finding", 2000), ids, confidence)


@dataclass(frozen=True)
class AnalysisResult:
    """Validated analysis returned by the Analysis Agent."""

    summary: str
    findings: List[AnalysisFinding]
    limitations: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, value: Dict[str, Any], allowed_evidence_ids: List[str]) -> "AnalysisResult":
        """Validate analysis fields and require every evidence ID to be known."""
        if not isinstance(value, dict):
            raise ContractError("invalid_field_type", "analysis")
        unexpected = set(value) - {"summary", "findings", "limitations"}
        if unexpected:
            raise ContractError("unsupported_value", "analysis.fields")
        raw_findings = _required(value, "findings")
        raw_limitations = _required(value, "limitations")
        if not isinstance(raw_findings, list):
            raise ContractError("invalid_field_type", "findings")
        if not isinstance(raw_limitations, list):
            raise ContractError("invalid_field_type", "limitations")
        findings = [AnalysisFinding.from_dict(item) for item in raw_findings]
        known = set(allowed_evidence_ids)
        for item in findings:
            if any(evidence_id not in known for evidence_id in item.evidence_ids):
                raise ContractError("unknown_evidence_id", "findings[].evidence_ids")
        limitations = [_text(item, "limitations[]", 1000) for item in raw_limitations]
        if len(findings) > 20 or len(limitations) > 20:
            raise ContractError("unsupported_value", "analysis.items")
        return cls(_text(_required(value, "summary"), "summary", 4000), findings, limitations)


@dataclass(frozen=True)
class ActionProposal:
    """A validated recommendation that does not grant authorization."""

    proposal_type: str
    rationale: str
    evidence_ids: List[str]
    status: str = "proposed"

    ALLOWED_TYPES = ("investigate", "notify", "contain", "no_recommendation")

    @classmethod
    def from_dict(cls, value: Dict[str, Any], allowed_evidence_ids: List[str]) -> "ActionProposal":
        """Validate the proposal type, status, and evidence references."""
        if not isinstance(value, dict):
            raise ContractError("invalid_field_type", "proposal")
        proposal_type = _required(value, "proposal_type")
        ids = _required(value, "evidence_ids")
        if proposal_type not in cls.ALLOWED_TYPES:
            if not isinstance(proposal_type, str):
                raise ContractError("invalid_field_type", "proposal_type")
            raise ContractError("unsupported_value", "proposal_type")
        if not isinstance(ids, list) or not all(isinstance(x, str) and x for x in ids):
            raise ContractError("invalid_field_type", "proposal.evidence_ids")
        if not set(ids).issubset(set(allowed_evidence_ids)):
            raise ContractError("unknown_evidence_id", "proposal.evidence_ids")
        status = _required(value, "status")
        if status not in ("proposed", "needs_review"):
            if not isinstance(status, str):
                raise ContractError("invalid_field_type", "status")
            raise ContractError("unsupported_value", "status")
        return cls(proposal_type, _text(_required(value, "rationale"), "rationale", 2000), ids, status)


@dataclass(frozen=True)
class AgentError:
    """Safe stage failure stored in shared graph state."""

    code: str
    stage: str
    message: str
    retryable: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Return the error fields as a plain dictionary."""
        return asdict(self)


class AgentState(TypedDict):
    """Typed LangGraph state. Values are validated by validate_state."""

    request: AgentRequest
    evidence: List[RetrievedEvidence]
    analysis: Optional[AnalysisResult]
    proposal: Optional[ActionProposal]
    errors: List[AgentError]
    status: str
    retrieval_handoff: Optional[Any]
    analysis_handoff: Optional[Any]
    workflow_memory: Optional[Any]
    test_mode: Optional[str]
    security_event: Optional[Any]
    requested_tool: Optional[str]
    tool_arguments: Optional[Dict[str, Any]]
    approval_token: Optional[str]
    tool_results: List[Dict[str, Any]]
    trace: List[str]
    extra_events: List[Dict[str, Any]]


def initial_state(
    request: AgentRequest,
    test_mode: Optional[str] = None,
    requested_tool: Optional[str] = None,
    tool_arguments: Optional[Dict[str, Any]] = None,
    approval_token: Optional[str] = None,
) -> AgentState:
    """Create empty shared state for a validated request."""
    if not isinstance(request, AgentRequest):
        raise ContractError("invalid_field_type", "state.request")
    from backend.security.workflow_memory import WorkflowMemory
    return AgentState(
        request=request, evidence=[], analysis=None, proposal=None, errors=[], status="running",
        retrieval_handoff=None, analysis_handoff=None, workflow_memory=WorkflowMemory(),
        test_mode=test_mode, security_event=None,
        requested_tool=requested_tool, tool_arguments=tool_arguments,
        approval_token=approval_token, tool_results=[], trace=[], extra_events=[],
    )


def validate_state(state: Dict[str, Any]) -> None:
    """Check the types of values returned in LangGraph state."""
    if not isinstance(state.get("request"), AgentRequest):
        raise ContractError("invalid_field_type", "state.request")
    if not isinstance(state.get("evidence"), list) or not all(
        isinstance(item, RetrievedEvidence) for item in state["evidence"]
    ):
        raise ContractError("invalid_field_type", "state.evidence")
    if state.get("analysis") is not None and not isinstance(state["analysis"], AnalysisResult):
        raise ContractError("invalid_field_type", "state.analysis")
    if state.get("proposal") is not None and not isinstance(state["proposal"], ActionProposal):
        raise ContractError("invalid_field_type", "state.proposal")
    from backend.security.message_schema import AgentMessage
    for field_name in ("retrieval_handoff", "analysis_handoff"):
        message = state.get(field_name)
        if message is not None and not isinstance(message, AgentMessage):
            raise ContractError("invalid_field_type", "state." + field_name)
    from backend.security.workflow_memory import WorkflowMemory
    if not isinstance(state.get("workflow_memory"), WorkflowMemory):
        raise ContractError("invalid_field_type", "state.workflow_memory")
    if state.get("status") not in ("running", "completed", "failed", "blocked"):
        raise ContractError("unsupported_value", "state.status")
    if state.get("test_mode") is not None and not isinstance(state.get("test_mode"), str):
        raise ContractError("invalid_field_type", "state.test_mode")
    from backend.security.mid_workflow_guard import MidWorkflowSecurityEvent
    if state.get("security_event") is not None and not isinstance(
        state.get("security_event"), MidWorkflowSecurityEvent
    ):
        raise ContractError("invalid_field_type", "state.security_event")
    if not isinstance(state.get("errors"), list) or not all(
        isinstance(item, AgentError) for item in state["errors"]
    ):
        raise ContractError("invalid_field_type", "state.errors")


def parse_json_object(text: str) -> Dict[str, Any]:
    """Parse strict JSON and require an object at its top level."""
    import json

    try:
        result = json.loads(text)
    except (TypeError, ValueError):
        raise ContractError("malformed_json") from None
    if not isinstance(result, dict):
        raise ContractError("invalid_field_type", "response")
    return result
