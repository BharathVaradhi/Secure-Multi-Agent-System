"""Policy enforcement point and PEP-gated document-store adapter."""

from dataclasses import dataclass
from typing import Any, Callable, List, Optional

from backend.security.identity import AgentIdentityRegistry, AuthenticatedIdentity
from backend.security.policy import DecisionOutcome, PolicyDecision, PolicyDecisionPoint


class SecurityControlError(RuntimeError):
    """Safe error raised when the control plane blocks an operation."""


    SAFE_MESSAGES = {
        "identity_untrusted": "Agent identity verification failed.",
        "authorization_denied": "The requested operation was denied by policy.",
        "policy_evaluation_failed": "Policy evaluation failed; operation was blocked.",
        "invalid_policy_decision": "Policy returned an invalid decision; operation was blocked.",
        "invalid_operation_request": "Operation request was invalid; operation was blocked.",
        "input_flagged": "Input was flagged and automatic processing was stopped.",
        "input_rejected": "Input failed security validation.",
        "input_screening_failed": "Input screening failed; processing was stopped.",
        "memory_write_denied": "Workflow memory write was blocked.",
        "memory_entry_missing": "Workflow memory entry is unavailable.",
        "memory_invalid_entry": "Workflow memory entry failed validation.",
        "memory_provenance_invalid": "Workflow memory provenance failed validation.",
        "memory_entry_invalid": "Workflow memory entry failed validation.",
        "tool_not_allowed": "The requested tool is not registered.",
        "tool_arguments_invalid": "Tool arguments failed validation.",
        "tool_limit_exceeded": "The tool execution limit was reached.",
        "tool_execution_failed": "The tool operation failed safely.",
        "tool_result_invalid": "The tool returned an invalid result.",
        "tool_request_invalid": "Tool request failed validation.",
        "invalid_test_mode": "Requested workflow test mode is not allowed.",
        "mid_workflow_prompt_injection_blocked": "Malicious instructions detected in retrieved untrusted document content.",
        "mid_workflow_invalid_evidence": "Retrieved evidence failed structural validation before analysis.",
        "mid_workflow_screening_failed": "Mid-workflow content screening failed; processing was stopped.",
    }

    def __init__(self, code: str, decision: Optional[PolicyDecision] = None):
        """Keep a safe code and, when available, the PDP decision."""
        self.code = code
        self.decision = decision
        super().__init__(self.SAFE_MESSAGES.get(code, "Security control rejected the operation."))


class OperationDenied(SecurityControlError):
    """Reports a valid PDP decision that denied the requested operation."""

    def __init__(self, decision: PolicyDecision):
        """Attach the denial decision to the safe exception."""
        super().__init__("authorization_denied", decision)


@dataclass(frozen=True)
class OperationRequest:
    """Names a protected action and the resource it would access."""

    action: str
    resource: str

    def __post_init__(self):
        """Reject empty action or resource names before policy evaluation."""
        if not isinstance(self.action, str) or not self.action.strip():
            raise ValueError("Operation action must be a non-empty string.")
        if not isinstance(self.resource, str) or not self.resource.strip():
            raise ValueError("Operation resource must be a non-empty string.")


class PolicyEnforcementPoint:
    """Verifies identity and runs a callback only after a valid ALLOW decision."""

    def __init__(self, registry: AgentIdentityRegistry, pdp: PolicyDecisionPoint):
        """Connect the trusted identity registry to the deterministic PDP."""
        self._registry = registry
        self._pdp = pdp

    def execute(self, identity: AuthenticatedIdentity, request: OperationRequest,
                operation: Callable[[], Any]) -> Any:
        """Run an operation only after identity verification and an ALLOW decision."""
        try:
            authenticated = self._registry.is_authenticated(identity)
        except Exception:
            raise SecurityControlError("identity_untrusted") from None
        if not authenticated:
            raise SecurityControlError("identity_untrusted")
        if not isinstance(request, OperationRequest) or not callable(operation):
            raise SecurityControlError("invalid_operation_request")
        try:
            decision = self._pdp.evaluate(identity, request.action, request.resource)
        except Exception:
            # Do not include PDP exception text, which may contain untrusted input.
            raise SecurityControlError("policy_evaluation_failed") from None
        if (
            not isinstance(decision, PolicyDecision)
            or not isinstance(decision.outcome, DecisionOutcome)
            or not isinstance(decision.reason, str)
            or not decision.reason
            or not isinstance(decision.policy_id, str)
            or not decision.policy_id
        ):
            raise SecurityControlError("invalid_policy_decision")
        if decision.outcome is not DecisionOutcome.ALLOW:
            raise OperationDenied(decision)
        return operation()


class ProtectedDocumentStore:
    """Wraps a document store so agent reads always pass through the PEP."""

    def __init__(self, store, pep: PolicyEnforcementPoint, identity: AuthenticatedIdentity):
        """Wrap a document store with the retrieval agent's PEP identity."""
        self._store = store
        self._pep = pep
        self._identity = identity

    def search(self, query: str) -> List[object]:
        """Read documents only when the PEP allows the registered agent."""
        return self._pep.execute(
            self._identity,
            OperationRequest("read_documents", "documents:demo"),
            lambda: self._store.search(query),
        )
