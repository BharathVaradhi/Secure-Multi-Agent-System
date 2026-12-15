"""Deterministic role-based policy decision point."""

from dataclasses import dataclass
from enum import Enum
from typing import Dict, FrozenSet, Iterable, Mapping

from backend.security.identity import AgentRole, AuthenticatedIdentity


POLICY_ID = "phase2.1.rbac.v1"


class DecisionOutcome(str, Enum):
    """The PDP's two possible authorization results."""

    ALLOW = "ALLOW"
    DENY = "DENY"


@dataclass(frozen=True)
class Permission:
    """One allowed action on one exact resource."""

    action: str
    resource: str


@dataclass(frozen=True)
class PolicyDecision:
    """A PDP result with its reason and policy identifier."""

    outcome: DecisionOutcome
    reason: str
    policy_id: str


DEFAULT_ROLE_PERMISSIONS: Mapping[AgentRole, FrozenSet[Permission]] = {
    AgentRole.RETRIEVAL: frozenset({
        Permission("read_documents", "documents:demo"),
        Permission("submit_evidence", "workflow:evidence"),
        Permission("send_inter_agent_message", "agent:analysis_agent"),
        Permission("write_workflow_memory", "memory:user_request"),
    }),
    AgentRole.ANALYSIS: frozenset({
        Permission("read_supplied_evidence", "workflow:evidence"),
        Permission("produce_analysis", "workflow:analysis"),
        Permission("receive_inter_agent_message", "agent:retrieval_agent"),
        Permission("send_inter_agent_message", "agent:action_agent"),
        Permission("read_workflow_memory", "memory:user_request"),
    }),
    AgentRole.ACTION: frozenset({
        Permission("create_action_proposal", "workflow:proposal"),
        Permission("receive_inter_agent_message", "agent:analysis_agent"),
    }),
    AgentRole.TOOL_EXECUTOR: frozenset(),
}


class PolicyDecisionPoint:
    """Evaluates exact role/action/resource permissions; defaults to deny."""

    def __init__(self, permissions: Mapping[AgentRole, Iterable[Permission]] = DEFAULT_ROLE_PERMISSIONS,
                 policy_id: str = POLICY_ID):
        """Copy configurable role permissions into immutable sets."""
        self._permissions: Dict[AgentRole, FrozenSet[Permission]] = {
            role: frozenset(items) for role, items in permissions.items()
        }
        self._policy_id = policy_id

    def evaluate(self, identity: AuthenticatedIdentity, action: str, resource: str) -> PolicyDecision:
        """Allow only exact action/resource pairs assigned to the identity's role."""
        if not isinstance(identity, AuthenticatedIdentity):
            return PolicyDecision(DecisionOutcome.DENY, "identity_not_authenticated", self._policy_id)
        permission = Permission(action, resource)
        if permission in self._permissions.get(identity.role, ()):
            return PolicyDecision(DecisionOutcome.ALLOW, "matching_role_permission", self._policy_id)
        return PolicyDecision(DecisionOutcome.DENY, "no_matching_role_permission", self._policy_id)
