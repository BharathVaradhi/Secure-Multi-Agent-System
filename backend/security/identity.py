"""Trusted in-process agent identity registry."""

from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Dict, Mapping


class AgentRole(str, Enum):
    """Roles assigned to agents and the separate trusted tool service."""

    RETRIEVAL = "retrieval"
    ANALYSIS = "analysis"
    ACTION = "action"
    TOOL_EXECUTOR = "tool_executor"


class AgentStatus(str, Enum):
    """Shows whether a registered agent may be used."""

    ACTIVE = "active"
    INACTIVE = "inactive"


class IdentityError(RuntimeError):
    """Reports a safe identity lookup or authentication failure."""

    def __init__(self, code: str):
        """Store the failure category without revealing identity data."""
        self.code = code
        super().__init__("Agent identity is not trusted.")


@dataclass(frozen=True)
class AgentRegistration:
    """Trusted configuration for one agent."""

    agent_id: str
    role: AgentRole
    status: AgentStatus = AgentStatus.ACTIVE


@dataclass(frozen=True)
class AuthenticatedIdentity:
    """Registry-issued identity capability; never accept one from a request payload."""

    agent_id: str
    role: AgentRole
    _registry_seal: object = field(repr=False, compare=False)


DEFAULT_AGENT_REGISTRATIONS = (
    AgentRegistration("retrieval_agent", AgentRole.RETRIEVAL),
    AgentRegistration("analysis_agent", AgentRole.ANALYSIS),
    AgentRegistration("action_agent", AgentRole.ACTION),
    AgentRegistration("tool_executor", AgentRole.TOOL_EXECUTOR),
)


class AgentIdentityRegistry:
    """Owns trusted identity configuration and issues process-local principals."""

    def __init__(self, registrations=None):
        """Load the trusted agent records and prepare identity capabilities."""
        configured = DEFAULT_AGENT_REGISTRATIONS if registrations is None else registrations
        self._records: Dict[str, AgentRegistration] = {}
        for record in configured:
            if not isinstance(record, AgentRegistration):
                raise TypeError("Registry entries must be AgentRegistration values.")
            if not record.agent_id or record.agent_id in self._records:
                raise ValueError("Registry agent IDs must be non-empty and unique.")
            if not isinstance(record.role, AgentRole) or not isinstance(record.status, AgentStatus):
                raise ValueError("Registry role or status is invalid.")
            self._records[record.agent_id] = record
        self._seal = object()
        self._principals: Dict[str, AuthenticatedIdentity] = {}

    def authenticate(self, agent_id: str) -> AuthenticatedIdentity:
        """Authenticate an ID selected by trusted application configuration."""
        record = self._records.get(agent_id) if isinstance(agent_id, str) else None
        if record is None:
            raise IdentityError("unknown_agent")
        if record.status is not AgentStatus.ACTIVE:
            raise IdentityError("inactive_agent")
        principal = self._principals.get(agent_id)
        if principal is None or principal.role is not record.role:
            principal = AuthenticatedIdentity(agent_id, record.role, self._seal)
            self._principals[agent_id] = principal
        return principal

    def is_authenticated(self, identity: object) -> bool:
        """Return whether this registry issued an active identity object."""
        if not isinstance(identity, AuthenticatedIdentity):
            return False
        expected = self._principals.get(identity.agent_id)
        record = self._records.get(identity.agent_id)
        if record is None or record.status is not AgentStatus.ACTIVE:
            return False
        if expected is not identity or identity._registry_seal is not self._seal:
            return False
        return record.role is identity.role

    def set_status(self, agent_id: str, status: AgentStatus) -> None:
        """Update trusted local registry configuration; inactive principals stop working."""
        record = self._records.get(agent_id)
        if record is None:
            raise IdentityError("unknown_agent")
        if not isinstance(status, AgentStatus):
            raise ValueError("Agent status is invalid.")
        if status is not record.status:
            # A later reactivation must issue a fresh principal; stale objects stay revoked.
            self._principals.pop(agent_id, None)
        self._records[agent_id] = AgentRegistration(agent_id, record.role, status)

    def registrations(self) -> Mapping[str, AgentRegistration]:
        """Return a read-only snapshot of trusted identity configuration."""
        return MappingProxyType(dict(self._records))
