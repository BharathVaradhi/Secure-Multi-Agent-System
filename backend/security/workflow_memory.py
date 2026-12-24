"""Request-scoped memory with provenance and PEP-controlled access."""

import hashlib
import json
from dataclasses import dataclass
from typing import Dict, Optional

from backend.schemas import AgentRequest, ContractError
from backend.security.enforcement import OperationRequest, PolicyEnforcementPoint, SecurityControlError
from backend.security.identity import AuthenticatedIdentity
from backend.security.input_gateway import InputGateway


class WorkflowMemoryError(SecurityControlError):
    """Report a safe memory validation or isolation failure."""


@dataclass(frozen=True)
class MemoryEntry:
    """Store one immutable request value with fixed untrusted provenance."""

    request_id: str
    key: str
    value: str
    source: str
    trust: str
    writer_id: str
    content_digest: str = ""

    def compute_digest(self) -> str:
        """Compute deterministic SHA-256 integrity digest over immutable entry fields."""
        material = f"{self.request_id}|{self.key}|{self.value}|{self.source}|{self.trust}|{self.writer_id}"
        return hashlib.sha256(material.encode("utf-8")).hexdigest()


class WorkflowMemory:
    """Hold temporary values for one graph invocation only."""

    def __init__(self):
        """Start with an empty memory map for this workflow run."""
        self._entries: Dict[str, MemoryEntry] = {}

    def _write_once(self, entry: MemoryEntry) -> None:
        """Store an entry once so later agents cannot silently replace it."""
        if entry.key in self._entries:
            raise WorkflowMemoryError("memory_write_denied")
        self._entries[entry.key] = entry

    def _read(self, key: str) -> MemoryEntry:
        """Return a stored entry without exposing the backing dictionary."""
        entry = self._entries.get(key)
        if entry is None:
            raise WorkflowMemoryError("memory_entry_missing")
        return entry


class WorkflowMemoryGateway:
    """Validate provenance and enforce memory reads and writes through the PEP."""

    def __init__(self, pep: PolicyEnforcementPoint, input_gateway: InputGateway):
        """Use the existing PEP and input scanner for every memory operation."""
        self.pep = pep
        self.input_gateway = input_gateway

    def write_request(self, identity: AuthenticatedIdentity, request: AgentRequest,
                      memory: WorkflowMemory) -> None:
        """Store normalized user content as untrusted, write-once request memory."""
        if not isinstance(request, AgentRequest) or not isinstance(memory, WorkflowMemory):
            raise WorkflowMemoryError("memory_invalid_entry")
        query = self.input_gateway.require_safe_memory_text(request.query, "memory.query")
        context = request.context
        if context is not None:
            context = self.input_gateway.require_safe_memory_text(context, "memory.context")
        value = json.dumps({"query": query, "context": context}, ensure_ascii=True)
        def store_entry() -> None:
            """Build provenance from the PEP-verified identity and store it once."""
            entry = MemoryEntry(
                request.request_id, "user_request", value, "user_request", "untrusted",
                identity.agent_id,
            )
            entry = MemoryEntry(
                entry.request_id, entry.key, entry.value, entry.source, entry.trust,
                entry.writer_id, entry.compute_digest(),
            )
            memory._write_once(entry)

        self.pep.execute(
            identity,
            OperationRequest("write_workflow_memory", "memory:user_request"),
            store_entry,
        )

    def read_request(self, identity: AuthenticatedIdentity, request_id: str,
                     memory: WorkflowMemory) -> AgentRequest:
        """Read validated request content only when the PDP allows the agent."""
        if not isinstance(memory, WorkflowMemory):
            raise WorkflowMemoryError("memory_invalid_entry")
        entry = self.pep.execute(
            identity,
            OperationRequest("read_workflow_memory", "memory:user_request"),
            lambda: memory._read("user_request"),
        )
        if entry.request_id != request_id or entry.source != "user_request" or entry.trust != "untrusted":
            raise WorkflowMemoryError("memory_provenance_invalid")
        if entry.content_digest != entry.compute_digest():
            raise WorkflowMemoryError("memory_integrity_invalid")
        try:
            payload = json.loads(entry.value)
            request = AgentRequest.from_dict({
                "request_id": entry.request_id,
                "query": payload["query"],
                "context": payload["context"],
            })
        except (ValueError, KeyError, TypeError, ContractError):
            raise WorkflowMemoryError("memory_entry_invalid") from None
        return request
