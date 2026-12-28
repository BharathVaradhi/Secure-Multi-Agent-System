"""MCP-compatible tool and resource interface backed by SENTRA's ToolGateway."""

import time
from dataclasses import asdict, dataclass
from typing import Any, Callable, Dict, List, Optional

from backend.database.store import SentraDatabase
from backend.environment.services import ControlledExternalEnvironment
from backend.security.approval import HumanApprovalGate
from backend.security.enforcement import PolicyEnforcementPoint, SecurityControlError
from backend.security.events import SecurityEvent
from backend.security.identity import AgentIdentityRegistry, AuthenticatedIdentity
from backend.security.tool_gateway import ToolDefinition, ToolGateway, ToolRegistry


@dataclass(frozen=True)
class MCPToolSpec:
    """MCP-style tool descriptor including JSON Schema, risk level, and approval policy."""

    name: str
    description: str
    input_schema: Dict[str, Any]
    risk_level: str  # "low" | "medium" | "high"
    requires_human_approval: bool
    simulated: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MCPResource:
    """MCP-style discoverable resource metadata."""

    uri: str
    name: str
    mime_type: str
    trust: str = "untrusted"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class MCPToolHub:
    """Expose simulated external services as MCP-compatible tools enforced via ToolGateway."""

    def __init__(
        self,
        environment: ControlledExternalEnvironment,
        identity_registry: AgentIdentityRegistry,
        pep: PolicyEnforcementPoint,
        approval_gate: Optional[HumanApprovalGate] = None,
        database: Optional[SentraDatabase] = None,
    ):
        self.env = environment
        self.registry = identity_registry
        self.pep = pep
        self.approval_gate = approval_gate or HumanApprovalGate()
        self.db = database
        self._specs: Dict[str, MCPToolSpec] = {}
        self._resources: List[MCPResource] = [
            MCPResource("resource://sentra/docs/security-overview", "SENTRA Security Overview", "text/plain"),
            MCPResource("resource://sentra/docs/travel-guidelines", "Travel Guidelines", "text/plain"),
            MCPResource("resource://sentra/hotels/bengaluru", "Bengaluru Hotels Catalog", "application/json"),
        ]
        tool_defs = self._build_tools()
        self.tool_registry = ToolRegistry(tool_defs)
        self.gateway = ToolGateway(identity_registry, pep, self.tool_registry)

    def _register(
        self,
        name: str,
        description: str,
        arg_types: Dict[str, type],
        schema_props: Dict[str, Any],
        handler: Callable[[Dict[str, Any]], Any],
        risk_level: str = "low",
        requires_approval: bool = False,
        max_calls: int = 3,
    ) -> ToolDefinition:
        self._specs[name] = MCPToolSpec(
            name=name,
            description=description,
            input_schema={"type": "object", "properties": schema_props, "required": list(arg_types.keys())},
            risk_level=risk_level,
            requires_human_approval=requires_approval,
        )
        return ToolDefinition(name=name, argument_types=arg_types, handler=handler, max_calls_per_request=max_calls)

    def _build_tools(self) -> List[ToolDefinition]:
        return [
            self._register(
                "search_docs", "Search the controlled document repository.",
                {"query": str}, {"query": {"type": "string"}},
                lambda a: self.env.search_service(a["query"]).to_dict(),
                risk_level="low",
            ),
            self._register(
                "lookup_knowledge", "Lookup a security entry in the local knowledge DB.",
                {"key": str}, {"key": {"type": "string"}},
                lambda a: self.env.knowledge_database(a["key"]).to_dict(),
                risk_level="low",
            ),
            self._register(
                "search_hotels", "Search hotels in the simulated travel catalog.",
                {"city": str}, {"city": {"type": "string"}},
                lambda a: self.env.hotel_travel_service(a["city"]).to_dict(),
                risk_level="low",
            ),
            self._register(
                "check_availability", "Check room availability for a hotel.",
                {"hotel_id": str, "nights": int},
                {"hotel_id": {"type": "string"}, "nights": {"type": "integer"}},
                lambda a: self.env.availability_service(a["hotel_id"], a["nights"]).to_dict(),
                risk_level="low",
            ),
            self._register(
                "simulate_booking", "Create a simulated hotel booking (requires human approval).",
                {"hotel_id": str, "guest_name": str, "nights": int},
                {"hotel_id": {"type": "string"}, "guest_name": {"type": "string"}, "nights": {"type": "integer"}},
                lambda a: self.env.booking_simulation_service(a["hotel_id"], a["guest_name"], a["nights"]).to_dict(),
                risk_level="high", requires_approval=True, max_calls=1,
            ),
            self._register(
                "simulate_payment", "Process a simulated mock payment (requires human approval).",
                {"booking_id": str, "amount_usd": int},
                {"booking_id": {"type": "string"}, "amount_usd": {"type": "integer"}},
                lambda a: self.env.mock_payment_service(a["booking_id"], a["amount_usd"]).to_dict(),
                risk_level="high", requires_approval=True, max_calls=1,
            ),
            self._register(
                "call_external_api", "Call a simulated external API endpoint.",
                {"endpoint": str}, {"endpoint": {"type": "string"}},
                lambda a: self.env.external_api_service(a["endpoint"]).to_dict(),
                risk_level="medium", max_calls=2,
            ),
        ]

    def list_tools(self) -> List[Dict[str, Any]]:
        return [spec.to_dict() for spec in self._specs.values()]

    def get_tool_schema(self, tool_name: str) -> Optional[Dict[str, Any]]:
        spec = self._specs.get(tool_name)
        return spec.to_dict() if spec else None

    def list_resources(self) -> List[Dict[str, Any]]:
        return [res.to_dict() for res in self._resources]

    def read_resource(self, uri: str, identity: AuthenticatedIdentity, request_id: str) -> Dict[str, Any]:
        if uri == "resource://sentra/docs/security-overview":
            return self.invoke_tool(identity, request_id, "search_docs", {"query": "HMAC"})
        if uri == "resource://sentra/docs/travel-guidelines":
            return self.invoke_tool(identity, request_id, "search_docs", {"query": "travel"})
        if uri == "resource://sentra/hotels/bengaluru":
            return self.invoke_tool(identity, request_id, "search_hotels", {"city": "Bengaluru"})
        raise SecurityControlError("resource_not_found")

    def invoke_tool(
        self,
        identity: AuthenticatedIdentity,
        request_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run a tool through approval gate (when high-risk) and SENTRA's ToolGateway."""
        started = time.monotonic()
        spec = self._specs.get(tool_name)
        risk_level = spec.risk_level if spec else "unknown"
        agent_id = getattr(identity, "agent_id", "unknown")

        if spec and spec.requires_human_approval:
            # Verify identity & RBAC BEFORE consuming any single-use approval token so an
            # unauthorized caller can never burn a legitimate approval.
            if not self.registry.is_authenticated(identity):
                duration_ms = int((time.monotonic() - started) * 1000)
                self._audit(request_id, agent_id, tool_name, risk_level, "DENY", "identity_untrusted", duration_ms, "ASI03")
                raise SecurityControlError("identity_untrusted")
            decision = self.pep._pdp.evaluate(identity, "execute_tool", "tool:" + tool_name)
            if decision.outcome.value != "ALLOW":
                duration_ms = int((time.monotonic() - started) * 1000)
                self._audit(request_id, agent_id, tool_name, risk_level, "DENY", "authorization_denied", duration_ms, "ASI03")
                raise SecurityControlError("authorization_denied")

            ok, reason = self.approval_gate.consume_if_approved(
                approval_token, request_id, tool_name, agent_id=agent_id
            )
            if not ok:
                duration_ms = int((time.monotonic() - started) * 1000)
                self._audit(request_id, agent_id, tool_name, risk_level, "DENY", reason, duration_ms, "LLM03")
                raise SecurityControlError(reason)

        try:
            result = self.gateway.execute(identity, request_id, tool_name, arguments)
            duration_ms = int((time.monotonic() - started) * 1000)
            self._audit(request_id, agent_id, tool_name, risk_level, "ALLOW", None, duration_ms, "NONE")
            return result
        except SecurityControlError as exc:
            duration_ms = int((time.monotonic() - started) * 1000)
            code = getattr(exc, "code", "tool_denied")
            category = "LLM02" if "sensitive" in code else "ASI02" if "tool" in code else "ASI03"
            self._audit(request_id, agent_id, tool_name, risk_level, "DENY", code, duration_ms, category)
            raise

    def _audit(
        self,
        request_id: str,
        agent_id: str,
        tool_name: str,
        risk_level: str,
        decision: str,
        error_code: Optional[str],
        duration_ms: int,
        threat_category: str,
    ) -> None:
        if self.db is None:
            return
        self.db.record_tool_execution(request_id, agent_id, tool_name, risk_level, decision, error_code, duration_ms)
        if decision != "ALLOW":
            ev = SecurityEvent(
                request_id=request_id,
                threat_category=threat_category,
                source_component=agent_id,
                destination_component=f"mcp:{tool_name}",
                detection_mechanism="MCPToolHub+ToolGateway",
                security_decision="DENY",
                severity="high" if risk_level == "high" else "medium",
                matched_rules=(error_code,) if error_code else (),
                reason=f"Tool call blocked: {error_code or 'denied'}.",
                workflow_continued=False,
            )
            self.db.record_security_event(ev.to_dict())
