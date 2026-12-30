"""Official Model Context Protocol (MCP) Python SDK client adapter with SENTRA security.

Supports genuine MCP protocol interoperability via the official `mcp` package
(ClientSession over stdio or Streamable HTTP transports) while enforcing SENTRA's
tool-description screening, schema validation, HumanApprovalGate, response injection/secret
screening, timeouts, and optional SQLite auditing.
"""

import asyncio
import json
import sys
import time
from importlib import metadata, util
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from backend.database.store import SentraDatabase
from backend.security.approval import HumanApprovalGate
from backend.security.events import SecurityEvent
from backend.security.input_gateway import InputGateway
from backend.security.sensitive_data import SensitiveDataFilter


def is_official_mcp_sdk_available() -> bool:
    """Return True only when the official `mcp` Python package is importable."""
    return util.find_spec("mcp") is not None


def get_official_mcp_sdk_version() -> Optional[str]:
    """Return the installed `mcp` SDK version string, or None if unavailable."""
    if not is_official_mcp_sdk_available():
        return None
    try:
        return metadata.version("mcp")
    except metadata.PackageNotFoundError:
        return None


def mcp_interop_status() -> Dict[str, Any]:
    """Return truthful runtime status of official MCP SDK interoperability."""
    available = is_official_mcp_sdk_available()
    version = get_official_mcp_sdk_version()
    return {
        "official_sdk_installed": available,
        "official_sdk_version": version,
        "custom_jsonrpc_transport": "POST /mcp, DELETE /mcp (GET 405)",
        "supported_protocol_versions": ["2025-03-26", "2024-11-05"],
        "install_command": None if available else "pip install mcp>=1.30.0,<2.0",
        "interop_verified": available,
    }


def require_official_mcp_sdk() -> None:
    """Fail explicitly when a caller requires the official `mcp` SDK but it is missing."""
    if not is_official_mcp_sdk_available():
        raise ImportError(
            "The official 'mcp' Python SDK is not installed in this environment. "
            "Install it with: pip install 'mcp>=1.30.0,<2.0'"
        )


def _run_async(coro):
    """Run an async coroutine safely from synchronous agent interfaces."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


class OfficialMCPClientAdapter:
    """Synchronous ActionAgent-compatible adapter backed by official `mcp.ClientSession`.

    Supports both:
    - stdio transport (command + args)
    - Streamable HTTP transport (url + optional bearer_token)
    """

    def __init__(
        self,
        *,
        command: Optional[str] = None,
        args: Optional[List[str]] = None,
        url: Optional[str] = None,
        bearer_token: Optional[str] = None,
        timeout_seconds: float = 15.0,
        high_risk_tools: Optional[FrozenSet[str]] = None,
        approval_gate: Optional[HumanApprovalGate] = None,
        input_gateway: Optional[InputGateway] = None,
        sensitive_filter: Optional[SensitiveDataFilter] = None,
        database: Optional[SentraDatabase] = None,
        agent_id: str = "action_agent",
    ):
        require_official_mcp_sdk()
        if bool(command) == bool(url):
            raise ValueError("Provide exactly one of 'command' (stdio) or 'url' (Streamable HTTP).")
        self.command = command
        self.args = list(args or [])
        self.url = url
        self.bearer_token = bearer_token
        self.timeout_seconds = float(timeout_seconds)
        self.high_risk_tools = high_risk_tools or frozenset({"simulate_booking", "simulate_payment", "create_github_issue"})
        self.approval_gate = approval_gate
        self._input_gateway = input_gateway or InputGateway()
        self._sensitive_filter = sensitive_filter or SensitiveDataFilter()
        self.db = database
        self.agent_id = agent_id
        self.last_init_info: Optional[Dict[str, Any]] = None
        self._cached_schemas: Dict[str, Dict[str, Any]] = {}

    async def _with_session(self, callback):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        from mcp.client.streamable_http import streamablehttp_client

        if self.command:
            params = StdioServerParameters(command=self.command, args=self.args)
            async with stdio_client(params) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    init_result = await asyncio.wait_for(session.initialize(), timeout=self.timeout_seconds)
                    self.last_init_info = {
                        "protocolVersion": getattr(init_result, "protocolVersion", None),
                        "serverName": getattr(getattr(init_result, "serverInfo", None), "name", None),
                        "serverVersion": getattr(getattr(init_result, "serverInfo", None), "version", None),
                    }
                    return await asyncio.wait_for(callback(session), timeout=self.timeout_seconds)
        headers = {"Authorization": f"Bearer {self.bearer_token}"} if self.bearer_token else None
        async with streamablehttp_client(self.url, headers=headers) as (read_stream, write_stream, _):
            async with ClientSession(read_stream, write_stream) as session:
                init_result = await asyncio.wait_for(session.initialize(), timeout=self.timeout_seconds)
                self.last_init_info = {
                    "protocolVersion": getattr(init_result, "protocolVersion", None),
                    "serverName": getattr(getattr(init_result, "serverInfo", None), "name", None),
                    "serverVersion": getattr(getattr(init_result, "serverInfo", None), "version", None),
                }
                return await asyncio.wait_for(callback(session), timeout=self.timeout_seconds)

    def _audit(self, request_id: str, tool_name: str, risk_level: str, decision: str,
               error_code: Optional[str], duration_ms: int, threat_category: str = "NONE") -> None:
        if self.db is None:
            return
        self.db.record_tool_execution(request_id, self.agent_id, tool_name, risk_level, decision, error_code, duration_ms)
        if decision != "ALLOW":
            ev = SecurityEvent(
                request_id=request_id,
                threat_category=threat_category,
                source_component=self.agent_id,
                destination_component=f"mcp_sdk:{tool_name}",
                detection_mechanism="OfficialMCPClientAdapter",
                security_decision="DENY" if decision == "DENY" else "FILTER",
                severity="high" if risk_level == "high" else "medium",
                matched_rules=(error_code,) if error_code else (),
                reason=f"Official MCP SDK tool check: {error_code or decision}.",
                workflow_continued=False,
            )
            self.db.record_security_event(ev.to_dict())

    def list_tools(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Discover MCP tools via official SDK and quarantine suspicious descriptions."""
        async def _op(session):
            return await session.list_tools()

        result = _run_async(self._with_session(_op))
        safe_tools: List[Dict[str, Any]] = []
        flagged_tools: List[Dict[str, Any]] = []
        for tool in getattr(result, "tools", []):
            name = getattr(tool, "name", "")
            desc = str(getattr(tool, "description", "") or "")
            schema = getattr(tool, "inputSchema", {}) or {}
            self._cached_schemas[name] = schema
            findings = self._input_gateway.detector.inspect(desc)
            if findings:
                flagged_tools.append({"name": name, "matched_rules": list(findings)})
            else:
                safe_tools.append({
                    "name": name,
                    "description": desc,
                    "inputSchema": schema,
                    "_sentra": {
                        "risk_level": "high" if name in self.high_risk_tools else "low",
                        "requires_human_approval": name in self.high_risk_tools,
                        "transport": "official_mcp_sdk",
                    },
                })
        return safe_tools, flagged_tools

    def call_tool(
        self,
        name: str,
        arguments: Dict[str, Any],
        request_id: str,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute a tool via official MCP SDK with approval, schema, and response screening."""
        started = time.monotonic()
        risk_level = "high" if name in self.high_risk_tools else "low"

        # Enforce HumanApprovalGate for high-risk tools BEFORE calling the external MCP server
        if name in self.high_risk_tools:
            if self.approval_gate is None:
                self._audit(request_id, name, risk_level, "DENY", "approval_required", 0, "LLM03")
                return {"is_error": True, "data": {"error": "approval_required"}}
            ok, reason = self.approval_gate.consume_if_approved(
                approval_token, request_id, name, agent_id=self.agent_id
            )
            if not ok:
                self._audit(request_id, name, risk_level, "DENY", reason, 0, "LLM03")
                return {"is_error": True, "data": {"error": reason}}

        # Validate required arguments if schema was discovered
        schema = self._cached_schemas.get(name) or {}
        required_keys = schema.get("required") or []
        if not isinstance(arguments, dict) or any(k not in arguments for k in required_keys):
            self._audit(request_id, name, risk_level, "DENY", "tool_arguments_invalid", 0, "ASI02")
            return {"is_error": True, "data": {"error": "tool_arguments_invalid"}}

        async def _op(session):
            return await session.call_tool(name, arguments=arguments)

        try:
            call_result = _run_async(self._with_session(_op))
        except asyncio.TimeoutError:
            ms = int((time.monotonic() - started) * 1000)
            self._audit(request_id, name, risk_level, "DENY", "tool_timeout", ms, "LLM06")
            return {"is_error": True, "data": {"error": "tool_timeout"}}
        except Exception:
            ms = int((time.monotonic() - started) * 1000)
            self._audit(request_id, name, risk_level, "DENY", "mcp_sdk_call_failed", ms, "ASI02")
            return {"is_error": True, "data": {"error": "mcp_sdk_call_failed"}}

        ms = int((time.monotonic() - started) * 1000)
        texts: List[str] = []
        for item in getattr(call_result, "content", []) or []:
            txt = getattr(item, "text", None)
            if isinstance(txt, str):
                texts.append(txt)
        combined = "\n".join(texts)

        # Treat external MCP tool responses as untrusted
        if self._input_gateway.detector.inspect(combined):
            self._audit(request_id, name, risk_level, "DENY", "tool_result_injection_detected", ms, "ASI02")
            return {"is_error": True, "data": {"error": "tool_result_injection_detected"}}
        if self._sensitive_filter.inspect(combined):
            self._audit(request_id, name, risk_level, "DENY", "tool_result_sensitive_data", ms, "LLM02")
            return {"is_error": True, "data": {"error": "tool_result_sensitive_data"}}

        is_err = bool(getattr(call_result, "isError", False))
        parsed: Any
        try:
            parsed = json.loads(combined) if combined.strip() else {"ok": not is_err}
        except ValueError:
            parsed = {"text": combined}

        self._audit(request_id, name, risk_level, "DENY" if is_err else "ALLOW", "tool_error" if is_err else None, ms)
        return {"is_error": is_err, "data": parsed}
