"""Standards-compliant MCP JSON-RPC 2.0 Streamable HTTP server, auth, and client.

Implements core MCP lifecycle (initialize, notifications/initialized, ping,
tools/list, tools/call, resources/list, resources/read, session DELETE) over
HTTP JSON-RPC 2.0 with per-agent expiring bearer token authentication, Origin
validation (DNS-rebinding protection), and MCP-Protocol-Version enforcement.
"""

import hmac
import json
import secrets
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from backend.environment.mcp_hub import MCPToolHub
from backend.security.enforcement import SecurityControlError
from backend.security.identity import AuthenticatedIdentity
from backend.security.input_gateway import InputGateway

MCP_PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOL_VERSIONS = frozenset({"2025-03-26", "2024-11-05"})
MCP_SERVER_NAME = "sentra-local-mcp"
MCP_SERVER_VERSION = "1.0.0"

ALLOWED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testserver"})

# Standard JSON-RPC 2.0 error codes
ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_SERVER = -32000


def _jsonrpc_result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


@dataclass(frozen=True)
class AgentTokenRecord:
    """Server-owned bearer token binding to one trusted agent identity."""

    token: str
    agent_id: str
    expires_at: float


class MCPAuthRegistry:
    """Issues and validates expiring per-agent bearer tokens for MCP HTTP calls."""

    def __init__(self, default_ttl_seconds: float = 3600.0):
        self._default_ttl = float(default_ttl_seconds)
        self._tokens: Dict[str, AgentTokenRecord] = {}
        self._lock = threading.Lock()

    def issue_token(self, agent_id: str, ttl_seconds: Optional[float] = None) -> str:
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty string.")
        ttl = self._default_ttl if ttl_seconds is None else float(ttl_seconds)
        token = "mcp_tok_" + secrets.token_urlsafe(24)
        record = AgentTokenRecord(token=token, agent_id=agent_id, expires_at=time.monotonic() + ttl)
        with self._lock:
            self._tokens[token] = record
        return token

    def revoke_token(self, token: str) -> None:
        with self._lock:
            self._tokens.pop(token, None)

    def validate_bearer_token(self, authorization_header: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        """Validate `Authorization: Bearer <token>` and return (agent_id, error_code)."""
        if not authorization_header:
            return None, "missing_auth_token"
        parts = authorization_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            return None, "invalid_auth_header"
        presented = parts[1].strip()
        with self._lock:
            matched: Optional[AgentTokenRecord] = None
            for stored_token, record in self._tokens.items():
                if hmac.compare_digest(stored_token, presented):
                    matched = record
                    break
            if matched is None:
                return None, "invalid_auth_token"
            if time.monotonic() >= matched.expires_at:
                self._tokens.pop(matched.token, None)
                return None, "expired_auth_token"
            return matched.agent_id, None


def is_origin_allowed(origin_header: Optional[str]) -> bool:
    """Allow absent Origin (non-browser clients) or localhost origins; reject foreign origins."""
    if not origin_header:
        return True
    try:
        parsed = urlparse(origin_header.strip())
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    return (parsed.hostname or "").lower() in ALLOWED_LOCAL_HOSTS


class MCPProtocolServer:
    """In-process JSON-RPC 2.0 dispatcher enforcing SENTRA security on every MCP call."""

    def __init__(
        self,
        hub: MCPToolHub,
        input_gateway: Optional[InputGateway] = None,
        auth_registry: Optional[MCPAuthRegistry] = None,
    ):
        self.hub = hub
        self._input_gateway = input_gateway or InputGateway()
        self.auth_registry = auth_registry or MCPAuthRegistry()
        self._sessions: Dict[str, str] = {}  # session_id -> protocol_version
        self._lock = threading.Lock()

    def terminate_session(self, session_id: Optional[str]) -> bool:
        if not session_id:
            return False
        with self._lock:
            return self._sessions.pop(session_id, None) is not None

    def handle_jsonrpc(
        self,
        payload: Any,
        session_id: Optional[str] = None,
        identity: Optional[AuthenticatedIdentity] = None,
        request_id: Optional[str] = None,
        protocol_version_header: Optional[str] = None,
    ) -> Tuple[int, Optional[Dict[str, Any]], Optional[str]]:
        """Process one JSON-RPC 2.0 message and return (http_status, body_or_none, session_id)."""
        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
            return 400, _jsonrpc_error(None, ERR_INVALID_REQUEST, "Invalid JSON-RPC 2.0 request."), session_id

        method = payload.get("method")
        msg_id = payload.get("id")
        params = payload.get("params") or {}

        if not isinstance(method, str) or not method:
            return 400, _jsonrpc_error(msg_id, ERR_INVALID_REQUEST, "Missing method name."), session_id

        if method == "initialize":
            req_ver = params.get("protocolVersion") if isinstance(params, dict) else None
            if req_ver is not None and req_ver not in SUPPORTED_PROTOCOL_VERSIONS:
                return 400, _jsonrpc_error(msg_id, ERR_INVALID_PARAMS, f"Unsupported protocolVersion: {req_ver}"), None
            negotiated = req_ver if req_ver in SUPPORTED_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSION
            new_sid = "mcp-" + uuid.uuid4().hex[:16]
            with self._lock:
                self._sessions[new_sid] = negotiated
            return 200, _jsonrpc_result(msg_id, {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": {"name": MCP_SERVER_NAME, "version": MCP_SERVER_VERSION},
            }), new_sid

        if protocol_version_header is not None and protocol_version_header not in SUPPORTED_PROTOCOL_VERSIONS:
            return 400, _jsonrpc_error(
                msg_id, ERR_INVALID_REQUEST, f"Unsupported MCP-Protocol-Version header: {protocol_version_header}"
            ), session_id

        if session_id is not None:
            with self._lock:
                if session_id not in self._sessions:
                    return 404, _jsonrpc_error(msg_id, ERR_SERVER, "Unknown or terminated MCP session."), session_id

        if method == "notifications/initialized":
            return 202, None, session_id

        if method == "ping":
            return 200, _jsonrpc_result(msg_id, {}), session_id

        if method == "tools/list":
            tools = [
                {
                    "name": spec["name"],
                    "description": spec["description"],
                    "inputSchema": spec["input_schema"],
                    "_sentra": {
                        "risk_level": spec["risk_level"],
                        "requires_human_approval": spec["requires_human_approval"],
                        "simulated": spec["simulated"],
                    },
                }
                for spec in self.hub.list_tools()
            ]
            return 200, _jsonrpc_result(msg_id, {"tools": tools}), session_id

        if method == "resources/list":
            resources = [
                {
                    "uri": r["uri"],
                    "name": r["name"],
                    "mimeType": r["mime_type"],
                    "_sentra": {"trust": r["trust"]},
                }
                for r in self.hub.list_resources()
            ]
            return 200, _jsonrpc_result(msg_id, {"resources": resources}), session_id

        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return 400, _jsonrpc_error(msg_id, ERR_INVALID_PARAMS, "tools/call requires string 'name'."), session_id
            tool_name = params["name"]
            arguments = params.get("arguments") or {}
            meta = params.get("_meta") or {}
            approval_token = meta.get("approval_token") if isinstance(meta, dict) else None
            effective_rid = request_id or (meta.get("request_id") if isinstance(meta, dict) else None) or str(uuid.uuid4())

            if identity is None:
                return 401, _jsonrpc_error(msg_id, ERR_SERVER, "identity_untrusted"), session_id

            try:
                result = self.hub.invoke_tool(
                    identity=identity,
                    request_id=effective_rid,
                    tool_name=tool_name,
                    arguments=arguments,
                    approval_token=approval_token,
                )
                return 200, _jsonrpc_result(msg_id, {
                    "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                    "isError": False,
                }), session_id
            except SecurityControlError as exc:
                code = getattr(exc, "code", "tool_denied")
                return 200, _jsonrpc_result(msg_id, {
                    "content": [{"type": "text", "text": json.dumps({"error": code})}],
                    "isError": True,
                }), session_id

        if method == "resources/read":
            if not isinstance(params, dict) or not isinstance(params.get("uri"), str):
                return 400, _jsonrpc_error(msg_id, ERR_INVALID_PARAMS, "resources/read requires string 'uri'."), session_id
            uri = params["uri"]
            effective_rid = request_id or str(uuid.uuid4())
            if identity is None:
                return 401, _jsonrpc_error(msg_id, ERR_SERVER, "identity_untrusted"), session_id
            try:
                data = self.hub.read_resource(uri, identity, effective_rid)
                return 200, _jsonrpc_result(msg_id, {
                    "contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(data, ensure_ascii=False)}],
                }), session_id
            except SecurityControlError as exc:
                return 200, _jsonrpc_error(msg_id, ERR_SERVER, getattr(exc, "code", "resource_denied")), session_id

        return 404, _jsonrpc_error(msg_id, ERR_METHOD_NOT_FOUND, f"Method not found: {method}"), session_id


class MCPProtocolClient:
    """MCP JSON-RPC 2.0 Streamable HTTP client with bearer token auth & description screening."""

    def __init__(
        self,
        http_client: Any,
        endpoint: str = "/mcp",
        input_gateway: Optional[InputGateway] = None,
        bearer_token: Optional[str] = None,
    ):
        self._http = http_client
        self._endpoint = endpoint
        self._input_gateway = input_gateway or InputGateway()
        self.bearer_token = bearer_token
        self.session_id: Optional[str] = None
        self.protocol_version: str = MCP_PROTOCOL_VERSION
        self._seq = 0
        self.initialized = False

    def _next_id(self) -> int:
        self._seq += 1
        return self._seq

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "MCP-Protocol-Version": self.protocol_version,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        if extra:
            headers.update(extra)
        return headers

    def _post(self, method: str, params: Optional[Dict[str, Any]] = None, is_notification: bool = False,
              extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if not is_notification:
            payload["id"] = self._next_id()
        if params is not None:
            payload["params"] = params
        resp = self._http.post(self._endpoint, json=payload, headers=self._headers(extra_headers))
        sid = resp.headers.get("mcp-session-id")
        if sid:
            self.session_id = sid
        if is_notification:
            return {"status_code": resp.status_code}
        if resp.status_code >= 400:
            raise RuntimeError(f"mcp_http_error_{resp.status_code}")
        data = resp.json()
        if "error" in data:
            raise RuntimeError(str(data["error"].get("message") or "mcp_rpc_error"))
        return data["result"]

    def initialize(self) -> Dict[str, Any]:
        result = self._post("initialize", {
            "protocolVersion": self.protocol_version,
            "capabilities": {},
            "clientInfo": {"name": "sentra-agent-client", "version": "1.0.0"},
        })
        if isinstance(result.get("protocolVersion"), str):
            self.protocol_version = result["protocolVersion"]
        self._post("notifications/initialized", is_notification=True)
        self.initialized = True
        return result

    def close(self) -> bool:
        if not self.session_id:
            return False
        resp = self._http.delete(self._endpoint, headers=self._headers())
        self.session_id = None
        self.initialized = False
        return resp.status_code in (200, 204)

    def list_tools(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Discover MCP tools and quarantine any tool whose description contains injection patterns."""
        if not self.initialized:
            self.initialize()
        result = self._post("tools/list")
        safe_tools: List[Dict[str, Any]] = []
        flagged_tools: List[Dict[str, Any]] = []
        for tool in result.get("tools", []):
            desc = str(tool.get("description") or "")
            findings = self._input_gateway.detector.inspect(desc)
            if findings:
                flagged_tools.append({"name": tool.get("name"), "matched_rules": list(findings)})
            else:
                safe_tools.append(tool)
        return safe_tools, flagged_tools

    def list_resources(self) -> List[Dict[str, Any]]:
        if not self.initialized:
            self.initialize()
        result = self._post("resources/list")
        return result.get("resources", [])

    def call_tool(
        self,
        name: str,
        arguments: Dict[str, Any],
        request_id: str,
        agent_id: str = "action_agent",
        approval_token: Optional[str] = None,
        bearer_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not self.initialized:
            self.initialize()
        meta: Dict[str, Any] = {"request_id": request_id}
        if approval_token:
            meta["approval_token"] = approval_token
        extra: Dict[str, str] = {"X-Sentra-Request-Id": request_id}
        token_to_use = bearer_token if bearer_token is not None else self.bearer_token
        if token_to_use:
            extra["Authorization"] = f"Bearer {token_to_use}"
        result = self._post(
            "tools/call",
            {"name": name, "arguments": arguments, "_meta": meta},
            extra_headers=extra,
        )
        content = result.get("content") or []
        text = content[0].get("text", "{}") if content else "{}"
        parsed = json.loads(text)
        return {"is_error": bool(result.get("isError")), "data": parsed}


class _LocalResponse:
    """Minimal HTTP-like response returned by InProcessMCPHttpAdapter."""

    def __init__(self, status_code: int, body: Optional[Dict[str, Any]], headers: Dict[str, str]):
        self.status_code = status_code
        self._body = body
        self.headers = {k.lower(): v for k, v in headers.items()}

    def json(self) -> Dict[str, Any]:
        return self._body if self._body is not None else {}


class InProcessMCPHttpAdapter:
    """Loopback adapter forwarding MCPProtocolClient calls through the server's auth & header checks.

    Avoids single-worker Uvicorn self-request deadlocks while still enforcing Origin,
    MCP-Protocol-Version, session lifecycle, and bearer-token authentication.
    """

    def __init__(self, server: MCPProtocolServer):
        self._server = server

    def post(self, endpoint: str, json: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None) -> _LocalResponse:
        hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        if not is_origin_allowed(hdrs.get("origin")):
            return _LocalResponse(403, {"jsonrpc": "2.0", "id": None, "error": {"code": ERR_SERVER, "message": "Forbidden origin"}}, {})

        payload = json if isinstance(json, dict) else {}
        method = payload.get("method")
        identity = None
        if method in ("tools/call", "resources/read"):
            agent_id, err = self._server.auth_registry.validate_bearer_token(hdrs.get("authorization"))
            if err or not agent_id:
                return _LocalResponse(401, {"jsonrpc": "2.0", "id": payload.get("id"), "error": {"code": ERR_SERVER, "message": err or "unauthorized"}}, {})
            try:
                identity = self._server.hub.registry.authenticate(agent_id)
            except Exception:
                identity = None

        status_code, body, out_sid = self._server.handle_jsonrpc(
            payload,
            session_id=hdrs.get("mcp-session-id"),
            identity=identity,
            request_id=hdrs.get("x-sentra-request-id"),
            protocol_version_header=hdrs.get("mcp-protocol-version"),
        )
        out_hdrs = {"mcp-session-id": out_sid} if out_sid else {}
        return _LocalResponse(status_code, body, out_hdrs)

    def delete(self, endpoint: str, headers: Optional[Dict[str, str]] = None) -> _LocalResponse:
        hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        if not is_origin_allowed(hdrs.get("origin")):
            return _LocalResponse(403, {"jsonrpc": "2.0", "id": None, "error": {"code": ERR_SERVER, "message": "Forbidden origin"}}, {})
        if self._server.terminate_session(hdrs.get("mcp-session-id")):
            return _LocalResponse(204, None, {})
        return _LocalResponse(404, {"jsonrpc": "2.0", "id": None, "error": {"code": ERR_SERVER, "message": "Session not found"}}, {})
