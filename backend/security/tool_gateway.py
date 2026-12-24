"""Authorize and run only explicitly registered local tools."""

import json
import logging
import re
import threading
import time
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, Mapping, Optional

from backend.security.enforcement import OperationRequest, PolicyEnforcementPoint, SecurityControlError
from backend.security.identity import AgentIdentityRegistry, AuthenticatedIdentity
from backend.security.input_gateway import InputGateway
from backend.security.sensitive_data import SensitiveDataFilter


logger = logging.getLogger(__name__)
MAX_TOOL_ARGUMENT_BYTES = 16 * 1024
MAX_TOOL_RESULT_BYTES = 16 * 1024
MAX_TRACKED_REQUESTS = 1024
TOOL_BUDGET_TTL_SECONDS = 3600
TOOL_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class ToolGatewayError(SecurityControlError):
    """Report a safe tool registration, validation, limit, or execution error."""


@dataclass(frozen=True)
class ToolDefinition:
    """Describe one allowlisted callable and its flat argument types."""

    name: str
    argument_types: Mapping[str, type]
    handler: Callable[[Dict[str, Any]], Any]
    max_calls_per_request: int = 1


class ToolRegistry:
    """Hold an immutable allowlist of trusted in-process tool definitions."""

    def __init__(self, tools: Optional[Iterable[ToolDefinition]] = None):
        """Validate configured tools once and reject duplicate or unsafe names."""
        self._tools: Dict[str, ToolDefinition] = {}
        for tool in tools or ():
            if not isinstance(tool, ToolDefinition):
                raise ValueError("Tool registry accepts ToolDefinition values only.")
            if not isinstance(tool.name, str) or not TOOL_NAME_PATTERN.fullmatch(tool.name):
                raise ValueError("Tool name is invalid.")
            if tool.name in self._tools or not callable(tool.handler):
                raise ValueError("Tool registration is duplicate or invalid.")
            if not isinstance(tool.argument_types, Mapping):
                raise ValueError("Tool argument schema is invalid.")
            if any(not isinstance(name, str) or not name or value_type not in (str, int, float, bool, list, dict)
                   for name, value_type in tool.argument_types.items()):
                raise ValueError("Tool argument schema contains an unsupported type.")
            if type(tool.max_calls_per_request) is not int or tool.max_calls_per_request < 1:
                raise ValueError("Tool call limit is invalid.")
            safe_tool = ToolDefinition(
                tool.name, MappingProxyType(dict(tool.argument_types)),
                tool.handler, tool.max_calls_per_request,
            )
            self._tools[safe_tool.name] = safe_tool

    def get(self, name: str) -> Optional[ToolDefinition]:
        """Return a configured tool or no result for an unregistered name."""
        return self._tools.get(name)


class ToolGateway:
    """Validate tool calls and invoke them only after existing PEP/PDP approval."""

    def __init__(self, registry: AgentIdentityRegistry, pep: PolicyEnforcementPoint,
                 tools: ToolRegistry, max_argument_bytes: int = MAX_TOOL_ARGUMENT_BYTES,
                 max_result_bytes: int = MAX_TOOL_RESULT_BYTES,
                 input_gateway: Optional[InputGateway] = None,
                 sensitive_filter: Optional[SensitiveDataFilter] = None):
        """Keep trusted identity, policy, allowlist, and payload limits together."""
        self.identity_registry = registry
        self.pep = pep
        self.tools = tools
        self.max_argument_bytes = max_argument_bytes
        self.max_result_bytes = max_result_bytes
        self._input_gateway = input_gateway or InputGateway()
        self._sensitive_filter = sensitive_filter or SensitiveDataFilter()
        if max_argument_bytes <= 0 or max_result_bytes <= 0:
            raise ValueError("Tool payload limits must be positive.")
        self._calls: Dict[tuple, tuple] = {}
        self._lock = threading.Lock()

    def execute(self, identity: AuthenticatedIdentity, request_id: str,
                tool_name: str, arguments: Dict[str, Any]) -> Any:
        """Run one validated tool call after the PDP allows its exact tool resource."""
        if not isinstance(request_id, str) or not request_id.strip() or len(request_id) > 128:
            raise ToolGatewayError("tool_request_invalid")
        tool = self.tools.get(tool_name) if isinstance(tool_name, str) else None
        if tool is None:
            raise ToolGatewayError("tool_not_allowed")
        clean_arguments = self._validate_arguments(tool, arguments)

        def run_tool() -> Any:
            """Reserve an invocation and run the registered handler safely."""
            key = (request_id, tool.name)
            with self._lock:
                now = time.monotonic()
                expired = [
                    old_key for old_key, value in self._calls.items()
                    if now - value[1] >= TOOL_BUDGET_TTL_SECONDS
                ]
                for old_key in expired:
                    del self._calls[old_key]
                calls = self._calls.get(key, (0, now))[0]
                if calls >= tool.max_calls_per_request:
                    raise ToolGatewayError("tool_limit_exceeded")
                tracked_requests = {item[0] for item in self._calls}
                if request_id not in tracked_requests and len(tracked_requests) >= MAX_TRACKED_REQUESTS:
                    raise ToolGatewayError("tool_limit_exceeded")
                self._calls[key] = (calls + 1, now)
            try:
                result = tool.handler(clean_arguments)
                try:
                    serialized = json.dumps(
                        result, ensure_ascii=False, allow_nan=False, separators=(",", ":")
                    )
                    result_size = len(serialized.encode("utf-8"))
                except (TypeError, ValueError, UnicodeEncodeError):
                    raise ToolGatewayError("tool_result_invalid")
                if result_size > self.max_result_bytes:
                    raise ToolGatewayError("tool_result_invalid")
                if self._input_gateway.detector.inspect(serialized):
                    raise ToolGatewayError("tool_result_injection_detected")
                if self._sensitive_filter.inspect(serialized):
                    raise ToolGatewayError("tool_result_sensitive_data")
                return result
            except ToolGatewayError:
                raise
            except Exception:
                logger.warning("tool_execution_failed", extra={"fields": {
                    "request_id": request_id, "tool": tool.name,
                    "error_code": "tool_execution_failed",
                }})
                raise ToolGatewayError("tool_execution_failed") from None

        return self.pep.execute(
            identity,
            OperationRequest("execute_tool", "tool:" + tool.name),
            run_tool,
        )

    def _validate_arguments(self, tool: ToolDefinition,
                            arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Require exact argument names and types, then enforce a serialized size cap."""
        if not isinstance(arguments, dict) or set(arguments) != set(tool.argument_types):
            raise ToolGatewayError("tool_arguments_invalid")
        for name, expected_type in tool.argument_types.items():
            if type(arguments[name]) is not expected_type:
                raise ToolGatewayError("tool_arguments_invalid")
        try:
            serialized = json.dumps(arguments, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            size = len(serialized.encode("utf-8"))
        except (TypeError, ValueError, UnicodeEncodeError):
            raise ToolGatewayError("tool_arguments_invalid") from None
        if size > self.max_argument_bytes:
            raise ToolGatewayError("tool_arguments_invalid")
        return dict(arguments)
