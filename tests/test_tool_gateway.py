"""Offline tests for the allowlisted, policy-enforced tool gateway."""

import unittest

from backend.security.enforcement import PolicyEnforcementPoint, SecurityControlError
from backend.security.identity import AgentIdentityRegistry, AgentRole
from backend.security.policy import Permission, PolicyDecisionPoint
from backend.security.tool_gateway import (
    ToolDefinition, ToolGateway, ToolGatewayError, ToolRegistry,
)


class ToolGatewayTests(unittest.TestCase):
    """Check tool allowlists, argument contracts, limits, and authorization."""

    def setUp(self):
        """Create a registry and a policy that permits one trusted fake tool."""
        self.identities = AgentIdentityRegistry()
        self.executor = self.identities.authenticate("tool_executor")
        self.action = self.identities.authenticate("action_agent")
        self.calls = []

        def fake_tool(arguments):
            """Record one isolated test invocation and return a safe result."""
            self.calls.append(dict(arguments))
            return {"result": "fake"}

        tools = ToolRegistry([ToolDefinition(
            "fake_lookup", {"query": str}, fake_tool, max_calls_per_request=1,
        )])
        permissions = {AgentRole.TOOL_EXECUTOR: {
            Permission("execute_tool", "tool:fake_lookup"),
        }}
        self.pep = PolicyEnforcementPoint(
            self.identities, PolicyDecisionPoint(permissions=permissions)
        )
        self.gateway = ToolGateway(self.identities, self.pep, tools)

    def test_registered_tool_runs_after_pep_allow(self):
        """Run the injected fake tool only after trusted executor authorization."""
        result = self.gateway.execute(
            self.executor, "request-1", "fake_lookup", {"query": "safe"}
        )
        self.assertEqual(result, {"result": "fake"})
        self.assertEqual(self.calls, [{"query": "safe"}])

    def test_action_agent_cannot_execute_tool(self):
        """Keep tool execution separate from the Action Agent proposal role."""
        with self.assertRaises(SecurityControlError) as caught:
            self.gateway.execute(
                self.action, "request-2", "fake_lookup", {"query": "safe"}
            )
        self.assertEqual(caught.exception.code, "authorization_denied")
        self.assertEqual(self.calls, [])

    def test_tool_executor_has_no_default_tool_permission(self):
        """Require an explicit policy grant before any allowlisted tool can run."""
        gateway = ToolGateway(
            self.identities,
            PolicyEnforcementPoint(self.identities, PolicyDecisionPoint()),
            self.gateway.tools,
        )
        with self.assertRaises(SecurityControlError) as caught:
            gateway.execute(self.executor, "request-default", "fake_lookup", {"query": "safe"})
        self.assertEqual(caught.exception.code, "authorization_denied")
        self.assertEqual(self.calls, [])

    def test_unknown_tool_is_rejected(self):
        """Reject a name that is absent from the fixed tool allowlist."""
        with self.assertRaises(ToolGatewayError) as caught:
            self.gateway.execute(self.executor, "request-3", "shell", {})
        self.assertEqual(caught.exception.code, "tool_not_allowed")
        self.assertEqual(self.calls, [])

    def test_malformed_arguments_are_rejected_before_execution(self):
        """Require exactly the declared argument names and types."""
        bad_arguments = [{}, {"query": 12}, {"query": "ok", "extra": True}]
        for arguments in bad_arguments:
            with self.subTest(arguments=arguments):
                with self.assertRaises(ToolGatewayError) as caught:
                    self.gateway.execute(self.executor, "request-4", "fake_lookup", arguments)
                self.assertEqual(caught.exception.code, "tool_arguments_invalid")
        self.assertEqual(self.calls, [])

    def test_argument_size_and_invocation_limits_are_enforced(self):
        """Bound payload size and the number of calls per request."""
        with self.assertRaises(ToolGatewayError):
            self.gateway.execute(self.executor, "request-5", "fake_lookup", {"query": "x" * 17000})
        self.gateway.execute(self.executor, "request-5", "fake_lookup", {"query": "ok"})
        with self.assertRaises(ToolGatewayError) as caught:
            self.gateway.execute(self.executor, "request-5", "fake_lookup", {"query": "again"})
        self.assertEqual(caught.exception.code, "tool_limit_exceeded")
        self.assertEqual(len(self.calls), 1)

    def test_action_agent_cannot_consume_tool_invocation_quota(self):
        """An unauthorized proposal agent cannot run or consume a tool quota."""
        self.gateway.execute(self.executor, "request-8", "fake_lookup", {"query": "once"})
        with self.assertRaises(SecurityControlError) as caught:
            self.gateway.execute(self.action, "request-8", "fake_lookup", {"query": "unauthorized"})
        self.assertEqual(caught.exception.code, "authorization_denied")
        with self.assertRaises(ToolGatewayError) as caught:
            self.gateway.execute(self.executor, "request-8", "fake_lookup", {"query": "twice"})
        self.assertEqual(caught.exception.code, "tool_limit_exceeded")

    def test_pdp_failure_does_not_run_tool(self):
        """Fail closed when authorization cannot be evaluated."""
        class BrokenPDP:
            """Represent a failed independent policy decision point."""

            def evaluate(self, *args):
                """Raise private details that the PEP must hide."""
                raise RuntimeError("private policy detail")

        gateway = ToolGateway(
            self.identities,
            PolicyEnforcementPoint(self.identities, BrokenPDP()),
            self.gateway.tools,
        )
        with self.assertRaises(SecurityControlError) as caught:
            gateway.execute(self.executor, "request-6", "fake_lookup", {"query": "safe"})
        self.assertEqual(caught.exception.code, "policy_evaluation_failed")
        self.assertEqual(self.calls, [])

    def test_tool_failure_returns_only_a_safe_error(self):
        """Hide handler exceptions and never serialize tool input or output in logs."""
        def broken_tool(arguments):
            """Raise an error containing private test text."""
            raise RuntimeError("secret argument: " + arguments["query"])

        tools = ToolRegistry([ToolDefinition("broken", {"query": str}, broken_tool)])
        permissions = {AgentRole.TOOL_EXECUTOR: {Permission("execute_tool", "tool:broken")}}
        pep = PolicyEnforcementPoint(
            self.identities, PolicyDecisionPoint(permissions=permissions)
        )
        gateway = ToolGateway(self.identities, pep, tools)
        with self.assertRaises(ToolGatewayError) as caught:
            gateway.execute(self.executor, "request-7", "broken", {"query": "private"})
        self.assertEqual(caught.exception.code, "tool_execution_failed")
        self.assertNotIn("private", str(caught.exception))

    def test_unserializable_tool_result_is_rejected(self):
        """Reject a handler response that cannot be returned as bounded JSON data."""
        def invalid_result(arguments):
            """Return a non-JSON value from a fake tool."""
            return object()

        tools = ToolRegistry([ToolDefinition("invalid_result", {}, invalid_result)])
        permissions = {AgentRole.TOOL_EXECUTOR: {
            Permission("execute_tool", "tool:invalid_result"),
        }}
        gateway = ToolGateway(
            self.identities,
            PolicyEnforcementPoint(
                self.identities, PolicyDecisionPoint(permissions=permissions)
            ),
            tools,
        )
        with self.assertRaises(ToolGatewayError) as caught:
            gateway.execute(self.executor, "request-9", "invalid_result", {})
        self.assertEqual(caught.exception.code, "tool_result_invalid")


if __name__ == "__main__":
    unittest.main()
