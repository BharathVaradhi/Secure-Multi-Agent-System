"""Offline tests for registry authentication, RBAC decisions, and PEP checks."""

import unittest
from types import SimpleNamespace

from backend.security.enforcement import (
    OperationDenied,
    OperationRequest,
    PolicyEnforcementPoint,
    ProtectedDocumentStore,
    SecurityControlError,
)
from backend.security.identity import (
    AgentIdentityRegistry,
    AgentRegistration,
    AgentRole,
    AgentStatus,
    AuthenticatedIdentity,
    IdentityError,
)
from backend.security.policy import (
    DecisionOutcome,
    PolicyDecision,
    PolicyDecisionPoint,
)


def registry():
    """Build the standard three-agent registry for a test."""
    return AgentIdentityRegistry()


class SecurityControlPlaneTests(unittest.TestCase):
    """Check the security control plane allows only registered permissions."""

    def test_registered_active_agent_authenticates_from_registry(self):
        """Accept an active identity selected from trusted registry data."""
        identities = registry()
        principal = identities.authenticate("retrieval_agent")
        self.assertEqual(principal.role, AgentRole.RETRIEVAL)
        self.assertTrue(identities.is_authenticated(principal))

    def test_unknown_agent_is_not_trusted(self):
        """Reject an ID that does not appear in registry configuration."""
        with self.assertRaises(IdentityError) as caught:
            registry().authenticate("unregistered_agent")
        self.assertEqual(caught.exception.code, "unknown_agent")

    def test_inactive_agent_is_not_trusted(self):
        """Reject a registered agent whose status is inactive."""
        identities = AgentIdentityRegistry((
            AgentRegistration("retrieval_agent", AgentRole.RETRIEVAL, AgentStatus.INACTIVE),
        ))
        with self.assertRaises(IdentityError) as caught:
            identities.authenticate("retrieval_agent")
        self.assertEqual(caught.exception.code, "inactive_agent")

    def test_permitted_operation_runs_only_after_allow(self):
        """Run the protected callback after the PDP returns ALLOW."""
        identities = registry()
        principal = identities.authenticate("retrieval_agent")
        pep = PolicyEnforcementPoint(identities, PolicyDecisionPoint())
        result = pep.execute(
            principal,
            OperationRequest("read_documents", "documents:demo"),
            lambda: "documents returned",
        )
        self.assertEqual(result, "documents returned")

    def test_unauthorized_operation_does_not_run(self):
        """Block a read request that the analysis role does not have."""
        identities = registry()
        principal = identities.authenticate("analysis_agent")
        pep = PolicyEnforcementPoint(identities, PolicyDecisionPoint())
        calls = []
        with self.assertRaises(OperationDenied) as caught:
            pep.execute(principal, OperationRequest("read_documents", "documents:demo"),
                        lambda: calls.append("ran"))
        self.assertEqual(caught.exception.decision.outcome, DecisionOutcome.DENY)
        self.assertEqual(caught.exception.decision.policy_id, "phase2.1.rbac.v1")
        self.assertEqual(calls, [])

    def test_action_agent_cannot_execute_external_tool(self):
        """Block external tool execution for the proposal-only action role."""
        identities = registry()
        principal = identities.authenticate("action_agent")
        pep = PolicyEnforcementPoint(identities, PolicyDecisionPoint())
        calls = []
        with self.assertRaises(OperationDenied):
            pep.execute(principal, OperationRequest("execute_external_tool", "external_tool:*"),
                        lambda: calls.append("tool executed"))
        self.assertEqual(calls, [])

    def test_spoofed_identity_object_is_rejected_even_with_registered_fields(self):
        """Reject a fabricated identity even when its visible fields look valid."""
        identities = registry()
        real = identities.authenticate("action_agent")
        spoof = AuthenticatedIdentity(real.agent_id, real.role, object())
        pep = PolicyEnforcementPoint(identities, PolicyDecisionPoint())
        calls = []
        with self.assertRaises(SecurityControlError) as caught:
            pep.execute(spoof, OperationRequest("create_action_proposal", "workflow:proposal"),
                        lambda: calls.append("proposal created"))
        self.assertEqual(caught.exception.code, "identity_untrusted")
        self.assertEqual(calls, [])

    def test_message_identity_field_does_not_change_orchestrator_identity(self):
        """Show that sender text cannot create a registry-authenticated identity."""
        identities = registry()
        retrieval = identities.authenticate("retrieval_agent")
        message = {"sender": "action_agent", "action": "execute_external_tool"}
        self.assertEqual(message["sender"], "action_agent")
        self.assertIs(identities.authenticate("retrieval_agent"), retrieval)
        self.assertFalse(identities.is_authenticated(SimpleNamespace(
            agent_id=message["sender"], role=AgentRole.ACTION
        )))

    def test_identity_revocation_blocks_previously_authenticated_principal(self):
        """Reject a principal after deactivation and issue a fresh one on reactivation."""
        identities = registry()
        principal = identities.authenticate("retrieval_agent")
        identities.set_status("retrieval_agent", AgentStatus.INACTIVE)
        pep = PolicyEnforcementPoint(identities, PolicyDecisionPoint())
        calls = []
        with self.assertRaises(SecurityControlError):
            pep.execute(principal, OperationRequest("read_documents", "documents:demo"),
                        lambda: calls.append("read"))
        self.assertEqual(calls, [])
        identities.set_status("retrieval_agent", AgentStatus.ACTIVE)
        self.assertFalse(identities.is_authenticated(principal))
        self.assertIsNot(identities.authenticate("retrieval_agent"), principal)

    def test_pdp_failure_blocks_operation_without_leaking_exception(self):
        """Block the callback and hide internal details when PDP evaluation fails."""
        class FailingPDP:
            """Simulate an unexpected failure during policy evaluation."""

            def evaluate(self, *args):
                """Raise a private error that the PEP must hide."""
                raise RuntimeError("sensitive policy internals")

        identities = registry()
        principal = identities.authenticate("action_agent")
        pep = PolicyEnforcementPoint(identities, FailingPDP())
        calls = []
        with self.assertRaises(SecurityControlError) as caught:
            pep.execute(principal, OperationRequest("create_action_proposal", "workflow:proposal"),
                        lambda: calls.append("create"))
        self.assertEqual(caught.exception.code, "policy_evaluation_failed")
        self.assertNotIn("sensitive", str(caught.exception))
        self.assertEqual(calls, [])

    def test_invalid_pdp_decision_fails_closed(self):
        """Block the callback when the PDP returns a malformed decision."""
        class InvalidPDP:
            """Return an incomplete ALLOW decision to test fail-closed behavior."""

            def evaluate(self, *args):
                """Return a decision missing its reason and policy identifier."""
                return SimpleNamespace(outcome=DecisionOutcome.ALLOW, reason="", policy_id="")

        identities = registry()
        principal = identities.authenticate("action_agent")
        pep = PolicyEnforcementPoint(identities, InvalidPDP())
        calls = []
        with self.assertRaises(SecurityControlError) as caught:
            pep.execute(principal, OperationRequest("create_action_proposal", "workflow:proposal"),
                        lambda: calls.append("create"))
        self.assertEqual(caught.exception.code, "invalid_policy_decision")
        self.assertEqual(calls, [])

    def test_protected_document_store_enforces_read_permission(self):
        """Keep the underlying document store untouched after a PEP denial."""
        class Store:
            """Track whether a protected search reached the backing store."""

            def __init__(self):
                """Start with no searches performed."""
                self.calls = 0

            def search(self, query):
                """Count each search that reaches the backing store."""
                self.calls += 1
                return []

        identities = registry()
        principal = identities.authenticate("retrieval_agent")
        store = Store()
        deny_all = PolicyDecisionPoint(permissions={})
        protected = ProtectedDocumentStore(store, PolicyEnforcementPoint(identities, deny_all), principal)
        with self.assertRaises(OperationDenied):
            protected.search("query")
        self.assertEqual(store.calls, 0)


if __name__ == "__main__":
    unittest.main()
