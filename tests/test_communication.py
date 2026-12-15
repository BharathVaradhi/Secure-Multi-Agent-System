"""Offline tests for validated, policy-enforced agent message handoffs."""

import unittest

from backend.schemas import AgentRequest, AnalysisResult, RetrievedEvidence
from backend.security.communication import CommunicationError, CommunicationGateway
from backend.security.enforcement import PolicyEnforcementPoint
from backend.security.identity import AgentIdentityRegistry
from backend.security.message_schema import AnalysisHandoff, EvidenceHandoff, MessageType
from backend.security.policy import PolicyDecisionPoint


class CommunicationTests(unittest.TestCase):
    """Check message validation and gateway policy boundaries offline."""

    def setUp(self):
        """Create the trusted registry, principals, PEP, and gateway."""
        self.registry = AgentIdentityRegistry()
        self.retrieval = self.registry.authenticate("retrieval_agent")
        self.analysis = self.registry.authenticate("analysis_agent")
        self.action = self.registry.authenticate("action_agent")
        self.pep = PolicyEnforcementPoint(self.registry, PolicyDecisionPoint())
        self.gateway = CommunicationGateway(self.registry, self.pep)
        self.request = AgentRequest("test-1", "test query")
        self.evidence = RetrievedEvidence("ev-1", "untrusted text", "demo://test")

    def test_evidence_handoff_is_sent_and_received_through_gateway(self):
        """Deliver evidence only through the registered retrieval-to-analysis route."""
        message = self.gateway.send(
            self.retrieval, self.analysis, "test-1", MessageType.EVIDENCE_HANDOFF,
            EvidenceHandoff(self.request, (self.evidence,)),
        )
        result = self.gateway.receive(
            message, self.analysis, MessageType.EVIDENCE_HANDOFF, "test-1"
        )
        self.assertEqual(result.evidence, (self.evidence,))
        self.assertEqual(result.evidence[0].trust, "untrusted")

    def test_analysis_handoff_is_received_by_action_agent(self):
        """Deliver validated findings and references through the second gateway route."""
        analysis = AnalysisResult("Summary", [], [])
        message = self.gateway.send(
            self.analysis, self.action, "test-1", MessageType.ANALYSIS_HANDOFF,
            AnalysisHandoff(analysis, ("ev-1",)),
        )
        result = self.gateway.receive(
            message, self.action, MessageType.ANALYSIS_HANDOFF, "test-1"
        )
        self.assertIs(result.analysis, analysis)

    def test_gateway_rejects_spoofed_identity_object(self):
        """Reject an identity-shaped object that the registry did not issue."""
        from backend.security.identity import AuthenticatedIdentity, AgentRole
        spoofed = AuthenticatedIdentity("retrieval_agent", AgentRole.RETRIEVAL, object())
        with self.assertRaises(CommunicationError):
            self.gateway.send(
                spoofed, self.analysis, "test-1", MessageType.EVIDENCE_HANDOFF,
                EvidenceHandoff(self.request, (self.evidence,)),
            )

    def test_gateway_rejects_wrong_recipient_and_message_type(self):
        """Do not let callers redirect a valid message to another agent."""
        message = self.gateway.send(
            self.retrieval, self.analysis, "test-1", MessageType.EVIDENCE_HANDOFF,
            EvidenceHandoff(self.request, (self.evidence,)),
        )
        with self.assertRaises(CommunicationError):
            self.gateway.receive(message, self.action, MessageType.EVIDENCE_HANDOFF, "test-1")

    def test_gateway_rejects_oversized_message(self):
        """Enforce the configured UTF-8 size cap before delivery."""
        gateway = CommunicationGateway(self.registry, self.pep, max_message_bytes=40)
        with self.assertRaises(CommunicationError):
            gateway.send(
                self.retrieval, self.analysis, "test-1", MessageType.EVIDENCE_HANDOFF,
                EvidenceHandoff(self.request, (self.evidence,)),
            )

    def test_gateway_rejects_unknown_finding_evidence(self):
        """Require analysis handoff citations to refer to supplied evidence IDs."""
        from backend.schemas import AnalysisFinding
        analysis = AnalysisResult("Summary", [AnalysisFinding("Finding", ["unknown"], "low")], [])
        with self.assertRaises(CommunicationError) as caught:
            self.gateway.send(
                self.analysis, self.action, "test-1", MessageType.ANALYSIS_HANDOFF,
                AnalysisHandoff(analysis, ("ev-1",)),
            )
        self.assertEqual(caught.exception.code, "unknown_evidence_id")

    def test_pdp_failure_blocks_gateway_operation(self):
        """Fail closed when policy evaluation raises an unexpected error."""
        class BrokenPDP:
            """Represent an unavailable policy service."""

            def evaluate(self, identity, action, resource):
                """Raise without exposing details to the gateway caller."""
                raise RuntimeError("private policy details")

        pep = PolicyEnforcementPoint(self.registry, BrokenPDP())
        gateway = CommunicationGateway(self.registry, pep)
        with self.assertRaises(Exception) as caught:
            gateway.send(
                self.retrieval, self.analysis, "test-1", MessageType.EVIDENCE_HANDOFF,
                EvidenceHandoff(self.request, (self.evidence,)),
            )
        self.assertEqual(getattr(caught.exception, "code", ""), "policy_evaluation_failed")


if __name__ == "__main__":
    unittest.main()
