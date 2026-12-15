"""Offline tests for workflow execution and security enforcement."""

import json
import unittest

from backend.agents.analysis_agent import AnalysisAgent
from backend.llm_client import ProviderCallError
from backend.orchestration.orchestrator import build_graph, run_workflow
from backend.schemas import ActionProposal, AnalysisResult, AgentRequest
from backend.security.identity import AgentRole
from backend.security.policy import DEFAULT_ROLE_PERMISSIONS, Permission, PolicyDecisionPoint
from backend.security.message_schema import AgentMessage, MessageType


class ScriptedProvider:
    """Return fixed analysis/proposal responses for graph tests."""

    def __init__(self, fail=False):
        """Choose whether model calls return data or a provider failure."""
        self.calls = 0
        self.fail = fail

    def generate(self, prompt):
        """Return the next expected text response or a safe provider error."""
        self.calls += 1
        if self.fail:
            raise ProviderCallError("provider_unavailable", retryable=True)
        if "proposal_type" in prompt and "You do not authorize" in prompt:
            return json.dumps({"proposal_type": "investigate", "rationale": "Review evidence.",
                               "evidence_ids": ["demo-3"], "status": "proposed"})
        return json.dumps({"summary": "Evidence describes prompt injection.",
                           "findings": [{"finding": "It manipulates a model.",
                                         "evidence_ids": ["demo-3"], "confidence": "high"}],
                           "limitations": []})

    def generate_json(self, prompt, response_schema):
        """Use the same fixed response for structured analysis requests."""
        return self.generate(prompt)


class OrchestratorTests(unittest.TestCase):
    """Check full graph behavior with deterministic fake components."""

    def test_full_pipeline_with_fake_provider(self):
        """Run retrieval, analysis, and proposal creation through the graph."""
        provider = ScriptedProvider()
        result = run_workflow("prompt injection", request_id="offline-1",
                              graph=build_graph(llm_client=provider))
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["request"], AgentRequest("offline-1", "prompt injection"))
        self.assertIsInstance(result["retrieval_handoff"], AgentMessage)
        self.assertIsInstance(result["analysis_handoff"], AgentMessage)
        self.assertIs(result["retrieval_handoff"].message_type, MessageType.EVIDENCE_HANDOFF)
        self.assertIs(result["analysis_handoff"].message_type, MessageType.ANALYSIS_HANDOFF)
        self.assertIsInstance(result["analysis"], AnalysisResult)
        self.assertIsInstance(result["proposal"], ActionProposal)
        self.assertEqual(provider.calls, 2)
        self.assertEqual(result["proposal"].proposal_type, "investigate")

    def test_provider_failure_stops_without_fabricated_results(self):
        """Stop the graph after a provider failure without inventing outputs."""
        provider = ScriptedProvider(fail=True)
        result = run_workflow("prompt injection", graph=build_graph(llm_client=provider))
        self.assertEqual(result["status"], "failed")
        self.assertIsNone(result.get("analysis"))
        self.assertIsNone(result.get("proposal"))
        self.assertEqual(len(result["errors"]), 1)
        self.assertEqual(result["errors"][0].stage, "analysis")
        self.assertEqual(result["errors"][0].code, "provider_unavailable")
        self.assertEqual(provider.calls, 1)

    def test_invalid_analysis_responses_fail_closed_with_specific_categories(self):
        """Keep each invalid model response from reaching the Action Agent."""
        valid_finding = {"finding": "Grounded finding", "evidence_ids": ["demo-3"], "confidence": "high"}
        scenarios = [
            ("malformed_json", "not json"),
            ("missing_field", json.dumps({"findings": [], "limitations": []})),
            ("invalid_field_type", json.dumps({"summary": 7, "findings": [], "limitations": []})),
            ("unsupported_value", json.dumps({"summary": "ok", "findings": [
                dict(valid_finding, confidence="certain")], "limitations": []})),
            ("unknown_evidence_id", json.dumps({"summary": "ok", "findings": [
                dict(valid_finding, evidence_ids=["not-supplied"])], "limitations": []})),
        ]

        class FixedProvider:
            """Return one invalid response without making a provider call."""

            def __init__(self, response):
                """Save the response for the next analysis request."""
                self.response = response

            def generate_json(self, prompt, response_schema):
                """Return the fixed analysis response."""
                return self.response

        class ActionSpy:
            """Track any attempt to create a proposal after invalid analysis."""

            def __init__(self):
                """Start with no proposal calls."""
                self.calls = 0

            def propose(self, analysis, evidence):
                """Record a call that should never happen in these cases."""
                self.calls += 1
                raise AssertionError("Action Agent must not run after invalid analysis.")

        for expected_code, response in scenarios:
            with self.subTest(category=expected_code):
                action = ActionSpy()
                graph = build_graph(
                    analysis_agent=AnalysisAgent(FixedProvider(response)),
                    action_agent=action,
                )
                result = run_workflow("prompt injection", graph=graph)
                self.assertEqual(result["status"], "failed")
                self.assertIsNone(result["analysis"])
                self.assertIsNone(result["proposal"])
                self.assertEqual(result["errors"][0].code, expected_code)
                self.assertEqual(action.calls, 0)

    def test_policy_denial_stops_graph_before_provider_or_agents_run(self):
        """Block retrieval before the provider or later agents can run."""
        provider = ScriptedProvider()
        graph = build_graph(
            llm_client=provider,
            policy_decision_point=PolicyDecisionPoint(permissions={AgentRole.RETRIEVAL: set()}),
        )
        result = run_workflow("prompt injection", graph=graph)
        self.assertEqual(result["status"], "failed")
        self.assertIsNone(result["analysis"])
        self.assertIsNone(result["proposal"])
        self.assertEqual(result["errors"][0].code, "authorization_denied")
        self.assertEqual(result["errors"][0].stage, "retrieval")
        self.assertEqual(provider.calls, 0)

    def test_each_pipeline_permission_is_enforced_at_its_operation(self):
        """Verify the graph blocks each protected action when its grant is removed."""
        protected_operations = [
            (AgentRole.RETRIEVAL, "read_documents", "documents:demo", "retrieval", 0),
            (AgentRole.RETRIEVAL, "submit_evidence", "workflow:evidence", "retrieval", 0),
            (AgentRole.RETRIEVAL, "send_inter_agent_message", "agent:analysis_agent", "retrieval", 0),
            (AgentRole.RETRIEVAL, "write_workflow_memory", "memory:user_request", "retrieval", 0),
            (AgentRole.ANALYSIS, "receive_inter_agent_message", "agent:retrieval_agent", "analysis", 0),
            (AgentRole.ANALYSIS, "read_workflow_memory", "memory:user_request", "analysis", 0),
            (AgentRole.ANALYSIS, "read_supplied_evidence", "workflow:evidence", "analysis", 0),
            (AgentRole.ANALYSIS, "produce_analysis", "workflow:analysis", "analysis", 0),
            (AgentRole.ANALYSIS, "send_inter_agent_message", "agent:action_agent", "analysis", 1),
            (AgentRole.ACTION, "receive_inter_agent_message", "agent:analysis_agent", "action_proposal", 1),
            (AgentRole.ACTION, "create_action_proposal", "workflow:proposal", "action_proposal", 1),
        ]
        for role, action, resource, expected_stage, expected_model_calls in protected_operations:
            with self.subTest(operation=action):
                permissions = {key: set(values) for key, values in DEFAULT_ROLE_PERMISSIONS.items()}
                permissions[role].remove(Permission(action, resource))
                provider = ScriptedProvider()
                graph = build_graph(
                    llm_client=provider,
                    policy_decision_point=PolicyDecisionPoint(permissions=permissions),
                )
                result = run_workflow("prompt injection", graph=graph)
                self.assertEqual(result["status"], "failed")
                self.assertEqual(result["errors"][0].code, "authorization_denied")
                self.assertEqual(result["errors"][0].stage, expected_stage)
                self.assertIsNone(result["proposal"])
                self.assertEqual(provider.calls, expected_model_calls)


if __name__ == "__main__":
    unittest.main()
