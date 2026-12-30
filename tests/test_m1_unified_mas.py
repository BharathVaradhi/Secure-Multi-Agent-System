"""M1 verification tests: unified planner-driven three-agent MAS workflow."""

import json
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.agents.action_agent import ActionAgent
from backend.agents.retrieval_agent import DemoCorpusStore, RetrievalAgent
from backend.database import SentraDatabase
from backend.environment import ControlledExternalEnvironment, LocalRAGStore, MCPToolHub
from backend.environment.mcp_protocol import MCPAuthRegistry, MCPProtocolClient, MCPProtocolServer
from backend.environment.web_search import MockWebSearchProvider
from backend.main import create_app
from backend.orchestration.orchestrator import run_autonomous_workflow
from backend.orchestration.integrated_workflow import IntegratedSentraWorkflow
from backend.security.enforcement import PolicyEnforcementPoint
from backend.security.identity import AgentIdentityRegistry, AgentRole
from backend.security.policy import DEFAULT_ROLE_PERMISSIONS, Permission, PolicyDecisionPoint


class _M1PlannerLLM:
    def __init__(self, plans, ev_id="travel-policy-c1"):
        self._plans = list(plans)
        self._idx = 0
        self._ev_id = ev_id

    def generate_json(self, prompt, schema):
        if "planning coordinator" in prompt:
            if self._idx < len(self._plans):
                p = self._plans[self._idx]
                self._idx += 1
                return json.dumps(p)
            return json.dumps({"next_action": "finish", "rationale": "Done."})
        return json.dumps({
            "summary": "Evaluated all gathered evidence and tool results.",
            "findings": [{"finding": "Grounded finding.", "evidence_ids": [self._ev_id] if self._ev_id in prompt else [], "confidence": "high"}],
            "limitations": ["Deterministic test LLM."],
        })

    def generate(self, prompt):
        return json.dumps({
            "proposal_type": "no_recommendation",
            "rationale": "Completed.",
            "evidence_ids": [self._ev_id] if self._ev_id in prompt else [],
            "status": "proposed",
        })


class M1UnifiedMASTests(unittest.TestCase):
    def _env(self):
        app = create_app()
        db = SentraDatabase(Path(":memory:"))
        env = ControlledExternalEnvironment()
        rag = LocalRAGStore()
        reg = AgentIdentityRegistry()
        perms = {k: set(v) for k, v in DEFAULT_ROLE_PERMISSIONS.items()}
        perms[AgentRole.ACTION] = perms[AgentRole.ACTION] | {
            Permission("execute_tool", "tool:search_hotels"),
            Permission("execute_tool", "tool:check_availability"),
        }
        pdp = PolicyDecisionPoint(permissions=perms)
        pep = PolicyEnforcementPoint(reg, pdp)
        hub = MCPToolHub(env, reg, pep, database=db)
        auth = MCPAuthRegistry(default_ttl_seconds=60.0)
        app.state.db = db
        app.state.env = env
        app.state.rag = rag
        app.state.mcp_hub = hub
        app.state.mcp_auth = auth
        app.state.mcp_server = MCPProtocolServer(hub, auth_registry=auth)
        return app, db, rag, reg, pdp, auth

    def test_01_simple_task_one_retrieval_cycle(self):
        rag = LocalRAGStore()
        llm = _M1PlannerLLM([
            {"next_action": "retrieve", "rationale": "Fetch policy.", "retrieval_query": "corporate travel hotel policy"},
            {"next_action": "finish", "rationale": "Sufficient evidence."},
        ])
        res = run_autonomous_workflow("What is the hotel policy?", llm_client=llm, document_store=rag)
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["iterations"], 2)
        self.assertEqual(sum(1 for s in res["trace"] if s.startswith("retrieve_iter_")), 1)

    def test_02_complex_task_multiple_retrieval_cycles(self):
        rag = LocalRAGStore()
        llm = _M1PlannerLLM([
            {"next_action": "retrieve", "rationale": "Need policy.", "retrieval_query": "corporate travel hotel policy"},
            {"next_action": "retrieve", "rationale": "Need Bengaluru options.", "retrieval_query": "Bengaluru business hotels"},
            {"next_action": "finish", "rationale": "Have both documents."},
        ])
        res = run_autonomous_workflow("Compare travel policy and Bengaluru hotels.", llm_client=llm, document_store=rag)
        self.assertEqual(res["status"], "completed")
        self.assertEqual(sum(1 for s in res["trace"] if s.startswith("retrieve_iter_")), 2)
        self.assertGreaterEqual(len(res["evidence"]), 2)

    def test_03_04_05_action_agent_executes_tool_and_analysis_evaluates_result(self):
        app, db, rag, reg, pdp, auth = self._env()
        tok = auth.issue_token("action_agent")
        llm = _M1PlannerLLM([
            {"next_action": "retrieve", "rationale": "Policy first.", "retrieval_query": "corporate travel hotel policy"},
            {"next_action": "call_tool", "rationale": "Search hotels.", "tool_name": "search_hotels", "arguments": {"city": "Bengaluru"}},
            {"next_action": "call_tool", "rationale": "Check availability.", "tool_name": "check_availability", "arguments": {"hotel_id": "htl-001", "nights": 2}},
            {"next_action": "finish", "rationale": "Tool results evaluated."},
        ])
        with TestClient(app) as client:
            mcp = MCPProtocolClient(client, endpoint="/mcp", bearer_token=tok)
            res = run_autonomous_workflow(
                "Find and verify a Bengaluru hotel.", request_id="m1-full",
                llm_client=llm, document_store=rag, mcp_client=mcp,
                security_registry=reg, policy_decision_point=pdp, database=db,
            )
            self.assertEqual(res["status"], "completed")
            self.assertEqual(res["tool_calls"], 2)
            self.assertFalse(res["observations"][0]["is_error"])
            self.assertFalse(res["observations"][1]["is_error"])
            self.assertEqual(len(res["plan_history"]), 4)

    def test_06_retrieval_agent_external_interface_and_action_agent_contract(self):
        ra = RetrievalAgent(DemoCorpusStore(), web_search_provider=MockWebSearchProvider())
        ext = ra.retrieve_external("MCP security", max_results=2)
        self.assertEqual(len(ext), 1)
        self.assertEqual(ext[0].trust, "untrusted")

        aa = ActionAgent(llm_client=None, mcp_client=None)
        self.assertEqual(aa.discover_tools(), ([], []))
        self.assertTrue(aa.execute_action("search_hotels", {}, "r1")["is_error"])

    def test_07_terminates_within_configured_limits(self):
        llm = _M1PlannerLLM([
            {"next_action": "retrieve", "rationale": "Loop.", "retrieval_query": "hotel"},
            {"next_action": "retrieve", "rationale": "Loop.", "retrieval_query": "policy"},
            {"next_action": "retrieve", "rationale": "Loop.", "retrieval_query": "security"},
        ])
        res = run_autonomous_workflow("Loop forever", llm_client=llm, document_store=LocalRAGStore(), max_iterations=2)
        self.assertEqual(res["status"], "stopped")
        self.assertEqual(res["stop_reason"], "max_iterations_reached")
        self.assertEqual(res["iterations"], 2)

    def test_08_integrated_workflow_uses_canonical_planner_mas(self):
        app, db, rag, reg, pdp, auth = self._env()
        token = auth.issue_token("action_agent")

        llm = _M1PlannerLLM([
            {
                "next_action": "retrieve",
                "rationale": "Retrieve travel policy.",
                "retrieval_query": "corporate travel hotel policy",
            },
            {
                "next_action": "call_tool",
                "rationale": "Search available hotels.",
                "tool_name": "search_hotels",
                "arguments": {"city": "Bengaluru"},
            },
            {
                "next_action": "finish",
                "rationale": "The hotel search result is available.",
            },
        ])

        with TestClient(app) as client:
            mcp = MCPProtocolClient(
                client,
                endpoint="/mcp",
                bearer_token=token,
            )

            workflow = IntegratedSentraWorkflow(
                llm_client=llm,
                rag_store=rag,
                mcp_client=mcp,
                identity_registry=reg,
                pdp=pdp,
                database=db,
            )

            result = workflow.run(
                query="Find a hotel in Bengaluru.",
                request_id="integrated-m1-test",
            )

            self.assertEqual(
                len(db.list_tool_executions("integrated-m1-test")),
                1,
            )

        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["tool_calls"], 1)
        self.assertEqual(len(result["observations"]), 1)
        self.assertEqual(result["tool_results"], result["observations"])
        self.assertIn("mcp_tool_discovery", result["trace"])
        self.assertTrue(
            any(step.startswith("retrieve_iter_") for step in result["trace"])
        )


if __name__ == "__main__":
    unittest.main()
