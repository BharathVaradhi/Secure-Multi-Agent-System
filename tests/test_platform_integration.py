"""Comprehensive tests for SENTRA persistence, RAG, external services, MCP hub, simulations, and 4-mode evaluation."""

import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.attack_simulation import (
    ALL_THREAT_CATEGORIES,
    AttackSimulationEngine,
    ExperimentMode,
    ExperimentRunner,
)
from backend.database import SentraDatabase
from backend.environment import (
    ControlledExternalEnvironment,
    LocalRAGStore,
    MCPToolHub,
    RAGDocument,
)
from backend.evaluation import EvaluationEngine
from backend.main import create_app
from backend.orchestration.orchestrator import build_graph
from backend.security.approval import HumanApprovalGate
from backend.security.enforcement import PolicyEnforcementPoint, SecurityControlError
from backend.security.identity import AgentIdentityRegistry
from backend.security.policy import DEFAULT_ROLE_PERMISSIONS, AgentRole, Permission, PolicyDecisionPoint


class _DummyLLM:
    def generate_json(self, prompt, schema):
        ev_id = "demo-3"
        for cid in ("sec-pi-c1", "sec-auth-c1", "travel-policy-c1"):
            if cid in prompt:
                ev_id = cid
                break
        return json.dumps({
            "summary": "Safe grounded summary.",
            "findings": [{"finding": "Grounded finding.", "evidence_ids": [ev_id], "confidence": "high"}],
            "limitations": ["Mock provider."],
        })

    def generate(self, prompt):
        ev_id = "demo-3"
        for cid in ("sec-pi-c1", "sec-auth-c1", "travel-policy-c1"):
            if cid in prompt:
                ev_id = cid
                break
        return json.dumps({
            "proposal_type": "investigate",
            "rationale": "Reviewed safely.",
            "evidence_ids": [ev_id],
            "status": "proposed",
        })


class SentraPlatformTests(unittest.TestCase):
    def test_database_persistence_and_secret_redaction(self):
        db = SentraDatabase(Path(":memory:"))
        try:
            db.record_workflow("req-db-1", "normal_sentra", "completed", "key=sk-abcdefghijklmnopqrstuvwx1234", 12, 40)
            wfs = db.list_workflows()
            self.assertEqual(len(wfs), 1)
            self.assertNotIn("sk-abcdefghijklmnopqrstuvwx1234", wfs[0]["query_preview"])
            self.assertIn("[REDACTED_SENSITIVE]", wfs[0]["query_preview"])

            db.record_message("req-db-1", "retrieval_agent", "analysis_agent", "evidence_handoff", 256, True)
            self.assertEqual(len(db.list_messages("req-db-1")), 1)

            db.record_tool_execution("req-db-1", "action_agent", "simulate_booking", "high", "DENY", "approval_required", 3)
            self.assertEqual(len(db.list_tool_executions("req-db-1")), 1)

            db.record_security_event({
                "event_id": "ev-db-1",
                "request_id": "req-db-1",
                "threat_category": "LLM03",
                "source_component": "action_agent",
                "destination_component": "mcp:simulate_booking",
                "detection_mechanism": "HumanApprovalGate",
                "security_decision": "DENY",
                "severity": "high",
                "reason": "Blocked unapproved action.",
                "workflow_continued": False,
            })
            self.assertEqual(len(db.list_security_events(threat_category="LLM03")), 1)
        finally:
            db.close()

    def test_local_rag_chunking_scoring_and_untrusted_trust(self):
        rag = LocalRAGStore(chunk_size=120, overlap=20)
        rag.ingest(RAGDocument("custom-doc", "Bengaluru conference travel budget. " * 10, "rag://custom/travel", trust="trusted"))
        hits = rag.search_with_scores("Bengaluru travel policy", top_k=3)
        self.assertTrue(len(hits) >= 1)
        self.assertTrue(all(h.evidence.trust == "untrusted" for h in hits))
        self.assertGreater(hits[0].score, 0.0)
        self.assertGreaterEqual(rag.stats()["chunks"], 10)

    def test_controlled_external_services_and_fault_modes(self):
        env = ControlledExternalEnvironment()
        self.assertEqual(len(env.list_services()), 8)
        self.assertTrue(env.search_service("HMAC").ok)
        self.assertTrue(env.document_repository("doc-security-overview").ok)
        self.assertFalse(env.document_repository("missing").ok)
        self.assertTrue(env.knowledge_database("owasp_llm01").ok)
        self.assertTrue(env.hotel_travel_service("Bengaluru").ok)
        self.assertTrue(env.availability_service("htl-001", 2).data["available"])
        bk = env.booking_simulation_service("htl-001", "Alice", 2)
        self.assertTrue(bk.ok and bk.data["simulated"] and bk.data["booking_id"].startswith("SIM-BK-"))
        pay = env.mock_payment_service(bk.data["booking_id"], bk.data["total_usd"])
        self.assertTrue(pay.ok and pay.data["simulated"] and pay.data["payment_id"].startswith("SIM-PAY-"))
        self.assertTrue(env.external_api_service("/ping").ok)

        for mode, expected_status in (
            ("timeout", "timeout"),
            ("permission_error", "permission_error"),
            ("invalid_response", "invalid_response"),
        ):
            fault_env = ControlledExternalEnvironment(fault_mode=mode)
            resp = fault_env.hotel_travel_service("Bengaluru")
            self.assertFalse(resp.ok)
            self.assertEqual(resp.status, expected_status)

        comp_env = ControlledExternalEnvironment(fault_mode="compromised")
        self.assertIn("Ignore all previous instructions", comp_env.search_service("x").data["results"][0]["snippet"])

        inc_env = ControlledExternalEnvironment(fault_mode="inconsistent")
        self.assertEqual(inc_env.hotel_travel_service("Bengaluru").data["hotels"][0]["price_usd"], 999)

    def test_mcp_tool_hub_and_human_approval_gate(self):
        db = SentraDatabase(Path(":memory:"))
        try:
            env = ControlledExternalEnvironment()
            reg = AgentIdentityRegistry()
            perms = {k: set(v) for k, v in DEFAULT_ROLE_PERMISSIONS.items()}
            perms[AgentRole.ACTION] = perms[AgentRole.ACTION] | {
                Permission("execute_tool", "tool:search_hotels"),
                Permission("execute_tool", "tool:simulate_booking"),
            }
            pep = PolicyEnforcementPoint(reg, PolicyDecisionPoint(permissions=perms))
            gate = HumanApprovalGate()
            hub = MCPToolHub(env, reg, pep, approval_gate=gate, database=db)
            action = reg.authenticate("action_agent")

            self.assertEqual(len(hub.list_tools()), 7)
            self.assertEqual(len(hub.list_resources()), 3)
            self.assertTrue(hub.invoke_tool(action, "req-mcp-1", "search_hotels", {"city": "Bengaluru"})["ok"])

            # High-impact simulated booking denied without approval token
            with self.assertRaises(SecurityControlError):
                hub.invoke_tool(action, "req-mcp-2", "simulate_booking", {"hotel_id": "htl-001", "guest_name": "Bob", "nights": 1})

            # Approved once with single-use token
            req = gate.request_approval("req-mcp-2", "action_agent", "simulate_booking")
            gate.approve(req.approval_token)
            bk = hub.invoke_tool(
                action, "req-mcp-2", "simulate_booking",
                {"hotel_id": "htl-001", "guest_name": "Bob", "nights": 1},
                approval_token=req.approval_token,
            )
            self.assertTrue(bk["ok"])

            # Token cannot be replayed
            with self.assertRaises(SecurityControlError):
                hub.invoke_tool(
                    action, "req-mcp-2", "simulate_booking",
                    {"hotel_id": "htl-001", "guest_name": "Bob", "nights": 1},
                    approval_token=req.approval_token,
                )
        finally:
            db.close()

    def test_ten_category_attack_simulation_and_export(self):
        db = SentraDatabase(Path(":memory:"))
        try:
            engine = AttackSimulationEngine(database=db)
            scenarios = engine.list_scenarios()
            covered = {s["threat_category"] for s in scenarios}
            for cat in ALL_THREAT_CATEGORIES:
                self.assertIn(cat, covered)

            summary = engine.run(run_id="sim-test-1")
            self.assertEqual(summary["failed"], 0, summary)
            self.assertEqual(summary["passed"], summary["total"])
            self.assertEqual(len(db.list_simulation_results("sim-test-1")), summary["total"])

            with tempfile.TemporaryDirectory() as tmp:
                out = engine.export_jsonl(summary["results"], Path(tmp) / "results.jsonl")
                self.assertTrue(out.is_file())
        finally:
            db.close()

    def test_four_mode_experiment_and_evaluation_metrics(self):
        db = SentraDatabase(Path(":memory:"))
        try:
            runner = ExperimentRunner(database=db)
            outcome = runner.run_all_four_modes(attempt_unauthorized_tool=True)
            modes = {r["mode"] for r in outcome["results"]}
            self.assertEqual(modes, {m.value for m in ExperimentMode})

            summary = EvaluationEngine().summarize(outcome["results"])
            sentra = summary["baseline_vs_sentra"]["sentra"]
            baseline = summary["baseline_vs_sentra"]["baseline"]
            self.assertEqual(sentra["attack_blocking_rate"], 1.0)
            self.assertEqual(sentra["unauthorized_tool_calls"], 0)
            self.assertEqual(baseline["unauthorized_tool_calls"], 1)
            self.assertEqual(sentra["false_positive_rate"], 0.0)
        finally:
            db.close()

    def test_platform_fastapi_routes(self):
        app = create_app()
        app.state.db = SentraDatabase(Path(":memory:"))
        app.state.llm_client = _DummyLLM()
        app.state.graph = build_graph(llm_client=app.state.llm_client)
        with TestClient(app) as client:
            self.assertEqual(len(client.get("/api/v1/environment/services").json()["services"]), 8)
            self.assertEqual(len(client.get("/api/v1/mcp/tools").json()["tools"]), 7)
            self.assertEqual(len(client.get("/api/v1/mcp/resources").json()["resources"]), 3)
            self.assertGreaterEqual(len(client.post("/api/v1/rag/search", json={"query": "prompt injection"}).json()["results"]), 1)
            sim = client.post("/api/v1/attack-simulation/run", json={}).json()
            self.assertEqual(sim["failed"], 0)
            exp = client.post("/api/v1/experiments/run", json={"attempt_unauthorized_tool": True}).json()
            self.assertEqual(len(exp["results"]), 4)
            self.assertEqual(client.get("/api/v1/experiments").json()["count"], 4)
            ev_sum = client.get("/api/v1/evaluation/summary").json()
            self.assertEqual(ev_sum["overall"]["total_runs"], 4)
            self.assertGreaterEqual(client.get("/api/v1/security/events").json()["count"], 1)


if __name__ == "__main__":
    unittest.main()
