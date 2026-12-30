"""Tests for admin REST auth, pluggable dense-embedding RAG fallback, and canonical LangGraph E2E."""

import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.database import SentraDatabase
from backend.environment import ControlledExternalEnvironment, LocalRAGStore, MCPToolHub, RAGDocument
from backend.environment.mcp_protocol import MCPAuthRegistry, MCPProtocolClient, MCPProtocolServer
from backend.main import create_app
from backend.orchestration.orchestrator import build_graph
from backend.security.approval import HumanApprovalGate
from backend.security.enforcement import PolicyEnforcementPoint
from backend.security.identity import AgentIdentityRegistry, AgentRole
from backend.security.policy import DEFAULT_ROLE_PERMISSIONS, Permission, PolicyDecisionPoint


class _SemanticMockEmbedder:
    """Maps synonym concepts into close dense vectors with zero lexical overlap."""

    def embed(self, text: str):
        t = text.casefold()
        if any(w in t for w in ("lodging", "hotel", "inn", "stay")):
            return [1.0, 0.0, 0.0]
        if any(w in t for w in ("prompt", "injection", "attack")):
            return [0.0, 1.0, 0.0]
        return [0.0, 0.0, 1.0]


class _FailingEmbedder:
    def embed(self, text: str):
        raise RuntimeError("embedding service unavailable")


class _E2EMockLLM:
    def __init__(self):
        self.planning_calls = 0

    def generate_json(self, prompt, schema):
        if "planning coordinator" in prompt:
            self.planning_calls += 1

            plans = [
                {
                    "next_action": "retrieve",
                    "rationale": "Retrieve hotel evidence before recommending a stay.",
                    "retrieval_query": "hotel stay Bengaluru",
                },

                {
                    "next_action": "finish",
                    "rationale": "Evidence and hotel search results are sufficient.",
                },
            ]

            index = min(self.planning_calls - 1, len(plans) - 1)
            return json.dumps(plans[index])

        ev_id = "lodging-1-c1" if "lodging-1-c1" in prompt else "travel-policy-c1"

        return json.dumps({
            "summary": "Grounded answer from dense RAG retrieval.",
            "findings": [{
                "finding": "Matched policy evidence.",
                "evidence_ids": [ev_id],
                "confidence": "high",
            }],
            "limitations": ["Deterministic mock LLM."],
        })

    def generate(self, prompt):
        ev_id = "lodging-1-c1" if "lodging-1-c1" in prompt else "travel-policy-c1"

        return json.dumps({
            "proposal_type": "investigate",
            "rationale": "Proceed with authorized simulated lookup.",
            "evidence_ids": [ev_id],
            "status": "proposed",
        })


class HardeningTests(unittest.TestCase):
    def _make_app(self):
        app = create_app()
        app.state.db = SentraDatabase(Path(":memory:"))
        app.state.env = ControlledExternalEnvironment()
        app.state.rag = LocalRAGStore(
            documents=[RAGDocument("lodging-1", "Recommended Bengaluru hotel rooms under 180 USD.", "rag://travel/lodging")],
            embedding_provider=_SemanticMockEmbedder(),
        )
        reg = AgentIdentityRegistry()
        perms = {k: set(v) for k, v in DEFAULT_ROLE_PERMISSIONS.items()}
        perms[AgentRole.ACTION] = perms[AgentRole.ACTION] | {
            Permission("execute_tool", "tool:search_hotels"),
            Permission("execute_tool", "tool:simulate_booking"),
        }
        pdp = PolicyDecisionPoint(permissions=perms)
        pep = PolicyEnforcementPoint(reg, pdp)
        gate = HumanApprovalGate(default_ttl_seconds=60.0)
        hub = MCPToolHub(app.state.env, reg, pep, approval_gate=gate, database=app.state.db)
        auth = MCPAuthRegistry(default_ttl_seconds=60.0)
        app.state.mcp_hub = hub
        app.state.mcp_auth = auth
        app.state.mcp_server = MCPProtocolServer(hub, auth_registry=auth)
        app.state.llm_client = _E2EMockLLM()
        return app, reg, pdp, gate, auth

    def test_admin_auth_bearer_header_and_fail_closed(self):
        app, *_ = self._make_app()
        with TestClient(app) as client:
            with patch.dict(os.environ, {"SENTRA_ADMIN_API_KEY": "secret-admin-key-123"}, clear=False):
                self.assertEqual(client.get("/api/v1/security/events").status_code, 401)
                self.assertEqual(
                    client.get("/api/v1/security/events", headers={"Authorization": "Bearer wrong"}).status_code,
                    403,
                )
                self.assertEqual(
                    client.get("/api/v1/security/events", headers={"Authorization": "Bearer secret-admin-key-123"}).status_code,
                    200,
                )
                self.assertEqual(
                    client.get("/api/v1/security/events", headers={"X-Sentra-Admin-Key": "secret-admin-key-123"}).status_code,
                    200,
                )

            with patch.dict(os.environ, {"SENTRA_ADMIN_API_KEY": "", "SENTRA_ADMIN_AUTH_REQUIRED": "true"}, clear=False):
                self.assertEqual(client.get("/api/v1/security/events").status_code, 503)

    def test_dense_embedding_rag_and_tfidf_fallback(self):
        # Dense embedding finds match despite ZERO lexical overlap ("stay" vs "hotel")
        dense_rag = LocalRAGStore(
            documents=[RAGDocument("lodging-1", "Grand Meridian hotel room 145 USD.", "rag://travel/1")],
            embedding_provider=_SemanticMockEmbedder(),
        )
        hits = dense_rag.search_with_scores("find a stay", top_k=2)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].retrieval_mode, "dense_embedding")
        self.assertEqual(hits[0].doc_id, "lodging-1")
        self.assertTrue(dense_rag.stats()["embedding_enabled"])
        self.assertEqual(dense_rag.stats()["dense_chunks"], 1)

        # Failing embedding provider gracefully falls back to TF-IDF lexical retrieval
        fallback_rag = LocalRAGStore(
            documents=[RAGDocument("lodging-1", "Grand Meridian hotel room 145 USD.", "rag://travel/1")],
            embedding_provider=_FailingEmbedder(),
        )
        fb_hits = fallback_rag.search_with_scores("Grand Meridian hotel", top_k=2)
        self.assertEqual(len(fb_hits), 1)
        self.assertEqual(fb_hits[0].retrieval_mode, "tfidf_fallback")
        self.assertEqual(fallback_rag.stats()["dense_chunks"], 0)

    def test_canonical_langgraph_e2e_with_dense_rag_mcp_and_persistence(self):
        app, reg, pdp, gate, auth = self._make_app()
        tok = auth.issue_token("action_agent")
        with TestClient(app) as client:
            mcp_client = MCPProtocolClient(client, endpoint="/mcp", bearer_token=tok)
            app.state.graph = build_graph(
                llm_client=app.state.llm_client,
                security_registry=reg,
                policy_decision_point=pdp,
                document_store=app.state.rag,
                database=app.state.db,
                mcp_client=mcp_client,
            )

            resp = client.post("/api/v1/workflows", json={
                "query": "recommend a stay in Bengaluru",
                "request_id": "canon-e2e-1",
                "requested_tool": "search_hotels",
                "tool_arguments": {"city": "Bengaluru"},
            })
            self.assertEqual(resp.status_code, 200, resp.text)
            body = resp.json()
            self.assertEqual(body["status"], "completed", body)
            self.assertEqual(body["evidence"][0]["evidence_id"], "lodging-1-c1")
            self.assertEqual(len(body["tool_results"]), 1)
            self.assertFalse(body["tool_results"][0]["is_error"])
            self.assertIn("mcp_tool_discovery", body["trace"])
            self.assertIn("mcp_tool_execution", body["trace"])

            # Verify full SQLite trace correlation
            msgs = app.state.db.list_messages("canon-e2e-1")
            self.assertEqual(len(msgs), 2)
            self.assertTrue(all(m["size_bytes"] > 0 for m in msgs))
            self.assertEqual(len(app.state.db.list_tool_executions("canon-e2e-1")), 1)
            self.assertGreaterEqual(len(app.state.db.list_security_events(request_id="canon-e2e-1")), 1)


if __name__ == "__main__":
    unittest.main()
