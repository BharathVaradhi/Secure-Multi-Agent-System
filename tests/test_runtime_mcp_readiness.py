"""Runtime-readiness test verifying lifespan initializes & cleans up default MCP client."""

import json
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.database import SentraDatabase
from backend.environment import ControlledExternalEnvironment, LocalRAGStore, MCPToolHub
from backend.main import create_app
from backend.security.enforcement import PolicyEnforcementPoint
from backend.security.identity import AgentIdentityRegistry, AgentRole
from backend.security.policy import DEFAULT_ROLE_PERMISSIONS, Permission, PolicyDecisionPoint


class _RuntimeMockLLM:
    def __init__(self):
        self.step = 0

    def generate_json(self, prompt, schema):
        if "planning coordinator" in prompt:
            plans = [
                {"next_action": "retrieve", "rationale": "Check policy.", "retrieval_query": "corporate travel hotel policy"},
                {"next_action": "call_tool", "rationale": "Search hotels.", "tool_name": "search_hotels", "arguments": {"city": "Bengaluru"}},
                {"next_action": "finish", "rationale": "Complete."},
            ]
            if self.step < len(plans):
                p = plans[self.step]
                self.step += 1
                return json.dumps(p)
            return json.dumps({"next_action": "finish", "rationale": "Done."})
        ev_id = "travel-policy-c1" if "travel-policy-c1" in prompt else ""
        return json.dumps({
            "summary": "Runtime autonomous task completed.",
            "findings": [{"finding": "Grounded finding.", "evidence_ids": [ev_id] if ev_id else [], "confidence": "high"}],
            "limitations": ["Deterministic mock LLM."],
        })

    def generate(self, prompt):
        ev_id = "travel-policy-c1" if "travel-policy-c1" in prompt else ""
        return json.dumps({
            "proposal_type": "investigate",
            "rationale": "Ready for review.",
            "evidence_ids": [ev_id] if ev_id else [],
            "status": "proposed",
        })


class RuntimeMCPReadinessTests(unittest.TestCase):
    def test_lifespan_auto_initializes_authenticated_mcp_client_and_cleans_up(self):
        app = create_app()
        app.state.db = SentraDatabase(Path(":memory:"))
        app.state.env = ControlledExternalEnvironment()
        app.state.rag = LocalRAGStore()
        reg = AgentIdentityRegistry()
        perms = {k: set(v) for k, v in DEFAULT_ROLE_PERMISSIONS.items()}
        perms[AgentRole.ACTION] = perms[AgentRole.ACTION] | {
            Permission("execute_tool", "tool:search_hotels"),
        }
        pep = PolicyEnforcementPoint(reg, PolicyDecisionPoint(permissions=perms))
        app.state.mcp_hub = MCPToolHub(app.state.env, reg, pep, database=app.state.db)
        app.state.llm_client = _RuntimeMockLLM()
        # Intentionally do NOT manually inject app.state.mcp_client!

        with TestClient(app) as client:
            self.assertIsNotNone(app.state.mcp_client)
            self.assertIsNotNone(app.state.mcp_client.bearer_token)
            token_during_run = app.state.mcp_client.bearer_token

            resp = client.post("/api/v1/workflows/autonomous", json={
                "query": "Find Bengaluru hotels",
                "request_id": "rt-mcp-1",
            })
            self.assertEqual(resp.status_code, 200, resp.text)
            body = resp.json()
            self.assertEqual(body["status"], "completed")
            self.assertEqual(body["tool_calls"], 1)
            self.assertFalse(body["observations"][0]["is_error"])
            self.assertIn("mcp_tool_discovery", body["trace"])
            self.assertIn("tool_iter_2:search_hotels", body["trace"])

        # After lifespan shutdown, MCP session is closed and token is revoked
        self.assertFalse(app.state.mcp_client.initialized)
        agent_id, err = app.state.mcp_auth.validate_bearer_token(f"Bearer {token_during_run}")
        self.assertIsNone(agent_id)
        self.assertEqual(err, "invalid_auth_token")


if __name__ == "__main__":
    unittest.main()
