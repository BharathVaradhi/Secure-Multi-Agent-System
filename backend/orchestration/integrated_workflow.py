"""Thin backward-compatible facade delegating to the canonical LangGraph orchestrator."""

import time
import uuid

from typing import Any, Dict, List, Optional

from backend.database.store import SentraDatabase
from backend.environment.mcp_protocol import MCPProtocolClient
from backend.environment.rag import LocalRAGStore
from backend.orchestration.orchestrator import run_autonomous_workflow
from backend.security.events import SecurityEvent
from backend.security.identity import AgentIdentityRegistry
from backend.security.input_gateway import InputGatewayError

from backend.security.policy import PolicyDecisionPoint


class IntegratedSentraWorkflow:
    """Compatibility facade over SENTRA's canonical planner-driven MAS."""

    def __init__(
        self,
        llm_client: Any,
        rag_store: LocalRAGStore,
        mcp_client: MCPProtocolClient,
        identity_registry: AgentIdentityRegistry,
        pdp: PolicyDecisionPoint,
        database: Optional[SentraDatabase] = None,
        web_search_provider: Any = None,
    ):
        self.llm_client = llm_client
        self.rag_store = rag_store
        self.mcp_client = mcp_client
        self.identity_registry = identity_registry
        self.pdp = pdp
        self.db = database
        self.web_search_provider = web_search_provider

    def run(
        self,
        query: str,
        context: Optional[str] = None,
        request_id: Optional[str] = None,
        requested_tool: Optional[str] = None,
        tool_arguments: Optional[Dict[str, Any]] = None,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        rid = request_id or str(uuid.uuid4())
        started = time.monotonic()

        try:
            result = run_autonomous_workflow(
                query=query,
                context=context,
                request_id=rid,
                llm_client=self.llm_client,
                document_store=self.rag_store,
                mcp_client=self.mcp_client,
                security_registry=self.identity_registry,
                policy_decision_point=self.pdp,
                database=self.db,
                approval_token=approval_token,
                requested_tool=requested_tool,
                tool_arguments=tool_arguments,
                web_search_provider=self.web_search_provider,
            )

        except InputGatewayError as exc:
            event = SecurityEvent(
                request_id=rid,
                threat_category="LLM01",
                source_component="User",
                destination_component="InputGateway",
                detection_mechanism="InputGateway",
                security_decision="DENY",
                severity="high",
                matched_rules=(exc.code,),
                reason="Input rejected by InputGateway.",
                workflow_continued=False,
            ).to_dict()

            if self.db is not None:
                self.db.record_security_event(event)
                self.db.record_workflow(
                    rid,
                    "autonomous_langgraph",
                    "blocked",
                    query,
                    max(0, int((time.monotonic() - started) * 1000)),
                    max(1, len(query.split()) * 2),
                )

            return {
                "request_id": rid,
                "status": "blocked",
                "trace": [],
                "evidence": [],
                "analysis": None,
                "proposal": None,
                "tool_results": [],
                "observations": [],
                "security_events": [event],
                "errors": [{
                    "code": exc.code,
                    "stage": "input_validation",
                    "message": "Input rejected by security gateway.",
                    "retryable": False,
                }],
                "duration_ms": max(
                    0, int((time.monotonic() - started) * 1000)
                ),
            }

        # The canonical engine already sanitizes its final analysis/proposal
        # and records workflow/security events. Do not sanitize or persist twice.
        observations = result.get("observations", [])

        return {
            "request_id": result.get("request_id", rid),
            "status": result.get("status", "failed"),
            "trace": result.get("trace", []),
            "evidence": result.get("evidence", []),
            "analysis": result.get("analysis"),
            "proposal": result.get("proposal"),
            "tool_results": observations,
            "observations": observations,
            "plan_history": result.get("plan_history", []),
            "iterations": result.get("iterations", 0),
            "tool_calls": result.get("tool_calls", 0),
            "stop_reason": result.get("stop_reason"),
            "security_events": result.get("security_events", []),
            "errors": result.get("errors", []),
            "duration_ms": result.get(
                "duration_ms",
                max(0, int((time.monotonic() - started) * 1000)),
            ),
        }
