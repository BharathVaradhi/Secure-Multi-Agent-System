"""Thin backward-compatible facade delegating to the canonical LangGraph orchestrator."""

import time
import uuid
from dataclasses import asdict
from typing import Any, Dict, List, Optional

from backend.database.store import SentraDatabase
from backend.environment.mcp_protocol import MCPProtocolClient
from backend.environment.rag import LocalRAGStore
from backend.orchestration.orchestrator import build_graph, run_workflow
from backend.security.events import SecurityEvent
from backend.security.identity import AgentIdentityRegistry
from backend.security.input_gateway import InputGatewayError
from backend.security.output_guard import OutputGuard
from backend.security.policy import PolicyDecisionPoint


class IntegratedSentraWorkflow:
    """Delegates all execution to the single canonical LangGraph pipeline in orchestrator.py."""

    def __init__(
        self,
        llm_client: Any,
        rag_store: LocalRAGStore,
        mcp_client: MCPProtocolClient,
        identity_registry: AgentIdentityRegistry,
        pdp: PolicyDecisionPoint,
        database: Optional[SentraDatabase] = None,
    ):
        self.db = database
        self._output_guard = OutputGuard()
        self.graph = build_graph(
            llm_client=llm_client,
            security_registry=identity_registry,
            policy_decision_point=pdp,
            document_store=rag_store,
            database=database,
            mcp_client=mcp_client,
        )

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
        security_events: List[Dict[str, Any]] = []

        try:
            result = run_workflow(
                query=query,
                context=context,
                request_id=rid,
                graph=self.graph,
                requested_tool=requested_tool,
                tool_arguments=tool_arguments,
                approval_token=approval_token,
            )
        except InputGatewayError as exc:
            ev = SecurityEvent(
                request_id=rid, threat_category="LLM01",
                source_component="User", destination_component="InputGateway",
                detection_mechanism="InputGateway", security_decision="DENY",
                severity="high", matched_rules=(exc.code,),
                reason="Input rejected by InputGateway.", workflow_continued=False,
            ).to_dict()
            security_events.append(ev)
            if self.db is not None:
                self.db.record_security_event(ev)
                self.db.record_workflow(rid, "canonical_langgraph", "blocked", query, 0, max(1, len(query.split()) * 2))
            return {
                "request_id": rid,
                "status": "blocked",
                "trace": [],
                "evidence": [],
                "analysis": None,
                "proposal": None,
                "tool_results": [],
                "security_events": security_events,
                "duration_ms": max(0, int((time.monotonic() - started) * 1000)),
            }

        analysis_dict, proposal_dict, out_events = self._output_guard.sanitize_response_data(
            rid, result.get("analysis"), result.get("proposal")
        )
        security_events.extend(result.get("extra_events", []))
        security_events.extend(e.to_dict() for e in out_events)
        duration_ms = max(0, int((time.monotonic() - started) * 1000))
        if self.db is not None:
            self.db.record_workflow(rid, "canonical_langgraph", result["status"], query, duration_ms, max(1, len(query.split()) * 2))
            for ev in out_events:
                self.db.record_security_event(ev.to_dict())

        return {
            "request_id": rid,
            "status": result["status"],
            "trace": result.get("trace", []),
            "evidence": [asdict(e) for e in result.get("evidence", [])],
            "analysis": analysis_dict,
            "proposal": proposal_dict,
            "tool_results": result.get("tool_results", []),
            "security_events": security_events,
            "duration_ms": duration_ms,
        }
