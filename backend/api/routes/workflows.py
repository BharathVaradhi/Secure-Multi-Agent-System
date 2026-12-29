"""Request-driven workflow and document ingestion endpoints."""

import asyncio
import os
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile

from backend.agents.retrieval_agent import DemoCorpusStore
from backend.api.schemas import (
    AutonomousWorkflowRequest,
    AutonomousWorkflowResponse,
    WorkflowRequest,
    WorkflowResponse,
)
from backend.orchestration.orchestrator import build_graph, run_autonomous_workflow, run_workflow
from backend.security.document_processor import DocumentProcessor
from backend.security.output_guard import OutputGuard
from backend.security.rate_limiter import RequestRateLimiter

router = APIRouter(prefix="/api/v1")

_RATE_LIMITER = RequestRateLimiter(
    max_requests=int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "60")),
    window_seconds=float(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60")),
)
_OUTPUT_GUARD = OutputGuard()
_DOC_PROCESSOR = DocumentProcessor()


def _enforce_rate_limit(request: Request) -> None:
    """Enforce sliding-window rate limiting per client host."""
    client_host = request.client.host if request.client else "local"
    if not _RATE_LIMITER.allow(client_host):
        raise HTTPException(
            status_code=429,
            detail={"code": "rate_limit_exceeded", "message": "Too many requests; please slow down."},
        )


def _normalize_mid_workflow_event(request_id: str, event_dict: dict) -> dict:
    """Add unified SecurityEvent envelope fields while preserving all mid-workflow metadata."""
    is_deny = str(event_dict.get("decision", "")).lower() == "deny"
    has_matches = bool(event_dict.get("matched_rules"))
    evidence_ids = event_dict.get("evidence_ids") or []
    return {
        **event_dict,
        "event_id": event_dict.get("event_id") or str(uuid.uuid4()),
        "request_id": event_dict.get("request_id") or request_id,
        "timestamp": event_dict.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "threat_category": event_dict.get("threat_category") or ("LLM01" if (is_deny or has_matches) else "NONE"),
        "source_component": event_dict.get("source_component") or event_dict.get("last_completed_stage") or "Retrieval Agent",
        "destination_component": event_dict.get("destination_component") or event_dict.get("blocked_stage") or "Analysis Agent",
        "detection_mechanism": event_dict.get("detection_mechanism") or "MidWorkflowSecurityGuard",
        "security_decision": event_dict.get("security_decision") or ("DENY" if is_deny else "ALLOW"),
        "severity": event_dict.get("severity") or ("high" if is_deny else "low"),
        "evidence_ref": event_dict.get("evidence_ref") or (", ".join(evidence_ids) if evidence_ids else None),
        "workflow_continued": event_dict.get("workflow_continued", not is_deny),
    }


def _build_workflow_response(result: dict, extra_events: Optional[list] = None, db=None, query: str = "") -> WorkflowResponse:
    """Sanitize public outputs via OutputGuard and serialize WorkflowResponse."""
    request_id = result["request"].request_id
    analysis_dict, proposal_dict, output_events = _OUTPUT_GUARD.sanitize_response_data(
        request_id,
        result.get("analysis"),
        result.get("proposal"),
    )
    event = result.get("security_event")
    event_dict = event.to_dict() if event is not None else None
    all_events = [e.to_dict() for e in (extra_events or [])]
    if event_dict is not None:
        all_events.append(_normalize_mid_workflow_event(request_id, event_dict))
    all_events.extend(result.get("extra_events", []))
    all_events.extend(e.to_dict() for e in output_events)

    if db is not None:
        try:
            db.record_workflow(request_id, "standard_workflow", result["status"], query or result["request"].query, 0, max(1, len((query or result["request"].query).split()) * 2))
            for ev in all_events:
                db.record_security_event(ev)
        except Exception:
            pass

    return WorkflowResponse(
        request_id=request_id,
        status=result["status"],
        evidence=[asdict(item) for item in result.get("evidence", [])],
        analysis=analysis_dict,
        proposal=proposal_dict,
        errors=[asdict(item) for item in result.get("errors", [])],
        security_decision=event_dict["decision"] if event_dict else None,
        blocking_component=event_dict["blocking_component"] if event_dict else None,
        last_completed_stage=event_dict["last_completed_stage"] if event_dict else None,
        blocked_stage=event_dict["blocked_stage"] if event_dict else None,
        not_executed=event_dict["not_executed"] if event_dict else [],
        reason=event_dict["reason"] if event_dict else None,
        security_event=event_dict,
        security_events=all_events,
        tool_results=result.get("tool_results", []),
        trace=result.get("trace", []),
    )


@router.post("/workflows", response_model=WorkflowResponse)
async def create_workflow(body: WorkflowRequest, request: Request):
    """Run one isolated workflow and return its structured result."""
    _enforce_rate_limit(request)
    request_id = body.request_id or str(uuid.uuid4())
    try:
        async with request.app.state.workflow_lock:
            result = await asyncio.to_thread(
                run_workflow,
                body.query,
                body.context,
                request_id,
                request.app.state.graph,
                None,
                body.test_mode,
                body.requested_tool,
                body.tool_arguments,
                body.approval_token,
            )
    except Exception as exc:
        code = getattr(exc, "code", "workflow_failure")
        if code in {"input_rejected", "input_flagged", "invalid_test_mode"}:
            raise HTTPException(status_code=422, detail={"code": code, "message": "Input was rejected."}) from None
        raise HTTPException(status_code=502, detail={"code": code, "message": "Workflow could not be completed."}) from None
    return _build_workflow_response(result, db=getattr(request.app.state, "db", None), query=body.query)


@router.post("/documents/workflow", response_model=WorkflowResponse)
async def create_document_workflow(
    request: Request,
    query: str = Form(..., min_length=1, max_length=12000),
    context: Optional[str] = Form(None, max_length=12000),
    request_id: Optional[str] = Form(None, min_length=1, max_length=128),
    file: UploadFile = File(...),
):
    """Ingest a .txt/.md/.pdf document safely as untrusted evidence and run the workflow."""
    _enforce_rate_limit(request)
    rid = request_id or str(uuid.uuid4())
    raw_bytes = await file.read()

    try:
        ingestion = _DOC_PROCESSOR.process_bytes(file.filename or "document.txt", raw_bytes, rid)
    except Exception as exc:
        code = getattr(exc, "code", "document_rejected")
        raise HTTPException(status_code=422, detail={"code": code, "message": "Uploaded document was rejected."}) from None

    if ingestion.decision == "DENY" or ingestion.evidence is None:
        return WorkflowResponse(
            request_id=rid,
            status="blocked",
            evidence=[],
            analysis=None,
            proposal=None,
            errors=[{
                "code": "document_prompt_injection_blocked",
                "stage": "document_ingestion",
                "message": ingestion.security_event.reason,
                "retryable": False,
            }],
            security_decision="deny",
            blocking_component="DocumentProcessor",
            last_completed_stage="Input Security Gateway",
            blocked_stage="Retrieval Agent",
            not_executed=["Retrieval Agent", "Analysis Agent", "Action Agent"],
            reason=ingestion.security_event.reason,
            security_events=[ingestion.security_event.to_dict()],
        )

    class _UploadedDocumentStore:
        def search(self, _q: str):
            return [ingestion.evidence]

    # Build an isolated graph using the screened uploaded evidence while preserving app's LLM client if present.
    llm_client = getattr(request.app.state, "llm_client", None)
    doc_graph = build_graph(
        document_store=_UploadedDocumentStore(),
        llm_client=llm_client,
    )

    try:
        async with request.app.state.workflow_lock:
            result = await asyncio.to_thread(
                run_workflow,
                query,
                context,
                rid,
                doc_graph,
                None,
                None,
            )
    except Exception as exc:
        code = getattr(exc, "code", "workflow_failure")
        if code in {"input_rejected", "input_flagged"}:
            raise HTTPException(status_code=422, detail={"code": code, "message": "Input was rejected."}) from None
        raise HTTPException(status_code=502, detail={"code": code, "message": "Workflow could not be completed."}) from None

    return _build_workflow_response(result, extra_events=[ingestion.security_event])


@router.post("/workflows/autonomous", response_model=AutonomousWorkflowResponse)
async def create_autonomous_workflow(body: AutonomousWorkflowRequest, request: Request):
    """Run the cyclic autonomous LangGraph workflow with bounded planning, RAG, MCP, and SQLite."""
    _enforce_rate_limit(request)
    rid = body.request_id or str(uuid.uuid4())
    llm_client = getattr(request.app.state, "llm_client", None)
    rag_store = getattr(request.app.state, "rag", None)
    db = getattr(request.app.state, "db", None)
    mcp_hub = getattr(request.app.state, "mcp_hub", None)
    mcp_client = getattr(request.app.state, "mcp_client", None)
    security_registry = getattr(mcp_hub, "registry", None) if mcp_hub is not None else None
    pdp = getattr(getattr(mcp_hub, "pep", None), "_pdp", None) if mcp_hub is not None else None

    try:
        async with request.app.state.workflow_lock:
            result = await asyncio.to_thread(
                run_autonomous_workflow,
                body.query,
                body.context,
                rid,
                llm_client,
                rag_store,
                mcp_client,
                security_registry,
                pdp,
                db,
                body.approval_token,
                body.max_iterations,
                body.max_tool_calls,
                body.timeout_seconds,
            )
    except Exception as exc:
        code = getattr(exc, "code", "workflow_failure")
        if code in {"input_rejected", "input_flagged"}:
            raise HTTPException(status_code=422, detail={"code": code, "message": "Input was rejected."}) from None
        raise HTTPException(status_code=502, detail={"code": code, "message": "Autonomous workflow could not be completed."}) from None

    return AutonomousWorkflowResponse(
        workflow_id=rid,
        request_id=result["request_id"],
        status=result["status"],
        stop_reason=result.get("stop_reason"),
        iterations=result.get("iterations", 0),
        tool_calls=result.get("tool_calls", 0),
        evidence=result.get("evidence", []),
        observations=result.get("observations", []),
        plan_history=result.get("plan_history", []),
        analysis=result.get("analysis"),
        proposal=result.get("proposal"),
        security_events=result.get("security_events", []),
        trace=result.get("trace", []),
        errors=result.get("errors", []),
        duration_ms=result.get("duration_ms", 0),
    )
