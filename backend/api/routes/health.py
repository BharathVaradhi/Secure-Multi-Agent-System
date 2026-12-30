"""Backend availability and runtime readiness endpoint."""

from fastapi import APIRouter, Request

from backend.environment.mcp_sdk_adapter import mcp_interop_status

router = APIRouter()


@router.get("/health")
def health(request: Request):
    """Report API liveness and shared workflow runtime readiness."""
    state = request.app.state

    rag = getattr(state, "rag", None)
    rag_stats = rag.stats() if rag is not None and hasattr(rag, "stats") else {}

    components = {
        "database": getattr(state, "db", None) is not None,
        "rag": rag is not None,
        "llm_client": getattr(state, "llm_client", None) is not None,
        "mcp_client": getattr(state, "mcp_client", None) is not None,
        "workflow_lock": getattr(state, "workflow_lock", None) is not None,
    }

    workflow_ready = all(components.values())

    return {
        # Preserve the existing API liveness contract.
        "status": "available",
        "api": "available",

        # New runtime readiness information.
        "workflow_ready": workflow_ready,
        "workflow_readiness": "ready" if workflow_ready else "not_ready",
        "workflow_components": components,

        # Preserve existing response fields.
        "workflow_initialized": workflow_ready,
        "provider_health": "not_checked",
        "rag_initialized": rag is not None,
        "rag_embedding_enabled": bool(
            rag_stats.get("embedding_enabled", False)
        ),
        "mcp_client_initialized": getattr(state, "mcp_client", None) is not None,
        "mcp_interop": mcp_interop_status(),
        "web_search_configured": getattr(state, "web_search", None) is not None,
        "db_initialized": getattr(state, "db", None) is not None,
    }