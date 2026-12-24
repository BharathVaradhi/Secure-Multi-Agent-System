"""Backend availability endpoint."""

from fastapi import APIRouter, Request

router = APIRouter()


@router.get("/health")
def health(request: Request):
    """Report API process readiness without probing the LLM provider."""
    return {"status": "available", "api": "available", "workflow_initialized": request.app.state.graph is not None,
            "provider_health": "not_checked"}
