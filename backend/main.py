"""Start the persistent FastAPI runtime for the multi-agent workflow."""

import logging
from contextlib import asynccontextmanager
import asyncio
import uvicorn
from fastapi import FastAPI

from backend.api.routes.health import router as health_router
from backend.api.routes.workflows import router as workflow_router
from backend.config import Settings
from backend.llm_client import LLMClient
from backend.logging_config import configure_logging
from backend.orchestration.orchestrator import build_graph

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize shared workflow resources once and release owned clients."""
    configure_logging()

    client = None

    if getattr(app.state, "graph", None) is None:
        settings = Settings.from_env()
        client = LLMClient(settings=settings)
        app.state.graph = build_graph(llm_client=client)

    app.state.workflow_lock = asyncio.Lock()

    logger.info("backend_started")

    try:
        yield
    finally:
        if client is not None:
            close = getattr(client.provider, "close", None)
            if callable(close):
                close()

        logger.info("backend_stopped")


def create_app() -> FastAPI:
    """Create the API application and register its routes."""
    app = FastAPI(title="Secure Multi-Agent Backend", version="1.0", lifespan=lifespan)
    app.state.graph = None
    app.include_router(health_router)
    app.include_router(workflow_router)
    return app


app = create_app()

if __name__ == "__main__":
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=False)
