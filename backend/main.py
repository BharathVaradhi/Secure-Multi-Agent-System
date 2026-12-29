"""Start the persistent FastAPI runtime for the multi-agent workflow."""

import logging
from contextlib import asynccontextmanager
import asyncio
import uvicorn
from fastapi import FastAPI

from backend.api.routes.health import router as health_router
from backend.api.routes.platform import mcp_router, router as platform_router
from backend.api.routes.workflows import router as workflow_router
from backend.config import Settings
from backend.database.store import SentraDatabase
from backend.environment.mcp_hub import MCPToolHub
from backend.environment.mcp_protocol import MCPAuthRegistry, MCPProtocolServer
from backend.environment.rag import LocalRAGStore
from backend.environment.services import ControlledExternalEnvironment
from backend.llm_client import LLMClient
from backend.logging_config import configure_logging
from backend.orchestration.orchestrator import build_graph
from backend.security.enforcement import PolicyEnforcementPoint
from backend.security.identity import AgentIdentityRegistry
from backend.security.policy import PolicyDecisionPoint

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize shared workflow resources once and release owned clients."""
    configure_logging()

    client = None

    if getattr(app.state, "db", None) is None:
        app.state.db = SentraDatabase()
    if getattr(app.state, "env", None) is None:
        app.state.env = ControlledExternalEnvironment()
    if getattr(app.state, "rag", None) is None:
        app.state.rag = LocalRAGStore()
    if getattr(app.state, "mcp_hub", None) is None:
        reg = AgentIdentityRegistry()
        pep = PolicyEnforcementPoint(reg, PolicyDecisionPoint())
        app.state.mcp_hub = MCPToolHub(app.state.env, reg, pep, database=app.state.db)
    if getattr(app.state, "mcp_auth", None) is None:
        app.state.mcp_auth = MCPAuthRegistry()
    if getattr(app.state, "mcp_server", None) is None:
        app.state.mcp_server = MCPProtocolServer(app.state.mcp_hub, auth_registry=app.state.mcp_auth)

    if getattr(app.state, "graph", None) is None:
        injected_client = getattr(app.state, "llm_client", None)
        if injected_client is None:
            settings = Settings.from_env()
            client = LLMClient(settings=settings)
            app.state.llm_client = client
            active_client = client
        else:
            active_client = injected_client
        # Connect LocalRAGStore and SQLite database to the canonical LangGraph workflow
        app.state.graph = build_graph(
            llm_client=active_client,
            document_store=app.state.rag,
            database=app.state.db,
        )

    app.state.workflow_lock = asyncio.Lock()

    logger.info("backend_started")

    try:
        yield
    finally:
        if client is not None:
            close = getattr(client.provider, "close", None)
            if callable(close):
                close()
        db = getattr(app.state, "db", None)
        if db is not None:
            db.close()

        logger.info("backend_stopped")


def create_app() -> FastAPI:
    """Create the API application and register its routes."""
    app = FastAPI(title="Secure Multi-Agent Backend", version="1.0", lifespan=lifespan)
    app.state.graph = None
    app.state.llm_client = None
    app.state.db = None
    app.state.env = None
    app.state.rag = None
    app.state.mcp_hub = None
    app.state.mcp_server = None
    app.state.mcp_auth = None
    app.include_router(health_router)
    app.include_router(workflow_router)
    app.include_router(platform_router)
    app.include_router(mcp_router)
    return app


app = create_app()

if __name__ == "__main__":
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=False)
