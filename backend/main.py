"""Start the persistent FastAPI runtime for the multi-agent workflow."""

import os
import logging
from contextlib import asynccontextmanager
import asyncio
import httpx
import uvicorn
from fastapi import FastAPI

from backend.api.routes.health import router as health_router
from backend.api.routes.platform import mcp_router, router as platform_router
from backend.api.routes.workflows import router as workflow_router
from backend.config import Settings
from backend.database.store import SentraDatabase
from backend.environment.mcp_hub import MCPToolHub
from backend.environment.mcp_protocol import (
    InProcessMCPHttpAdapter,
    MCPAuthRegistry,
    MCPProtocolClient,
    MCPProtocolServer,
)
from pathlib import Path
from backend.environment.embeddings import GeminiEmbeddingProvider
from backend.environment.rag import LocalRAGStore
from backend.environment.services import ControlledExternalEnvironment
from backend.environment.web_search import TavilyWebSearchProvider
from backend.llm_client import LLMClient
from backend.logging_config import configure_logging

from backend.security.enforcement import PolicyEnforcementPoint
from backend.security.identity import AgentIdentityRegistry
from backend.security.policy import PolicyDecisionPoint

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize shared runtime resources and clean up owned resources."""
    configure_logging()

    owned_db = False
    owned_llm_client = None
    owned_mcp_client = None
    owned_mcp_token = None
    owned_mcp_http = None

    try:
        if getattr(app.state, "db", None) is None:
            app.state.db = SentraDatabase()
            owned_db = True

        if getattr(app.state, "env", None) is None:
            app.state.env = ControlledExternalEnvironment()

        if getattr(app.state, "rag", None) is None:
            rag_persist = os.getenv("SENTRA_RAG_DB_PATH", "").strip()
            persist_path = Path(rag_persist) if rag_persist else None

            embed_mode = os.getenv(
                "SENTRA_EMBEDDING_PROVIDER", "tfidf"
            ).strip().lower()

            embedding_provider = None

            if embed_mode == "gemini" and os.getenv("GEMINI_API_KEY", "").strip():
                try:
                    embedding_provider = GeminiEmbeddingProvider()
                except Exception:
                    logger.exception("gemini_embedding_initialization_failed")

            app.state.rag = LocalRAGStore(
                persist_path=persist_path,
                embedding_provider=embedding_provider,
            )

        if getattr(app.state, "web_search", None) is None:
            tavily_key = os.getenv("TAVILY_API_KEY", "").strip()
            app.state.web_search = (
                TavilyWebSearchProvider(api_key=tavily_key)
                if tavily_key else None
            )

        if getattr(app.state, "mcp_hub", None) is None:
            reg = AgentIdentityRegistry()
            pep = PolicyEnforcementPoint(reg, PolicyDecisionPoint())

            app.state.mcp_hub = MCPToolHub(
                app.state.env,
                reg,
                pep,
                database=app.state.db,
            )

        if getattr(app.state, "mcp_auth", None) is None:
            app.state.mcp_auth = MCPAuthRegistry()

        if getattr(app.state, "mcp_server", None) is None:
            app.state.mcp_server = MCPProtocolServer(
                app.state.mcp_hub,
                auth_registry=app.state.mcp_auth,
            )

        if getattr(app.state, "mcp_client", None) is None:
            owned_mcp_token = app.state.mcp_auth.issue_token("action_agent")

            external_mcp_url = os.getenv("SENTRA_MCP_URL", "").strip()

            if external_mcp_url:
                owned_mcp_http = httpx.Client(
                    base_url=external_mcp_url,
                    timeout=15.0,
                )
                http_transport = owned_mcp_http
            else:
                http_transport = InProcessMCPHttpAdapter(
                    app.state.mcp_server
                )

            owned_mcp_client = MCPProtocolClient(
                http_transport,
                endpoint="/mcp",
                bearer_token=owned_mcp_token,
            )
            app.state.mcp_client = owned_mcp_client

        # Initialize the shared LLM client for the canonical planner-driven MAS.
        # An injected legacy graph takes precedence for compatibility tests.
        if (
            getattr(app.state, "llm_client", None) is None
            and getattr(app.state, "graph", None) is None
        ):
            settings = Settings.from_env()
            owned_llm_client = LLMClient(settings=settings)
            app.state.llm_client = owned_llm_client

        app.state.workflow_lock = asyncio.Lock()

        logger.info("backend_started")
        yield

    finally:
        if owned_mcp_client is not None:
            try:
                owned_mcp_client.close()
            except Exception:
                logger.exception("mcp_client_cleanup_failed")

        if owned_mcp_token is not None:
            try:
                app.state.mcp_auth.revoke_token(owned_mcp_token)
            except Exception:
                logger.exception("mcp_token_cleanup_failed")

        if owned_mcp_http is not None:
            try:
                owned_mcp_http.close()
            except Exception:
                logger.exception("mcp_http_cleanup_failed")

        if owned_llm_client is not None:
            try:
                close = getattr(owned_llm_client.provider, "close", None)
                if callable(close):
                    close()
            except Exception:
                logger.exception("llm_client_cleanup_failed")

        # Never close a database supplied by an external application/test.
        if owned_db:
            try:
                app.state.db.close()
            except Exception:
                logger.exception("database_cleanup_failed")

        logger.info("backend_stopped")


def create_app() -> FastAPI:
    """Create the API application and register its routes."""
    app = FastAPI(title="Secure Multi-Agent Backend", version="1.0", lifespan=lifespan)
    app.state.graph = None
    app.state.llm_client = None
    app.state.db = None
    app.state.env = None
    app.state.rag = None
    app.state.web_search = None
    app.state.mcp_hub = None
    app.state.mcp_server = None
    app.state.mcp_auth = None
    app.state.mcp_client = None
    app.include_router(health_router)
    app.include_router(workflow_router)
    app.include_router(platform_router)
    app.include_router(mcp_router)
    return app


app = create_app()

if __name__ == "__main__":
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=False)
