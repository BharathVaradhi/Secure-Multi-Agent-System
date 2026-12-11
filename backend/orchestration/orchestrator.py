"""Sequential LangGraph workflow with validated state and fail-stop propagation."""

import logging
import time
import uuid
from typing import Any, Dict, Optional

from langgraph.graph import END, START, StateGraph

from backend.agents.action_agent import ActionAgent
from backend.agents.analysis_agent import AnalysisAgent
from backend.agents.retrieval_agent import DemoCorpusStore, RetrievalAgent
from backend.llm_client import LLMClient, ProviderCallError
from backend.schemas import AgentError, AgentRequest, AgentState, ContractError, initial_state, validate_state
from backend.security import (
    AgentIdentityRegistry,
    OperationRequest,
    PolicyDecisionPoint,
    PolicyEnforcementPoint,
    ProtectedDocumentStore,
    SecurityControlError,
)


logger = logging.getLogger(__name__)


def build_graph(retrieval_agent=None, analysis_agent=None, action_agent=None, llm_client=None,
                security_registry=None, policy_decision_point=None):
    """Build the pipeline with registry-bound identities and PEP-gated operations."""
    registry = security_registry or AgentIdentityRegistry()
    pdp = policy_decision_point or PolicyDecisionPoint()
    pep = PolicyEnforcementPoint(registry, pdp)
    # These IDs are trusted application configuration, never graph/request fields.
    identities = {
        agent_id: registry.authenticate(agent_id)
        for agent_id in ("retrieval_agent", "analysis_agent", "action_agent")
    }
    if llm_client is None and (analysis_agent is None or action_agent is None):
        llm_client = LLMClient()
    if retrieval_agent is None:
        protected_store = ProtectedDocumentStore(
            DemoCorpusStore(), pep, identities["retrieval_agent"]
        )
        retrieval_agent = RetrievalAgent(protected_store)
    analysis_agent = analysis_agent or AnalysisAgent(llm_client)
    action_agent = action_agent or ActionAgent(llm_client)

    def run_stage(state: Dict[str, Any], stage: str, operation):
        """Run one stage and turn safe failures into graph state."""
        request = state["request"]
        started = time.monotonic()
        try:
            changes = operation(state)
            logger.info("agent_stage_completed", extra={"fields": {
                "request_id": request.request_id,
                "stage": stage,
                "duration_ms": round((time.monotonic() - started) * 1000),
            }})
            return changes
        except ProviderCallError as exc:
            error = AgentError(exc.code, stage, "Model provider request failed.", exc.retryable)
        except ContractError as exc:
            # Contract diagnostics contain only a category and schema field name.
            error = AgentError(exc.code, stage, str(exc))
        except SecurityControlError as exc:
            error = AgentError(exc.code, stage, str(exc))
        except Exception:
            # Do not serialize exception text: SDKs can include request or user data.
            error = AgentError("agent_failure", stage, "Agent stage failed safely.")
        logger.warning("agent_stage_failed", extra={"fields": {
            "request_id": request.request_id, "stage": stage, "error_code": error.code,
        }})
        return {"errors": list(state.get("errors", [])) + [error], "status": "failed"}

    def retrieval_node(state):
        """Read documents and submit evidence through the PEP."""
        def retrieve(s):
            """Perform the retrieval agent's two separately authorized operations."""
            evidence = pep.execute(
                identities["retrieval_agent"],
                OperationRequest("read_documents", "documents:demo"),
                lambda: retrieval_agent.retrieve(s["request"]),
            )
            submitted = pep.execute(
                identities["retrieval_agent"],
                OperationRequest("submit_evidence", "workflow:evidence"),
                lambda: evidence,
            )
            return {"evidence": submitted}
        return run_stage(state, "retrieval", retrieve)

    def analysis_node(state):
        """Authorize evidence access and analysis production through the PEP."""
        def analyze(s):
            """Read supplied evidence, then run analysis after both checks pass."""
            supplied_evidence = pep.execute(
                identities["analysis_agent"],
                OperationRequest("read_supplied_evidence", "workflow:evidence"),
                lambda: s["evidence"],
            )
            result = pep.execute(
                identities["analysis_agent"],
                OperationRequest("produce_analysis", "workflow:analysis"),
                lambda: analysis_agent.analyze(s["request"], supplied_evidence),
            )
            return {"analysis": result}
        return run_stage(state, "analysis", analyze)

    def action_node(state):
        """Authorize creation of an action proposal before calling the agent."""
        changes = run_stage(state, "action_proposal", lambda s: {
            "proposal": pep.execute(
                identities["action_agent"],
                OperationRequest("create_action_proposal", "workflow:proposal"),
                lambda: action_agent.propose(s["analysis"], s["evidence"]),
            )
        })
        if changes.get("status") == "failed":
            return changes
        return dict(changes, status="completed")

    def route(state):
        """Stop the graph after any failed or denied stage."""
        return "failed" if state.get("status") == "failed" else "continue"

    graph = StateGraph(AgentState)
    graph.add_node("retrieval", retrieval_node)
    graph.add_node("analysis", analysis_node)
    graph.add_node("action_proposal", action_node)
    graph.add_edge(START, "retrieval")
    graph.add_conditional_edges("retrieval", route, {"continue": "analysis", "failed": END})
    graph.add_conditional_edges("analysis", route, {"continue": "action_proposal", "failed": END})
    graph.add_edge("action_proposal", END)
    return graph.compile()


def run_workflow(query: str, context: Optional[str] = None, request_id: Optional[str] = None, graph=None):
    """Validate a request, run the graph, and validate its final state."""
    request = AgentRequest.from_dict({
        "request_id": request_id or str(uuid.uuid4()),
        "query": query,
        "context": context,
    })
    state = initial_state(request)
    validate_state(state)
    workflow = graph or build_graph()
    result = workflow.invoke(state)
    # Validate the returned shared-state fields before exposing a result.
    final_state = dict(result)
    validate_state(final_state)
    return final_state


if __name__ == "__main__":
    from backend.logging_config import configure_logging

    configure_logging()
    result = run_workflow("How can prompt injection affect multi-agent systems?")
    print({
        "status": result["status"],
        "evidence": [item.__dict__ for item in result.get("evidence", [])],
        "analysis": result.get("analysis"),
        "proposal": result.get("proposal"),
        "errors": [item.to_dict() for item in result.get("errors", [])],
    })
