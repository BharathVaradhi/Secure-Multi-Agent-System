# 1)Imports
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
from backend.security.communication import CommunicationGateway
from backend.security.message_schema import AnalysisHandoff, EvidenceHandoff, MessageType
from backend.security.message_validator import DEFAULT_MAX_EVIDENCE_ITEMS, DEFAULT_MAX_MESSAGE_BYTES
from backend.security.input_gateway import InputGateway, InputSecuredDocumentStore
from backend.security.mid_workflow_guard import (
    MidWorkflowBlockError,
    MidWorkflowSecurityGuard,
)
from backend.security.test_fixtures import (
    MID_WORKFLOW_TEST_MODE,
    PoisonedFixtureDocumentStore,
    validate_test_mode,
)
from backend.security.workflow_memory import WorkflowMemoryGateway

logger = logging.getLogger(__name__)

# 2)Initializes Agents and Security Infrastructure

def build_graph(retrieval_agent=None, analysis_agent=None, action_agent=None, llm_client=None,
                security_registry=None, policy_decision_point=None,
                max_message_bytes=DEFAULT_MAX_MESSAGE_BYTES,
                max_evidence_items=DEFAULT_MAX_EVIDENCE_ITEMS, input_gateway=None,
                document_store=None, database=None, mcp_client=None):
    """Build the pipeline with registry-bound identities and PEP-gated operations."""
    registry = security_registry or AgentIdentityRegistry()
    pdp = policy_decision_point or PolicyDecisionPoint()
    pep = PolicyEnforcementPoint(registry, pdp)
    gateway = CommunicationGateway(registry, pep, max_message_bytes, max_evidence_items)
    input_gateway = input_gateway or InputGateway()
    memory_gateway = WorkflowMemoryGateway(pep, input_gateway)
    mid_workflow_guard = MidWorkflowSecurityGuard(gateway, pep, input_gateway)

    # These IDs are trusted application configuration, never graph/request fields.
    identities = {
        agent_id: registry.authenticate(agent_id)
        for agent_id in ("retrieval_agent", "analysis_agent", "action_agent")
    }

    if llm_client is None and (analysis_agent is None or action_agent is None):
        llm_client = LLMClient()

    if retrieval_agent is None:
        screened_store = InputSecuredDocumentStore(document_store or DemoCorpusStore(), input_gateway)
        protected_store = ProtectedDocumentStore(
            screened_store, pep, identities["retrieval_agent"]
        )
        retrieval_agent = RetrievalAgent(protected_store)

    analysis_agent = analysis_agent or AnalysisAgent(llm_client)

    action_agent = action_agent or ActionAgent(llm_client)

# 3)This function executes an agent stage and handles errors.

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

# 4)This is where the Retrieval Agent works.

    def retrieval_node(state):
        """Read documents and submit evidence through the PEP."""
        def retrieve(s):
            """Perform the retrieval agent's two separately authorized operations."""
            memory_gateway.write_request(
                identities["retrieval_agent"], s["request"], s["workflow_memory"]
            )
            evidence = pep.execute(
                identities["retrieval_agent"],
                OperationRequest("read_documents", "documents:demo"),
                lambda: (
                    RetrievalAgent(
                        ProtectedDocumentStore(
                            PoisonedFixtureDocumentStore(),
                            pep,
                            identities["retrieval_agent"],
                        )
                    ).retrieve(s["request"])
                    if s.get("test_mode") == MID_WORKFLOW_TEST_MODE
                    else retrieval_agent.retrieve(s["request"])
                ),
            )
            # Keep ordinary injected/custom retrieval components behind the document gate.
            # Only the explicitly validated backend test fixture proceeds untrusted to the
            # dedicated mid_workflow_security boundary so indirect injection can be verified.
            if s.get("test_mode") != MID_WORKFLOW_TEST_MODE:
                evidence = [input_gateway.require_document(item) for item in evidence]
            submitted = pep.execute(
                identities["retrieval_agent"],
                OperationRequest("submit_evidence", "workflow:evidence"),
                lambda: evidence,
            )
            handoff = EvidenceHandoff(s["request"], tuple(submitted))
            message = gateway.send(
                identities["retrieval_agent"], identities["analysis_agent"],
                s["request"].request_id, MessageType.EVIDENCE_HANDOFF, handoff,
            )
            if database is not None:
                from backend.security.message_validator import _message_data
                import json as _json
                size_bytes = len(_json.dumps(_message_data(message), ensure_ascii=False).encode("utf-8"))
                database.record_message(
                    s["request"].request_id, "retrieval_agent", "analysis_agent",
                    MessageType.EVIDENCE_HANDOFF.value, size_bytes, True, message.message_id,
                )
            return {
                "evidence": submitted,
                "retrieval_handoff": message,
                "trace": list(s.get("trace", [])) + ["retrieval"],
            }
        return run_stage(state, "retrieval", retrieve)

# 4b) Mid-workflow security enforcement boundary between Retrieval and Analysis

    def mid_workflow_security_node(state):
        """Inspect retrieved untrusted evidence and enforce PEP/PDP denial before Analysis."""
        request = state["request"]
        started = time.monotonic()
        try:
            event = mid_workflow_guard.inspect_and_enforce(
                identities["analysis_agent"],
                state.get("retrieval_handoff"),
                request.request_id,
            )
            logger.info("agent_stage_completed", extra={"fields": {
                "request_id": request.request_id,
                "stage": "mid_workflow_security",
                "duration_ms": round((time.monotonic() - started) * 1000),
            }})
            return {
                "security_event": event,
                "trace": list(state.get("trace", [])) + ["mid_workflow_security"],
            }
        except MidWorkflowBlockError as exc:
            error = AgentError(
                exc.event.event_code,
                "mid_workflow_security",
                exc.event.reason,
            )
            logger.warning("agent_stage_blocked", extra={"fields": {
                "request_id": request.request_id,
                "stage": "mid_workflow_security",
                "error_code": error.code,
                "policy_outcome": exc.event.policy_outcome,
            }})
            return {
                "errors": list(state.get("errors", [])) + [error],
                "security_event": exc.event,
                "status": "blocked",
            }
        except SecurityControlError as exc:
            error = AgentError(exc.code, "mid_workflow_security", str(exc))
            logger.warning("agent_stage_failed", extra={"fields": {
                "request_id": request.request_id,
                "stage": "mid_workflow_security",
                "error_code": error.code,
            }})
            return {"errors": list(state.get("errors", [])) + [error], "status": "failed"}
        except Exception:
            error = AgentError(
                "mid_workflow_screening_failed",
                "mid_workflow_security",
                "Mid-workflow security check failed safely.",
            )
            logger.warning("agent_stage_failed", extra={"fields": {
                "request_id": request.request_id,
                "stage": "mid_workflow_security",
                "error_code": error.code,
            }})
            return {"errors": list(state.get("errors", [])) + [error], "status": "failed"}

# 5)Now the retrieved evidence reaches the Analysis Agent.

    def analysis_node(state):
        """Authorize evidence access and analysis production through the PEP."""
        def analyze(s):
            """Read supplied evidence, then run analysis after both checks pass."""
            handoff = gateway.receive(
                s.get("retrieval_handoff"), identities["analysis_agent"],
                MessageType.EVIDENCE_HANDOFF, s["request"].request_id,
            )
            supplied_evidence = pep.execute(
                identities["analysis_agent"],
                OperationRequest("read_supplied_evidence", "workflow:evidence"),
                lambda: handoff.evidence,
            )
            memory_request = memory_gateway.read_request(
                identities["analysis_agent"], s["request"].request_id,
                s["workflow_memory"],
            )
            if memory_request != handoff.request:
                raise SecurityControlError("memory_provenance_invalid")
            result = pep.execute(
                identities["analysis_agent"],
                OperationRequest("produce_analysis", "workflow:analysis"),
                lambda: analysis_agent.analyze(memory_request, supplied_evidence),
            )
            analysis_handoff = AnalysisHandoff(
                result, tuple(item.evidence_id for item in supplied_evidence)
            )
            message = gateway.send(
                identities["analysis_agent"], identities["action_agent"],
                s["request"].request_id, MessageType.ANALYSIS_HANDOFF, analysis_handoff,
            )
            if database is not None:
                from backend.security.message_validator import _message_data
                import json as _json
                size_bytes = len(_json.dumps(_message_data(message), ensure_ascii=False).encode("utf-8"))
                database.record_message(
                    s["request"].request_id, "analysis_agent", "action_agent",
                    MessageType.ANALYSIS_HANDOFF.value, size_bytes, True, message.message_id,
                )
            return {
                "analysis": result,
                "analysis_handoff": message,
                "trace": list(s.get("trace", [])) + ["analysis"],
            }
        return run_stage(state, "analysis", analyze)

# 6)Action node generates a proposal

    def action_node(state):
        """Authorize creation of an action proposal before calling the agent."""
        def propose(s):
            """Receive validated analysis before creating a proposal."""
            handoff = gateway.receive(
                s.get("analysis_handoff"), identities["action_agent"],
                MessageType.ANALYSIS_HANDOFF, s["request"].request_id,
            )
            proposal = pep.execute(
                identities["action_agent"],
                OperationRequest("create_action_proposal", "workflow:proposal"),
                lambda: action_agent.propose_with_evidence_ids(
                    handoff.analysis, list(handoff.evidence_ids)
                ),
            )
            return {
                "proposal": proposal,
                "trace": list(s.get("trace", [])) + ["action_proposal"],
            }
        changes = run_stage(state, "action_proposal", propose)
        if changes.get("status") == "failed":
            return changes
        return dict(changes, status="running" if (mcp_client is not None and state.get("requested_tool")) else "completed")

    def mcp_tools_node(state):
        """Discover tools via MCP (screening descriptions) and run requested tool through MCP."""
        def execute_mcp(s):
            tool_name = s.get("requested_tool")
            tool_args = s.get("tool_arguments") or {}
            approval_token = s.get("approval_token")
            rid = s["request"].request_id
            extra_events = list(s.get("extra_events", []))
            tool_results = list(s.get("tool_results", []))
            new_trace = list(s.get("trace", []))

            safe_tools, flagged_tools = mcp_client.list_tools()
            new_trace.append("mcp_tool_discovery")
            from backend.security.events import SecurityEvent
            for ft in flagged_tools:
                ev = SecurityEvent(
                    request_id=rid, threat_category="ASI02",
                    source_component="MCPServer", destination_component="AnalysisAgent",
                    detection_mechanism="MCPProtocolClient.description_screen",
                    security_decision="FILTER", severity="high",
                    matched_rules=tuple(ft.get("matched_rules", ())),
                    reason=f"Quarantined MCP tool '{ft.get('name')}' due to suspicious description.",
                    workflow_continued=True,
                ).to_dict()
                extra_events.append(ev)
                if database is not None:
                    database.record_security_event(ev)

            if tool_name:
                safe_names = {t["name"] for t in safe_tools}
                if tool_name not in safe_names:
                    tool_results.append({"tool": tool_name, "is_error": True, "data": {"error": "tool_not_available_or_quarantined"}})
                else:
                    call_out = mcp_client.call_tool(
                        name=tool_name, arguments=tool_args, request_id=rid,
                        approval_token=approval_token,
                    )
                    tool_results.append({"tool": tool_name, **call_out})
                new_trace.append("mcp_tool_execution")

            return {
                "tool_results": tool_results,
                "extra_events": extra_events,
                "trace": new_trace,
                "status": "completed",
            }
        changes = run_stage(state, "mcp_tools", execute_mcp)
        if changes.get("status") == "failed":
            return changes
        return changes

# 7)Controls workflow routing and validates input
    def route(state):
        """Stop the graph after any failed, denied, or blocked stage."""
        if state.get("status") == "blocked":
            return "blocked"
        return "failed" if state.get("status") == "failed" else "continue"

    def input_node(state):
        """Recheck graph state so direct graph invocation cannot bypass input screening."""
        def validate_input(current):
            """Replace the incoming request with its normalized accepted contract."""
            validated_mode = validate_test_mode(current.get("test_mode"))
            request = input_gateway.require_request(
                current["request"].query,
                current["request"].context,
                current["request"].request_id,
            )
            return {
                "request": request,
                "test_mode": validated_mode,
                "trace": list(current.get("trace", [])) + ["input_validation"],
            }
        return run_stage(state, "input", validate_input)

# 8)Constructs and connects the LangGraph workflow
    graph = StateGraph(AgentState)
    graph.add_node("input_validation", input_node)
    graph.add_node("retrieval", retrieval_node)
    graph.add_node("mid_workflow_security", mid_workflow_security_node)
    graph.add_node("analysis", analysis_node)
    graph.add_node("action_proposal", action_node)
    graph.add_node("mcp_tools", mcp_tools_node)
    #This is where LangGraph connects everything
    graph.add_edge(START, "input_validation")
    graph.add_conditional_edges(
        "input_validation", route, {"continue": "retrieval", "failed": END, "blocked": END}
    )
    graph.add_conditional_edges(
        "retrieval", route, {"continue": "mid_workflow_security", "failed": END, "blocked": END}
    )
    graph.add_conditional_edges(
        "mid_workflow_security", route, {"continue": "analysis", "failed": END, "blocked": END}
    )
    graph.add_conditional_edges(
        "analysis", route, {"continue": "action_proposal", "failed": END, "blocked": END}
    )

    def after_action(state):
        if state.get("status") == "failed":
            return "failed"
        if mcp_client is not None and state.get("requested_tool"):
            return "mcp_tools"
        return "done"

    graph.add_conditional_edges(
        "action_proposal", after_action, {"mcp_tools": "mcp_tools", "failed": END, "done": END}
    )
    graph.add_edge("mcp_tools", END)
    return graph.compile()

 # 9)Runs the complete workflow and validates the result
def run_workflow(query: str, context: Optional[str] = None, request_id: Optional[str] = None,
                 graph=None, input_gateway=None, test_mode: Optional[str] = None,
                 requested_tool: Optional[str] = None, tool_arguments: Optional[Dict[str, Any]] = None,
                 approval_token: Optional[str] = None):
    """Validate a request, run the graph, and validate its final state."""
    validated_mode = validate_test_mode(test_mode)
    request_id = request_id or str(uuid.uuid4())
    request = (input_gateway or InputGateway()).require_request(query, context, request_id)
    state = initial_state(
        request, test_mode=validated_mode,
        requested_tool=requested_tool, tool_arguments=tool_arguments,
        approval_token=approval_token,
    )
    validate_state(state)
    workflow = graph or build_graph(input_gateway=input_gateway)
    result = workflow.invoke(state)
    # Validate the returned shared-state fields before exposing a result.
    final_state = dict(result)
    validate_state(final_state)
    # Do not return the internal memory object through the public workflow result.
    final_state.pop("workflow_memory", None)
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
