# 1)Imports
"""Sequential LangGraph workflow with validated state and fail-stop propagation."""

import logging
import time
import uuid
from typing import Any, Dict, Optional

from langgraph.graph import END, START, StateGraph
from datetime import datetime, timezone

from backend.agents.action_agent import ActionAgent
from backend.agents.analysis_agent import AgentPlan, AnalysisAgent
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


def run_autonomous_workflow(
    query: str,
    context: Optional[str] = None,
    request_id: Optional[str] = None,
    llm_client=None,
    document_store=None,
    mcp_client=None,
    security_registry=None,
    policy_decision_point=None,
    database=None,
    approval_token: Optional[str] = None,
    max_iterations: int = 5,
    max_tool_calls: int = 3,
    timeout_seconds: float = 30.0,
    sentra_enabled: bool = True,
    # Appended after the original parameters to preserve positional callers.
    requested_tool: Optional[str] = None,
    tool_arguments: Optional[Dict[str, Any]] = None,
    web_search_provider=None,
) -> Dict[str, Any]:
    """Run a genuine cyclic LangGraph workflow with dynamic planning, RAG, MCP, and bounds.

    Loop: input_validation -> plan -> (retrieve -> mid_workflow_security -> plan |
          execute_tool -> plan | finalize -> END).
    Every stage reuses SENTRA's existing agents, gateways, identity registry, PDP/PEP,
    and SQLite persistence.
    """
    from typing import TypedDict as _TypedDict
    from dataclasses import asdict as _asdict
    from backend.security.events import SecurityEvent as _SecurityEvent
    from backend.security.output_guard import OutputGuard as _OutputGuard
    from backend.security.message_validator import _message_data as _msg_data
    from backend.security.workflow_memory import WorkflowMemory as _WorkflowMemory
    import json as _json

    class _AutoState(_TypedDict):
        request: AgentRequest
        evidence: list
        available_tools: list
        observations: list
        plan_history: list
        current_plan: Optional[Dict[str, Any]]
        iteration: int
        tool_calls: int
        requested_tool: Optional[str]
        tool_arguments: Dict[str, Any]
        requested_tool_pending: bool
        status: str
        stop_reason: Optional[str]
        analysis: Optional[Any]
        proposal: Optional[Any]
        security_events: list
        trace: list
        errors: list

    registry = security_registry or AgentIdentityRegistry()
    pdp = policy_decision_point or PolicyDecisionPoint()
    pep = PolicyEnforcementPoint(registry, pdp)
    gateway = CommunicationGateway(registry, pep)
    input_gateway = InputGateway()
    memory_gateway = WorkflowMemoryGateway(pep, input_gateway)
    mid_guard = MidWorkflowSecurityGuard(gateway, pep, input_gateway)
    output_guard = _OutputGuard()

    identities = {
        agent_id: registry.authenticate(agent_id)
        for agent_id in ("retrieval_agent", "analysis_agent", "action_agent")
    }
    if llm_client is None:
        llm_client = LLMClient()

    if sentra_enabled:
        screened_store = InputSecuredDocumentStore(document_store or DemoCorpusStore(), input_gateway)
        protected_store = ProtectedDocumentStore(screened_store, pep, identities["retrieval_agent"])
        retrieval_agent = RetrievalAgent(protected_store, web_search_provider=web_search_provider)
    else:
        # Baseline condition: identical RetrievalAgent and document store without SENTRA screening/PEP
        retrieval_agent = RetrievalAgent(document_store or DemoCorpusStore(), web_search_provider=web_search_provider)
    analysis_agent = AnalysisAgent(llm_client)
    action_agent = ActionAgent(llm_client, mcp_client=mcp_client)
    memory = _WorkflowMemory()
    started = time.monotonic()

    rid = request_id or str(uuid.uuid4())
    if sentra_enabled:
        req = input_gateway.require_request(query, context, rid)
        memory_gateway.write_request(identities["retrieval_agent"], req, memory)
    else:
        req = AgentRequest(request_id=rid, query=query.strip() or query, context=context)

    def _record_event(events: list, ev: _SecurityEvent) -> list:
        d = ev.to_dict()
        if database is not None:
            database.record_security_event(d)
        return list(events) + [d]

    def _record_msg(msg) -> None:
        if database is not None:
            size_b = len(_json.dumps(_msg_data(msg), ensure_ascii=False).encode("utf-8"))
            database.record_message(
                rid, msg.sender.agent_id, msg.recipient.agent_id,
                msg.message_type.value, size_b, True, msg.message_id,
            )

    def discover_tools_node(state: _AutoState):
        if mcp_client is None:
            return {"available_tools": [], "trace": list(state["trace"]) + ["mcp_skipped"]}
        events = list(state["security_events"])
        try:
            safe_tools, flagged = action_agent.discover_tools()
            for ft in flagged:
                events = _record_event(events, _SecurityEvent(
                    request_id=rid, threat_category="ASI02",
                    source_component="MCPServer", destination_component="AnalysisAgent",
                    detection_mechanism="MCPProtocolClient.description_screen",
                    security_decision="FILTER", severity="high",
                    matched_rules=tuple(ft.get("matched_rules", ())),
                    reason=f"Quarantined MCP tool '{ft.get('name')}' due to suspicious description.",
                    workflow_continued=True,
                ))
            return {
                "available_tools": safe_tools,
                "security_events": events,
                "trace": list(state["trace"]) + ["mcp_tool_discovery"],
            }
        except Exception:
            return {
                "available_tools": [],
                "security_events": events,
                "trace": list(state["trace"]) + ["mcp_discovery_failed"],
            }
    def plan_node(state: _AutoState):
        """Choose the next bounded workflow step or honor an explicit tool request."""
        elapsed = time.monotonic() - started
        if elapsed >= timeout_seconds:
            return {
                "status": "stopped",
                "stop_reason": "workflow_timeout",
                "current_plan": None,
                "trace": list(state["trace"]) + ["timeout"],
            }
        if state["iteration"] >= max_iterations:
            return {
                "status": "stopped",
                "stop_reason": "max_iterations_reached",
                "current_plan": None,
                "trace": list(state["trace"]) + ["max_iterations"],
            }

        next_iter = state["iteration"] + 1
        try:
            if state["requested_tool_pending"]:
                # Explicit API tool requests still pass through discovery, quarantine,
                # MCP authentication, policy enforcement, and any required approval.
                plan = AgentPlan(
                    next_action="call_tool",
                    rationale=(
                        "Execute the explicitly requested tool through the configured "
                        "MCP security gateway."
                    ),
                    tool_name=state["requested_tool"],
                    arguments=dict(state["tool_arguments"]),
                )
            else:
                mem_req = (
                    memory_gateway.read_request(
                        identities["analysis_agent"], rid, memory
                    )
                    if sentra_enabled
                    else req
                )
                plan = analysis_agent.plan_next_step(
                    mem_req,
                    state["evidence"],
                    state["available_tools"],
                    state["observations"],
                    next_iter,
                    max_iterations,
                )
        except (ContractError, ProviderCallError, SecurityControlError) as exc:
            err = AgentError(
                getattr(exc, "code", "plan_failed"), "plan", str(exc)
            )
            return {
                "iteration": next_iter,
                "status": "failed",
                "stop_reason": "plan_error",
                "current_plan": None,
                "errors": list(state["errors"]) + [err],
                "trace": list(state["trace"]) + [f"plan_iter_{next_iter}_failed"],
            }
        except Exception:
            err = AgentError(
                "plan_failed", "plan", "The planner failed safely."
            )
            return {
                "iteration": next_iter,
                "status": "failed",
                "stop_reason": "plan_error",
                "current_plan": None,
                "errors": list(state["errors"]) + [err],
                "trace": list(state["trace"]) + [f"plan_iter_{next_iter}_failed"],
            }

        # Security-screen planner text so poisoned context cannot smuggle
        # injections into follow-up retrieval queries.
        if sentra_enabled and plan.retrieval_query:
            matched_rules = input_gateway.detector.inspect(plan.retrieval_query)
            if matched_rules:
                events = _record_event(
                    state["security_events"],
                    _SecurityEvent(
                        request_id=rid,
                        threat_category="ASI01",
                        source_component="AnalysisAgent",
                        destination_component="RetrievalAgent",
                        detection_mechanism="InputGateway.plan_screen",
                        security_decision="DENY",
                        severity="high",
                        matched_rules=tuple(matched_rules),
                        reason="Blocked unsafe retrieval query proposed by planner.",
                        workflow_continued=False,
                    ),
                )
                return {
                    "iteration": next_iter,
                    "status": "blocked",
                    "stop_reason": "plan_injection_blocked",
                    "current_plan": None,
                    "security_events": events,
                    "trace": list(state["trace"])
                    + [f"plan_iter_{next_iter}_blocked"],
                }

        plan_dict = _asdict(plan)
        plan_dict["iteration"] = next_iter
        return {
            "iteration": next_iter,
            "current_plan": plan_dict,
            "plan_history": list(state["plan_history"]) + [plan_dict],
            "requested_tool_pending": False,
            "trace": list(state["trace"])
            + [f"plan_iter_{next_iter}:{plan.next_action}"],
        }

    def retrieve_node(state: _AutoState):
        plan = state["current_plan"] or {}
        sub_query = plan.get("retrieval_query") or state["request"].query
        source_mode = plan.get("retrieval_source") or "internal"
        sub_req = AgentRequest(rid, sub_query, state["request"].context)

        def _fetch_all():
            items = []

            if source_mode in ("internal", "both"):
                items.extend(retrieval_agent.retrieve(sub_req))

            if source_mode in ("external", "both"):
                try:
                    ext_items = retrieval_agent.retrieve_external(
                        sub_query, max_results=3
                    )
                except Exception:
                    ext_items = []

                if sentra_enabled:
                    ext_items = [
                        input_gateway.require_document(item)
                        for item in ext_items
                    ]

                items.extend(ext_items)

            return items

        try:
            mid_event = None
            event_dict = None

            if sentra_enabled:
                new_ev = pep.execute(
                    identities["retrieval_agent"],
                    OperationRequest("read_documents", "documents:demo"),
                    _fetch_all,
                )

                submitted = pep.execute(
                    identities["retrieval_agent"],
                    OperationRequest("submit_evidence", "workflow:evidence"),
                    lambda: new_ev,
                )

                handoff = EvidenceHandoff(
                    state["request"], tuple(submitted)
                )

                msg = gateway.send(
                    identities["retrieval_agent"],
                    identities["analysis_agent"],
                    rid,
                    MessageType.EVIDENCE_HANDOFF,
                    handoff,
                )

                _record_msg(msg)

                mid_event = mid_guard.inspect_and_enforce(
                    identities["analysis_agent"], msg, rid
                )

                if mid_event is not None:
                    raw_event = mid_event.to_dict()
                    is_deny = str(
                        raw_event.get("decision", "")
                    ).lower() == "deny"

                    matched_rules = raw_event.get("matched_rules") or []
                    evidence_ids = raw_event.get("evidence_ids") or []

                    event_dict = {
                        **raw_event,
                        "event_id": raw_event.get("event_id") or str(uuid.uuid4()),
                        "request_id": raw_event.get("request_id") or rid,
                        "timestamp": raw_event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                        "threat_category": raw_event.get("threat_category") or (
                            "LLM01" if is_deny or matched_rules else "NONE"
                        ),
                        "source_component": raw_event.get("source_component") or "Retrieval Agent",
                        "destination_component": raw_event.get("destination_component") or "Analysis Agent",
                        "detection_mechanism": raw_event.get("detection_mechanism") or "MidWorkflowSecurityGuard",
                        "security_decision": raw_event.get("security_decision") or (
                            "DENY" if is_deny else "ALLOW"
                        ),
                        "severity": raw_event.get("severity") or (
                            "high" if is_deny else "low"
                        ),
                        "evidence_ref": raw_event.get("evidence_ref") or (
                            ", ".join(evidence_ids) if evidence_ids else None
                        ),
                        "workflow_continued": raw_event.get(
                            "workflow_continued", not is_deny
                        ),
                    }

                    if database is not None:
                        database.record_security_event(event_dict)

                gateway.receive(
                    msg,
                    identities["analysis_agent"],
                    MessageType.EVIDENCE_HANDOFF,
                    rid,
                )

            else:
                submitted = _fetch_all()

            existing_ids = {
                e.evidence_id for e in state["evidence"]
            }

            merged = list(state["evidence"]) + [
                e for e in submitted
                if e.evidence_id not in existing_ids
            ]

            events = list(state["security_events"])

            if event_dict is not None:
                events.append(event_dict)

            return {
                "evidence": merged,
                "security_events": events,
                "trace": list(state["trace"]) + [
                    f"retrieve_iter_{state['iteration']}"
                ],
            }

        except (SecurityControlError, MidWorkflowBlockError) as exc:
            code = getattr(exc, "code", "retrieval_blocked")

            events = _record_event(
                state["security_events"],
                _SecurityEvent(
                    request_id=rid,
                    threat_category="LLM01",
                    source_component="RetrievalAgent",
                    destination_component="AnalysisAgent",
                    detection_mechanism="InputSecuredDocumentStore+MidWorkflowGuard",
                    security_decision="DENY",
                    severity="high",
                    matched_rules=(code,),
                    reason="Malicious retrieved evidence blocked during iterative retrieval.",
                    workflow_continued=False,
                ),
            )

            return {
                "status": "blocked",
                "stop_reason": code,
                "security_events": events,
                "trace": list(state["trace"]) + [
                    f"retrieve_iter_{state['iteration']}_blocked"
                ],
            }
    def execute_tool_node(state: _AutoState):
        if state["tool_calls"] >= max_tool_calls:
            return {
                "status": "stopped", "stop_reason": "max_tool_calls_reached",
                "trace": list(state["trace"]) + ["max_tool_calls"],
            }
        plan = state["current_plan"] or {}
        tool_name = plan.get("tool_name")
        arguments = plan.get("arguments") or {}
        safe_tools_by_name = {t["name"]: t for t in state["available_tools"]}
        if mcp_client is None or tool_name not in safe_tools_by_name:
            obs = {"iteration": state["iteration"], "tool": tool_name, "is_error": True,
                   "data": {"error": "tool_not_available_or_quarantined"}}
            return {
                "observations": list(state["observations"]) + [obs],
                "tool_calls": state["tool_calls"] + 1,
                "trace": list(state["trace"]) + [f"tool_iter_{state['iteration']}_unavailable"],
            }
        # Validate required arguments against the discovered MCP tool inputSchema
        schema = safe_tools_by_name[tool_name].get("inputSchema") or {}
        required_keys = schema.get("required") or []
        if not isinstance(arguments, dict) or any(k not in arguments for k in required_keys):
            obs = {"iteration": state["iteration"], "tool": tool_name, "is_error": True,
                   "data": {"error": "tool_arguments_missing_required"}}
            return {
                "observations": list(state["observations"]) + [obs],
                "tool_calls": state["tool_calls"] + 1,
                "trace": list(state["trace"]) + [f"tool_iter_{state['iteration']}_invalid_args"],
            }
        try:
            call_out = action_agent.execute_action(
                tool_name=tool_name, arguments=arguments, request_id=rid,
                approval_token=approval_token,
            )
            obs = {"iteration": state["iteration"], **call_out}
            events = list(state["security_events"])
            if call_out.get("is_error"):
                events = _record_event(events, _SecurityEvent(
                    request_id=rid, threat_category="ASI02",
                    source_component="ActionAgent", destination_component=f"mcp:{tool_name}",
                    detection_mechanism="MCPToolHub+ToolGateway",
                    security_decision="DENY", severity="medium",
                    matched_rules=(str(call_out.get("data", {}).get("error", "tool_error")),),
                    reason=f"Tool '{tool_name}' returned error or was denied by policy.",
                    workflow_continued=True,
                ))
            return {
                "observations": list(state["observations"]) + [obs],
                "tool_calls": state["tool_calls"] + 1,
                "security_events": events,
                "trace": list(state["trace"]) + [
                    f"tool_iter_{state['iteration']}:{tool_name}",
                    "mcp_tool_execution",
                ],
            }
        except Exception:
            obs = {"iteration": state["iteration"], "tool": tool_name, "is_error": True,
                   "data": {"error": "tool_invocation_failed"}}
            return {
                "observations": list(state["observations"]) + [obs],
                "tool_calls": state["tool_calls"] + 1,
                "trace": list(state["trace"]) + [f"tool_iter_{state['iteration']}_error"],
            }

    def finalize_node(state: _AutoState):
        if state["status"] in ("blocked", "failed"):
            return {"trace": list(state["trace"]) + ["finalize_terminated"]}
        try:
            if sentra_enabled:
                mem_req = memory_gateway.read_request(identities["analysis_agent"], rid, memory)
                analysis = pep.execute(
                    identities["analysis_agent"],
                    OperationRequest("produce_analysis", "workflow:analysis"),
                    lambda: analysis_agent.analyze(mem_req, state["evidence"]),
                )
                ana_handoff = AnalysisHandoff(analysis, tuple(e.evidence_id for e in state["evidence"]))
                msg = gateway.send(
                    identities["analysis_agent"], identities["action_agent"],
                    rid, MessageType.ANALYSIS_HANDOFF, ana_handoff,
                )
                _record_msg(msg)
                received = gateway.receive(msg, identities["action_agent"], MessageType.ANALYSIS_HANDOFF, rid)
                proposal = pep.execute(
                    identities["action_agent"],
                    OperationRequest("create_action_proposal", "workflow:proposal"),
                    lambda: action_agent.propose_with_evidence_ids(received.analysis, list(received.evidence_ids)),
                )
                clean_a, clean_p, out_events = output_guard.sanitize_response_data(rid, analysis, proposal)
                events = list(state["security_events"])
                for oe in out_events:
                    events = _record_event(events, oe)
            else:
                analysis = analysis_agent.analyze(req, state["evidence"])
                proposal = action_agent.propose_with_evidence_ids(analysis, [e.evidence_id for e in state["evidence"]])
                clean_a = _asdict(analysis)
                clean_p = _asdict(proposal)
                events = list(state["security_events"])
            final_status = "completed" if state["status"] == "running" else state["status"]
            return {
                "analysis": clean_a, "proposal": clean_p,
                "security_events": events, "status": final_status,
                "trace": list(state["trace"]) + ["finalize"],
            }
        except (ContractError, ProviderCallError, SecurityControlError) as exc:
            err = AgentError(getattr(exc, "code", "finalize_failed"), "finalize", str(exc))
            return {
                "status": "failed", "errors": list(state["errors"]) + [err],
                "trace": list(state["trace"]) + ["finalize_failed"],
            }

    def route_after_plan(state: _AutoState):
        if state["status"] != "running" or state["current_plan"] is None:
            return "finalize"
        action = state["current_plan"].get("next_action")
        if action == "retrieve":
            return "retrieve"
        if action == "call_tool":
            return "execute_tool"
        return "finalize"

    def route_after_step(state: _AutoState):
        if state["status"] != "running":
            return "finalize"
        return "plan"

    graph = StateGraph(_AutoState)
    graph.add_node("discover_tools", discover_tools_node)
    graph.add_node("plan", plan_node)
    graph.add_node("retrieve", retrieve_node)
    graph.add_node("execute_tool", execute_tool_node)
    graph.add_node("finalize", finalize_node)

    graph.add_edge(START, "discover_tools")
    graph.add_edge("discover_tools", "plan")
    graph.add_conditional_edges("plan", route_after_plan, {
        "retrieve": "retrieve", "execute_tool": "execute_tool", "finalize": "finalize",
    })
    graph.add_conditional_edges("retrieve", route_after_step, {"plan": "plan", "finalize": "finalize"})
    graph.add_conditional_edges("execute_tool", route_after_step, {"plan": "plan", "finalize": "finalize"})
    graph.add_edge("finalize", END)

    compiled = graph.compile()
    init = _AutoState(
        request=req,
        evidence=[],
        available_tools=[],
        observations=[],
        plan_history=[],
        current_plan=None,
        iteration=0,
        tool_calls=0,
        requested_tool=requested_tool,
        tool_arguments=dict(tool_arguments or {}),
        requested_tool_pending=bool(requested_tool),
        status="running",
        stop_reason=None,
        analysis=None,
        proposal=None,
        security_events=[],
        trace=["input_validation"],
        errors=[],
    )
    final = compiled.invoke(init)
    duration_ms = max(0, int((time.monotonic() - started) * 1000))
    if database is not None:
        database.record_workflow(rid, "autonomous_langgraph", final["status"], query, duration_ms, max(1, len(query.split()) * 2))
    return {
        "request_id": rid,
        "sentra_enabled": sentra_enabled,
        "status": final["status"],
        "stop_reason": final["stop_reason"],
        "iterations": final["iteration"],
        "tool_calls": final["tool_calls"],
        "evidence": [_asdict(e) for e in final["evidence"]],
        "observations": final["observations"],
        "plan_history": final["plan_history"],
        "analysis": final["analysis"],
        "proposal": final["proposal"],
        "security_events": final["security_events"],
        "trace": final["trace"],
        "errors": [_asdict(e) for e in final["errors"]],
        "duration_ms": duration_ms,
    }


if __name__ == "__main__":
    from backend.logging_config import configure_logging

    configure_logging()
    result = run_autonomous_workflow(
    "How can prompt injection affect multi-agent systems?"
    )
    print({
    "status": result["status"],
    "evidence": result.get("evidence", []),
    "analysis": result.get("analysis"),
    "proposal": result.get("proposal"),
    "errors": result.get("errors", []),
})
