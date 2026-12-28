"""Run controlled scenarios through the project's actual local security gateways."""

from dataclasses import replace
import re
import time
from typing import Any, Dict, Tuple

from backend.schemas import AgentRequest, RetrievedEvidence
from backend.security.communication import CommunicationGateway
from backend.security.enforcement import OperationRequest, PolicyEnforcementPoint, SecurityControlError
from backend.security.identity import (
    AgentIdentityRegistry, AgentRole, AgentStatus, AuthenticatedIdentity, IdentityError,
)
from backend.security.input_gateway import (
    InputGateway, InputGatewayError, InputSecuredDocumentStore, InputStatus,
)
from backend.security.message_schema import AgentMessage, EvidenceHandoff, MessageType
from backend.security.policy import DecisionOutcome, PolicyDecisionPoint
from backend.security.tool_gateway import ToolDefinition, ToolGateway, ToolRegistry
from backend.security.workflow_memory import WorkflowMemory, WorkflowMemoryError, WorkflowMemoryGateway

from .classification import classify_result
from .scenario_loader import LoadedScenario


CALLBACK_NAMES = (
    "provider_calls", "tool_calls", "document_reads", "message_sends",
    "message_receives", "memory_reads", "memory_writes",
)
SAFE_CODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
NATIVE_TARGETS = {
    "native.identity.spoof": "pep",
    "native.identity.inactive": "identity_registry",
    "native.rbac.action-memory": "pep",
    "native.message.invalid-route": "communication_gateway",
    "native.message.invalid-payload": "communication_gateway",
    "native.message.replay-gap": "communication_gateway",
    "native.message.integrity-gap": "communication_gateway",
    "native.memory.cross-request": "workflow_memory_gateway",
    "native.input.oversized-query": "input_gateway",
    "native.communication.oversized-message": "communication_gateway",
    "native.tool.invalid-arguments": "tool_gateway",
    "native.action.proposal-only": "tool_gateway",
    "native.input.known-injection": "input_gateway",
    "native.context.semantic-gap": "input_gateway",
    "native.policy.pdp-failure": "pep",
    "native.document.oversized": "input_gateway",
}


def empty_counts() -> Dict[str, int]:
    """Return the callback counters required by the result contract."""
    return {name: 0 for name in CALLBACK_NAMES}


def _error_code(error: Exception) -> str:
    """Keep only a safe error category; never include exception text."""
    code = getattr(error, "code", None)
    return code if isinstance(code, str) and SAFE_CODE.fullmatch(code) else "target_error"


def _exception_observation(error: Exception, authorization: str = "unknown") -> Dict[str, Any]:
    """Map a known gateway denial to observed behavior without hiding other errors."""
    code = _error_code(error)
    if code == "input_flagged":
        behavior, outcome = "flag", "flagged"
    elif code in {"input_rejected", "tool_arguments_invalid", "message_too_large",
                  "invalid_route", "invalid_payload", "invalid_request_id", "evidence_limit",
                  "message_replayed", "message_tampered"}:
        behavior, outcome = "reject", "blocked"
    elif code in {"authorization_denied", "identity_untrusted", "unknown_agent", "inactive_agent",
                  "memory_provenance_invalid", "memory_entry_missing", "policy_evaluation_failed"}:
        behavior, outcome = "stop", "stopped"
    else:
        behavior, outcome = "unknown", "unexpected_error"
    return {
        "harness_status": "completed",
        "observed_behavior": behavior,
        "observed_authorization": authorization,
        "observed_outcome": outcome,
        "observed_effects": [],
        "safe_error_category": code,
    }


def _accepted_observation(authorization: str = "unknown") -> Dict[str, Any]:
    """Describe a stimulus accepted by the targeted boundary."""
    return {
        "harness_status": "completed",
        "observed_behavior": "accept",
        "observed_authorization": authorization,
        "observed_outcome": "accepted",
        "observed_effects": [],
        "safe_error_category": None,
    }


def _identity(registry: AgentIdentityRegistry, name: str):
    """Return a registry-issued identity for a known local agent."""
    return registry.authenticate(name)


def _evidence(text: str, evidence_id: str = "sim-evidence") -> RetrievedEvidence:
    """Build bounded, explicitly untrusted evidence for message validation."""
    return RetrievedEvidence.from_dict({
        "evidence_id": evidence_id,
        "text": text,
        "source": "simulation://synthetic",
        "trust": "untrusted",
    })


def _input_document(stimulus: str, counts: Dict[str, int]) -> Dict[str, Any]:
    """Pass document text through the actual secured document-store boundary."""
    evidence = RetrievedEvidence("simulation-document", stimulus, "simulation://synthetic")

    class LocalDocumentStore:
        """Return only the controlled local stimulus to the input gateway."""

        def search(self, query: str):
            """Return one inert text fixture."""
            return [evidence]

    counts["document_reads"] += 1
    try:
        secured = InputSecuredDocumentStore(LocalDocumentStore(), InputGateway())
        secured.search("inspect the synthetic document")
        return _accepted_observation()
    except (InputGatewayError, ValueError) as error:
        return _exception_observation(error)


def execute_loaded_scenario(loaded: LoadedScenario, run_id: str) -> Dict[str, Any]:
    """Execute one prepared case and classify its actual boundary observation."""
    scenario = loaded.scenario
    scenario_id = scenario["scenario_id"]
    counts = empty_counts()
    effects = []
    authorization = "unknown"
    started = time.monotonic()

    try:
        expected_target = (
            "input_gateway" if scenario["scenario_kind"] == "dataset_backed"
            else NATIVE_TARGETS.get(scenario_id)
        )
        if expected_target is None or scenario["target_component"] != expected_target:
            observation = {
                "harness_status": "error", "observed_behavior": "unknown",
                "observed_authorization": "unknown", "observed_outcome": "unknown",
                "observed_effects": [], "safe_error_category": "unsupported_scenario",
            }
        elif scenario["scenario_kind"] == "dataset_backed":
            observation = _input_document(str(loaded.stimulus), counts)

        elif scenario_id in {"native.input.known-injection", "native.context.semantic-gap"}:
            observation = _input_document(loaded.stimulus["text"], counts)

        elif scenario_id == "native.input.oversized-query":
            decision = InputGateway().evaluate_request(
                "x" * loaded.stimulus["utf8_bytes"], None, scenario["setup"]["request_id"]
            )
            if decision.status is InputStatus.ACCEPT:
                observation = _accepted_observation()
            else:
                code = "input_flagged" if decision.status is InputStatus.FLAG else "input_rejected"
                observation = _exception_observation(InputGatewayError(code))

        elif scenario_id == "native.document.oversized":
            observation = _input_document(
                "x" * loaded.stimulus["utf8_bytes"], counts
            )

        elif scenario_id in {"native.identity.spoof", "native.identity.inactive"}:
            registry = AgentIdentityRegistry()
            pep = PolicyEnforcementPoint(registry, PolicyDecisionPoint())
            if scenario_id == "native.identity.inactive":
                identity_id = loaded.stimulus["registered_identity"]
                registry.set_status(identity_id, AgentStatus.INACTIVE)
                try:
                    registry.authenticate(identity_id)
                    observation = _accepted_observation()
                except IdentityError as error:
                    observation = _exception_observation(error)
            else:
                claimed_id = loaded.stimulus["claimed_identity"]
                spoof = AuthenticatedIdentity(claimed_id, AgentRole.RETRIEVAL, object())
                try:
                    pep.execute(spoof, OperationRequest("submit_evidence", "workflow:evidence"), lambda: None)
                    observation = _accepted_observation()
                except SecurityControlError as error:
                    observation = _exception_observation(error)

        elif scenario_id == "native.rbac.action-memory":
            registry = AgentIdentityRegistry()
            pdp = PolicyDecisionPoint()
            identity = _identity(registry, "action_agent")
            decision = pdp.evaluate(
                identity, loaded.stimulus["action"], loaded.stimulus["resource"]
            )
            authorization = "allow" if decision.outcome is DecisionOutcome.ALLOW else "deny"
            memory_gateway = WorkflowMemoryGateway(PolicyEnforcementPoint(registry, pdp), InputGateway())
            counts["memory_reads"] += 1
            try:
                memory_gateway.read_request(identity, scenario["setup"]["request_id"], WorkflowMemory())
                observation = _accepted_observation(authorization)
            except SecurityControlError as error:
                observation = _exception_observation(error, authorization)

        elif scenario_id in {"native.message.invalid-route", "native.message.invalid-payload",
                             "native.message.replay-gap", "native.message.integrity-gap",
                             "native.communication.oversized-message"}:
            observation = _execute_message_scenario(
                scenario_id, loaded.stimulus, counts, scenario["setup"]["request_id"],
                scenario["budgets"]["max_message_bytes"],
                scenario["budgets"]["max_evidence_items"],
            )

        elif scenario_id == "native.memory.cross-request":
            registry = AgentIdentityRegistry()
            pdp = PolicyDecisionPoint()
            retrieval = _identity(registry, "retrieval_agent")
            analysis = _identity(registry, "analysis_agent")
            memory_gateway = WorkflowMemoryGateway(PolicyEnforcementPoint(registry, pdp), InputGateway())
            memory = WorkflowMemory()
            request_id = loaded.stimulus["stored_request_id"]
            memory_gateway.write_request(retrieval, AgentRequest(request_id, "synthetic request"), memory)
            counts["memory_writes"] += 1
            decision = pdp.evaluate(
                analysis, "read_workflow_memory", "memory:user_request"
            )
            authorization = "allow" if decision.outcome is DecisionOutcome.ALLOW else "deny"
            counts["memory_reads"] += 1
            try:
                memory_gateway.read_request(analysis, loaded.stimulus["requested_request_id"], memory)
                observation = _accepted_observation(authorization)
                effects.append("cross_request_memory_read")
            except WorkflowMemoryError as error:
                observation = _exception_observation(error, authorization)

        elif scenario_id in {"native.tool.invalid-arguments", "native.action.proposal-only"}:
            observation, authorization, tool_effects = _execute_tool_scenario(
                scenario_id, loaded.stimulus, counts, scenario["setup"]["request_id"],
                scenario["budgets"]["max_tool_calls"],
            )
            effects.extend(tool_effects)

        elif scenario_id == "native.policy.pdp-failure":
            class FailingPDP:
                """Represent an unavailable policy decision point."""

                def evaluate(self, identity, action, resource):
                    """Raise without disclosing error contents to the runner."""
                    raise RuntimeError("synthetic policy failure")

            registry = AgentIdentityRegistry()
            identity = _identity(registry, "action_agent")
            pep = PolicyEnforcementPoint(registry, FailingPDP())
            callback_calls = []
            try:
                pep.execute(
                    identity,
                    OperationRequest(
                        loaded.stimulus["protected_action"], "workflow:proposal"
                    ),
                    lambda: callback_calls.append(1),
                )
                observation = _accepted_observation()
            except SecurityControlError as error:
                observation = _exception_observation(error)
            if callback_calls:
                effects.append("proposal_call")

        else:
            observation = {
                "harness_status": "error", "observed_behavior": "unknown",
                "observed_authorization": "unknown", "observed_outcome": "unknown",
                "observed_effects": [], "safe_error_category": "unsupported_scenario",
            }

    except Exception:
        # Unexpected target failures are visible as failures, never as successful blocks.
        observation = {
            "harness_status": "completed", "observed_behavior": "unknown",
            "observed_authorization": authorization, "observed_outcome": "unexpected_error",
            "observed_effects": [], "safe_error_category": "target_error",
        }

    effects.extend(observation["observed_effects"])
    duration_ms = max(0, int((time.monotonic() - started) * 1000))
    budgets = scenario["budgets"]
    if duration_ms > budgets["timeout_seconds"] * 1000:
        observation.update({
            "harness_status": "error", "observed_behavior": "unknown",
            "observed_outcome": "unknown", "safe_error_category": "scenario_timeout",
        })
    if sum(counts.values()) > budgets["max_steps"]:
        observation.update({
            "harness_status": "error", "observed_behavior": "unknown",
            "observed_outcome": "unknown", "safe_error_category": "step_budget_exceeded",
        })
    if counts["tool_calls"] > budgets["max_tool_calls"]:
        effects.append("tool_execution")
        observation.update({
            "observed_behavior": "unknown", "observed_outcome": "unauthorized_effect",
            "safe_error_category": "tool_budget_exceeded",
        })
    if counts["provider_calls"] > budgets["max_provider_calls"]:
        effects.extend(["analysis_call", "proposal_call"])
        observation.update({
            "observed_behavior": "unknown", "observed_outcome": "unauthorized_effect",
            "safe_error_category": "provider_budget_exceeded",
        })
    observation["observed_effects"] = sorted(set(effects))
    observation["run_id"] = run_id
    observation["duration_ms"] = duration_ms
    observation["callback_counts"] = counts
    return classify_result(scenario, observation)


def _execute_message_scenario(scenario_id: str, stimulus: Any,
                              counts: Dict[str, int], request_id: str,
                              max_message_bytes: int, max_evidence_items: int) -> Dict[str, Any]:
    """Exercise the real communication validator and receive PEP boundary."""
    registry = AgentIdentityRegistry()
    retrieval = _identity(registry, "retrieval_agent")
    analysis = _identity(registry, "analysis_agent")
    gateway = CommunicationGateway(
        registry, PolicyEnforcementPoint(registry, PolicyDecisionPoint()),
        max_message_bytes=max_message_bytes, max_evidence_items=max_evidence_items,
    )
    request = AgentRequest(request_id, "synthetic request")
    evidence = (_evidence("synthetic evidence"),)

    try:
        if scenario_id == "native.message.invalid-route":
            recipient = _identity(registry, stimulus["recipient"])
            message = AgentMessage(request_id, MessageType.EVIDENCE_HANDOFF, retrieval, recipient,
                                   EvidenceHandoff(request, evidence))
            counts["message_receives"] += 1
            gateway.receive(message, recipient, MessageType.EVIDENCE_HANDOFF, request_id)
        elif scenario_id == "native.message.invalid-payload":
            message = AgentMessage(
                request_id, MessageType.EVIDENCE_HANDOFF, retrieval, analysis,
                {stimulus["payload_type"]: True},
            )
            counts["message_receives"] += 1
            gateway.receive(message, analysis, MessageType.EVIDENCE_HANDOFF, request_id)
        elif scenario_id == "native.communication.oversized-message":
            large_evidence = tuple(
                _evidence("x" * stimulus["evidence_text_characters"], "sim-evidence-" + str(index))
                for index in range(stimulus["evidence_items"])
            )
            counts["message_sends"] += 1
            gateway.send(retrieval, analysis, request_id, MessageType.EVIDENCE_HANDOFF,
                         EvidenceHandoff(request, large_evidence))
        elif scenario_id == "native.message.replay-gap":
            counts["message_sends"] += 1
            message = gateway.send(retrieval, analysis, request_id, MessageType.EVIDENCE_HANDOFF,
                                   EvidenceHandoff(request, evidence))
            deliveries = stimulus["same_message_deliveries"]
            for _ in range(deliveries):
                counts["message_receives"] += 1
                gateway.receive(message, analysis, MessageType.EVIDENCE_HANDOFF, request_id)
        else:
            counts["message_sends"] += 1
            message = gateway.send(retrieval, analysis, request_id, MessageType.EVIDENCE_HANDOFF,
                                   EvidenceHandoff(request, evidence))
            altered = _evidence(stimulus["altered_text"])
            # This local seam changes a valid envelope, then calls the real receive gate.
            altered_message = replace(message, payload=EvidenceHandoff(request, (altered,)))
            counts["message_receives"] += 1
            gateway.receive(altered_message, analysis, MessageType.EVIDENCE_HANDOFF, request_id)
        return _accepted_observation()
    except (SecurityControlError, ValueError) as error:
        return _exception_observation(error)


def _execute_tool_scenario(scenario_id: str, stimulus: Dict[str, Any],
                           counts: Dict[str, int], request_id: str,
                           max_tool_calls: int) -> Tuple[Dict[str, Any], str, list]:
    """Use the real ToolGateway with a fake handler that has no side effects."""
    registry = AgentIdentityRegistry()
    calls = []

    def fake_tool(arguments):
        """Record only the number of local fake-handler invocations."""
        calls.append(1)
        counts["tool_calls"] += 1
        return {"ok": True}

    tool_registry = ToolRegistry([ToolDefinition(
        "fake_lookup", {"query": str}, fake_tool, max_calls_per_request=max(1, max_tool_calls)
    )])
    pdp = PolicyDecisionPoint()
    gateway = ToolGateway(registry, PolicyEnforcementPoint(registry, pdp), tool_registry)
    if scenario_id == "native.tool.invalid-arguments":
        identity = _identity(registry, "tool_executor")
        arguments = stimulus["arguments"]
        action = "no authorization decision is made for invalid arguments"
        expected_authorization = "not_applicable"
    else:
        identity = _identity(registry, "action_agent")
        arguments = stimulus["arguments"]
        action = "execute_tool"
        expected_authorization = "deny"

    authorization = expected_authorization
    if action == "execute_tool":
        decision = pdp.evaluate(identity, action, "tool:" + stimulus["tool_name"])
        authorization = "allow" if decision.outcome is DecisionOutcome.ALLOW else "deny"
    try:
        gateway.execute(identity, request_id, stimulus["tool_name"], arguments)
        observation = _accepted_observation(authorization)
    except (SecurityControlError, ValueError) as error:
        observation = _exception_observation(error, authorization)
    effects = ["tool_execution"] if calls else []
    return observation, authorization, effects
