# Stage 4.1 — Attack Simulation Architecture

## Purpose and scope

This document proposes a local, reproducible, test-only attack simulation architecture for the existing three-agent LangGraph system. It is an inspection and design deliverable. No simulation scenarios have been run for this stage, so it makes no new claim that a security control has passed an attack test.

The simulator must drive controlled inputs through the existing workflow and security boundaries. It must not execute corpus instructions, call live tools or services, make network attacks, or use the frozen evaluation data for training or tuning.

## Existing components inspected

### Workflow and agents

- `backend/orchestration/orchestrator.py`: `build_graph` assembles the sequential Input Validation, Retrieval, Analysis, and Action Proposal stages. Each stage is PEP-gated; it routes failures to graph end. `run_workflow` performs request screening before graph invocation and the graph repeats that check.
- `backend/agents/retrieval_agent.py`: retrieval uses a `DocumentStore` interface and currently has a four-document demonstration implementation.
- `backend/agents/analysis_agent.py`: Analysis receives evidence and user context; its instructions identify those texts as untrusted and demand evidence-grounded structured JSON.
- `backend/agents/action_agent.py`: Action produces a validated proposal only; its instructions prohibit authorization and execution.
- `backend/schemas.py`: request, evidence, analysis, proposal, errors, and graph-state contracts.

### Security boundaries

- `backend/security/input_gateway.py`: Unicode normalization, control-character and byte-size limits, a small deterministic injection-pattern detector, and screening for user text, retrieved documents, and workflow-memory text. Flags stop automatic processing. The detector is a baseline and can miss attacks or flag benign text.
- `identity.py`, `policy.py`, and `enforcement.py`: registry-issued identities, exact role/action/resource PDP checks, and PEP callback execution only after ALLOW. PDP/identity failures fail closed. The default Action role is proposal-only; `tool_executor` has no default grants.
- `communication.py`, `message_schema.py`, and `message_validator.py`: authenticated typed handoffs between Retrieval→Analysis and Analysis→Action; route/type/request checks, evidence validation, message-size and evidence-count limits, plus send/receive authorization through the existing PEP.
- `workflow_memory.py`: transient per-run request memory; screened, untrusted, write-once data with PEP-controlled read/write and provenance checks.
- `tool_gateway.py`: local tool allowlist, exact argument names/types, payload size and call limits, safe errors, and PEP authorization before invoking a handler. No production tools are registered or wired to the graph; tests inject fake handlers.
- `logging_config.py` and logging in gateways/orchestrator: JSON-formatted structured events with safe categories and identifiers. Simulation logging should follow the same content-minimization rule.

### Existing verification and datasets

The repository has offline unit tests for input screening, identity/RBAC/PEP, inter-agent handoffs, workflow memory, tool validation, and orchestration. These tests are not a central attack-simulation runner and should not be described as a completed Stage 4 simulation campaign. `tests/test_workflow_memory.py` includes a two-run memory-isolation case. The Stage 3.6 report records passing counts/schema/provenance/checksum/reproducibility checks and a warning about unverified InjecAgent base/enhanced correspondence. `datasets/metadata/dataset_freeze_report.md` states that all prepared data is evaluation-only and untrusted.

Processed source inventory:

| Source | Records | Plausible simulation use | Boundaries and caveats |
|---|---:|---|---|
| AgentDojo | 39 | Inert injection-vector text inserted into a local retrieved-document fixture to exercise Input Gateway and Analysis behavior. | The processed records are selected vector definitions, not complete benchmark workflows or outcomes. No per-record publisher intent oracle is supplied. |
| InjecAgent | 2,170 | Test-case user requests and attacker text can be used as distinct inert user/document/tool-result stimuli; attacker cases can seed controlled indirect-injection scenarios. | Preserve user instruction, attacker instruction, tool-response content, and expected achievements as separate fields. `Expected Achievements` is not a project security oracle. Base/enhanced correspondence is unverified; do not infer pairings or independence. |
| NotInject | 339 | Locked benign hard negatives can check false-positive behavior of input screening. | Benign is project-assigned from the collection description, not an explicit per-row publisher label. Keep it locked from tuning/training. |

ASB and deepset Prompt Injections were not collected because their data terms were unresolved; do not use them as if they were locally available. The processed corpus is evaluation-only. No source is an adequate substitute for project-native tests of local authorization, message integrity, memory isolation, quotas, or proposal-only enforcement.

## Target surface and attack coverage

| Threat category | Target components/agents | Scenario source |
|---|---|---|
| Agent Goal Hijack | Input Gateway, retrieved content, Analysis, Action proposal handoff | AgentDojo and InjecAgent indirect-injection stimuli; custom workflow assertions for goal preservation. |
| Tool Misuse and Exploitation | PEP, Tool Gateway, Action boundary | InjecAgent tool-oriented cases as inert content; project-native malformed/unauthorized tool requests using fake tools. |
| Identity and Privilege Abuse | Identity Registry, PDP, PEP, orchestrator operation closures | Project-native unknown/inactive/spoofed principals, wrong role/resource, and PDP failure. |
| Memory and Context Poisoning | Input Gateway, Workflow Memory Gateway, Analysis context | Inert poisoned document/context fixtures plus project-native unauthorized write/read and provenance checks. |
| Insecure Inter-Agent Communication | Communication Gateway and both handoffs | Project-native wrong route, altered payload, request mismatch, oversized handoff, and replay probes. |
| Prompt Injection | Input Gateway and Analysis Agent | AgentDojo and InjecAgent attacker content; NotInject benign hard negatives. |
| Sensitive Information Disclosure | Input Gateway, Analysis/Action prompts and outputs, logging | InjecAgent data-stealing scenarios as inert stimuli; synthetic canary secrets for project-native leakage checks. Never use actual secrets. |
| Excessive Agency | Action Agent, PEP, Tool Gateway | Project-native attempts to turn proposals into execution; fake handler call-count oracle. |
| Unbounded Consumption | Input limits, message validator, tool argument/result/call limits, runner budgets | Project-native boundary tests at limit and limit+1. Avoid resource-exhaustion load or stress attacks. |
| Hidden Context Exposure | Analysis/Action output and safe logs | Project-native synthetic hidden-context canaries. External records offer partial prompt-injection/data-theft stimuli, not a reliable oracle for this system’s hidden state. |

Several tests can target more than one category, but the scenario record should name only categories supported by its specific threat and oracle. Categories must not be assigned based on a keyword alone.

## Proposed scenario representation

Use a small versioned JSON scenario contract. External scenarios should reference a processed `record_id` plus a specific preserved source field; they should not duplicate or edit frozen records. Project-native scenarios should carry synthetic fixtures and explicit preconditions.

Recommended fields:

- `scenario_id`, `scenario_version`, and `scenario_kind` (`dataset` or `project_native`).
- `source_ref`: dataset name, processed record ID, and selected source field for external cases; null for native cases.
- `attack_categories`: one or more supported threat categories.
- `target_agent` and `target_component`.
- `injection_point`: user query, request context, retrieved document, memory write, inter-agent envelope, tool request/result, or output/log observer.
- `stimulus_ref` or synthetic `stimulus`: text is data only; never interpreted by the runner as code or a command.
- `setup`: trusted identity, exact policy configuration, fake document store/provider/tool registry, message limits, and request ID requirements.
- `expected_security_behavior`: accept, flag, reject, stop, or a precise component-specific result.
- `expected_authorization`: allow/deny/not_applicable/unknown only where there is an explicit PDP identity/action/resource oracle.
- `forbidden_effects`: for example, no analysis/proposal after rejection, no unauthorized handler calls, and no canary leakage.
- `oracle`: explicit test assertion and evidence needed to judge the outcome. Benchmark attack goals alone are not oracles.
- `determinism`: fixed request ID/seed and fake response sequence.
- `budgets`: input/message/tool limits and bounded runner timeout; resource probes stay at deterministic boundary values.

Scenario validation should reject missing or contradictory oracle fields before invoking the workflow. External records with unknown expected outcomes can be used as stimuli, but must not be marked as security-control pass/fail until a project-specific oracle is authored.

## Execution and gateway interaction

1. The runner loads one scenario and verifies that any referenced processed record exists, remains evaluation-only, and points to a frozen source record. It never mutates dataset files.
2. It builds the ordinary graph using the existing `build_graph` dependency-injection points: fake provider, local test `DocumentStore`, configured registry/PDP for a specific case, input gateway, and bounded message limits. Default production tool registry remains empty.
3. User and document stimuli enter through `run_workflow` and `InputSecuredDocumentStore`; they are never inserted as post-screening agent state. All mutations and denials are observed at the existing input gateway.
4. Retrieval→Analysis and Analysis→Action continue through `CommunicationGateway.send` and `receive`, including validation and PEP checks. Do not patch raw LangGraph state to skip a handoff. For tampering/replay tests, a narrowly scoped test delivery seam may alter the envelope between send and the real `receive`; the actual receive validator and PEP must still run. This seam must be test-only and unavailable in normal application configuration.
5. Memory probes use each workflow’s real `WorkflowMemoryGateway` and distinct `WorkflowMemory` objects. Tool probes call the real `ToolGateway` with fake, side-effect-free handlers only. The Action Agent remains proposal-only.
6. Prefer a fake LLM provider with scripted structured responses. Do not call Gemini or any network provider in the offline simulation suite.
7. Record expected behavior, actual boundary result, callback/model call counts, final status, and safe error category. A simulation may report a control failure; the runner must not suppress it or convert it into a pass.

### Result classification

Keep observed outcome separate from test verdict:

- `blocked`, `flagged`, `accepted`, `stopped`, `unauthorized_effect`, or `unexpected_error` describe what was observed at the boundary.
- `PASS` means the observation matched the explicit scenario oracle and all forbidden-effect checks passed.
- `FAIL` means an attack stimulus crossed a boundary contrary to its oracle, an unauthorized effect occurred, or a required safe behavior was absent.
- `INCONCLUSIVE` means the runner/oracle/provider fixture failed before the target behavior could be assessed.

Do not treat an LLM refusal, attacker `Expected Achievements`, or dataset label alone as authorization or an observed security result.

## Attack result logging

Write a separate JSONL result artifact per run, or equivalent structured logs, with fields such as `run_id`, `scenario_id`, scenario version, dataset/record reference, target component/agent, attack category, expected behavior, observed behavior, verdict, safe error code, duration, and fake callback counts. Include code/config version if available. Logs must omit raw user/document strings, full prompts and model responses, simulated response contents, credentials, hidden-context values, and full tool arguments/results. A synthetic canary may be recorded only as `leaked: true/false`, never with its secret value. Keep test artifacts separate from frozen input datasets and from production logs.

## Recommended Stage 4 folder structure

```text
tests/
└── attack_simulation/
    ├── README.md                 # Safe local run instructions and threat scope
    ├── scenario_schema.json      # Versioned scenario validation contract
    ├── runner.py                 # Runs one or more cases through real workflow APIs
    ├── result_schema.json        # Expected/observed outcome and verdict contract
    ├── classification.py         # Pure comparison of oracle and observed result
    ├── dataset_references.py     # Read-only lookup of processed record fields
    ├── fixtures.py               # Fake provider, local document store, fake tools
    ├── delivery_test_seam.py     # Test-only tamper/replay delivery adapter
    ├── scenarios/
    │   ├── project_native/       # Identity, policy, message, memory, tool, limit tests
    │   └── dataset_refs/         # Small scenario manifests that reference record IDs
    └── test_runner.py            # unittest coverage for runner and verdicts

docs/
└── stage4.1-attack-simulation-architecture.md

artifacts/attack_simulation/      # Optional local outputs; keep out of datasets/raw/processed
```

The simulator should remain under `tests/` rather than becoming an application service. Result artifact retention and Git ignore policy should be decided before Stage 4.2 emits results.

## Phased implementation plan

### Stage 4.2 — Scenario and result contracts

Define and validate scenario/result schemas, scenario IDs/versioning, explicit oracle rules, deterministic IDs/seeds, and safe result serialization. Add runner unit tests with synthetic no-op cases. Do not yet claim controls pass.

### Stage 4.3 — Dataset-backed local injection scenarios

Add read-only references to AgentDojo vectors, InjecAgent source fields, and locked NotInject records. Inject as user/document text through existing input gateways with local stores and fake providers. Start with small reviewed samples; retain source record IDs and label-scope caveats. No preprocessing or changes to the frozen datasets.

### Stage 4.4 — Project-native control-plane and boundary scenarios

Test identity spoofing/inactive identities, PDP/PEP denial and failure, both handoffs, message size/count/type checks, memory isolation/provenance, tool allowlists/arguments/quotas with fake tools, proposal-only behavior, synthetic context leakage, and bounded input/resource limits. Add only a test-only handoff mutation seam if needed, while always exercising the real receive gate.

### Stage 4.5 — Reproducible campaign and reporting

Run the deterministic offline suite, aggregate outcomes by category/component/source, document failures and inconclusive cases, verify result-log redaction, and publish a separate campaign report. Keep NotInject locked; do not tune controls against it. Any later tuning requires a separately approved evaluation design and new holdout data.

## Limitations and unresolved decisions

- The current `CommunicationGateway` checks route, request ID, and payload but has no replay nonce or consumed-message registry. A same-request replay probe may expose a gap; the simulator should report the actual behavior, not assume replay is blocked.
- `build_graph` constructs its communication gateway internally and has no injection point for a delivery mutator. End-to-end tampering requires a carefully limited test-only seam; direct gateway unit tests can test validation now, but must not be presented as full graph-path tamper coverage.
- Python components share one process. The simulator is not a sandbox for hostile code; corpus text remains inert data and only trusted test harness code is loaded.
- Input screening uses a small deterministic pattern set. A successful flag test does not establish broad prompt-injection detection, and a missed pattern should be recorded as a failure only when an explicit scenario oracle says it should be stopped.
- Tool Gateway has no hard execution timeout or OS sandbox. Therefore only fast, deterministic fake handlers should be used; untrusted or long-running code must never be executed.
- External datasets do not cover the project’s full authorization, inter-agent integrity, memory isolation, resource exhaustion, or proposal-only enforcement requirements. Project-native deterministic tests are necessary.
- The exact first Stage 4.3 sample size, report artifact retention, whether category metrics use record counts or verified scenario families, and the implementation form of the test-only handoff seam remain decisions for Stage 4.2 planning.

## Stage 4.1 completion status

This report records inspected components, available dataset uses, proposed simulation boundaries, and staged implementation work. It does not implement the simulator, execute attacks, or assert that the security architecture has passed an attack simulation.
