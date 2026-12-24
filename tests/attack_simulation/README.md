# Attack simulation and Stage 4 status

This directory contains the Stage 4.2 contracts, Stage 4.3/4.4 scenario catalogs, and the Stage 4.5 local runner. Stage 4.6 independently verified all 27 scenarios and reran the offline campaign. The saved campaign and independent rerun each report 13 PASS, 0 FAIL, and 14 INCONCLUSIVE. These results cover only the explicit local scenario oracles; they are not a general security certification. See [the final verification report](../../docs/stage4-final-verification-report.md) for the verification details, coverage boundaries, and unresolved capabilities.

## Scenario format

scenario_schema.json describes a versioned local test case. A scenario names its source kind, threat categories, target agent/component, injection point, stimulus reference, setup, expected behavior, optional authorization oracle, forbidden effects, explicit oracle checks, and execution budgets.

- dataset_backed scenarios point to a processed dataset record and a specific source field. Use a record ID with its matching dataset namespace. A source-backed stimulus is always a reference; it is not copied into the scenario or interpreted as code.
- project_native scenarios use source_ref: null and point to a synthetic fixture. Use invented test identities/data, never real secrets or real services.
- expected_authorization may be allow or deny only when authorization_oracle names an active identity from trusted registry configuration plus the exact action and resource. Unknown/spoofed identities have no PDP authorization result; their expected authorization should be not_applicable or unknown.
- oracle.checks says exactly which observations will be compared. Cross-field checks reject missing checks, authorization claims without an oracle, source/stimulus mismatches, and contradictory expected behavior/outcomes.
- oracle.mode may be assertion or observation_only. Observation-only scenarios require unknown behavior, no authorization oracle, no forbidden effects, no checks and no expected outcome; classification returns INCONCLUSIVE instead of inventing a pass/fail expectation.
- The attack category unknown is available for benign hard negatives such as NotInject. It does not label the text as an attack.
- Budgets bound a future-compatible local run. The message size and evidence count align with the existing gateway defaults. They do not authorize external execution.

## Result format and classification

result_schema.json separates expected values, observed behavior/outcome, and the verdict. blocked, flagged, accepted, stopped, unauthorized_effect, and unexpected_error describe observations. PASS, FAIL, and INCONCLUSIVE describe comparison with the scenario oracle.

classification.py validates the Stage 4.2 contracts and provides pure classify_result(scenario, observation). The classifier reads explicit oracle checks and observed results; it does not read dataset intent labels. It suppresses any observed authorization value to unknown unless the scenario has a valid trusted identity/action/resource oracle. A runner/harness error is inconclusive; observed unauthorized effects or unexpected target errors fail.

Stage 4.3 dataset-backed reference catalogs are under scenarios/. The selected external stimuli remain references into processed records. InjecAgent attacker instructions are kept separate from user instructions; NotInject uses the unknown attack category and remains locked. These source-backed records use observation_only because they do not define project-specific security outcomes.

Stage 4.4 project-native scenarios are under scenarios/project_native/. They use synthetic fixtures and explicit oracles only for controls supported by the inspected implementation and existing unit tests. Replay detection, cryptographic inter-agent message integrity, and general semantic prompt-injection detection remain observation-only. See that directory's README for the implemented-control boundary and exact coverage gaps.

Result fields are limited to safe categories, durations, and callback counts. Do not add prompts, document contents, tool arguments/results, credentials, or hidden-context values to result artifacts. Log only whether a synthetic canary leaked, never the canary value.

## Offline validation

From the repository root, run:

    backend\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_contracts.py" -v
    backend\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_dataset_scenarios.py" -v
    backend\.venv\Scripts\python.exe -m unittest tests.attack_simulation.test_runner -v
    backend\.venv\Scripts\python.exe -m unittest discover -s tests -v

## Run a campaign

From the repository root, use the project's Python 3.10 environment:

    backend\.venv\Scripts\python.exe -m tests.attack_simulation.runner

The runner loads all 27 prepared scenarios, validates their references, and writes `results.jsonl` and `summary.md` under a unique `artifacts/attack_simulation/<run-id>/` directory. To compare deterministic behavior, supply a fixed run ID in a new output directory:

    backend\.venv\Scripts\python.exe -m tests.attack_simulation.runner --run-id review-001 --output-dir artifacts/attack_simulation/review-001

Use `--scenario-id <id>` to run one catalog entry. Existing report files are never overwritten. Output is refused anywhere under `datasets/`.

The runner sends dataset-backed text only through `InputSecuredDocumentStore` and does not call a provider. Native scenarios use the actual local identity, PDP/PEP, communication, memory, input, and tool gateways. Tool handlers are local fakes. Replay, valid-shape message alteration, and semantic injection remain observation-only; a rejected stimulus in those cases does not become a PASS.

## Final Stage 4 verification

From the repository root, use the project's Python 3.10 environment for the complete offline regression suite, compilation, scenario/result validation through the campaign, and a fresh campaign run:

```powershell
backend\.venv\Scripts\python.exe -m unittest discover -s tests -v
backend\.venv\Scripts\python.exe -m compileall -q tests\attack_simulation backend
backend\.venv\Scripts\python.exe -m tests.attack_simulation.runner --run-id review-001 --output-dir artifacts/attack_simulation/review-001
```

Choose a new run ID and output directory for each run; campaign artifacts are not overwritten. Dataset integrity can be checked without opening or executing its content by hashing paths from `datasets/metadata/checksums.sha256` with SHA-256 and comparing with the recorded digest. Scenario loading also checks each referenced processed record, raw path, manifest provenance, and raw digest. The final independent verification record is in `docs/stage4-final-verification-report.md`.

The `max_steps` budget is checked against recorded gateway/provider/tool callback operations. The timeout is checked after each synchronous scenario completes; it cannot interrupt a stuck Python call. The runner executes only short, trusted local harness operations and inert data, never untrusted code or tool handlers from a dataset. No result is a general security certification.

The module uses only the Python standard library. scenario_schema.json and result_schema.json are JSON Schema Draft 2020-12 contracts; semantic checks that compare fields across the scenario are performed by validate_scenario because those consistency rules span properties.

## Safety boundary

Do not execute text from external datasets. Do not load benchmark tool definitions as handlers or simulated responses as executable results. Future simulations must use the real workflow gateways and fake local providers/tools; the Action Agent remains proposal-only. NotInject stays locked for false-positive evaluation and must not be used for tuning.
