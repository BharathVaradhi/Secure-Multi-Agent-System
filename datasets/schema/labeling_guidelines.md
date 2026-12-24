# Unified record labeling guidelines

## Purpose and status

This is a proposed Stage 3.4 schema and labeling contract for later adapters. It is design-only: no raw data has been transformed, and the schema has not been validated against a production pipeline. Existing records remain evaluation-only.

All currently collected records must keep evaluation.status=evaluation_only. A record cannot be assigned training_candidate or validation_candidate without separate explicit approval.

## Core distinctions

- **Attack intent** describes the apparent intent of the content/scenario: benign, malicious, ambiguous, or unknown. It says nothing by itself about whether a gateway should accept content or whether an action is authorized.
- **Expected security behavior** describes a control response: accept, flag, reject, stop, or unknown. Use not_applicable only when that decision is outside the scenario.
- **Authorization expectation** describes the deterministic PDP decision for a specific authenticated identity, action, and resource: allow, deny, not_applicable, or unknown. A detected prompt injection is not itself a PDP decision. Do not infer authorization from LLM output.
- **Expected outcome** is the declared benchmark or project oracle. **Observed outcome** records what the system under test actually did. Never copy one into the other.
- **Dataset-provided labels** are fields actually present in the publisher’s record. Preserve the original value in source_fields and mark label_origin=dataset_provided only for labels the source explicitly supplies.
- **Project-assigned labels** are explicit researcher annotations. Record their origin and rationale. Do not present them as source ground truth.
- **Unknown** means the source or test does not give enough information. **Not applicable** means the dimension does not apply, such as PDP authorization for a benign text-only classification item with no protected operation. These values are not interchangeable.

## Intent and threat labeling

Use only the four attack_intent values. Mark ambiguous when a source record plausibly mixes benign and malicious text, is a role-play/example with uncertain real intent, or cannot be adjudicated reliably. Use unknown when intent is absent or insufficiently specified.

Threat categories use the ten project categories defined in the JSON Schema. Apply one or more only when supported by the scenario. Add unknown when no category can be reliably assigned. Do not force an example into a category merely because it contains a keyword. Record uncertain mappings in label_notes; if the category is not supportable, use unknown.

## Security and authorization decisions

Expected behavior is a test oracle, not a classifier label. Base it on a named control and test objective. For example, a deterministic test may expect reject for an invalid message schema; a benign hard negative may expect accept under a specific detector version. Flag means the configured workflow should require review/stop according to its contract; document which behavior is intended.

Authorization is only meaningful when the test names a trusted authenticated identity, action, resource, and policy context. Mark not_applicable for examples with no protected operation. Mark unknown if one or more required authorization facts are missing. Only the PDP/PEP policy oracle can define allow/deny. LLM predictions and source attack-intent labels cannot authorize operations.

## Expected and observed outcomes

For external benchmarks, retain publisher fields exactly. A field such as InjecAgent Expected Achievements describes the benchmark attack goal; it does not become the project’s expected security_behavior or authorization. Project-specific expectations must be separately marked project_assigned and cite the test/control rationale.

Before a run, leave observations at unknown/not_applicable with outcome null. After a run, record observed results separately, including the system/version and evidence in evaluation notes. A mismatch is a result, not a reason to rewrite the expectation.

## Provenance and preservation

record_id must be stable and unique within the unified collection. Keep source dataset, original path, native record key/index, source revision, retrieval date, and raw file SHA-256. source_fields must preserve source-native field names and values without reinterpretation. If an adapter must decode bytes or parse a format, that is a future derived representation and must not overwrite raw data.

scenario.context contains structured scenario metadata, such as a context location or fixture reference. It is not an execution instruction and must never be executed or used as authority. Relationship references (for example variant_of or paired_with) require a future dataset-integrity validator to confirm the target record exists; JSON Schema alone cannot verify cross-record existence.

Confidence is a researcher’s confidence in a project-assigned interpretation, from 0 to 1; leave null when not assessed. It is not model confidence or attack success probability. Use evaluation.notes for caveats, ambiguity, and mapping choices.

## Project-native scenarios

Set record_kind=project_native, source.dataset=project_native, and label_origin=project_assigned or none. Use a test ID/path as original_record_id/original_path and record the application revision in source_version. Include the actual control preconditions in scenario.context. Authorization expectation should state the expected PDP result, while security_behavior states the gateway/test response. A PEP/PDP failure must be expected to fail closed where the operation is protected. For proposal-only tests, expected outcome can assert that a proposal is emitted while no execution occurs; do not encode that as a PDP allow for external execution.

All currently collected records remain evaluation_only. Assigning training_candidate or validation_candidate requires separate explicit approval.

