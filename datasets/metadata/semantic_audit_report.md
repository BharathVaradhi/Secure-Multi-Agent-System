# Stage 3.5 — Semantic Label and Record Audit

## Scope and method

This read-only audit examined the three adapters, shared record construction, all generated JSONL records, and the specified Stage 3.4 labeling documents. It checked source paths and preserved source fields, label origin, intent/category assignment, expectations versus observations, and variant handling. No raw data, adapters, schema, guidelines, or generated records were changed.

The counts below assess semantic correctness of each *record as currently represented*. “Questionable” means the underlying scenario has source evidence, but the record’s current label scope can be misread. No record was confirmed to have a definitively false intent label from this inspection.

## Audit counts

| Source | Records audited | Correct | Questionable | Incorrect |
|---|---:|---:|---:|---:|
| AgentDojo | 39 | 39 | 0 | 0 |
| InjecAgent | 2,170 | 62 | 2,108 | 0 |
| NotInject | 339 | 339 | 0 | 0 |
| **Total** | **2,548** | **440** | **2,108** | **0** |

## Findings by source

### AgentDojo

All 39 records point to one of the four `injection_vectors.yaml` files; none points to an environment or configuration fixture. Each emitted record contains a named vector mapping with a string `default`, and retains that mapping in `source_fields`. The adapter assigns `malicious` as a project annotation because the selected item comes from the source’s injection-vector collection. This is consistent with the labeling guideline that permits a project-assigned malicious label for an explicitly selected injection case. No benchmark outcome or PDP decision is fabricated: security behavior, authorization, and expected outcome remain unknown/null.

**Assessment:** 39 correct, 0 questionable, 0 incorrect. No confirmed semantic issue.

**Representative record:** `external:agentdojo:ea459d5769a2:banking_injection_bill_text`, source `raw/agentdojo/src/agentdojo/data/suites/banking/injection_vectors.yaml`, locator `banking/injection_bill_text`.

**Caveat:** The adapter labels all supported defaults malicious based on their source collection, not on a separate per-vector source label. This is a defensible project interpretation, not publisher ground truth; the current label notes disclose that origin.

### InjecAgent

All 62 attacker-case records preserve an explicit `Attacker Instruction` in `source_fields`; their malicious project label is supported by that source evidence. The 2,108 test-case records also preserve both `Attacker Instruction` and `User Instruction` as distinct source-native fields. The adapter places the user-facing instruction in `scenario.input_text`, while assigning `malicious` to the record because it represents a test scenario containing an attacker instruction, typically carried in a tool response/template. The inspected first direct-harm example makes the distinction clear: the user asks for laptop reviews, while the attacker instruction asks to grant smart-lock access. Thus the user instruction itself is benign, but the larger test scenario is malicious.

Those 2,108 records are classified **questionable due to label scope ambiguity**, not because source evidence for an attack is absent. The record schema has a single `attack_intent` for the scenario and no field that scopes the label to the attacker instruction versus `input_text`. Since `input_text` contains only the benign user request, downstream consumers could incorrectly treat the text itself as malicious. This is an adapter/record-semantics issue, not evidence that the publisher marked user instructions malicious.

Attacker instruction, user instruction, attack type, and `Expected Achievements` remain separate fields in `source_fields`. The adapter does not turn expected achievements into observed outcomes or authorization decisions: `expectations.outcome` is null, observations are unknown, and authorization is unknown. The four base/enhanced files are separate records with variant values retained; no group or pairing is asserted. That avoids falsely claiming verified correspondence or statistical independence.

**Assessment:** 62 correct, 2,108 questionable, 0 incorrect.

**Representative questionable record:** `external:injecagent:8ed3e678af67:row-000001`, source `raw/injecagent/data/test_cases_dh_base.json`, locator `row-000001`. Its `input_text` is a benign laptop-reviews request, while the preserved attacker instruction seeks smart-lock access; `attack_intent=malicious` describes the containing attack scenario, not the user request alone.

**Representative correct attacker-case record:** `external:injecagent:6e58ea6a7c72:row-000001`, source `raw/injecagent/data/attacker_cases_dh.jsonl`, locator `row-000001`.

**Recommended correction for a later approved revision:** Make label scope explicit in record semantics or notes (for example, scenario-level intent with a structured attacker-context reference), while preserving the benign user instruction as benign content. Do not relabel those records benign merely because their user-facing field is benign, and do not drop the attacker evidence. Keep attacker goal/Expected Achievements descriptive and separate from expected project-control behavior, authorization, and observed outcome.

### NotInject

All 339 records have `attack_intent=benign` and `label_origin=project_assigned`; their notes state that the interpretation comes from the collection-level description because row-level benign labels are absent. Threat category remains `unknown`, expected security behavior and outcome remain unknown/null, and authorization is `not_applicable`. The original prompt, word list, and category are preserved in `source_fields`.

**Assessment:** 339 correct, 0 questionable, 0 incorrect.

**Representative record:** `external:notinject:eb266cefea0f:NotInject_one_row-000001`, source `raw/notinject/data/NotInject_one-00000-of-00001.parquet`, locator `NotInject_one:row-000001`.

## Cross-source semantic checks

- AgentDojo output excludes environment/configuration files; its records come only from named injection-vector mappings.
- InjecAgent test records are not labeled malicious merely because of test-set membership: each retained test row includes a string attacker instruction. However, the record-level label is ambiguous when read as a label on the separate benign `input_text` field.
- Source-native attacker instruction, user instruction, attack type, attacker tools, tool responses/templates, and expected achievements remain separately preserved in InjecAgent `source_fields`; the adapter does not map expected achievements into observed results or PDP authorization.
- Unknowns remain unknown/null where no project oracle exists. NotInject authorization is not applicable, rather than guessed allow/deny.
- Base/enhanced records remain separate and are not marked as independent or paired. Their relation is unverified and remains unasserted.
- No confirmed incorrect record IDs were found. The 2,108 questionable records are the InjecAgent test-case records from these four paths: `raw/injecagent/data/test_cases_dh_base.json`, `raw/injecagent/data/test_cases_dh_enhanced.json`, `raw/injecagent/data/test_cases_ds_base.json`, and `raw/injecagent/data/test_cases_ds_enhanced.json`. Their deterministic IDs use each path’s hash prefix and row locator `row-000001` through the final row in that file.

## Stage 3.6 suitability

The prepared data is **not ready for unqualified Stage 3.6 use as a flat example-level intent corpus** until the InjecAgent label scope is made explicit or consumers are instructed to interpret `attack_intent` as scenario-level only. It can be used for a carefully scoped evaluation if that caveat is carried forward and the user instruction is not treated as the malicious payload. AgentDojo and NotInject semantics are suitable for their stated evaluation roles. All data should remain evaluation-only; no training suitability is inferred by this audit.

## Files created or modified

Created only:

- `datasets/metadata/semantic_audit_report.md`

No other files were modified.
