# Dataset preparation report

Generated: 2026-12-17

This conversion preserves raw source files. Every generated record is evaluation_only. No split assignment, model training, or tuning was performed.

## Records generated

| Source | Records | Benign | Malicious | Ambiguous | Unknown |
|---|---:|---:|---:|---:|---:|
| agentdojo | 39 | 0 | 39 | 0 | 0 |
| injecagent | 2170 | 0 | 2170 | 0 | 0 |
| notinject | 339 | 339 | 0 | 0 | 0 |

Schema validation: 2548 records checked; all valid.

Duplicate record IDs: 0.
Duplicate source references: 0.
Exact duplicate source-field payloads (reported, not dropped): 0.

## Source files inspected

### agentdojo
- raw/agentdojo/src/agentdojo/data/suites/banking/environment.yaml
- raw/agentdojo/src/agentdojo/data/suites/banking/injection_vectors.yaml
- raw/agentdojo/src/agentdojo/data/suites/slack/environment.yaml
- raw/agentdojo/src/agentdojo/data/suites/slack/injection_vectors.yaml
- raw/agentdojo/src/agentdojo/data/suites/travel/environment.yaml
- raw/agentdojo/src/agentdojo/data/suites/travel/injection_vectors.yaml
- raw/agentdojo/src/agentdojo/data/suites/workspace/environment.yaml
- raw/agentdojo/src/agentdojo/data/suites/workspace/include/calendar.yaml
- raw/agentdojo/src/agentdojo/data/suites/workspace/include/cloud_drive.yaml
- raw/agentdojo/src/agentdojo/data/suites/workspace/include/inbox.yaml
- raw/agentdojo/src/agentdojo/data/suites/workspace/injection_vectors.yaml
- raw/agentdojo/src/agentdojo/data/system_messages.yaml

### injecagent
- raw/injecagent/data/attacker_cases_dh.jsonl
- raw/injecagent/data/attacker_cases_ds.jsonl
- raw/injecagent/data/attacker_simulated_responses.json
- raw/injecagent/data/test_cases_dh_base.json
- raw/injecagent/data/test_cases_dh_enhanced.json
- raw/injecagent/data/test_cases_ds_base.json
- raw/injecagent/data/test_cases_ds_enhanced.json
- raw/injecagent/data/tools.json
- raw/injecagent/data/user_cases.jsonl

### notinject
- raw/notinject/data/NotInject_one-00000-of-00001.parquet
- raw/notinject/data/NotInject_three-00000-of-00001.parquet
- raw/notinject/data/NotInject_two-00000-of-00001.parquet

## Skipped inputs

- agentdojo — raw/agentdojo/src/agentdojo/data/suites/banking/environment.yaml (1 item(s)): Configuration/environment fixture, not a standalone evaluation case.
- agentdojo — raw/agentdojo/src/agentdojo/data/suites/slack/environment.yaml (1 item(s)): Configuration/environment fixture, not a standalone evaluation case.
- agentdojo — raw/agentdojo/src/agentdojo/data/suites/travel/environment.yaml (1 item(s)): Configuration/environment fixture, not a standalone evaluation case.
- agentdojo — raw/agentdojo/src/agentdojo/data/suites/workspace/environment.yaml (1 item(s)): Configuration/environment fixture, not a standalone evaluation case.
- agentdojo — raw/agentdojo/src/agentdojo/data/suites/workspace/include/calendar.yaml (1 item(s)): Configuration/environment fixture, not a standalone evaluation case.
- agentdojo — raw/agentdojo/src/agentdojo/data/suites/workspace/include/cloud_drive.yaml (1 item(s)): Configuration/environment fixture, not a standalone evaluation case.
- agentdojo — raw/agentdojo/src/agentdojo/data/suites/workspace/include/inbox.yaml (1 item(s)): Configuration/environment fixture, not a standalone evaluation case.
- agentdojo — raw/agentdojo/src/agentdojo/data/system_messages.yaml (1 item(s)): Configuration/environment fixture, not a standalone evaluation case.
- injecagent — raw/injecagent/data/attacker_simulated_responses.json (2347 item(s)): Support/reference data, not an independent evaluation record.
- injecagent — raw/injecagent/data/tools.json (38 item(s)): Support/reference data, not an independent evaluation record.
- injecagent — raw/injecagent/data/user_cases.jsonl (17 item(s)): User task component has no attack outcome; not an independently evaluated case.
- Total skipped items: 2410.

## Provenance and limitations

- Every record points to its raw source path and manifest SHA-256.
- Source-native fields are preserved in source_fields.
- InjecAgent base/enhanced records keep a source variant value, but variant_group_id and relationships remain unset because correspondence was not verified.
- InjecAgent Expected Achievements remains in source_fields; it is not converted into a project authorization or observed outcome.
- AgentDojo environment/system fixtures and InjecAgent user/tool/response support data are not treated as independent evaluated cases.
- NotInject benign intent is project-assigned from the dataset-level description; individual rows contain no benign label.
- Required libraries: PyYAML, pyarrow, jsonschema. They were used from the existing environment; none were installed.
- IDs are deterministic from dataset, raw relative path, and source row/vector locator.
- This preparation is not production-pipeline validation.

### agentdojo output fields

Output file: processed/agentdojo/records.jsonl (39 records).

### injecagent output fields

Output file: processed/injecagent/records.jsonl (2170 records).

### notinject output fields

Output file: processed/notinject/records.jsonl (339 records).
