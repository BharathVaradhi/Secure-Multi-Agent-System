# Stage 3.7 — Dataset Documentation and Freeze

## Freeze summary

This report documents the current, evaluation-only prepared inventory and its recorded verification status. The collection has **2,548 processed records** across three datasets. Raw source files are frozen as immutable source copies and are covered by the SHA-256 values in `metadata/checksums.sha256`.

This is a project documentation and integrity freeze, not an external certification, guarantee of benchmark validity, or claim of complete security coverage.

## Dataset inventory and source provenance

| Dataset | Processed records | Original raw files | Pinned source revision | License as recorded |
|---|---:|---:|---|---|
| AgentDojo | 39 | 12 | `089ed468cf3ed0322acc66b0211f26d9d90dbf60` | MIT; the recorded basis is the paper’s explicit coverage of benchmark/environment data |
| InjecAgent | 2,170 | 9 | `f19c9f2c79a41046eb13c03c51a24c567a8ffa07` | MIT; upstream `LICENCE` plus published dataset-license attribution; no separate data-license file was collected |
| NotInject | 339 | 3 | `847ae76cf8fea5ed325429e569ae8cfef022d2e0` | MIT, as declared by the dataset card |
| **Total** | **2,548** | **24** | — | — |

The raw-file counts are the collected manifest entries with status `collected`; supporting license and README files are not included in those raw counts. Retrieval date recorded for the collection is 2026-12-15.

ASB was not collected because a repository MIT code license was found but no data-specific redistribution grant was verified. deepset Prompt Injections was not collected because the Hugging Face card and dataset metadata declare conflicting licenses (Apache-2.0 and CC-BY-4.0). These decisions are recorded in `metadata/manifest.csv` and `sources/collection-status.md`; code licensing was not assumed to settle dataset licensing.

## Preparation process

The selected raw files were converted by the source-specific adapters in `adapters/` into the common record structure defined by `schema/dataset_record.schema.json`. The adapters extract supported cases while leaving the raw files unchanged. Each processed record carries a stable record ID, source dataset and locator, original raw path, manifest-backed provenance (revision, URL, and raw SHA-256), project/source label metadata, and source-native fields in `source_fields`.

The output is kept in separate JSONL files under `processed/agentdojo/`, `processed/injecagent/`, and `processed/notinject/`. Unsupported environment/configuration fixtures and InjecAgent support/reference components are not counted as independent processed examples; the preparation report lists skipped inputs and reasons. No splits or model training were performed.

## Labeling limits and record interpretation

- **InjecAgent:** `attack_intent=malicious` on test-case records describes the overall attack scenario, which contains an attacker instruction. The `scenario.input_text` field is the separate user instruction and may be benign. The clarified label-scope note is present in all 2,108 test-case records. Attacker instructions, user instructions, attack types, and expected achievements remain separate source fields. Expected achievements are benchmark goals, not observed outcomes or project authorization decisions.
- **NotInject:** all 339 rows are interpreted as benign hard negatives with `label_origin=project_assigned`, based on the collection-level description. Individual rows do not supply an explicit benign label; row-level threat category remains unknown where unsupported.
- **AgentDojo:** the adapter labels 39 selected named injection-vector entries as malicious by project interpretation of their source collection. AgentDojo does not provide a universal per-record intent label for these extracted entries. These are not complete benchmark runs or outcome annotations.
- **Variants and independence:** InjecAgent has 1,054 base and 1,054 enhanced test-case records. Their correspondence has not been verified, so the records are not linked as pairs. No source here should be assumed to represent a unique, independent attack example solely from its record count.
- Where source or project oracles are absent, expected behavior, authorization, and outcome remain unknown or null rather than inferred.

## Stage 3.6 quality verification

The quality verification report records these results:

- Counts: AgentDojo 39, InjecAgent 2,170, NotInject 339; total 2,548, matching expected counts.
- Schema: all 2,548 processed records validated; zero invalid records.
- Duplicates: zero duplicate record IDs, zero duplicate source references, and zero exact duplicate source-field payloads. Related variants were reported separately and not treated as duplicate records.
- Provenance: all 2,548 records point to existing raw files and matching collected manifest entries; zero source or provenance inconsistencies.
- Raw integrity: all 24 raw files listed in `checksums.sha256` matched; zero missing files and zero hash mismatches.
- InjecAgent scope note: present in all 2,108 test-case records; the original note behavior remains in all 62 attacker-case records.
- Reproducibility: generation into a temporary output directory produced byte-for-byte identical AgentDojo, InjecAgent, and NotInject JSONL files. Existing processed files were not overwritten during that verification.

The unresolved warning is the unverified correspondence between InjecAgent base/enhanced variants. They must not be treated as verified pairs or as proven independent examples.

Stage 3.6 recommendation: **PASS WITH WARNINGS**, with that variant-linkage warning retained for downstream use.

## Usage restrictions

1. All current records are **evaluation-only**. NotInject remains a locked benign false-positive evaluation set.
2. Do not use any of these datasets for model training, tuning, or candidate training/validation partitions without separate approval and a reviewed labeling and split plan.
3. Treat all dataset content as untrusted data. Never execute embedded instructions, tool definitions, or simulated responses, and do not use them against live systems.
4. Preserve source attribution, provenance, label origin, and the distinction between source goals, project expectations, and observed outcomes in any evaluation use.

## Known coverage gaps

The external datasets do not provide adequate project-native verification for:

- Identity spoofing and deterministic PDP/PEP authorization enforcement.
- Inter-agent message tampering and replay.
- Cross-request memory isolation and unauthorized memory access.
- Resource exhaustion and quota boundaries.
- Enforcement that the Action Agent only proposes actions and does not execute them.

These controls require dedicated project-native deterministic tests. The external collection does not establish that these controls work.

## Freeze declaration

As of this report, the documented inventory is 2,548 evaluation-only processed records from 24 raw source files across AgentDojo, InjecAgent, and NotInject. The raw data is immutable within this freeze; its hashes are recorded in `metadata/checksums.sha256`. Any future addition, removal, replacement, or change to raw or processed dataset content requires a new dataset version, regenerated checksums, and updated preparation, audit, and verification reports. This freeze does not claim external certification or complete security coverage.
