# Stage 3.6 — Dataset Quality Verification Report

## Scope

Read-only verification of the processed JSONL records, common JSON Schema, manifest and checksum file, InjecAgent label-scope correction, and reproducibility. The preparation script was inspected before execution. No raw data, processed data, adapter, schema, application file, or dependency was modified. Regeneration was directed to a temporary directory and deleted with that temporary directory after comparison.

## Record counts

| Dataset | Expected | Actual | Result |
|---|---:|---:|---|
| AgentDojo | 39 | 39 | Pass |
| InjecAgent | 2,170 | 2,170 | Pass |
| NotInject | 339 | 339 | Pass |
| **Total** | **2,548** | **2,548** | **Pass** |

## Duplicate checks

Checked all records across all three JSONL files.

- Duplicate record IDs: **0**.
- Duplicate source references, defined by `(dataset, original_path, original_record_id)`: **0**.
- Exact duplicate source-field payloads: **0**. These were checked separately from IDs and source references and were not removed or altered.
- InjecAgent contains 1,054 `base` and 1,054 `enhanced` test-case records, plus 62 attacker-case records without a variant. Base/enhanced records have distinct source paths and IDs. Their correspondence has not been verified, so no pairing or independence is asserted; this is a known relationship limitation, not a duplicate finding.

## Schema validation

Loaded `datasets/schema/dataset_record.schema.json`, checked the schema definition, and validated every processed record with the JSON Schema Draft 2020-12 validator and format checking.

- Records checked: **2,548**.
- Invalid records: **0**.

## Source and provenance

For every processed record, checked that:

- `source.original_path` resolves to an existing raw file.
- The path exists in the collected entries of `datasets/metadata/manifest.csv`.
- `provenance.raw_sha256`, `provenance.source_version`, and `provenance.source_url` match the corresponding manifest entry.
- `source.dataset` agrees with the dataset directory in the raw path, and the source record identifier is non-empty.

Result: **2,548 records checked; 0 source or provenance inconsistencies.**

## Raw data integrity

Recomputed SHA-256 for every raw file listed in `datasets/metadata/checksums.sha256`.

- Raw files checked: **24**.
- Missing files: **0**.
- Hash mismatches: **0**.

The checksum manifest also contains hashes for five source-support documents; those documents were not counted among the 24 raw dataset files for this check.

## InjecAgent label-scope correction

- Test-case records checked: **2,108**; all **2,108** contain the clarified note that malicious intent describes the overall scenario, the input text is a separate user instruction that may be benign, and attacker and user instructions remain distinct in `source_fields`.
- Attacker-case records checked: **62**; all **62** retain the original attacker-case label-note text.
- No labels, IDs, source references, source fields, outcomes, authorization values, or variant data were changed during this verification.

## Reproducibility

Inspected `datasets/prepare.py` first. Its `prepare(output_root=..., report_path=...)` function supports separate output and report paths. Reproduced all three outputs under a system temporary directory and compared their bytes with the existing files; existing processed files were not opened for writing.

| Dataset | Existing and regenerated JSONL identical? | Bytes (each) |
|---|---|---:|
| AgentDojo | Yes | 64,694 |
| InjecAgent | Yes | 6,772,926 |
| NotInject | Yes | 573,658 |

The temporary output and temporary preparation report were removed by temporary-directory cleanup.

## Failures and unresolved issues

- No count, duplicate, schema, path, manifest, checksum, label-note, or reproducibility failures were found.
- Base/enhanced InjecAgent correspondence remains unverified. The records are kept separate and no pairing relationship is claimed. A future source-key review/integrity pass would be needed before assigning relationships.
- This verifies the current prepared files and deterministic local conversion; it does not establish benchmark validity or production pipeline suitability.

## Recommendation: PASS WITH WARNINGS

The required quality checks pass. Keep the warning about unverified InjecAgent base/enhanced correspondence attached to downstream use; do not treat those records as verified pairs or as proven independent examples.
