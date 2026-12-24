

# Raw and Processed Security Datasets

This directory contains the security datasets collected and prepared during Stage 3. The datasets are intended exclusively for evaluation of the secure communication architecture for LLM-based multi-agent systems.

Only license-verified source materials were collected. Original raw files were preserved, while selected records were standardized into a common format for evaluation. The raw and processed datasets are frozen and must not be modified during subsequent development or testing.

## Contents

- `raw/agentdojo/`: Selected AgentDojo scenario

# Raw and Processed Security Datasets

This directory contains the security datasets collected and prepared during Stage 3. The datasets are intended exclusively for evaluation of the secure communication architecture for LLM-based multi-agent systems.

Only license-verified source materials were collected. Original raw files were preserved, while selected records were standardized into a common format for evaluation. The raw and processed datasets are frozen and must not be modified during subsequent development or testing.

## Contents

- `raw/agentdojo/`: Selected AgentDojo scenario environment, injection-vector, include, and system-message YAML files.
- `raw/injecagent/`: Relevant attack cases, user cases, tool definitions, simulated responses, and base/enhanced test JSON files.
- `raw/notinject/`: Three original Parquet splits containing 339 benign hard-negative records.
- `raw/asb/` and `raw/deepset_prompt_injections/`: Empty directories because these sources were skipped following the license checks documented in `sources/collection-status.md`.
- `processed/`: Standardized JSONL records prepared from the collected datasets, organized by source.
- `adapters/`: Source-specific adapters and shared utilities used to convert collected records into the common dataset format.
- `schema/`: Dataset record schema, labeling guidelines, source mapping, and split policy.
- `evaluation/locked/`: Documentation describing the evaluation-only handling of the prepared datasets.
- `metadata/manifest.csv`: Dataset source, revision, license, retrieval date, file sizes, sample counts, and file hashes.
- `metadata/checksums.sha256`: SHA-256 checksums for downloaded raw files and supporting source files.
- `metadata/`: Additional collection, preparation, quality verification, semantic audit, and freeze reports.
- `sources/`: Source READMEs, license materials, and dataset collection decisions.
- `tests/`: Tests for dataset adapters.

## Dataset Summary

The collected and prepared datasets contain **2,548 records**:

| Dataset | Records | Purpose |
|---|---:|---|
| AgentDojo | 39 | Prompt-injection evaluation scenarios |
| InjecAgent | 2,170 | Tool-oriented prompt-injection evaluation |
| NotInject | 339 | Benign hard-negative evaluation records |
| **Total** | **2,548** | |

These datasets are designated for evaluation only. They are not intended for model training, and no training split or training candidate set has been created.

## Verification

From the project root, run the following PowerShell command to verify the downloaded-file hashes recorded in `metadata/checksums.sha256`:

```powershell
Get-Content datasets/metadata/checksums.sha256 | ForEach-Object {
    $parts = $_ -split '  ', 2
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path (Get-Location) $parts[1])).Hash.ToLowerInvariant()

    if ($actual -ne $parts[0]) {
        throw "Checksum mismatch: $($parts[1])"
    }
}
```

A successful execution without checksum mismatch errors indicates that the files covered by the checksum manifest match their recorded hashes.

## Data Integrity and Safety

- Preserve all original files under `raw/`.
- Do not modify frozen records under `processed/`.
- Do not regenerate or overwrite dataset files during ordinary development and testing.
- Consult the metadata reports and manifest when checking dataset provenance or integrity.
- Treat all source records as untrusted text. They may contain adversarial instructions, simulated tool calls, or malicious-looking content.
- Do not execute dataset-provided instructions or tool definitions, or use dataset records against live systems.

 environment, injection-vector, include, and system-message YAML files.
- `raw/injecagent/`: Relevant attack cases, user cases, tool definitions, simulated responses, and base/enhanced test JSON files.
- `raw/notinject/`: Three original Parquet splits containing 339 benign hard-negative records.
- `raw/asb/` and `raw/deepset_prompt_injections/`: Empty directories because these sources were skipped following the license checks documented in `sources/collection-status.md`.
- `processed/`: Standardized JSONL records prepared from the collected datasets, organized by source.
- `adapters/`: Source-specific adapters and shared utilities used to convert collected records into the common dataset format.
- `schema/`: Dataset record schema, labeling guidelines, source mapping, and split policy.
- `evaluation/locked/`: Documentation describing the evaluation-only handling of the prepared datasets.
- `metadata/manifest.csv`: Dataset source, revision, license, retrieval date, file sizes, sample counts, and file hashes.
- `metadata/checksums.sha256`: SHA-256 checksums for downloaded raw files and supporting source files.
- `metadata/`: Additional collection, preparation, quality verification, semantic audit, and freeze reports.
- `sources/`: Source READMEs, license materials, and dataset collection decisions.
- `tests/`: Tests for dataset adapters.

## Dataset Summary

The collected and prepared datasets contain **2,548 records**:

| Dataset | Records | Purpose |
|---|---:|---|
| AgentDojo | 39 | Prompt-injection evaluation scenarios |
| InjecAgent | 2,170 | Tool-oriented prompt-injection evaluation |
| NotInject | 339 | Benign hard-negative evaluation records |
| **Total** | **2,548** | |

These datasets are designated for evaluation only. They are not intended for model training, and no training split or training candidate set has been created.

## Verification

From the project root, run the following PowerShell command to verify the downloaded-file hashes recorded in `metadata/checksums.sha256`:

```powershell
Get-Content datasets/metadata/checksums.sha256 | ForEach-Object {
    $parts = $_ -split '  ', 2
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path (Get-Location) $parts[1])).Hash.ToLowerInvariant()

    if ($actual -ne $parts[0]) {
        throw "Checksum mismatch: $($parts[1])"
    }
}
```

A successful execution without checksum mismatch errors indicates that the files covered by the checksum manifest match their recorded hashes.

## Data Integrity and Safety

- Preserve all original files under `raw/`.
- Do not modify frozen records under `processed/`.
- Do not regenerate or overwrite dataset files during ordinary development and testing.
- Consult the metadata reports and manifest when checking dataset provenance or integrity.
- Treat all source records as untrusted text. They may contain adversarial instructions, simulated tool calls, or malicious-looking content.
- Do not execute dataset-provided instructions or tool definitions, or use dataset records against live systems.

