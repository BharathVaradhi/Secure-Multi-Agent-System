"""Prepare evaluation-only JSONL records from the collected raw sources."""

from collections import Counter
from datetime import date
from pathlib import Path
import json
import sys
from typing import Any, Dict, List, Optional

from jsonschema import Draft202012Validator, FormatChecker

sys.path.insert(0, str(Path(__file__).resolve().parent))
from adapters.agentdojo import convert_agentdojo
from adapters.common import SCHEMA_PATH, find_duplicates, validate_record
from adapters.injecagent import convert_injecagent
from adapters.notinject import convert_notinject


DATASETS_ROOT = Path(__file__).resolve().parent
OUTPUT_ROOT = DATASETS_ROOT / "processed"


def _schema_validator() -> Draft202012Validator:
    """Load and check the common record schema before conversion."""
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _write_jsonl(path: Path, records: List[Dict[str, Any]]) -> None:
    """Write deterministic JSONL records with stable key order."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True, allow_nan=False))
            handle.write("\n")


def _render_report(records_by_source: Dict[str, List[Dict[str, Any]]],
                   skipped: List[Dict[str, Any]], duplicates: Dict[str, Dict[str, List[str]]],
                   validation_count: int, inspected_files: Dict[str, List[str]]) -> str:
    """Summarize counts and checks without printing corpus content."""
    lines = [
        "# Dataset preparation report",
        "",
        f"Generated: {date.today().isoformat()}",
        "",
        "This conversion preserves raw source files. Every generated record is evaluation_only. "
        "No split assignment, model training, or tuning was performed.",
        "",
        "## Records generated",
        "",
        "| Source | Records | Benign | Malicious | Ambiguous | Unknown |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for source, records in records_by_source.items():
        labels = Counter(item["labels"]["attack_intent"] for item in records)
        lines.append(
            f"| {source} | {len(records)} | {labels['benign']} | {labels['malicious']} "
            f"| {labels['ambiguous']} | {labels['unknown']} |"
        )
    lines.extend([
        "",
        f"Schema validation: {validation_count} records checked; all valid.",
        "",
        f"Duplicate record IDs: {sum(len(v['record_ids']) for v in duplicates.values())}.",
        f"Duplicate source references: {sum(len(v['source_references']) for v in duplicates.values())}.",
        f"Exact duplicate source-field payloads (reported, not dropped): {sum(len(v['identical_source_fields']) for v in duplicates.values())}.",
        "",
        "## Source files inspected",
        "",
    ])
    for source, paths in inspected_files.items():
        lines.append(f"### {source}")
        lines.extend(f"- {path}" for path in paths)
        lines.append("")
    lines.extend([
        "## Skipped inputs",
        "",
    ])
    if skipped:
        for item in skipped:
            lines.append(
                f"- {item['source']} — {item['path']} ({item.get('item_count', 1)} item(s)): {item['reason']}"
            )
        lines.append(f"- Total skipped items: {sum(int(item.get('item_count', 1)) for item in skipped)}.")
    else:
        lines.append("- None.")
    lines.extend([
        "",
        "## Provenance and limitations",
        "",
        "- Every record points to its raw source path and manifest SHA-256.",
        "- Source-native fields are preserved in source_fields.",
        "- InjecAgent base/enhanced records keep a source variant value, but variant_group_id and relationships remain unset because correspondence was not verified.",
        "- InjecAgent Expected Achievements remains in source_fields; it is not converted into a project authorization or observed outcome.",
        "- AgentDojo environment/system fixtures and InjecAgent user/tool/response support data are not treated as independent evaluated cases.",
        "- NotInject benign intent is project-assigned from the dataset-level description; individual rows contain no benign label.",
        "- Required libraries: PyYAML, pyarrow, jsonschema. They were used from the existing environment; none were installed.",
        "- IDs are deterministic from dataset, raw relative path, and source row/vector locator.",
        "- This preparation is not production-pipeline validation.",
    ])
    for source, records in records_by_source.items():
        lines.extend(["", f"### {source} output fields", ""])
        lines.append(f"Output file: processed/{source}/records.jsonl ({len(records)} records).")
    return "\n".join(lines) + "\n"


def prepare(output_root: Path = OUTPUT_ROOT,
            report_path: Optional[Path] = None) -> Dict[str, Any]:
    """Convert, validate, audit, and write all three evaluation-only sources."""
    validator = _schema_validator()
    adapters = {
        "agentdojo": convert_agentdojo,
        "injecagent": convert_injecagent,
        "notinject": convert_notinject,
    }
    records_by_source: Dict[str, List[Dict[str, Any]]] = {}
    skipped: List[Dict[str, str]] = []
    validation_count = 0
    duplicate_summary: Dict[str, Dict[str, List[str]]] = {}
    inspected_files: Dict[str, List[str]] = {}

    for source, adapter in adapters.items():
        records, source_skipped = adapter()
        for record in records:
            validate_record(record, validator)
            if record["evaluation"]["status"] != "evaluation_only":
                raise ValueError("Current records must remain evaluation_only.")
            validation_count += 1
        duplicate_ids, duplicate_refs, duplicate_content = find_duplicates(records)
        if duplicate_ids or duplicate_refs:
            raise ValueError(f"Duplicate source entries found for {source}.")
        duplicate_summary[source] = {
            "record_ids": duplicate_ids,
            "source_references": duplicate_refs,
            "identical_source_fields": duplicate_content,
        }
        records_by_source[source] = records
        inspected_files[source] = sorted({
            record["source"]["original_path"] for record in records
        } | {
            item["path"] for item in source_skipped
        })
        skipped.extend(source_skipped)
        _write_jsonl(output_root / source / "records.jsonl", records)

    report = _render_report(
        records_by_source, skipped, duplicate_summary, validation_count, inspected_files
    )
    report_path = report_path or DATASETS_ROOT / "metadata" / "preparation_report.md"
    report_path.write_text(report, encoding="utf-8")
    return {
        "records_by_source": records_by_source,
        "skipped": skipped,
        "report_path": report_path,
        "validation_count": validation_count,
        "duplicates": duplicate_summary,
    }


if __name__ == "__main__":
    result = prepare()
    for source, records in result["records_by_source"].items():
        print(f"{source}: {len(records)} records")
    print(f"validated: {result['validation_count']}; report: {result['report_path']}")

