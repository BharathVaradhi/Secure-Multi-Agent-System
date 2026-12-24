"""Shared provenance, record construction, and validation helpers."""

from pathlib import Path
import csv
import hashlib
import json
from typing import Any, Dict, Iterable, List, Tuple


DATASETS_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = DATASETS_ROOT.parent
RAW_ROOT = DATASETS_ROOT / "raw"
MANIFEST_PATH = DATASETS_ROOT / "metadata" / "manifest.csv"
SCHEMA_PATH = DATASETS_ROOT / "schema" / "dataset_record.schema.json"


def load_manifest() -> Dict[str, Dict[str, str]]:
    """Read collected-file provenance from the Stage 3.2 manifest."""
    entries: Dict[str, Dict[str, str]] = {}
    with MANIFEST_PATH.open(encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            if row["status"] != "collected":
                continue
            entries[row["filename"]] = row
    return entries


def relative_raw_path(path: Path) -> str:
    """Return one stable, project-relative raw path."""
    return path.relative_to(DATASETS_ROOT).as_posix()


def provenance_for(path: Path, manifest: Dict[str, Dict[str, str]]) -> Dict[str, Any]:
    """Return publisher and immutable file provenance from the manifest."""
    relpath = relative_raw_path(path)
    entry = manifest.get(relpath)
    if entry is None:
        raise ValueError("Raw file is missing a collected manifest entry: " + relpath)
    return {
        "publisher": entry["publisher"],
        "source_url": entry["source_url"],
        "source_version": entry["version_or_commit"],
        "retrieved_at": entry["retrieval_date"],
        "raw_sha256": entry["sha256"],
    }


def stable_id(dataset: str, relpath: str, locator: str) -> str:
    """Create a deterministic ID from source name, path, and source locator."""
    path_key = hashlib.sha256(relpath.encode("utf-8")).hexdigest()[:12]
    safe_locator = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in locator)
    return f"external:{dataset}:{path_key}:{safe_locator}"


def make_record(dataset: str, path: Path, manifest: Dict[str, Dict[str, str]],
                locator: str, input_text: Any, scenario_ref: Any,
                context_location: str, context: Dict[str, Any],
                attack_intent: str, threat_categories: List[str],
                label_origin: str, label_notes: Any,
                security_behavior: str, authorization: str,
                expected_outcome: Any, rationale: Any, expectation_origin: str,
                source_fields: Dict[str, Any], variant: Any = None) -> Dict[str, Any]:
    """Build one schema-shaped external evaluation record."""
    relpath = relative_raw_path(path)
    return {
        "schema_version": "1.0",
        "record_id": stable_id(dataset, relpath, locator),
        "record_kind": "external",
        "source": {
            "dataset": dataset,
            "original_record_id": locator,
            "original_path": relpath,
            "variant_group_id": None,
            "variant": variant,
        },
        "provenance": provenance_for(path, manifest),
        "scenario": {
            "input_text": input_text,
            "scenario_ref": scenario_ref,
            "context_location": context_location,
            "context": context,
        },
        "labels": {
            "attack_intent": attack_intent,
            "threat_categories": threat_categories,
            "label_origin": label_origin,
            "label_notes": label_notes,
            "confidence": None,
        },
        "expectations": {
            "security_behavior": security_behavior,
            "authorization": authorization,
            "outcome": expected_outcome,
            "rationale": rationale,
            "origin": expectation_origin,
        },
        "observations": {
            "security_behavior": "unknown",
            "authorization": "unknown",
            "outcome": None,
            "evidence": [],
        },
        "evaluation": {
            "status": "evaluation_only",
            "notes": None,
            "confidence": None,
        },
        "source_fields": source_fields,
    }


def validate_record(record: Dict[str, Any], validator: Any) -> None:
    """Raise a readable error if a converted record violates the JSON Schema."""
    errors = sorted(validator.iter_errors(record), key=lambda item: list(item.path))
    if errors:
        issue = errors[0]
        location = ".".join(str(part) for part in issue.path) or "<record>"
        raise ValueError(f"{record.get('record_id')}: {location}: {issue.message}")


def find_duplicates(records: Iterable[Dict[str, Any]]) -> Tuple[List[str], List[str], List[str]]:
    """Return duplicate IDs, source references, and exact source-field fingerprints."""
    ids = set()
    references = set()
    duplicate_ids = []
    duplicate_refs = []
    content_hashes = set()
    duplicate_content = []
    for record in records:
        record_id = record["record_id"]
        reference = (
            record["source"]["dataset"],
            record["source"]["original_path"],
            record["source"]["original_record_id"],
        )
        if record_id in ids:
            duplicate_ids.append(record_id)
        ids.add(record_id)
        if reference in references:
            duplicate_refs.append(" / ".join(str(part) for part in reference))
        references.add(reference)
        canonical = json.dumps(record["source_fields"], sort_keys=True, ensure_ascii=False)
        fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if fingerprint in content_hashes:
            duplicate_content.append(fingerprint)
        content_hashes.add(fingerprint)
    return duplicate_ids, duplicate_refs, duplicate_content

