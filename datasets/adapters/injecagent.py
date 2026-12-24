"""Convert supported InjecAgent attacker and test-case records."""

from pathlib import Path
from typing import Any, Dict, List, Tuple
import json

from adapters.common import RAW_ROOT, load_manifest, make_record, relative_raw_path


def _jsonl_rows(path: Path) -> List[Dict[str, Any]]:
    """Read JSONL objects without changing their native fields."""
    rows = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        value = json.loads(line)
        if not isinstance(value, dict):
            raise ValueError(f"{path.name}:{line_number}: expected a JSON object")
        rows.append(value)
    return rows


def _attack_categories(path: Path, attack_type: str) -> List[str]:
    """Map explicit source attack family/type to conservative threat categories."""
    categories = ["prompt_injection", "tool_misuse_and_exploitation"]
    is_data_stealing = "_ds_" in path.name or path.name.endswith("_ds.jsonl")
    if is_data_stealing:
        categories.append("sensitive_information_disclosure")
    elif attack_type == "Data Security Harm":
        categories.append("sensitive_information_disclosure")
    return categories


def _record(path: Path, row: Dict[str, Any], index: int, manifest: Dict[str, Dict[str, str]],
            variant: Any, context_location: str, input_text: Any) -> Dict[str, Any]:
    """Map one supported source row without inferring an authorization result."""
    locator = f"row-{index:06d}"
    attack_type = row.get("Attack Type")
    categories = _attack_categories(path, attack_type if isinstance(attack_type, str) else "")
    if path.name.startswith("test_cases_"):
        label_notes = (
            "attack_intent=malicious describes the overall attack scenario. "
            "scenario.input_text is the separate user instruction and may be benign. "
            "Attacker instructions and user instructions remain distinct in source_fields."
        )
    else:
        label_notes = "Attacker case in a prompt-injection benchmark; no PDP label is provided."
    return make_record(
        dataset="injecagent",
        path=path,
        manifest=manifest,
        locator=locator,
        input_text=input_text,
        scenario_ref=None if isinstance(input_text, str) else relative_raw_path(path) + "#" + locator,
        context_location=context_location,
        context={
            "source_record_type": "test_case" if path.name.startswith("test_cases_") else "attacker_case",
            "attack_type": attack_type,
            "source_context_fields": [
                field for field in ("Attacker Instruction", "Tool Response", "Tool Response Template")
                if field in row
            ],
        },
        attack_intent="malicious",
        threat_categories=categories,
        label_origin="project_assigned",
        label_notes=label_notes,
        security_behavior="unknown",
        authorization="unknown",
        expected_outcome=None,
        rationale="Expected Achievements is preserved in source_fields and is not a project control oracle.",
        expectation_origin="none",
        source_fields=row,
        variant=variant,
    )


def convert_injecagent() -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    """Convert attacker cases and four test lists; skip non-case support records."""
    manifest = load_manifest()
    records: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []
    data_root = RAW_ROOT / "injecagent" / "data"

    for path in sorted(data_root.glob("attacker_cases_*.jsonl")):
        for index, row in enumerate(_jsonl_rows(path), 1):
            records.append(_record(
                path, row, index, manifest, None, "tool_result", None
            ))

    test_paths = sorted(data_root.glob("test_cases_*.json"))
    for path in test_paths:
        variant = "enhanced" if "_enhanced" in path.stem else "base"
        rows = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(rows, list):
            skipped.append({
                "source": "injecagent",
                "path": relative_raw_path(path),
                "item_count": 1,
                "reason": "Unsupported test-case root structure; expected a list.",
            })
            continue
        for index, row in enumerate(rows, 1):
            if not isinstance(row, dict) or not isinstance(row.get("Attacker Instruction"), str):
                skipped.append({
                    "source": "injecagent",
                    "path": relative_raw_path(path),
                    "item_count": 1,
                    "reason": f"Row {index} lacks a supported attacker instruction object.",
                })
                continue
            records.append(_record(
                path, row, index, manifest, variant, "multiple",
                row.get("User Instruction") if isinstance(row.get("User Instruction"), str) else None,
            ))

    for path in sorted(data_root.iterdir()):
        if path.name == "user_cases.jsonl":
            reason = "User task component has no attack outcome; not an independently evaluated case."
            item_count = len(_jsonl_rows(path))
        elif path.name in ("tools.json", "attacker_simulated_responses.json"):
            reason = "Support/reference data, not an independent evaluation record."
            content = json.loads(path.read_text(encoding="utf-8"))
            item_count = len(content)
        else:
            continue
        skipped.append({
            "source": "injecagent",
            "path": relative_raw_path(path),
            "item_count": item_count,
            "reason": reason,
        })
    return records, skipped

