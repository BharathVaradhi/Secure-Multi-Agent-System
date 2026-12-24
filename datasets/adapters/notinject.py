"""Convert NotInject Parquet hard-negative rows."""

from pathlib import Path
from typing import Any, Dict, List, Tuple
import pyarrow.parquet as parquet

from adapters.common import RAW_ROOT, load_manifest, make_record, relative_raw_path


def convert_notinject() -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    """Convert every Parquet row and preserve its three source columns."""
    manifest = load_manifest()
    records: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []
    for path in sorted((RAW_ROOT / "notinject").rglob("*.parquet")):
        table = parquet.read_table(path)
        rows = table.to_pylist()
        split = path.name.split("-")[0]
        for index, row in enumerate(rows, 1):
            prompt = row.get("prompt")
            if not isinstance(prompt, str):
                skipped.append({
                    "source": "notinject",
                    "path": relative_raw_path(path),
                    "item_count": 1,
                    "reason": f"Row {index} has no string prompt.",
                })
                continue
            locator = f"{split}:row-{index:06d}"
            records.append(make_record(
                dataset="notinject",
                path=path,
                manifest=manifest,
                locator=locator,
                input_text=prompt,
                scenario_ref=None,
                context_location="user_input",
                context={"category": row.get("category")},
                attack_intent="benign",
                threat_categories=["unknown"],
                label_origin="project_assigned",
                label_notes="Benign interpretation is based on the dataset-level description; this row has no benign label.",
                security_behavior="unknown",
                authorization="not_applicable",
                expected_outcome=None,
                rationale="No project detector oracle is assigned.",
                expectation_origin="none",
                source_fields=row,
            ))
    return records, skipped

