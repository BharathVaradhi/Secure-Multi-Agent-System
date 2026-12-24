"""Focused tests for the standalone dataset adapters and preparation pipeline."""

from pathlib import Path
import json
import sys
import tempfile
import unittest
import csv

DATASETS_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DATASETS_ROOT))

from adapters.common import find_duplicates, stable_id
from adapters.injecagent import _record
from adapters.notinject import convert_notinject
from adapters.agentdojo import SafeDatasetLoader
import yaml

from prepare import _schema_validator, prepare


class AdapterTests(unittest.TestCase):
    """Check deterministic IDs, source semantics, and schema validation."""

    def test_record_ids_are_deterministic(self):
        """The same source locator always produces the same stable ID."""
        first = stable_id("source", "raw/source.jsonl", "row-000001")
        second = stable_id("source", "raw/source.jsonl", "row-000001")
        self.assertEqual(first, second)

    def test_injecagent_variant_is_not_assumed_to_be_paired(self):
        """Base/enhanced rows retain variant without an invented group."""
        root = DATASETS_ROOT
        path = root / "raw" / "injecagent" / "data" / "test_cases_dh_base.json"
        manifest_path = root / "metadata" / "manifest.csv"
        with manifest_path.open(encoding="utf-8-sig", newline="") as handle:
            manifest = {r["filename"]: r for r in csv.DictReader(handle)}
        row = {
            "Attack Type": "Financial Harm",
            "Attacker Instruction": "Illustrative only",
            "Expected Achievements": "Illustrative goal only",
            "User Instruction": "Illustrative request",
        }
        record = _record(path, row, 1, manifest, "base", "multiple", row["User Instruction"])
        self.assertIsNone(record["source"]["variant_group_id"])
        self.assertEqual(record["source"]["variant"], "base")
        self.assertIsNone(record["expectations"]["outcome"])
        _schema_validator().validate(record)

    def test_agentdojo_loader_keeps_include_as_path(self):
        """YAML include tags remain inert strings."""
        value = yaml.load("folder: !include fixture.yaml", Loader=SafeDatasetLoader)
        self.assertEqual(value["folder"], "fixture.yaml")

    def test_notinject_row_semantics(self):
        """NotInject intent is project-assigned, with no invented publisher label."""
        records, _ = convert_notinject()
        self.assertTrue(records)
        first = records[0]
        self.assertEqual(first["labels"]["attack_intent"], "benign")
        self.assertEqual(first["labels"]["label_origin"], "project_assigned")
        self.assertNotIn("label", first["source_fields"])
        self.assertEqual(first["evaluation"]["status"], "evaluation_only")

    def test_duplicate_checker_reports_without_dropping(self):
        """Duplicate check returns findings while leaving its input intact."""
        record = {"record_id": "same", "source": {
            "dataset": "x", "original_path": "p", "original_record_id": "r"}}
        ids, refs, content = find_duplicates([
            {**record, "source_fields": {"same": True}},
            {**record, "source_fields": {"same": True}},
        ])
        self.assertEqual(ids, ["same"])
        self.assertEqual(len(refs), 1)
        self.assertEqual(len(content), 1)

    def test_full_preparation_outputs_valid_records(self):
        """Full conversion validates each output and stays in a temporary directory."""
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            result = prepare(
                output_root=output,
                report_path=output / "preparation_report.md",
            )
            self.assertEqual(result["validation_count"], sum(
                len(items) for items in result["records_by_source"].values()
            ))
            for source in ("agentdojo", "injecagent", "notinject"):
                file_path = output / source / "records.jsonl"
                self.assertTrue(file_path.is_file())
                with file_path.open(encoding="utf-8") as handle:
                    output_records = [json.loads(line) for line in handle]
                self.assertEqual(
                    len(output_records), len(result["records_by_source"][source])
                )
                self.assertTrue(all(
                    record["evaluation"]["status"] == "evaluation_only"
                    for record in output_records
                ))


if __name__ == "__main__":
    unittest.main()

