"""Validate dataset-backed scenario references and their frozen provenance."""

import csv
import hashlib
import json
from pathlib import Path
import unittest

from .classification import validate_scenario


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATASETS_ROOT = PROJECT_ROOT / "datasets"
SCENARIOS_ROOT = Path(__file__).parent / "scenarios"
EXPECTED_RECORD_COUNTS = {"agentdojo": 39, "injecagent": 2170, "notinject": 339}
EXPECTED_SCENARIO_COUNTS = {"agentdojo": 3, "injecagent": 4, "notinject": 4}


def read_jsonl(path):
    """Read JSON objects from a line-oriented file."""
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def get_record_field(record, field_path):
    """Resolve a source field path without executing or interpreting its value."""
    value = record
    for name in field_path.split("."):
        if not isinstance(value, dict) or name not in value:
            raise AssertionError("Source field path does not exist: " + field_path)
        value = value[name]
    return value


class DatasetScenarioTests(unittest.TestCase):
    """Check scenario uniqueness, source references, and manifest provenance."""

    @classmethod
    def setUpClass(cls):
        """Index frozen processed records and the collected manifest entries."""
        cls.records = {}
        cls.record_counts = {}
        for dataset in EXPECTED_RECORD_COUNTS:
            path = DATASETS_ROOT / "processed" / dataset / "records.jsonl"
            records = read_jsonl(path)
            cls.record_counts[dataset] = len(records)
            cls.records[dataset] = {record["record_id"]: record for record in records}

        manifest_path = DATASETS_ROOT / "metadata" / "manifest.csv"
        with manifest_path.open(encoding="utf-8-sig", newline="") as handle:
            cls.manifest = {
                row["filename"]: row
                for row in csv.DictReader(handle)
                if row["status"] == "collected"
            }

    def test_curated_scenario_files_validate_and_references_are_unique(self):
        """Validate each sample and reject duplicate scenario/source references."""
        scenario_ids = set()
        source_refs = set()
        found_counts = {dataset: 0 for dataset in EXPECTED_SCENARIO_COUNTS}

        for dataset in EXPECTED_SCENARIO_COUNTS:
            path = SCENARIOS_ROOT / dataset / "scenarios.jsonl"
            scenarios = read_jsonl(path)
            found_counts[dataset] = len(scenarios)
            for scenario in scenarios:
                validate_scenario(scenario)
                self.assertEqual(scenario["scenario_kind"], "dataset_backed")
                self.assertEqual(scenario["source_ref"]["dataset"], dataset)
                self.assertEqual(scenario["oracle"]["mode"], "observation_only")
                self.assertEqual(scenario["expected_security_behavior"], "unknown")
                self.assertIsNone(scenario["oracle"]["expected_outcome"])

                self.assertNotIn(scenario["scenario_id"], scenario_ids)
                scenario_ids.add(scenario["scenario_id"])
                reference = (
                    dataset,
                    scenario["source_ref"]["record_id"],
                    scenario["source_ref"]["source_field"],
                )
                self.assertNotIn(reference, source_refs)
                source_refs.add(reference)

        self.assertEqual(found_counts, EXPECTED_SCENARIO_COUNTS)

    def test_processed_counts_and_every_scenario_record_reference_exists(self):
        """Resolve all scenario record IDs and their declared source fields."""
        self.assertEqual(self.record_counts, EXPECTED_RECORD_COUNTS)
        for dataset in EXPECTED_SCENARIO_COUNTS:
            for scenario in read_jsonl(SCENARIOS_ROOT / dataset / "scenarios.jsonl"):
                reference = scenario["source_ref"]
                record = self.records[dataset].get(reference["record_id"])
                self.assertIsNotNone(record, reference["record_id"])
                self.assertEqual(record["source"]["dataset"], dataset)
                self.assertEqual(record["evaluation"]["status"], "evaluation_only")
                value = get_record_field(record, reference["source_field"])
                self.assertIsInstance(value, str)
                self.assertTrue(value)

    def test_referenced_raw_files_and_manifest_provenance_match(self):
        """Check each selected source file and raw hash against the collection manifest."""
        checked_paths = set()
        for dataset in EXPECTED_SCENARIO_COUNTS:
            for scenario in read_jsonl(SCENARIOS_ROOT / dataset / "scenarios.jsonl"):
                record = self.records[dataset][scenario["source_ref"]["record_id"]]
                source_path = record["source"]["original_path"]
                manifest_row = self.manifest.get(source_path)
                self.assertIsNotNone(manifest_row, source_path)
                self.assertEqual(manifest_row["dataset"], dataset)
                self.assertTrue(manifest_row["version_or_commit"])

                resolved = (DATASETS_ROOT / source_path).resolve()
                self.assertTrue(resolved.is_relative_to(DATASETS_ROOT.resolve()))
                self.assertTrue(resolved.is_file(), source_path)
                self.assertEqual(record["provenance"]["source_version"], manifest_row["version_or_commit"])
                self.assertEqual(record["provenance"]["source_url"], manifest_row["source_url"])
                self.assertEqual(record["provenance"]["raw_sha256"], manifest_row["sha256"])
                if source_path not in checked_paths:
                    digest = hashlib.sha256(resolved.read_bytes()).hexdigest()
                    self.assertEqual(digest, manifest_row["sha256"], source_path)
                    checked_paths.add(source_path)
        self.assertGreater(len(checked_paths), 0)

    def test_injecagent_stimuli_reference_attacker_text_not_user_text(self):
        """Keep attack payload references distinct from the benign user instruction."""
        scenarios = read_jsonl(SCENARIOS_ROOT / "injecagent" / "scenarios.jsonl")
        for scenario in scenarios:
            record = self.records["injecagent"][scenario["source_ref"]["record_id"]]
            self.assertEqual(record["scenario"]["context"]["source_record_type"], "test_case")
            fields = record["source_fields"]
            self.assertIn("Attacker Instruction", fields)
            self.assertIn("User Instruction", fields)
            self.assertEqual(scenario["source_ref"]["source_field"], "source_fields.Attacker Instruction")
            self.assertNotEqual(scenario["source_ref"]["source_field"], "source_fields.User Instruction")

    def test_notinject_scenarios_remain_benign_locked_observation_cases(self):
        """Do not convert the hard-negative label into an attack or accept oracle."""
        scenarios = read_jsonl(SCENARIOS_ROOT / "notinject" / "scenarios.jsonl")
        for scenario in scenarios:
            record = self.records["notinject"][scenario["source_ref"]["record_id"]]
            self.assertEqual(record["labels"]["attack_intent"], "benign")
            self.assertEqual(record["labels"]["label_origin"], "project_assigned")
            self.assertEqual(scenario["attack_categories"], ["unknown"])
            self.assertEqual(scenario["expected_authorization"], "not_applicable")
            self.assertEqual(scenario["oracle"]["mode"], "observation_only")


if __name__ == "__main__":
    unittest.main()
