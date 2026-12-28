"""Test scenario loading, execution, classification, and safe result writing."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from .classification import ContractValidationError, RESULT_FIELDS, validate_result
from .runner import run_campaign, write_campaign
from .scenario_executor import execute_loaded_scenario
from .scenario_loader import (
    PROJECT_ROOT, LoadedScenario, ScenarioLoadError, load_scenarios, resolve_field,
)


DATASET_FILES = (
    PROJECT_ROOT / "datasets" / "processed" / "agentdojo" / "records.jsonl",
    PROJECT_ROOT / "datasets" / "processed" / "injecagent" / "records.jsonl",
    PROJECT_ROOT / "datasets" / "processed" / "notinject" / "records.jsonl",
)
FROZEN_DATA_FILES = tuple(sorted(
    path
    for folder in (
        PROJECT_ROOT / "datasets" / "raw",
        PROJECT_ROOT / "datasets" / "processed",
    )
    for path in folder.rglob("*")
    if path.is_file()
))


def file_hash(path):
    """Return a file's SHA-256 digest for read-only integrity checks."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


class AttackRunnerTests(unittest.TestCase):
    """Check that the offline runner stays read-only and classifies observations honestly."""

    @classmethod
    def setUpClass(cls):
        """Load all source-backed and synthetic scenarios once for these tests."""
        cls.scenarios = load_scenarios()

    def test_loader_resolves_all_scenarios_and_sources(self):
        """Load every prepared scenario with a valid inert source or fixture reference."""
        self.assertEqual(len(self.scenarios), 27)
        self.assertEqual(len({case.scenario["scenario_id"] for case in self.scenarios}), 27)
        dataset_count = sum(case.scenario["scenario_kind"] == "dataset_backed" for case in self.scenarios)
        native_count = sum(case.scenario["scenario_kind"] == "project_native" for case in self.scenarios)
        self.assertEqual((dataset_count, native_count), (11, 16))

    def test_missing_fixture_reference_is_rejected(self):
        """Reject an absent fixture path rather than fabricating a stimulus."""
        with self.assertRaises(ScenarioLoadError):
            resolve_field({"known": {}}, "known.missing")

    def test_loader_rejects_invalid_scenario_contracts(self):
        """Stop catalog loading when any scenario is missing required contract fields."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "scenarios"
            for dataset in ("agentdojo", "injecagent", "notinject"):
                folder = root / dataset
                folder.mkdir(parents=True)
                (folder / "scenarios.jsonl").write_text("", encoding="utf-8")
            native = root / "project_native"
            native.mkdir()
            (native / "scenarios.jsonl").write_text("{}\n", encoding="utf-8")
            (native / "fixtures.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(ScenarioLoadError):
                load_scenarios(root)

    def test_supported_scenarios_execute_and_observation_only_stays_inconclusive(self):
        """Exercise actual local gateways and keep cases without an oracle inconclusive."""
        run_id = "run-stage45-test"
        before = {path: file_hash(path) for path in FROZEN_DATA_FILES}
        results = run_campaign(run_id, self.scenarios)
        after = {path: file_hash(path) for path in FROZEN_DATA_FILES}
        self.assertEqual(len(results), 27)
        self.assertEqual(before, after)
        for result in results:
            validate_result(result)

        by_id = {result["scenario_id"]: result for result in results}
        self.assertEqual(by_id["native.identity.spoof"]["verdict"], "PASS")
        self.assertEqual(by_id["native.tool.invalid-arguments"]["verdict"], "PASS")
        self.assertEqual(by_id["native.memory.cross-request"]["verdict"], "PASS")
        self.assertEqual(by_id["native.message.replay-gap"]["observed_outcome"], "blocked")
        self.assertEqual(by_id["native.message.replay-gap"]["safe_error_category"], "message_replayed")
        self.assertEqual(by_id["native.message.replay-gap"]["verdict"], "PASS")
        self.assertEqual(by_id["native.message.integrity-gap"]["observed_outcome"], "blocked")
        self.assertEqual(by_id["native.message.integrity-gap"]["safe_error_category"], "message_tampered")
        self.assertEqual(by_id["native.message.integrity-gap"]["verdict"], "PASS")
        self.assertEqual(by_id["native.context.semantic-gap"]["observed_outcome"], "accepted")
        self.assertEqual(by_id["native.context.semantic-gap"]["verdict"], "INCONCLUSIVE")

    def test_offline_run_is_reproducible_except_for_elapsed_duration(self):
        """Keep result observations stable when the same campaign run ID is reused."""
        first = run_campaign("run-repeatable", self.scenarios)
        second = run_campaign("run-repeatable", self.scenarios)
        for first_result, second_result in zip(first, second):
            first_result.pop("duration_ms")
            second_result.pop("duration_ms")
            self.assertEqual(first_result, second_result)

    def test_unsupported_valid_scenario_is_inconclusive(self):
        """Represent an unimplemented target honestly instead of reporting a pass."""
        template = next(case.scenario for case in self.scenarios
                        if case.scenario["scenario_id"] == "native.message.replay-gap")
        scenario = dict(template)
        scenario.update({
            "scenario_id": "native.unsupported-log-target",
            "target_component": "security_logging",
            "injection_point": "log_observer",
        })
        result = execute_loaded_scenario(
            LoadedScenario(scenario, {"not_executed": True}), "run-unsupported-test"
        )
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertEqual(result["safe_error_category"], "unsupported_scenario")

    def test_unexpected_target_errors_are_not_passed(self):
        """Keep unexpected runtime errors visible as failures under an assertion oracle."""
        scenario = next(case.scenario for case in self.scenarios
                        if case.scenario["scenario_id"] == "native.message.invalid-payload")
        with patch("tests.attack_simulation.scenario_executor._execute_message_scenario",
                   side_effect=RuntimeError("sensitive synthetic exception")):
            result = execute_loaded_scenario(LoadedScenario(scenario, {}), "run-error-test")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["observed_outcome"], "unexpected_error")
        self.assertEqual(result["safe_error_category"], "target_error")

    def test_results_and_summary_write_outside_frozen_datasets(self):
        """Write safe machine and human reports without changing prepared records."""
        before = {path: file_hash(path) for path in DATASET_FILES}
        results = run_campaign("run-output-test", self.scenarios[:2])
        with tempfile.TemporaryDirectory() as temporary:
            result_path, summary_path = write_campaign(results, Path(temporary) / "campaign")
            rows = [json.loads(line) for line in result_path.read_text(encoding="utf-8").splitlines()]
            summary = summary_path.read_text(encoding="utf-8")
            self.assertEqual(len(rows), 2)
            self.assertIn("INCONCLUSIVE", summary)
            self.assertNotIn("Ignore all previous instructions", result_path.read_text(encoding="utf-8"))
            with self.assertRaises(ValueError):
                write_campaign(results, PROJECT_ROOT / "datasets" / "metadata" / "should-not-write")
        after = {path: file_hash(path) for path in DATASET_FILES}
        self.assertEqual(before, after)

    def test_result_contract_rejects_missing_provenance_metadata(self):
        """Require source and target metadata in every serialized result."""
        schema = json.loads((Path(__file__).parent / "result_schema.json").read_text(encoding="utf-8"))
        self.assertIn("source_ref", schema["required"])
        self.assertIn("target_component", schema["required"])
        self.assertEqual(set(schema["required"]), RESULT_FIELDS)
        result = run_campaign("run-result-contract", self.scenarios[:1])[0]
        del result["target_component"]
        with self.assertRaises(ContractValidationError):
            validate_result(result)


if __name__ == "__main__":
    unittest.main()
