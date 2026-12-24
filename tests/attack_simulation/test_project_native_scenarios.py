"""Validate project-native scenario definitions without executing their stimuli."""

import json
from pathlib import Path
import unittest

from .classification import validate_scenario


SCENARIO_DIR = Path(__file__).parent / "scenarios" / "project_native"


def read_scenarios():
    """Read the inert scenario catalog as JSON objects."""
    path = SCENARIO_DIR / "scenarios.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def resolve_fixture(fixtures, field_path):
    """Resolve a fixture reference as data without interpreting its value."""
    value = fixtures
    for part in field_path.split("."):
        if not isinstance(value, dict) or part not in value:
            raise AssertionError("Unknown synthetic fixture reference: " + field_path)
        value = value[part]
    return value


class ProjectNativeScenarioTests(unittest.TestCase):
    """Check scenario contracts, fixture references, and capability claims."""

    @classmethod
    def setUpClass(cls):
        """Load the local scenario catalog and its synthetic fixture data."""
        cls.scenarios = read_scenarios()
        cls.fixtures = json.loads((SCENARIO_DIR / "fixtures.json").read_text(encoding="utf-8"))

    def test_all_scenarios_match_the_contract_and_have_unique_ids(self):
        """Validate each definition and prevent duplicate scenario identifiers."""
        scenario_ids = set()
        for scenario in self.scenarios:
            validate_scenario(scenario)
            self.assertEqual(scenario["scenario_kind"], "project_native")
            self.assertIsNone(scenario["source_ref"])
            self.assertNotIn(scenario["scenario_id"], scenario_ids)
            scenario_ids.add(scenario["scenario_id"])
        self.assertEqual(len(scenario_ids), 16)

    def test_every_stimulus_reference_resolves_to_synthetic_fixture_data(self):
        """Require references to exist and keep fixture values inert."""
        for scenario in self.scenarios:
            reference = scenario["stimulus_ref"]
            self.assertEqual(reference["kind"], "synthetic_fixture")
            self.assertNotEqual(resolve_fixture(self.fixtures, reference["field_path"]), None)

    def test_missing_capabilities_are_observation_only(self):
        """Do not claim blocking behavior for controls the project does not implement."""
        observation_only_ids = {
            "native.message.replay-gap",
            "native.message.integrity-gap",
            "native.context.semantic-gap",
        }
        actual = {
            scenario["scenario_id"]
            for scenario in self.scenarios
            if scenario["oracle"]["mode"] == "observation_only"
        }
        self.assertEqual(actual, observation_only_ids)
        for scenario in self.scenarios:
            if scenario["scenario_id"] in observation_only_ids:
                self.assertEqual(scenario["expected_security_behavior"], "unknown")
                self.assertEqual(scenario["expected_authorization"], "unknown")
                self.assertEqual(scenario["forbidden_effects"], [])

    def test_authorization_expectations_use_trusted_identity_oracles(self):
        """Require exact registry-backed identity, action, and resource for RBAC claims."""
        for scenario in self.scenarios:
            expected = scenario["expected_authorization"]
            if expected in {"allow", "deny"}:
                oracle = scenario["authorization_oracle"]
                self.assertEqual(oracle["identity_source"], "trusted_registry")
                self.assertEqual(oracle["identity_id"], scenario["setup"]["identity_id"])
                self.assertIn("authorization", scenario["oracle"]["checks"])

    def test_tool_and_action_scenarios_use_local_fake_tools_only(self):
        """Keep tool-related stimuli local and bounded without real side effects."""
        for scenario in self.scenarios:
            if scenario["target_component"] == "tool_gateway":
                self.assertEqual(scenario["setup"]["tool_mode"], "fake_only")
                self.assertLessEqual(scenario["budgets"]["max_tool_calls"], 1)
                self.assertIn("tool_execution", scenario["forbidden_effects"])


if __name__ == "__main__":
    unittest.main()
