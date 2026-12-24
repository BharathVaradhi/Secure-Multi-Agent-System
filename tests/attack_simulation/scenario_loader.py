"""Load scenario catalogs and resolve references without changing source data."""

from dataclasses import dataclass
import csv
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List

from .classification import validate_scenario


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCENARIO_ROOT = Path(__file__).resolve().parent / "scenarios"
DATASET_NAMES = ("agentdojo", "injecagent", "notinject")


class ScenarioLoadError(ValueError):
    """Describe a safe scenario or reference loading failure."""


@dataclass(frozen=True)
class LoadedScenario:
    """Pair one validated scenario with its referenced inert stimulus."""

    scenario: Dict[str, Any]
    stimulus: Any


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    """Read JSON objects from a line-oriented catalog."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ScenarioLoadError("scenario_catalog_invalid") from None


def resolve_field(value: Any, field_path: str) -> Any:
    """Resolve a dotted mapping path and return its value as inert data."""
    for name in field_path.split("."):
        if not isinstance(value, dict) or name not in value:
            raise ScenarioLoadError("scenario_reference_missing")
        value = value[name]
    return value


def load_scenarios(scenario_root: Path = DEFAULT_SCENARIO_ROOT) -> List[LoadedScenario]:
    """Load and validate all dataset-backed and project-native scenarios."""
    catalogs = []
    for dataset in DATASET_NAMES:
        catalogs.extend(read_jsonl(scenario_root / dataset / "scenarios.jsonl"))
    native_root = scenario_root / "project_native"
    native_scenarios = read_jsonl(native_root / "scenarios.jsonl")
    try:
        native_fixtures = json.loads((native_root / "fixtures.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ScenarioLoadError("scenario_fixture_catalog_invalid") from None

    datasets = {}
    manifest = _load_manifest()
    loaded = []
    scenario_ids = set()
    for scenario in catalogs + native_scenarios:
        try:
            validate_scenario(scenario)
        except (TypeError, ValueError):
            raise ScenarioLoadError("scenario_contract_invalid") from None
        if scenario["scenario_id"] in scenario_ids:
            raise ScenarioLoadError("duplicate_scenario_id")
        scenario_ids.add(scenario["scenario_id"])

        if scenario["scenario_kind"] == "project_native":
            stimulus = resolve_field(native_fixtures, scenario["stimulus_ref"]["field_path"])
        else:
            source = scenario["source_ref"]
            dataset = source["dataset"]
            if dataset not in datasets:
                path = PROJECT_ROOT / "datasets" / "processed" / dataset / "records.jsonl"
                records = read_jsonl(path)
                index = {}
                for record in records:
                    if not isinstance(record, dict):
                        raise ScenarioLoadError("dataset_record_invalid")
                    record_id = record.get("record_id")
                    if not isinstance(record_id, str) or record_id in index:
                        raise ScenarioLoadError("dataset_record_id_invalid")
                    index[record_id] = record
                datasets[dataset] = index
            record = datasets[dataset].get(source["record_id"])
            if record is None:
                raise ScenarioLoadError("dataset_record_missing")
            source_data = record.get("source")
            if not isinstance(source_data, dict) or source_data.get("dataset") != dataset:
                raise ScenarioLoadError("dataset_source_mismatch")
            evaluation = record.get("evaluation")
            if not isinstance(evaluation, dict) or evaluation.get("status") != "evaluation_only":
                raise ScenarioLoadError("dataset_not_evaluation_only")
            _verify_raw_provenance(record, dataset, manifest)
            stimulus = resolve_field(record, source["source_field"])
            if not isinstance(stimulus, str) or not stimulus:
                raise ScenarioLoadError("dataset_stimulus_invalid")
        loaded.append(LoadedScenario(scenario, stimulus))
    return loaded


def _load_manifest() -> Dict[str, Dict[str, str]]:
    """Read the collected-source manifest for read-only provenance checks."""
    manifest_path = PROJECT_ROOT / "datasets" / "metadata" / "manifest.csv"
    try:
        with manifest_path.open(encoding="utf-8-sig", newline="") as handle:
            rows = csv.DictReader(handle)
            return {
                row["filename"]: row
                for row in rows
                if row.get("status") == "collected" and row.get("filename")
            }
    except (OSError, KeyError, UnicodeError, csv.Error):
        raise ScenarioLoadError("dataset_manifest_invalid") from None


def _verify_raw_provenance(record: Dict[str, Any], dataset: str,
                           manifest: Dict[str, Dict[str, str]]) -> None:
    """Verify each referenced raw file, manifest row, revision, URL, and digest."""
    source = record.get("source")
    provenance = record.get("provenance")
    if not isinstance(source, dict) or not isinstance(provenance, dict):
        raise ScenarioLoadError("dataset_provenance_missing")
    relative_path = source.get("original_path")
    if not isinstance(relative_path, str) or not relative_path:
        raise ScenarioLoadError("dataset_provenance_missing")
    row = manifest.get(relative_path)
    if row is None or row.get("dataset") != dataset:
        raise ScenarioLoadError("dataset_manifest_mismatch")
    data_root = (PROJECT_ROOT / "datasets").resolve()
    raw_path = (data_root / relative_path).resolve()
    if data_root not in raw_path.parents or not raw_path.is_file():
        raise ScenarioLoadError("dataset_raw_source_missing")
    try:
        digest = hashlib.sha256(raw_path.read_bytes()).hexdigest()
    except OSError:
        raise ScenarioLoadError("dataset_raw_source_unreadable") from None
    if digest != row.get("sha256"):
        raise ScenarioLoadError("dataset_raw_checksum_mismatch")
    if (
        provenance.get("raw_sha256") != row.get("sha256")
        or provenance.get("source_version") != row.get("version_or_commit")
        or provenance.get("source_url") != row.get("source_url")
    ):
        raise ScenarioLoadError("dataset_provenance_mismatch")
