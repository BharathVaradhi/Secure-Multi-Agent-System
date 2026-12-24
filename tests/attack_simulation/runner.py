"""Run local attack-simulation scenarios and write safe campaign reports."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import uuid
from typing import Dict, List, Optional

from .classification import validate_result
from .scenario_executor import execute_loaded_scenario
from .scenario_loader import (
    DEFAULT_SCENARIO_ROOT, PROJECT_ROOT, LoadedScenario, ScenarioLoadError, load_scenarios,
)


DATASETS_ROOT = PROJECT_ROOT / "datasets"
DEFAULT_OUTPUT_ROOT = PROJECT_ROOT / "artifacts" / "attack_simulation"


def make_run_id() -> str:
    """Create a unique identifier for one campaign run."""
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return "run-" + timestamp + "-" + uuid.uuid4().hex[:8]


def run_campaign(run_id: Optional[str] = None, scenarios: Optional[List[LoadedScenario]] = None) -> List[Dict]:
    """Execute each validated scenario once and return result-contract records."""
    run_id = run_id or make_run_id()
    cases = scenarios if scenarios is not None else load_scenarios()
    results = [execute_loaded_scenario(case, run_id) for case in cases]
    for result in results:
        validate_result(result)
    return results


def _group_name(result: Dict) -> str:
    """Group results by source dataset or project-native catalog."""
    source = result["source_ref"]
    return source["dataset"] if source else "project_native"


def build_summary(results: List[Dict]) -> str:
    """Create a concise report without including any stimulus text."""
    groups: Dict[str, Dict[str, int]] = {}
    totals = {"PASS": 0, "FAIL": 0, "INCONCLUSIVE": 0}
    for result in results:
        group = _group_name(result)
        groups.setdefault(group, {"scenarios": 0, "PASS": 0, "FAIL": 0, "INCONCLUSIVE": 0})
        groups[group]["scenarios"] += 1
        groups[group][result["verdict"]] += 1
        totals[result["verdict"]] += 1

    run_id = results[0]["run_id"] if results else "none"
    unsupported = sum(result["safe_error_category"] == "unsupported_scenario" for result in results)
    lines = [
        "# Attack Simulation Campaign Summary",
        "",
        f"Run ID: `{run_id}`",
        f"Scenarios executed: **{len(results)}**",
        f"PASS: **{totals['PASS']}** | FAIL: **{totals['FAIL']}** | "
        f"INCONCLUSIVE: **{totals['INCONCLUSIVE']}** | Unsupported: **{unsupported}**",
        "",
        "| Source group | Scenarios | PASS | FAIL | INCONCLUSIVE |",
        "|---|---:|---:|---:|---:|",
    ]
    for group in sorted(groups):
        counts = groups[group]
        lines.append(
            f"| {group} | {counts['scenarios']} | {counts['PASS']} | "
            f"{counts['FAIL']} | {counts['INCONCLUSIVE']} |"
        )
    lines.extend([
        "",
        "## Scenario observations",
        "",
        "| Scenario | Target | Observed behavior | Observed outcome | Verdict | Safe error |",
        "|---|---|---|---|---|---|",
    ])
    for result in results:
        lines.append(
            f"| {result['scenario_id']} | {result['target_component']} | "
            f"{result['observed_behavior']} | {result['observed_outcome']} | "
            f"{result['verdict']} | {result['safe_error_category'] or 'none'} |"
        )
    lines.extend([
        "",
        "Results compare actual local observations with each scenario's explicit oracle. "
        "Observation-only scenarios remain INCONCLUSIVE. This campaign uses no live provider, "
        "network target, or real external tool.",
        "",
    ])
    return "\n".join(lines)


def write_campaign(results: List[Dict], output_dir: Path) -> tuple:
    """Write JSONL results and a summary outside the frozen dataset tree."""
    output_dir = output_dir.resolve()
    if output_dir == DATASETS_ROOT.resolve() or DATASETS_ROOT.resolve() in output_dir.parents:
        raise ValueError("Campaign output cannot be written under datasets/.")
    output_dir.mkdir(parents=True, exist_ok=True)
    results_path = output_dir / "results.jsonl"
    summary_path = output_dir / "summary.md"
    if results_path.exists() or summary_path.exists():
        raise FileExistsError("Campaign output files already exist.")
    with results_path.open("w", encoding="utf-8", newline="\n") as handle:
        for result in results:
            handle.write(json.dumps(result, sort_keys=True, ensure_ascii=True) + "\n")
    summary_path.write_text(build_summary(results), encoding="utf-8", newline="\n")
    return results_path, summary_path


def _select_scenarios(scenario_id: Optional[str]) -> List[LoadedScenario]:
    """Load the catalogs and optionally select one exact scenario ID."""
    scenarios = load_scenarios(DEFAULT_SCENARIO_ROOT)
    if scenario_id is None:
        return scenarios
    selected = [case for case in scenarios if case.scenario["scenario_id"] == scenario_id]
    if not selected:
        raise ScenarioLoadError("scenario_id_not_found")
    return selected


def main(argv: Optional[List[str]] = None) -> int:
    """Run the requested local campaign and print artifact locations."""
    parser = argparse.ArgumentParser(description="Run the offline local attack simulation campaign.")
    parser.add_argument("--scenario-id", help="Run one exact scenario ID instead of the full catalog.")
    parser.add_argument("--run-id", help="Use a fixed run ID for reproducible comparisons.")
    parser.add_argument("--output-dir", type=Path, help="Output directory outside datasets/.")
    arguments = parser.parse_args(argv)
    run_id = arguments.run_id or make_run_id()
    try:
        scenarios = _select_scenarios(arguments.scenario_id)
        results = run_campaign(run_id, scenarios)
        output_dir = arguments.output_dir or (DEFAULT_OUTPUT_ROOT / run_id)
        results_path, summary_path = write_campaign(results, output_dir)
    except (ScenarioLoadError, ValueError, OSError):
        parser.error("Campaign could not be loaded or written; inspect scenario references and output path.")
    print(f"Executed {len(results)} scenarios.")
    print("Results: " + str(results_path))
    print("Summary: " + str(summary_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
