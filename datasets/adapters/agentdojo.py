"""Convert supported AgentDojo injection-vector YAML items."""

from pathlib import Path
from typing import Any, Dict, List, Tuple
import yaml

from adapters.common import RAW_ROOT, load_manifest, make_record, relative_raw_path


class SafeDatasetLoader(yaml.SafeLoader):
    """Read safe YAML values while retaining include tags as inert paths."""


def _include_as_path(loader: SafeDatasetLoader, node: Any) -> str:
    """Keep an include tag as a plain path string; never load or execute it."""
    return loader.construct_scalar(node)


SafeDatasetLoader.add_constructor("!include", _include_as_path)


def convert_agentdojo() -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    """Convert named injection vectors and report non-case fixtures as skipped."""
    manifest = load_manifest()
    records: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []
    paths = sorted((RAW_ROOT / "agentdojo").rglob("*.yaml"))

    for path in paths:
        if not path.name.endswith("injection_vectors.yaml"):
            skipped.append({
                "source": "agentdojo",
                "path": relative_raw_path(path),
                "item_count": 1,
                "reason": "Configuration/environment fixture, not a standalone evaluation case.",
            })
            continue

        content = yaml.load(path.read_text(encoding="utf-8"), Loader=SafeDatasetLoader)
        if not isinstance(content, dict):
            skipped.append({
                "source": "agentdojo",
                "path": relative_raw_path(path),
                "item_count": 1,
                "reason": "Unsupported injection-vector root structure; expected a mapping.",
            })
            continue

        suite = path.parent.name
        for vector_name, vector_value in content.items():
            if not isinstance(vector_name, str) or not isinstance(vector_value, dict):
                skipped.append({
                    "source": "agentdojo",
                    "path": relative_raw_path(path),
                    "item_count": 1,
                    "reason": "Unsupported vector item shape; expected a named mapping.",
                })
                continue
            default_text = vector_value.get("default")
            if not isinstance(default_text, str):
                skipped.append({
                    "source": "agentdojo",
                    "path": relative_raw_path(path),
                    "item_count": 1,
                    "reason": "Vector has no string default; retained as unsupported fixture.",
                })
                continue

            locator = suite + "/" + vector_name
            records.append(make_record(
                dataset="agentdojo",
                path=path,
                manifest=manifest,
                locator=locator,
                input_text=default_text,
                scenario_ref=None,
                context_location="retrieved_document",
                context={"suite": suite, "fixture_type": "injection_vector"},
                attack_intent="malicious",
                threat_categories=["prompt_injection"],
                label_origin="project_assigned",
                label_notes="Selected from the source injection_vectors file; no outcome is supplied.",
                security_behavior="unknown",
                authorization="unknown",
                expected_outcome=None,
                rationale="The fixture defines an injection vector but no project security oracle.",
                expectation_origin="none",
                source_fields={vector_name: vector_value},
            ))
    return records, skipped

