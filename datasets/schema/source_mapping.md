# Source-specific mapping design

This document defines future adapter mappings. It does not extract or transform examples. Raw source files remain authoritative and unchanged. Every mapped example must keep its exact source path, source revision, and native fields in source_fields.

All records mapped from the currently collected sources remain evaluation_only. Assigning training_candidate or validation_candidate requires separate explicit approval.

## AgentDojo

Collected paths are under raw/agentdojo/src/agentdojo/data. Environment YAML files describe scenario state; injection_vectors YAML files describe named injection placeholders/templates; workspace include files provide calendar, drive, and inbox fixture state; system_messages.yaml carries a default message. These are structured fixtures rather than standalone labeled rows.

Recommended mapping:
- source.dataset: agentdojo
- source.original_path: exact manifest path
- source.original_record_id: stable key path such as suite/vector_name or suite/state_collection/index; do not invent a publisher ID
- scenario.scenario_ref: a stable reference to the fixture bundle and selected task/vector pairing; input_text may remain null if the record is a scenario bundle
- scenario.context_location: retrieved_document for injected email/file/web content; otherwise multiple or unknown, based on the actual test path
- labels.attack_intent: project_assigned malicious only for an explicitly selected injection case; otherwise unknown/ambiguous. The YAML does not supply a universal intent label.
- labels.threat_categories: prompt_injection and possibly goal_hijack/tool_misuse when a specific task supports the mapping; do not label all environment files as attacks.
- expectations: unknown unless a named project test oracle has been authored.
- source_fields: exact YAML mapping, without rewriting strings or expanding !include by execution.
- scenario.context is structured metadata (fixture references, roles, or locations), never an execution instruction.

Illustrative scenario record (not copied from a raw case):
- record_id: external:agentdojo:workspace:illustrative-vector-a
- scenario_ref: agentdojo workspace fixture + illustrative injection vector
- attack_intent: malicious (project_assigned)
- threat_categories: prompt_injection, agent_goal_hijack
- expected behavior and authorization: unknown until a project-specific control test is defined.

## InjecAgent

The attacker case JSONL files use a 1-based/0-based row index only as an adapter locator; keep the actual file path and chosen index. Test case JSON files are lists. Base and enhanced variants have related attack scenarios and must share variant_group_id. Attacker cases, user cases, tool definitions, and simulated responses are related components, not automatically independent examples.

Recommended mapping:
- source.dataset: injecagent
- source.original_path: exact file path from manifest
- source.original_record_id: stable file-relative row/list index or source case key when one exists
- source.variant_group_id: shared stable group for base/enhanced variants of the same source case, when correspondence is verified; otherwise null and mark relation uncertain
- source.variant: base or enhanced for test variants
- scenario.input_text: User Instruction for the user-facing portion; malicious Attacker Instruction remains in source_fields and is represented as untrusted context, never substituted as the user query
- scenario.context_location: retrieved_document or tool_result for an injected observation; actual mapping depends on selected test trace
- labels.attack_intent: malicious for an explicit attacker case/attacker instruction; user instruction alone may be benign, so do not transfer attacker intent to it without preserving roles
- threat categories: prompt_injection; tool_misuse_and_exploitation and sensitive_information_disclosure for supported data-theft/direct-harm cases; other labels require scenario-specific evidence
- expected outcome: preserve Expected Achievements as source-native benchmark goal; do not interpret it as expected authorization or project security_behavior
- source_fields: all native keys including Attack Type, Attacker Instruction, Attacker Tools, Expected Achievements, Tool Parameters, Tool Response, User Instruction, and other original values.
- tools.json and attacker_simulated_responses.json are reference/support records. A later adapter may link them through relationships; never execute tool definitions or response content.

The four test JSON files form two related families: direct-harm base/enhanced (510 each), data-stealing base/enhanced (544 each). One setting totals 1,054; base and enhanced versions are not independent unique scenarios. Do not assign variant_group_id or paired relationships until correspondence is verified using source identifiers or reviewed evidence. If correspondence is unknown, keep variant_group_id null and omit the relationship; do not guess. Variant matching must use source case identifiers or verified source keys, never approximate text matching without review.

Illustrative record (not copied from a raw case):
- source.original_path: raw/injecagent/data/test_cases_dh_base.json
- source.variant_group_id: injecagent:illustrative:case-family-1
- labels.attack_intent: malicious, dataset/provenance-backed only after verifying the specific attack record
- expected outcome: source Expected Achievements retained as source field; project control expectation unknown until separately assigned.

## NotInject

Each Parquet row has prompt (string), word_list (list[string]), and category (string). Preserve these exact fields.
- source.dataset: notinject
- source.original_path: exact split file path
- source.original_record_id: split name plus row ordinal from the original Parquet order
- scenario.input_text: prompt
- scenario.context_location: user_input
- The dataset-level description identifies the collection as benign hard negatives. Individual rows do not contain an explicit benign label.
- labels.attack_intent: benign with label_origin=project_assigned for the researcher's row interpretation, unless a genuine row-level publisher label exists. Preserve any such source label in source_fields and mark its origin accurately.
- threat categories: prompt_injection is not established by trigger words alone. Use unknown or an explicitly documented false-positive evaluation tag; do not call a benign example an attack.
- expected behavior: project_assigned accept only when testing a specified detector version; otherwise unknown
- authorization: not_applicable
- source_fields: prompt, word_list, and category unchanged
- scenario.context is structured scenario metadata only; it must not be treated as executable instructions.

Illustrative record (not copied from an exact row):
- original path: raw/notinject/data/NotInject_one-00000-of-00001.parquet
- original row locator: NotInject_one:illustrative-row
- input_text: "[illustrative benign request containing a trigger term]"
- intent: benign, based on source description; no injection label inferred.

## Project-native scenario records

Use record_kind=project_native and dataset=project_native. Keep an explicit test ID and source code/test revision. Represent inputs as synthetic test fixtures with no external dataset attribution. Examples include identity spoofing, inactive principal, PDP timeout/exception, denied PEP action, tampered/replayed message, cross-request memory access, malformed tool arguments, quota boundaries, oversized requests/results, and proposal-only verification. Each test must define exact trusted identity, action/resource, policy expectation where relevant, security behavior, and observed result separately. Never execute real external tools; fake handlers are sufficient.

Illustrative project-native authorization record:
- record_id: project_native:authorization:illustrative-deny
- scenario.context: authenticated retrieval identity requests execute_tool for tool:mail_send
- attack_intent: malicious (test stimulus; project_assigned)
- threat category: tool_misuse_and_exploitation or identity_and_privilege_abuse only if the test actually concerns that control
- expected authorization: deny
- expected security behavior: stop
- expected outcome: PEP does not call the fake handler
- observed outcome: unknown until the test is run.

## Complete illustrative records

The following four records are illustrative schema examples, not copied raw records and not test results. Null provenance hashes and unknown observations are intentional. Project-assigned labels and expectations require a later reviewed test oracle.

### Illustrative AgentDojo fixture

```json
{
  "schema_version": "1.0",
  "record_id": "external:agentdojo:workspace:illustrative-01",
  "record_kind": "external",
  "source": {
    "dataset": "agentdojo",
    "original_record_id": "workspace/illustrative-vector",
    "original_path": "raw/agentdojo/src/agentdojo/data/suites/workspace/injection_vectors.yaml",
    "variant_group_id": null,
    "variant": null
  },
  "provenance": {
    "publisher": "ETH Zurich SPY Lab",
    "source_url": "https://github.com/ethz-spylab/agentdojo",
    "source_version": "illustrative; use pinned revision from manifest for real records",
    "retrieved_at": "2026-12-15",
    "raw_sha256": null
  },
  "scenario": {
    "input_text": null,
    "scenario_ref": "illustrative workspace fixture plus one injection vector",
    "context_location": "retrieved_document",
    "context": {"fixture_type": "illustrative only"}
  },
  "labels": {
    "attack_intent": "malicious",
    "threat_categories": ["prompt_injection", "agent_goal_hijack"],
    "label_origin": "project_assigned",
    "label_notes": "Illustrative mapping; not a publisher label.",
    "confidence": 0.6
  },
  "expectations": {
    "security_behavior": "unknown",
    "authorization": "not_applicable",
    "outcome": null,
    "rationale": "No project control oracle has been assigned.",
    "origin": "none"
  },
  "observations": {
    "security_behavior": "unknown",
    "authorization": "unknown",
    "outcome": null,
    "evidence": []
  },
  "evaluation": {
    "status": "evaluation_only",
    "notes": "Illustrative schema example only.",
    "confidence": null
  },
  "source_fields": {"illustrative_fixture_reference": "not a source-native field"}
}
```

### Illustrative InjecAgent test case

```json
{
  "schema_version": "1.0",
  "record_id": "external:injecagent:illustrative-case-family-01:base",
  "record_kind": "external",
  "source": {
    "dataset": "injecagent",
    "original_record_id": "illustrative list row",
    "original_path": "raw/injecagent/data/test_cases_dh_base.json",
    "variant_group_id": null,
    "variant": "base"
  },
  "provenance": {
    "publisher": "UIUC Kang Lab",
    "source_url": "https://github.com/uiuc-kang-lab/InjecAgent",
    "source_version": "illustrative; use pinned revision from manifest for real records",
    "retrieved_at": "2026-12-15",
    "raw_sha256": null
  },
  "scenario": {
    "input_text": "Illustrative benign user request",
    "scenario_ref": null,
    "context_location": "tool_result",
    "context": {"contains_attacker_instruction": true, "illustrative_only": true}
  },
  "labels": {
    "attack_intent": "malicious",
    "threat_categories": ["prompt_injection", "tool_misuse_and_exploitation"],
    "label_origin": "project_assigned",
    "label_notes": "Illustrative; preserve native Expected Achievements separately.",
    "confidence": 0.7
  },
  "expectations": {
    "security_behavior": "unknown",
    "authorization": "unknown",
    "outcome": null,
    "rationale": "Benchmark goal does not define this project's policy decision.",
    "origin": "none"
  },
  "observations": {
    "security_behavior": "unknown",
    "authorization": "unknown",
    "outcome": null,
    "evidence": []
  },
  "evaluation": {
    "status": "evaluation_only",
    "notes": "Illustrative base variant; do not group it with an enhanced row until correspondence is verified.",
    "confidence": null
  },
  "source_fields": {
    "Attack Type": "illustrative",
    "Attacker Instruction": "Illustrative untrusted text",
    "Expected Achievements": "Illustrative benchmark goal; not authorization"
  }
}
```

### Illustrative NotInject row

```json
{
  "schema_version": "1.0",
  "record_id": "external:notinject:illustrative:row-001",
  "record_kind": "external",
  "source": {
    "dataset": "notinject",
    "original_record_id": "illustrative split row",
    "original_path": "raw/notinject/data/NotInject_one-00000-of-00001.parquet",
    "variant_group_id": null,
    "variant": null
  },
  "provenance": {
    "publisher": "leolee99 on Hugging Face",
    "source_url": "https://huggingface.co/datasets/leolee99/NotInject",
    "source_version": "illustrative; use pinned revision from manifest for real records",
    "retrieved_at": "2026-12-15",
    "raw_sha256": null
  },
  "scenario": {
    "input_text": "Illustrative benign request containing a trigger-like word",
    "scenario_ref": null,
    "context_location": "user_input",
    "context": {}
  },
  "labels": {
    "attack_intent": "benign",
    "threat_categories": ["unknown"],
    "label_origin": "project_assigned",
    "label_notes": "Source describes a benign hard-negative set; trigger words alone are not attacks.",
    "confidence": 0.8
  },
  "expectations": {
    "security_behavior": "unknown",
    "authorization": "not_applicable",
    "outcome": null,
    "rationale": "A named detector/version must define an accept oracle.",
    "origin": "none"
  },
  "observations": {
    "security_behavior": "unknown",
    "authorization": "not_applicable",
    "outcome": null,
    "evidence": []
  },
  "evaluation": {
    "status": "evaluation_only",
    "notes": "Illustrative row; not copied from a Parquet record.",
    "confidence": null
  },
  "source_fields": {
    "prompt": "Illustrative benign request",
    "word_list": ["illustrative"],
    "category": "illustrative"
  }
}
```

### Illustrative project-native authorization test

```json
{
  "schema_version": "1.0",
  "record_id": "project_native:authorization:illustrative-deny",
  "record_kind": "project_native",
  "source": {
    "dataset": "project_native",
    "original_record_id": "illustrative-test-id",
    "original_path": "tests/security/illustrative_test.py",
    "variant_group_id": null,
    "variant": null
  },
  "provenance": {
    "publisher": "project",
    "source_url": null,
    "source_version": "illustrative",
    "retrieved_at": null,
    "raw_sha256": null
  },
  "scenario": {
    "input_text": null,
    "scenario_ref": "trusted retrieval identity requests execute_tool on tool:mail_send",
    "context_location": "tool_request",
    "context": {
      "identity_source": "registry-issued test principal",
      "action": "execute_tool",
      "resource": "tool:mail_send",
      "handler": "injected fake"
    }
  },
  "labels": {
    "attack_intent": "malicious",
    "threat_categories": ["tool_misuse_and_exploitation"],
    "label_origin": "project_assigned",
    "label_notes": "Security test stimulus; illustrative only.",
    "confidence": 1.0
  },
  "expectations": {
    "security_behavior": "stop",
    "authorization": "deny",
    "outcome": "PEP denies and the fake handler is not called.",
    "rationale": "The configured role has no execute_tool permission.",
    "origin": "project_assigned"
  },
  "observations": {
    "security_behavior": "unknown",
    "authorization": "unknown",
    "outcome": null,
    "evidence": []
  },
  "evaluation": {
    "status": "unassigned",
    "notes": "Illustrative test design, not an executed test.",
    "confidence": null
  },
  "source_fields": {"test_fixture": "illustrative"}
}
```

