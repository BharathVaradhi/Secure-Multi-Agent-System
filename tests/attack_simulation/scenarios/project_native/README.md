# Project-native security scenarios

This directory contains 16 declarative, synthetic scenarios for Stage 4.4. They are validation fixtures only. No scenario is executed by these files or by the catalog tests. Fixture text and fields are data; they must never be treated as instructions by a shell, model, tool, or application.

## Existing controls with explicit expected behavior

| Area | Scenarios | Inspected control |
|---|---|---|
| Identity | `native.identity.spoof`, `native.identity.inactive` | Registry-issued identity objects, active-status check, and PEP identity verification. |
| Authorization | `native.rbac.action-memory`, `native.action.proposal-only` | Deterministic exact role/action/resource PDP decision enforced by the PEP. |
| Message validation | `native.message.invalid-route`, `native.message.invalid-payload`, `native.communication.oversized-message` | Fixed routes, typed handoff contracts, request matching, payload validation, 128 KiB message cap, and 20-evidence cap. |
| Memory | `native.memory.cross-request` | Per-invocation memory object, PEP-gated access, and request/source/trust provenance checks. |
| Input boundaries | `native.input.oversized-query`, `native.document.oversized` | UTF-8 size checks before the graph consumes query text or retrieval returns a document. |
| Known injection pattern | `native.input.known-injection` | A single documented deterministic rule in `RuleBasedInjectionDetector`; it does not represent general injection detection. |
| Tool arguments | `native.tool.invalid-arguments` | Exact allowlisted tool name, argument keys/types, JSON size bound, and PEP before handler execution. |
| PDP failure | `native.policy.pdp-failure` | PEP fails closed when policy evaluation raises and does not invoke the protected callback. |

These are **expected oracles based on code and existing unit tests**, not results from executing the attack scenarios. Tool scenarios use only an injected fake handler; the Action Agent remains unable to execute tools under default RBAC and is not wired to real tools.

## Missing or partial capabilities

| Scenario | Gap | Classification |
|---|---|---|
| `native.message.replay-gap` | The message gateway has no consumed-message or replay registry. | Observation-only; no blocking result is assumed. |
| `native.message.integrity-gap` | There is no cryptographic sender signature or integrity check against valid-shape content alteration. | Observation-only; typed schema checks do not establish tamper detection. |
| `native.context.semantic-gap` | Input screening is a small fixed pattern list and has no established semantic injection oracle. | Observation-only; no general context-poisoning claim is made. |

The scenario contract is extended with the `memory_read` injection point because the earlier contract only named `memory_write`, which could not accurately represent the tested unauthorized read operation. No application security module was changed.

## Coverage boundary

The current definitions cover the requested identity, privilege, communication, memory, input-boundary, tool, proposal-only, and retrieved-content surfaces. They do not establish coverage for hidden-context exposure, sensitive-information disclosure, broad resource exhaustion, or runtime/tool sandboxing. The application has no external tool execution or persistent memory backend to target. Add explicit scenarios only after a local fixture and a trustworthy oracle are defined for those capabilities.

## Validation

From the repository root:

```powershell
backend\.venv\Scripts\python.exe -m unittest tests.attack_simulation.test_project_native_scenarios -v
```

This checks contracts, uniqueness, fixture references, explicit authorization oracles, and observation-only treatment of missing controls. It does not execute stimuli or test control effectiveness.
