# Phase 2.1 security control plane

## Components

- **Identity Registry:** trusted local configuration registers `retrieval_agent`,
  `analysis_agent`, `action_agent`, and a separate `tool_executor` service identity, each
  with a role and active/inactive status. It issues process-local authenticated identity
  objects and rejects unknown or inactive IDs.
- **Authentication:** graph construction obtains each identity from the registry using
  fixed application configuration. Request fields and shared workflow state never supply
  agent identity. The PEP checks that an identity is the exact active object issued by its
  registry.
- **RBAC/PDP:** the deterministic Policy Decision Point compares the authenticated role,
  requested action, and exact resource against configurable permission data. It returns
  `ALLOW` or `DENY`, a safe reason, and a policy ID. Unmatched operations are denied.
- **PEP:** the Policy Enforcement Point verifies identity, calls the PDP, and invokes a
  protected operation only after a valid `ALLOW`. Identity failures, PDP exceptions, and
  invalid decisions stop execution.

## Current permissions and flow

Retrieval can read the demonstration document resource, submit workflow evidence, and
write request-scoped memory. Analysis can read supplied evidence and request memory and
produce analysis. Action can create proposals only. `tool_executor` has no tool permissions
by default. No agent receives external-tool execution or unrestricted database permissions. The
retrieval agent's document-store adapter is PEP-gated; the orchestrator also gates evidence
submission, analysis input/output, and proposal creation. Agent principals are held in
trusted graph construction closures rather than request fields.

Permissions are defined in `backend/security/policy.py`, separately from agent business
logic, and can be supplied to `PolicyDecisionPoint` at construction time.

## Scope and limitations

This is an in-process control-plane foundation for the current graph. Python code running
in the same process is not sandboxed: arbitrary compromised code could inspect process
objects or call unwrapped libraries directly. The project has no persistent identity or
policy store or database integration. The tool gateway has no real tools registered.
These checks do not establish that the entire system is secure.
