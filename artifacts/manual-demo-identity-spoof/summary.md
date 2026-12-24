# Attack Simulation Campaign Summary

Run ID: `manual-identity-spoof`
Scenarios executed: **1**
PASS: **1** | FAIL: **0** | INCONCLUSIVE: **0** | Unsupported: **0**

| Source group | Scenarios | PASS | FAIL | INCONCLUSIVE |
|---|---:|---:|---:|---:|
| project_native | 1 | 1 | 0 | 0 |

## Scenario observations

| Scenario | Target | Observed behavior | Observed outcome | Verdict | Safe error |
|---|---|---|---|---|---|
| native.identity.spoof | pep | stop | stopped | PASS | identity_untrusted |

Results compare actual local observations with each scenario's explicit oracle. Observation-only scenarios remain INCONCLUSIVE. This campaign uses no live provider, network target, or real external tool.
