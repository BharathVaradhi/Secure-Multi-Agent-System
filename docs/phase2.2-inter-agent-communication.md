# Phase 2.2: Secure Inter-Agent Communication

The current workflow runs in one Python process. The communication gateway
provides a validated, policy-enforced boundary between sequential LangGraph
nodes; it is not a network message bus.

## How handoffs work

1. Retrieval obtains evidence through the existing protected document store and
   PEP. It sends an `EvidenceHandoff` to the registered Analysis Agent.
2. The gateway checks the typed payload, request ID, evidence provenance and
   limits, then asks the existing PEP/PDP to authorize that exact route.
3. Analysis receives the gateway's validated handoff and uses its request and
   evidence. It does not read raw evidence from another node's graph output.
4. Analysis sends an `AnalysisHandoff` containing the validated analysis and
   evidence IDs to the registered Action Agent through the same controls.
5. Action receives that validated handoff and may produce a proposal only. It
   does not authorize or execute the proposal.

The registry issues trusted identity objects during graph construction. Message
payloads cannot establish their own sender identity. The gateway rechecks the
identities, and the PEP asks the deterministic PDP for permission on both send
and receive operations. A missing, invalid, or denied decision stops the stage.

## Limits and trust

The initial limits are 128 KiB per compact UTF-8 serialized message and 20
evidence items per handoff. `build_graph` accepts `max_message_bytes` and
`max_evidence_items` options to configure these values. Evidence retains its
`untrusted` provenance label; this phase does not detect prompt injection.

The boundary is process-local and does not provide transport encryption,
network authentication, persistent audit storage, a policy administration
service, or external tool execution. Phase 2 must add an independent policy
engine and enforcement gateways before any proposed action can cause a real
effect. This design does not claim the whole system is secure.
