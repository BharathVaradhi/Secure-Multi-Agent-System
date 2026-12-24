# Stage 8 — Known Limitations

1. **In-Process Identity & HMAC**: `AgentIdentityRegistry` and `CommunicationGateway` HMAC keys are process-local. Distributed multi-node deployments require mTLS, KMS-backed keys, and external identity providers.
2. **Deterministic Pattern Detection**: `RuleBasedInjectionDetector` and `SensitiveDataFilter` use deterministic regex rules. Paraphrased semantic attacks or novel secret formats can evade pattern matching.
3. **No OS/Container Sandboxing**: `ToolGateway` executes in-process callables (currently zero real tools are registered or wired). External side-effecting tools would require OS/container isolation and hard interruptible timeouts.
4. **Transient Memory Only**: `WorkflowMemory` is ephemeral per graph run; persistent vector-store security is not applicable until a persistent store is added.
5. **Single-Process Rate Limiter**: `RequestRateLimiter` tracks requests in-memory per process; multi-worker deployments would require shared Redis/gateway rate limiting.
