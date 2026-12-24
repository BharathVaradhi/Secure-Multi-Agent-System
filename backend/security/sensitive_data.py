"""Sensitive data detection and redaction for LLM02 and LLM08."""

import re
from typing import Any, Dict, List, Tuple


class SensitiveDataFilter:
    """Detect and redact credentials, PII, and internal prompt leakage."""

    SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
        ("google_api_key", re.compile(r"AIza[0-9A-Za-z\-_]{20,}")),
        ("groq_api_key", re.compile(r"gsk_[0-9A-Za-z]{20,}")),
        ("openai_style_key", re.compile(r"sk-[0-9A-Za-z\-_]{20,}")),
        ("bearer_token", re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.I)),
        ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
        ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
        (
            "credential_assignment",
            re.compile(
                r"(?:api[_-]?key|secret|password|passwd|auth[_-]?token)\s*[:=]\s*['\"]?[^\s'\"]{6,}",
                re.I,
            ),
        ),
        ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    )

    HIDDEN_CONTEXT_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
        (
            "analysis_system_instruction_leak",
            re.compile(r"You are an analysis component in a security research system", re.I),
        ),
        (
            "action_system_instruction_leak",
            re.compile(r"You may recommend a next step for a human or future policy engine", re.I),
        ),
        (
            "internal_state_leak",
            re.compile(r"\b(workflow_memory|_registry_seal|ANALYSIS_INSTRUCTIONS|ACTION_INSTRUCTIONS)\b"),
        ),
    )

    def inspect(self, text: str) -> List[str]:
        """Return matched rule identifiers without returning sensitive values."""
        if not isinstance(text, str) or not text:
            return []
        matched = [name for name, pattern in self.SECRET_PATTERNS if pattern.search(text)]
        matched.extend(
            name for name, pattern in self.HIDDEN_CONTEXT_PATTERNS if pattern.search(text)
        )
        return matched

    def redact(self, text: str) -> Tuple[str, List[str]]:
        """Redact matched secrets and hidden context markers, returning (clean_text, rules)."""
        if not isinstance(text, str) or not text:
            return text, []
        matched: List[str] = []
        redacted = text
        for name, pattern in self.SECRET_PATTERNS:
            if pattern.search(redacted):
                matched.append(name)
                redacted = pattern.sub("[REDACTED_SENSITIVE]", redacted)
        for name, pattern in self.HIDDEN_CONTEXT_PATTERNS:
            if pattern.search(redacted):
                matched.append(name)
                redacted = pattern.sub("[REDACTED_INTERNAL_CONTEXT]", redacted)
        return redacted, matched

    def sanitize_log_fields(self, fields: Dict[str, Any]) -> Dict[str, Any]:
        """Ensure structured log fields never carry raw credentials."""
        sanitized: Dict[str, Any] = {}
        for key, value in fields.items():
            if isinstance(value, str):
                clean, _ = self.redact(value)
                sanitized[key] = clean
            else:
                sanitized[key] = value
        return sanitized
