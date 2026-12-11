"""Small environment-backed configuration layer."""

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv


ENV_PATH = Path(__file__).resolve().parent / ".env"


@dataclass(frozen=True)
class Settings:
    """Validated settings needed by the LLM client."""

    llm_provider: str
    gemini_model: str
    gemini_api_key: str = field(repr=False)
    request_timeout_seconds: float = 30.0
    max_retries: int = 2

    @classmethod
    def from_env(cls) -> "Settings":
        """Read provider settings without exposing the credential value."""
        # Existing shell configuration takes precedence; .env is never rewritten.
        load_dotenv(ENV_PATH)
        provider = os.getenv("LLM_PROVIDER", "gemini").strip().lower()
        if provider != "gemini":
            raise ValueError("Unsupported LLM provider configuration.")
        api_key = os.getenv("GEMINI_API_KEY", "")
        if not api_key:
            raise ValueError("Gemini credentials are not configured.")
        try:
            timeout = float(os.getenv("LLM_TIMEOUT_SECONDS", "30"))
            retries = int(os.getenv("LLM_MAX_RETRIES", "2"))
        except ValueError as exc:
            raise ValueError("LLM timeout/retry configuration is invalid.") from exc
        if timeout <= 0 or not 0 <= retries <= 3:
            raise ValueError("LLM timeout/retry configuration is outside safe bounds.")
        return cls(
            llm_provider=provider,
            gemini_model=os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite"),
            gemini_api_key=api_key,
            request_timeout_seconds=timeout,
            max_retries=retries,
        )
