"""Provider-independent LLM client with bounded, safe Gemini retries."""

import logging
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional

from google import genai
from google.genai import types

from backend.config import Settings


logger = logging.getLogger(__name__)


class ProviderCallError(RuntimeError):
    """Safe error surface; provider response/credentials are never included."""

    def __init__(self, code: str, retryable: bool = False):
        """Store a safe error category and whether retrying may help."""
        super().__init__("LLM provider request failed.")
        self.code = code
        self.retryable = retryable


class BaseLLMProvider(ABC):
    """Common interface for interchangeable model providers."""

    @abstractmethod
    def generate(self, prompt: str) -> str:
        """Return a plain-text response from the configured provider."""
        raise NotImplementedError

    def generate_json(self, prompt: str, response_schema: Dict[str, Any]) -> str:
        """Structured-output capability in provider-neutral terms.

        Providers without a native JSON mode can still implement this method with
        their own mechanism; callers always validate the returned JSON strictly.
        """
        return self.generate(prompt)


class GeminiProvider(BaseLLMProvider):
    """Send text or structured JSON requests through Gemini."""

    def __init__(self, settings: Optional[Settings] = None, client=None):
        """Use injected settings/client or construct the configured Gemini client."""
        self.settings = settings or Settings.from_env()
        self.model = self.settings.gemini_model
        self.client = client or genai.Client(
            api_key=self.settings.gemini_api_key,
            http_options=types.HttpOptions(timeout=int(self.settings.request_timeout_seconds * 1000)),
        )

    def generate(self, prompt: str) -> str:
        """Generate a plain-text response."""
        return self._generate(prompt)

    def generate_json(self, prompt: str, response_schema: Dict[str, Any]) -> str:
        """Ask Gemini for JSON matching the provider-neutral response schema."""
        config = types.GenerateContentConfig(
            response_mime_type="application/json",
            response_schema=response_schema,
        )
        return self._generate(prompt, config=config)

    def _generate(self, prompt: str, config=None) -> str:
        """Send one request with bounded retries and return its text."""
        for attempt in range(self.settings.max_retries + 1):
            try:
                kwargs = {"model": self.model, "contents": prompt}
                if config is not None:
                    kwargs["config"] = config
                response = self.client.models.generate_content(**kwargs)
                response_text = getattr(response, "text", None)
                if not isinstance(response_text, str) or not response_text.strip():
                    raise ProviderCallError("empty_response")
                return response_text.strip()
            except ProviderCallError:
                raise
            except Exception as exc:
                retryable = _is_transient(exc)
                logger.warning("llm_provider_error", extra={"fields": {
                    "provider": "gemini", "error_code": _error_code(exc),
                    "retryable": retryable, "attempt": attempt + 1,
                }})
                if not retryable or attempt >= self.settings.max_retries:
                    raise ProviderCallError(_error_code(exc), retryable=retryable) from None
                time.sleep(min(0.25 * (2 ** attempt), 1.0))
        raise ProviderCallError("provider_failure")  # defensive unreachable path


class LLMClient:
    """Application-facing client; provider selection is configuration-driven."""

    def __init__(self, provider: Optional[BaseLLMProvider] = None, settings: Optional[Settings] = None):
        """Select an injected provider or the configured Gemini provider."""
        if provider is not None:
            self.provider = provider
            return
        settings = settings or Settings.from_env()
        if settings.llm_provider != "gemini":
            raise ValueError("Unsupported LLM provider configuration.")
        self.provider = GeminiProvider(settings=settings)

    def generate(self, prompt: str) -> str:
        """Generate plain text without exposing provider details to callers."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("Prompt must be a non-empty string.")
        return self.provider.generate(prompt)

    def generate_json(self, prompt: str, response_schema: Dict[str, Any]) -> str:
        """Request JSON through the provider-neutral structured-output interface."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("Prompt must be a non-empty string.")
        if not isinstance(response_schema, dict) or not response_schema:
            raise ValueError("A JSON response schema is required.")
        structured_generate = getattr(self.provider, "generate_json", None)
        if callable(structured_generate):
            return structured_generate(prompt, response_schema)
        # Keep duck-typed test and alternate providers usable; validation remains strict.
        return self.provider.generate(prompt)


def _error_code(exc: Exception) -> str:
    """Map a provider exception type to a safe error category."""
    name = type(exc).__name__.lower()
    if "timeout" in name:
        return "provider_timeout"
    if "rate" in name or "resourceexhausted" in name or "429" in str(getattr(exc, "code", "")):
        return "provider_rate_limited"
    if any(token in name for token in ("unavailable", "connection", "internalserver")):
        return "provider_unavailable"
    return "provider_error"


def _is_transient(exc: Exception) -> bool:
    """Return whether a provider error is likely safe to retry."""
    code = getattr(exc, "code", None)
    try:
        status = int(code)
    except (TypeError, ValueError):
        status = None
    name = type(exc).__name__.lower()
    return status == 429 or (status is not None and 500 <= status <= 599) or any(
        token in name for token in ("timeout", "unavailable", "connection", "resourceexhausted", "internalserver")
    )
