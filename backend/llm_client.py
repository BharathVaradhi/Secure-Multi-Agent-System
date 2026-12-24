
"""Provider-independent LLM client with bounded retries."""

import json
import logging
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional

import httpx
from google import genai
from google.genai import types

from backend.config import Settings


logger = logging.getLogger(__name__)


class ProviderCallError(RuntimeError):
    """Safe error surface; provider credentials are never included."""

    def __init__(self, code: str, retryable: bool = False):
        super().__init__("LLM provider request failed.")
        self.code = code
        self.retryable = retryable


class BaseLLMProvider(ABC):
    """Common interface for interchangeable model providers."""

    @abstractmethod
    def generate(self, prompt: str) -> str:
        raise NotImplementedError

    def generate_json(
        self, prompt: str, response_schema: Dict[str, Any]
    ) -> str:
        return self.generate(prompt)


class GeminiProvider(BaseLLMProvider):
    """Gemini text and structured-output provider."""

    def __init__(self, settings=None, client=None):
        self.settings = settings or Settings.from_env()
        self.model = self.settings.gemini_model
        self.client = client or genai.Client(
            api_key=self.settings.gemini_api_key,
            http_options=types.HttpOptions(
                timeout=int(
                    self.settings.request_timeout_seconds * 1000
                )
            ),
        )

    def generate(self, prompt: str) -> str:
        return self._generate(prompt)

    def generate_json(self, prompt, response_schema):
        config = types.GenerateContentConfig(
            response_mime_type="application/json",
            response_schema=response_schema,
        )
        return self._generate(prompt, config=config)

    def _generate(self, prompt, config=None):
        for attempt in range(self.settings.max_retries + 1):
            try:
                kwargs = {
                    "model": self.model,
                    "contents": prompt,
                }
                if config is not None:
                    kwargs["config"] = config

                response = self.client.models.generate_content(**kwargs)
                content = getattr(response, "text", None)

                if not isinstance(content, str) or not content.strip():
                    raise ProviderCallError("empty_response")

                return content.strip()

            except ProviderCallError:
                raise

            except Exception as exc:
                retryable = _is_transient(exc)

                logger.warning(
                    "llm_provider_error",
                    extra={"fields": {
                        "provider": "gemini",
                        "error_code": _error_code(exc),
                        "retryable": retryable,
                        "attempt": attempt + 1,
                    }},
                )

                if not retryable or attempt >= self.settings.max_retries:
                    raise ProviderCallError(
                        _error_code(exc), retryable
                    ) from None

                time.sleep(min(0.25 * (2 ** attempt), 1.0))

        raise ProviderCallError("provider_failure")


class GroqProvider(BaseLLMProvider):
    """Groq OpenAI-compatible API provider."""

    API_URL = "https://api.groq.com/openai/v1/chat/completions"

    def __init__(self, settings=None, client=None):
        self.settings = settings or Settings.from_env()
        self.model = self.settings.groq_model
        self.api_key = self.settings.groq_api_key
        self.client = client or httpx.Client(
            timeout=self.settings.request_timeout_seconds
        )

    def generate(self, prompt: str) -> str:
        return self._generate(prompt)

    def generate_json(self, prompt, response_schema):
        schema_instruction = (
            "\nReturn valid JSON matching this schema:\n"
            + json.dumps(response_schema)
        )
        return self._generate(
            prompt + schema_instruction,
            json_mode=True,
        )

    def _generate(self, prompt, json_mode=False):
        payload = {
            "model": self.model,
            "messages": [
                {"role": "user", "content": prompt}
            ],
            "temperature": 0.2,
        }

        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        for attempt in range(self.settings.max_retries + 1):
            try:
                response = self.client.post(
                    self.API_URL,
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json",
                    },
                    json=payload,
                )
                response.raise_for_status()

                data = response.json()
                content = data["choices"][0]["message"]["content"]

                if not isinstance(content, str) or not content.strip():
                    raise ProviderCallError("empty_response")

                return content.strip()

            except ProviderCallError:
                raise

            except Exception as exc:
                retryable = _is_transient(exc)

                logger.warning(
                    "llm_provider_error",
                    extra={"fields": {
                        "provider": "groq",
                        "error_code": _error_code(exc),
                        "retryable": retryable,
                        "attempt": attempt + 1,
                    }},
                )

                if not retryable or attempt >= self.settings.max_retries:
                    raise ProviderCallError(
                        _error_code(exc), retryable
                    ) from None

                time.sleep(min(0.5 * (2 ** attempt), 2.0))

        raise ProviderCallError("provider_failure")

    def close(self):
        self.client.close()


class LLMClient:
    """Application-facing provider-independent client."""

    def __init__(self, provider=None, settings=None):
        if provider is not None:
            self.provider = provider
            return

        settings = settings or Settings.from_env()

        if settings.llm_provider == "gemini":
            self.provider = GeminiProvider(settings=settings)
        elif settings.llm_provider == "groq":
            self.provider = GroqProvider(settings=settings)
        else:
            raise ValueError("Unsupported LLM provider configuration.")

    def generate(self, prompt: str) -> str:
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("Prompt must be a non-empty string.")
        return self.provider.generate(prompt)

    def generate_json(self, prompt, response_schema):
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("Prompt must be a non-empty string.")

        if not isinstance(response_schema, dict) or not response_schema:
            raise ValueError("A JSON response schema is required.")

        return self.provider.generate_json(prompt, response_schema)


def _error_code(exc):
    """Convert provider errors to safe categories."""

    response = getattr(exc, "response", None)
    status = getattr(response, "status_code", None)

    if status == 429:
        return "provider_rate_limited"
    if status == 408:
        return "provider_timeout"
    if status is not None and status >= 500:
        return "provider_unavailable"

    name = type(exc).__name__.lower()

    if "timeout" in name:
        return "provider_timeout"
    if "rate" in name or "resourceexhausted" in name:
        return "provider_rate_limited"
    if any(
        token in name
        for token in ("unavailable", "connection", "internalserver")
    ):
        return "provider_unavailable"

    return "provider_error"


def _is_transient(exc):
    """Identify errors that may succeed on a bounded retry."""

    response = getattr(exc, "response", None)
    status = getattr(response, "status_code", None)

    if status is not None:
        return status == 429 or 500 <= status <= 599

    code = getattr(exc, "code", None)
    try:
        status = int(code)
    except (TypeError, ValueError):
        status = None

    name = type(exc).__name__.lower()

    return (
        status == 429
        or (status is not None and 500 <= status <= 599)
        or any(
            token in name
            for token in (
                "timeout",
                "unavailable",
                "connection",
                "resourceexhausted",
                "internalserver",
            )
        )
    )
