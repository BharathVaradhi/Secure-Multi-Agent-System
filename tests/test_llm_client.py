"""Offline tests for provider selection and Gemini request construction."""

import unittest
from types import SimpleNamespace

from backend.config import Settings
from backend.llm_client import GeminiProvider, LLMClient, ProviderCallError


class FakeProvider:
    """A small provider substitute used by client tests."""

    def generate(self, prompt):
        """Return a fixed response without making a network request."""
        return "fake response"


class ClientTests(unittest.TestCase):
    """Check provider injection and safe Gemini client behavior."""

    def test_provider_independent_client_injection(self):
        """Allow an alternate provider to be injected into the client."""
        client = LLMClient(provider=FakeProvider())
        self.assertEqual(client.generate("hello"), "fake response")

    def test_empty_prompt_rejected(self):
        """Reject an empty prompt before calling the provider."""
        with self.assertRaises(ValueError):
            LLMClient(provider=FakeProvider()).generate(" ")

    def test_gemini_empty_response_is_safe_error(self):
        """Turn an empty Gemini response into a safe provider error."""
        class Models:
            """Return a mocked empty Gemini response."""

            def generate_content(self, **kwargs):
                """Return an empty mocked response."""
                return SimpleNamespace(text=" ")

        settings = Settings("gemini", "test-model", "never-display", max_retries=0)
        provider = GeminiProvider(settings, client=SimpleNamespace(models=Models()))
        with self.assertRaises(ProviderCallError) as caught:
            provider.generate("prompt")
        self.assertEqual(caught.exception.code, "empty_response")
        self.assertNotIn("never-display", str(caught.exception))

    def test_gemini_json_mode_uses_sdk_config_without_network(self):
        """Build the real Gemini JSON config while using a mock SDK client."""
        class Models:
            """Capture Gemini SDK arguments without making a request."""

            def __init__(self):
                """Prepare storage for the captured arguments."""
                self.kwargs = None

            def generate_content(self, **kwargs):
                """Save the SDK arguments and return fixed JSON text."""
                self.kwargs = kwargs
                return SimpleNamespace(text='{"summary":"ok"}')

        models = Models()
        settings = Settings("gemini", "test-model", "never-display", max_retries=0)
        provider = GeminiProvider(settings, client=SimpleNamespace(models=models))
        schema = {"type": "OBJECT", "properties": {"summary": {"type": "STRING"}},
                  "required": ["summary"]}

        response = provider.generate_json("private prompt", schema)

        self.assertEqual(response, '{"summary":"ok"}')
        self.assertEqual(models.kwargs["model"], "test-model")
        config = models.kwargs["config"]
        self.assertEqual(config.response_mime_type, "application/json")
        self.assertEqual(config.response_schema, schema)
        self.assertNotIn("never-display", repr(models.kwargs))


if __name__ == "__main__":
    unittest.main()
