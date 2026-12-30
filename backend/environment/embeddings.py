"""Concrete Gemini neural embedding provider using the installed google-genai SDK."""

import os
from typing import List, Optional

from google import genai


DEFAULT_GEMINI_EMBEDDING_MODEL = "text-embedding-004"


class GeminiEmbeddingProvider:
    """Real neural text-embedding provider backed by Google Gemini Embeddings API.

    Conforms to LocalRAGStore's EmbeddingProvider protocol.
    Safe to instantiate with a mocked client for deterministic offline testing.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        client=None,
    ):
        self.api_key = (api_key or os.getenv("GEMINI_API_KEY", "")).strip()
        self.model = (model or os.getenv("GEMINI_EMBEDDING_MODEL", DEFAULT_GEMINI_EMBEDDING_MODEL)).strip()
        if client is not None:
            self._client = client
        else:
            if not self.api_key:
                raise ValueError("GEMINI_API_KEY is not configured for GeminiEmbeddingProvider.")
            self._client = genai.Client(api_key=self.api_key)

    def embed(self, text: str) -> List[float]:
        """Return a dense neural embedding vector for the input text."""
        if not isinstance(text, str) or not text.strip():
            return []
        response = self._client.models.embed_content(model=self.model, contents=text)
        # Support both google-genai response shapes (embeddings[0].values or embedding.values)
        embeddings = getattr(response, "embeddings", None)
        if embeddings and hasattr(embeddings[0], "values"):
            return [float(v) for v in embeddings[0].values]
        single = getattr(response, "embedding", None)
        if single is not None and hasattr(single, "values"):
            return [float(v) for v in single.values]
        raise ValueError("Unexpected embedding response format from Gemini provider.")
