"""Unit tests for M2 (GeminiEmbeddingProvider + persistent semantic RAG) and M3 (MCP SDK adapter probe)."""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from backend.environment.embeddings import GeminiEmbeddingProvider
from backend.environment.mcp_sdk_adapter import (
    is_official_mcp_sdk_available,
    mcp_interop_status,
    require_official_mcp_sdk,
)
from backend.environment.rag import LocalRAGStore, RAGDocument


class _FakeEmbedModels:
    def embed_content(self, model, contents):
        t = contents.casefold()
        if "security" in t or "mcp" in t:
            vec = [1.0, 0.0, 0.0]
        else:
            vec = [0.0, 1.0, 0.0]
        return SimpleNamespace(embeddings=[SimpleNamespace(values=vec)])


class _FakeGenAIClient:
    def __init__(self):
        self.models = _FakeEmbedModels()


class M2M3Tests(unittest.TestCase):
    def test_gemini_embedding_provider_and_persistent_rag(self):
        provider = GeminiEmbeddingProvider(api_key="fake-key", client=_FakeGenAIClient())
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "rag_dense.sqlite"
            rag = LocalRAGStore(
                documents=[
                    RAGDocument("d-sec", "Hardening MCP authentication and authorization.", "rag://m2/sec"),
                    RAGDocument("d-other", "Corporate cafeteria lunch schedule.", "rag://m2/other"),
                ],
                embedding_provider=provider,
                persist_path=db_path,
            )
            hits = rag.search_with_scores("security", top_k=1)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0].retrieval_mode, "dense_embedding")
            self.assertEqual(hits[0].doc_id, "d-sec")

            # Reload from SQLite and confirm dense vectors survived restart
            reloaded = LocalRAGStore(embedding_provider=provider, persist_path=db_path)
            r_hits = reloaded.search_with_scores("security", top_k=1)
            self.assertEqual(len(r_hits), 1)
            self.assertEqual(r_hits[0].retrieval_mode, "dense_embedding")
            self.assertEqual(r_hits[0].doc_id, "d-sec")

    def test_mcp_sdk_adapter_reports_honest_availability(self):
        status = mcp_interop_status()
        self.assertEqual(status["official_sdk_installed"], is_official_mcp_sdk_available())
        if not status["official_sdk_installed"]:
            self.assertFalse(status["interop_verified"])
            with self.assertRaises(ImportError):
                require_official_mcp_sdk()


if __name__ == "__main__":
    unittest.main()
