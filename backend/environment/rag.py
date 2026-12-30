"""Lightweight local RAG store with chunking, TF-IDF vector embeddings, and provenance."""

import math
import json
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Protocol, Sequence, Tuple

from backend.schemas import RetrievedEvidence

_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")


def _tokenize(text: str) -> List[str]:
    return _TOKEN_RE.findall(text.casefold())


@dataclass(frozen=True)
class RAGDocument:
    """Source document ingested into the local RAG index."""

    doc_id: str
    text: str
    source: str
    trust: str = "untrusted"
    metadata: Optional[Dict[str, str]] = None


class EmbeddingProvider(Protocol):
    """Optional dense embedding provider interface for LocalRAGStore."""

    def embed(self, text: str) -> Sequence[float]:
        """Return a numeric embedding vector for the given text."""
        ...


@dataclass(frozen=True)
class RAGChunk:
    """Indexed document chunk with provenance, lexical term counts, and optional dense vector."""

    chunk_id: str
    doc_id: str
    text: str
    source: str
    trust: str
    term_counts: Counter
    embedding: Optional[Tuple[float, ...]] = None


@dataclass(frozen=True)
class RAGSearchResult:
    """Retrieved evidence paired with deterministic cosine relevance score."""

    evidence: RetrievedEvidence
    score: float
    doc_id: str
    chunk_id: str
    retrieval_mode: str = "tfidf_fallback"


def chunk_text(text: str, chunk_size: int = 320, overlap: int = 40) -> List[str]:
    """Split text deterministically into bounded overlapping character windows."""
    cleaned = text.strip()
    if not cleaned:
        return []
    if len(cleaned) <= chunk_size:
        return [cleaned]
    step = max(1, chunk_size - overlap)
    chunks: List[str] = []
    start = 0
    while start < len(cleaned):
        piece = cleaned[start : start + chunk_size].strip()
        if piece:
            chunks.append(piece)
        if start + chunk_size >= len(cleaned):
            break
        start += step
    return chunks


class LocalRAGStore:
    """Local retriever with pluggable dense embeddings and automatic TF-IDF fallback."""

    def __init__(
        self,
        documents: Optional[Sequence[RAGDocument]] = None,
        chunk_size: int = 320,
        overlap: int = 40,
        embedding_provider: Optional[EmbeddingProvider] = None,
        persist_path: Optional[Path] = None,
    ):
        self._chunk_size = chunk_size
        self._overlap = overlap
        self._embedding_provider = embedding_provider
        self._persist_path = Path(persist_path) if persist_path is not None else None
        self._chunks: List[RAGChunk] = []
        self._doc_freq: Counter = Counter()
        self._idf: Dict[str, float] = {}
        if self._persist_path is not None:
            self._init_persist_db()
            self._load_persisted()
        if documents:
            for doc in documents:
                self.ingest(doc)
        elif not self._chunks:
            for doc in default_sentra_documents():
                self.ingest(doc)

    def _init_persist_db(self) -> None:
        if self._persist_path is None:
            return
        self._persist_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(self._persist_path)) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rag_chunks (
                    chunk_id TEXT PRIMARY KEY,
                    doc_id TEXT NOT NULL,
                    text TEXT NOT NULL,
                    source TEXT NOT NULL,
                    trust TEXT NOT NULL,
                    embedding_json TEXT
                )
                """
            )
            conn.commit()

    def _load_persisted(self) -> None:
        if self._persist_path is None or not self._persist_path.exists():
            return
        with sqlite3.connect(str(self._persist_path)) as conn:
            rows = conn.execute("SELECT chunk_id, doc_id, text, source, trust, embedding_json FROM rag_chunks").fetchall()
        for chunk_id, doc_id, text, source, trust, emb_json in rows:
            counts = Counter(_tokenize(text))
            emb = tuple(json.loads(emb_json)) if emb_json else None
            self._chunks.append(RAGChunk(chunk_id, doc_id, text, source, "untrusted", counts, emb))
            for token in counts:
                self._doc_freq[token] += 1
        self._rebuild_idf()

    def _persist_chunk(self, chunk: RAGChunk) -> None:
        if self._persist_path is None:
            return
        with sqlite3.connect(str(self._persist_path)) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO rag_chunks (chunk_id, doc_id, text, source, trust, embedding_json) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    chunk.chunk_id, chunk.doc_id, chunk.text, chunk.source, "untrusted",
                    json.dumps(list(chunk.embedding)) if chunk.embedding is not None else None,
                ),
            )
            conn.commit()

    def _safe_embed(self, text: str) -> Optional[Tuple[float, ...]]:
        if self._embedding_provider is None:
            return None
        try:
            vec = self._embedding_provider.embed(text)
            if not vec:
                return None
            return tuple(float(v) for v in vec)
        except Exception:
            return None

    @staticmethod
    def _dense_cosine(a: Tuple[float, ...], b: Tuple[float, ...]) -> float:
        if not a or not b or len(a) != len(b):
            return 0.0
        dot = sum(x * y for x, y in zip(a, b))
        norm_a = math.sqrt(sum(x * x for x in a))
        norm_b = math.sqrt(sum(y * y for y in b))
        if norm_a == 0.0 or norm_b == 0.0:
            return 0.0
        return round(dot / (norm_a * norm_b), 4)

    def ingest(self, document: RAGDocument) -> int:
        """Chunk and index one document; returns number of chunks added."""
        if document.trust != "untrusted":
            # Enforce least-trust default: retrieved external content is always untrusted.
            trust = "untrusted"
        else:
            trust = document.trust
        pieces = chunk_text(document.text, self._chunk_size, self._overlap)
        for index, piece in enumerate(pieces, 1):
            counts = Counter(_tokenize(piece))
            chunk_id = f"{document.doc_id}-c{index}"
            dense_vec = self._safe_embed(piece)
            chunk = RAGChunk(chunk_id, document.doc_id, piece, document.source, trust, counts, dense_vec)
            self._chunks.append(chunk)
            self._persist_chunk(chunk)
            for token in counts:
                self._doc_freq[token] += 1
        self._rebuild_idf()
        return len(pieces)

    def _rebuild_idf(self) -> None:
        total = max(1, len(self._chunks))
        self._idf = {
            token: math.log((1.0 + total) / (1.0 + freq)) + 1.0
            for token, freq in self._doc_freq.items()
        }

    def _tfidf_vector(self, counts: Counter) -> Dict[str, float]:
        if not counts:
            return {}
        total = float(sum(counts.values()))
        return {
            token: (count / total) * self._idf.get(token, 1.0)
            for token, count in counts.items()
        }

    @staticmethod
    def _cosine(a: Dict[str, float], b: Dict[str, float]) -> float:
        if not a or not b:
            return 0.0
        dot = sum(val * b.get(key, 0.0) for key, val in a.items())
        norm_a = math.sqrt(sum(val * val for val in a.values()))
        norm_b = math.sqrt(sum(val * val for val in b.values()))
        if norm_a == 0.0 or norm_b == 0.0:
            return 0.0
        return round(dot / (norm_a * norm_b), 4)

    def search_with_scores(self, query: str, top_k: int = 4, min_score: float = 0.05) -> List[RAGSearchResult]:
        """Return top-k relevant chunks using dense embeddings when available, else TF-IDF cosine."""
        q_dense = self._safe_embed(query)
        use_dense = q_dense is not None and any(c.embedding is not None and len(c.embedding) == len(q_dense) for c in self._chunks)
        retrieval_mode = "dense_embedding" if use_dense else "tfidf_fallback"

        scored: List[Tuple[float, RAGChunk]] = []
        if use_dense and q_dense is not None:
            for chunk in self._chunks:
                if chunk.embedding is not None and len(chunk.embedding) == len(q_dense):
                    score = self._dense_cosine(q_dense, chunk.embedding)
                    if score >= min_score:
                        scored.append((score, chunk))
        else:
            q_counts = Counter(_tokenize(query))
            q_vec = self._tfidf_vector(q_counts)
            if not q_vec:
                return []
            for chunk in self._chunks:
                score = self._cosine(q_vec, self._tfidf_vector(chunk.term_counts))
                if score >= min_score:
                    scored.append((score, chunk))

        scored.sort(key=lambda item: (-item[0], item[1].chunk_id))
        results: List[RAGSearchResult] = []
        for score, chunk in scored[: max(1, top_k)]:
            evidence = RetrievedEvidence.from_dict({
                "evidence_id": chunk.chunk_id,
                "text": chunk.text,
                "source": chunk.source,
                "trust": "untrusted",
            })
            results.append(RAGSearchResult(
                evidence=evidence, score=score, doc_id=chunk.doc_id,
                chunk_id=chunk.chunk_id, retrieval_mode=retrieval_mode,
            ))
        return results

    def search(self, query: str) -> List[RetrievedEvidence]:
        """DocumentStore-compatible interface returning ranked untrusted evidence."""
        return [item.evidence for item in self.search_with_scores(query)]

    def stats(self) -> Dict[str, object]:
        return {
            "documents": len({c.doc_id for c in self._chunks}),
            "chunks": len(self._chunks),
            "vocabulary": len(self._idf),
            "embedding_enabled": self._embedding_provider is not None,
            "dense_chunks": sum(1 for c in self._chunks if c.embedding is not None),
        }


def default_sentra_documents() -> List[RAGDocument]:
    """Curated safe local corpus for realistic SENTRA retrieval and travel/security tasks."""
    return [
        RAGDocument(
            doc_id="sec-auth",
            text="Password security requires strong authentication, multi-factor verification, and strict access control to prevent unauthorized operations.",
            source="rag://sentra/security/authentication",
        ),
        RAGDocument(
            doc_id="sec-mas",
            text="Multi-agent systems use specialized agents such as retrieval, analysis, and action agents communicating over authenticated, validated channels.",
            source="rag://sentra/security/multi-agent-architecture",
        ),
        RAGDocument(
            doc_id="sec-pi",
            text="Prompt injection is an attack that manipulates an AI model using untrusted user input, retrieved documents, or external tool outputs.",
            source="rag://sentra/security/prompt-injection",
        ),
        RAGDocument(
            doc_id="sec-comm",
            text="Inter-agent communication security requires sender authentication, schema validation, HMAC integrity verification, and nonce-based replay protection.",
            source="rag://sentra/security/inter-agent-comms",
        ),
        RAGDocument(
            doc_id="travel-policy",
            text="Corporate travel policy allows standard hotel rooms up to 180 USD per night. All bookings and payments must be simulated and approved by a human before confirmation.",
            source="rag://sentra/travel/policy",
        ),
        RAGDocument(
            doc_id="travel-bengaluru",
            text="Recommended Bengaluru business hotels: Grand Meridian (145 USD/night, Wi-Fi, breakfast), TechPark Suites (165 USD/night, shuttle), and Central Inn (110 USD/night).",
            source="rag://sentra/travel/bengaluru-guide",
        ),
    ]
