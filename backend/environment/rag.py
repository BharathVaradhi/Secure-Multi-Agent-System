"""Lightweight local RAG store with chunking, TF-IDF vector embeddings, and provenance."""

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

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


@dataclass(frozen=True)
class RAGChunk:
    """Indexed document chunk with provenance and bag-of-words term counts."""

    chunk_id: str
    doc_id: str
    text: str
    source: str
    trust: str
    term_counts: Counter


@dataclass(frozen=True)
class RAGSearchResult:
    """Retrieved evidence paired with deterministic cosine relevance score."""

    evidence: RetrievedEvidence
    score: float
    doc_id: str
    chunk_id: str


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
    """Zero-dependency local semantic retriever implementing the DocumentStore protocol."""

    def __init__(self, documents: Optional[Sequence[RAGDocument]] = None, chunk_size: int = 320, overlap: int = 40):
        self._chunk_size = chunk_size
        self._overlap = overlap
        self._chunks: List[RAGChunk] = []
        self._doc_freq: Counter = Counter()
        self._idf: Dict[str, float] = {}
        if documents:
            for doc in documents:
                self.ingest(doc)
        else:
            for doc in default_sentra_documents():
                self.ingest(doc)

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
            self._chunks.append(RAGChunk(chunk_id, document.doc_id, piece, document.source, trust, counts))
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
        """Return top-k relevant chunks ranked by TF-IDF cosine similarity."""
        q_counts = Counter(_tokenize(query))
        q_vec = self._tfidf_vector(q_counts)
        if not q_vec:
            return []
        scored: List[Tuple[float, RAGChunk]] = []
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
            results.append(RAGSearchResult(evidence=evidence, score=score, doc_id=chunk.doc_id, chunk_id=chunk.chunk_id))
        return results

    def search(self, query: str) -> List[RetrievedEvidence]:
        """DocumentStore-compatible interface returning ranked untrusted evidence."""
        return [item.evidence for item in self.search_with_scores(query)]

    def stats(self) -> Dict[str, int]:
        return {
            "documents": len({c.doc_id for c in self._chunks}),
            "chunks": len(self._chunks),
            "vocabulary": len(self._idf),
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
