"""Pluggable external web search adapter with webpage text extraction.

Provides:
- WebSearchProvider protocol
- TavilyWebSearchProvider (real HTTPS search when TAVILY_API_KEY is configured)
- MockWebSearchProvider (deterministic offline testing)
- fetch_webpage_text() with timeout, content-size cap, and http/https scheme validation
"""

import html
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional, Protocol
from urllib.parse import urlparse

import httpx

from backend.schemas import RetrievedEvidence

_TAG_RE = re.compile(r"<(script|style)[^>]*>.*?</\1>|<[^>]+>", re.I | re.S)
_WS_RE = re.compile(r"\s+")
MAX_WEBPAGE_BYTES = 128 * 1024


@dataclass(frozen=True)
class WebSearchResult:
    """One structured web search hit with provenance metadata."""

    title: str
    url: str
    snippet: str
    retrieved_at: str

    def to_evidence(self, evidence_id: str) -> RetrievedEvidence:
        text = f"{self.title}\n{self.snippet}".strip()
        return RetrievedEvidence.from_dict({
            "evidence_id": evidence_id,
            "text": text[:12000],
            "source": self.url[:512],
            "trust": "untrusted",
        })


class WebSearchProvider(Protocol):
    """Replaceable web search provider interface."""

    def search(self, query: str, max_results: int = 5) -> List[WebSearchResult]:
        """Execute a search query and return structured hits."""
        ...


class TavilyWebSearchProvider:
    """Real external web search via Tavily Search API (requires TAVILY_API_KEY)."""

    API_URL = "https://api.tavily.com/search"

    def __init__(self, api_key: Optional[str] = None, timeout_seconds: float = 15.0, client: Optional[httpx.Client] = None):
        self.api_key = (api_key or os.getenv("TAVILY_API_KEY", "")).strip()
        if not self.api_key:
            raise ValueError("TAVILY_API_KEY is not configured.")
        self.timeout_seconds = timeout_seconds
        self._client = client

    def search(self, query: str, max_results: int = 5) -> List[WebSearchResult]:
        payload = {
            "api_key": self.api_key,
            "query": query,
            "max_results": max(1, min(max_results, 10)),
            "include_answer": False,
        }
        client = self._client or httpx.Client(timeout=self.timeout_seconds)
        try:
            resp = client.post(self.API_URL, json=payload)
            resp.raise_for_status()
            data = resp.json()
        finally:
            if self._client is None:
                client.close()

        now = datetime.now(timezone.utc).isoformat()
        results: List[WebSearchResult] = []
        for item in data.get("results", []):
            url = str(item.get("url") or "").strip()
            if not _is_safe_http_url(url):
                continue
            results.append(WebSearchResult(
                title=str(item.get("title") or "Untitled").strip(),
                url=url,
                snippet=str(item.get("content") or "").strip(),
                retrieved_at=now,
            ))
        return results


class MockWebSearchProvider:
    """Deterministic offline search provider for reproducible tests."""

    def __init__(self, fixtures: Optional[List[WebSearchResult]] = None):
        now = datetime.now(timezone.utc).isoformat()
        self._fixtures = fixtures if fixtures is not None else [
            WebSearchResult(
                title="Securing MCP-Based Multi-Agent Systems",
                url="https://example.org/mcp-security",
                snippet="Authenticate MCP callers, validate tool schemas, and inspect untrusted tool outputs.",
                retrieved_at=now,
            ),
            WebSearchResult(
                title="Agent Communication Integrity Guide",
                url="https://example.org/agent-comms",
                snippet="Use HMAC or digital signatures and nonce replay protection on inter-agent handoffs.",
                retrieved_at=now,
            ),
        ]

    def search(self, query: str, max_results: int = 5) -> List[WebSearchResult]:
        terms = [t for t in query.casefold().split() if len(t) > 2]
        hits = [
            item for item in self._fixtures
            if not terms or any(t in (item.title + " " + item.snippet).casefold() for t in terms)
        ]
        return hits[: max(1, max_results)]


def _is_safe_http_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.hostname)


def fetch_webpage_text(url: str, timeout_seconds: float = 10.0, client: Optional[httpx.Client] = None) -> str:
    """Fetch an http/https webpage safely and extract bounded plain text."""
    if not _is_safe_http_url(url):
        raise ValueError("Only http and https URLs are supported.")
    http_client = client or httpx.Client(timeout=timeout_seconds, follow_redirects=True)
    try:
        resp = http_client.get(url)
        resp.raise_for_status()
        raw = resp.content[:MAX_WEBPAGE_BYTES].decode("utf-8", errors="replace")
    finally:
        if client is None:
            http_client.close()
    cleaned = _WS_RE.sub(" ", html.unescape(_TAG_RE.sub(" ", raw))).strip()
    return cleaned[:12000]
