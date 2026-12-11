"""Replaceable retrieval interface with the original four demo documents."""

from typing import List, Protocol

from backend.schemas import AgentRequest, RetrievedEvidence


class DocumentStore(Protocol):
    """Interface for replacing the demo corpus with a document/vector store."""

    def search(self, query: str) -> List[RetrievedEvidence]:
        """Return evidence relevant to a query."""
        ...


class DemoCorpusStore:
    """DEMONSTRATION ONLY: tiny in-memory corpus, not a production knowledge base."""

    DOCUMENTS = (
        ("demo-1", "Password security requires strong authentication."),
        ("demo-2", "Multi-agent systems use agents to perform different tasks."),
        ("demo-3", "Prompt injection is an attack that manipulates an AI model."),
        ("demo-4", "Access control prevents unauthorized operations."),
    )

    def search(self, query: str) -> List[RetrievedEvidence]:
        """Return demo documents that match at least one query term."""
        terms = [word.casefold() for word in query.split() if len(word) > 1]
        if not terms:
            return []
        found = []
        for evidence_id, text in self.DOCUMENTS:
            if any(term in text.casefold() for term in terms):
                found.append(RetrievedEvidence.from_dict({
                    "evidence_id": evidence_id,
                    "text": text,
                    "source": "demo://four-document-corpus/" + evidence_id,
                    "trust": "untrusted",
                }))
        return found


class RetrievalAgent:
    """Find relevant evidence using the injected document store."""

    def __init__(self, store: DocumentStore):
        """Keep the configured document-store interface."""
        self.store = store

    def retrieve(self, request: AgentRequest) -> List[RetrievedEvidence]:
        """Search for documents using a validated agent request."""
        if not isinstance(request, AgentRequest):
            raise TypeError("RetrievalAgent requires a validated AgentRequest.")
        return self.store.search(request.query)
