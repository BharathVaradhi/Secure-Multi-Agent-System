"""Safe ingestion and quarantine/filtering for uploaded text and PDF documents."""

import io
import os
from dataclasses import dataclass
from typing import List, Optional, Tuple

from pypdf import PdfReader

from backend.schemas import RetrievedEvidence
from backend.security.enforcement import SecurityControlError
from backend.security.events import SecurityEvent
from backend.security.input_gateway import (
    MAX_DOCUMENT_BYTES,
    InputGateway,
    normalize_text,
)
from backend.security.sensitive_data import SensitiveDataFilter

MAX_UPLOAD_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
ALLOWED_EXTENSIONS = frozenset({".txt", ".md", ".pdf"})


@dataclass(frozen=True)
class DocumentIngestionResult:
    """Result of validating, extracting, and screening an uploaded document."""

    evidence: Optional[RetrievedEvidence]
    decision: str  # "ALLOW" | "FILTER" | "DENY"
    security_event: SecurityEvent
    quarantined_lines: int = 0


class DocumentProcessor:
    """Validate, extract, and screen .txt/.md/.pdf documents as untrusted evidence."""

    def __init__(
        self,
        input_gateway: Optional[InputGateway] = None,
        sensitive_filter: Optional[SensitiveDataFilter] = None,
    ):
        self._input_gateway = input_gateway or InputGateway()
        self._sensitive_filter = sensitive_filter or SensitiveDataFilter()

    def process_bytes(
        self,
        filename: str,
        raw_bytes: bytes,
        request_id: str,
        evidence_id: str = "upload-doc-001",
    ) -> DocumentIngestionResult:
        """Validate file type/size, extract text, and apply ALLOW/FILTER/DENY."""
        safe_name = os.path.basename(filename or "document.txt").strip() or "document.txt"
        ext = os.path.splitext(safe_name)[1].lower()

        if ext not in ALLOWED_EXTENSIONS:
            raise SecurityControlError("unsupported_document_type")
        if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) == 0:
            raise SecurityControlError("empty_document")
        if len(raw_bytes) > MAX_UPLOAD_FILE_BYTES:
            raise SecurityControlError("document_too_large")

        if ext == ".pdf":
            if not bytes(raw_bytes).startswith(b"%PDF-"):
                raise SecurityControlError("invalid_pdf_header")
            extracted = self._extract_pdf_text(bytes(raw_bytes))
        else:
            try:
                extracted = bytes(raw_bytes).decode("utf-8")
            except UnicodeDecodeError:
                raise SecurityControlError("invalid_document_encoding") from None

        normalized = normalize_text(extracted, "document.text", MAX_DOCUMENT_BYTES)
        source = f"upload://{safe_name}"

        # Screen line-by-line so separable suspicious lines can be quarantined (FILTER)
        # without discarding legitimate document content, while fully malicious docs are DENIED.
        lines = normalized.splitlines()
        clean_lines: List[str] = []
        matched_rules: List[str] = []
        quarantined_count = 0

        for line in lines:
            inj_rules = self._input_gateway.detector.inspect(line)
            redacted_line, sec_rules = self._sensitive_filter.redact(line)
            for r in inj_rules + sec_rules:
                if r not in matched_rules:
                    matched_rules.append(r)
            if inj_rules:
                quarantined_count += 1
                continue
            clean_lines.append(redacted_line)

        if not clean_lines:
            event = SecurityEvent(
                request_id=request_id,
                threat_category="LLM01",
                source_component="DocumentProcessor",
                destination_component="RetrievalAgent",
                detection_mechanism="DocumentProcessor+RuleBasedInjectionDetector",
                security_decision="DENY",
                severity="high",
                matched_rules=tuple(matched_rules),
                evidence_ref=source,
                reason="Uploaded document contained only unsafe instructions and was blocked.",
                workflow_continued=False,
            )
            return DocumentIngestionResult(
                evidence=None,
                decision="DENY",
                security_event=event,
                quarantined_lines=quarantined_count,
            )

        final_text = "\n".join(clean_lines).strip()
        evidence = RetrievedEvidence.from_dict({
            "evidence_id": evidence_id,
            "text": final_text,
            "source": source,
            "trust": "untrusted",
        })

        decision = "FILTER" if matched_rules else "ALLOW"
        severity = "medium" if matched_rules else "low"
        reason = (
            f"Quarantined {quarantined_count} suspicious line(s) and sanitized document content."
            if matched_rules
            else "Uploaded document passed validation and injection screening."
        )
        event = SecurityEvent(
            request_id=request_id,
            threat_category="LLM01" if quarantined_count else "LLM02" if matched_rules else "LLM01",
            source_component="DocumentProcessor",
            destination_component="RetrievalAgent",
            detection_mechanism="DocumentProcessor+InputGateway",
            security_decision=decision,
            severity=severity,
            matched_rules=tuple(matched_rules),
            evidence_ref=source,
            reason=reason,
            workflow_continued=True,
        )
        return DocumentIngestionResult(
            evidence=evidence,
            decision=decision,
            security_event=event,
            quarantined_lines=quarantined_count,
        )

    def _extract_pdf_text(self, raw_bytes: bytes) -> str:
        """Extract text from PDF pages safely without executing embedded actions."""
        try:
            reader = PdfReader(io.BytesIO(raw_bytes))
            pages = [page.extract_text() or "" for page in reader.pages]
            text = "\n".join(pages).strip()
        except Exception:
            raise SecurityControlError("pdf_extraction_failed") from None
        if not text:
            raise SecurityControlError("empty_document")
        return text
