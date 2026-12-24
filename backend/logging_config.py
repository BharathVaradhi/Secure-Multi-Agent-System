"""Minimal structured, content-safe logging setup."""

import json
import logging
from datetime import datetime, timezone

from backend.security.sensitive_data import SensitiveDataFilter

_LOG_FILTER = SensitiveDataFilter()


class JsonFormatter(logging.Formatter):
    """Format safe log fields as one JSON object per line."""

    def format(self, record: logging.LogRecord) -> str:
        """Build a JSON log entry from the message and approved extra fields."""
        raw_fields = getattr(record, "fields", {})
        safe_fields = _LOG_FILTER.sanitize_log_fields(raw_fields) if isinstance(raw_fields, dict) else {}
        return json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
            **safe_fields,
        }, separators=(",", ":"))


def configure_logging() -> None:
    """Set up JSON logging once for the application."""
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        root.addHandler(handler)
    root.setLevel(logging.INFO)
