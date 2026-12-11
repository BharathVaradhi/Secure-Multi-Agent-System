"""Minimal structured, content-safe logging setup."""

import json
import logging
from datetime import datetime, timezone


class JsonFormatter(logging.Formatter):
    """Format safe log fields as one JSON object per line."""

    def format(self, record: logging.LogRecord) -> str:
        """Build a JSON log entry from the message and approved extra fields."""
        return json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
            **getattr(record, "fields", {}),
        }, separators=(",", ":"))


def configure_logging() -> None:
    """Set up JSON logging once for the application."""
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        root.addHandler(handler)
    root.setLevel(logging.INFO)
