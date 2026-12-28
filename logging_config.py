"""
logging_config.py
-----------------
Structured JSON logging with secret/control-character sanitization.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import re
from typing import Any

_SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|Bearer\s+[A-Za-z0-9._-]+|"
    r"(?:password|api_key|secret|token|hmac)\s*[:=]\s*[^\s,;\"']+)",
    re.IGNORECASE,
)


def redact_secrets(text: str) -> str:
    return _SECRET_RE.sub("[REDACTED]", text or "")


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line sanitized JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets(record.getMessage()),
        }
        for attr in ("incident_id", "thread_id", "service", "tenant_id"):
            val = getattr(record, attr, None)
            if val is not None:
                payload[attr] = val
        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def configure_structured_logging(level: int = logging.INFO) -> logging.Logger:
    root = logging.getLogger("incident_response")
    root.setLevel(level)
    if not any(isinstance(getattr(h, "formatter", None), JsonLogFormatter) for h in root.handlers):
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        root.addHandler(handler)
    return root
