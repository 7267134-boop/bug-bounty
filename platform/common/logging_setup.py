"""Structured JSON logging with secret redaction & request-ID correlation."""

from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
import time
from typing import Any

_REQUEST_ID: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="")

_SENSITIVE_KEY_RE = re.compile(
    r"(?:pass(?:word|wd)?|secret|token|api[_-]?key|auth(?:orization)?|cookie|private[_-]?key|dsn)",
    re.IGNORECASE,
)

_SECRET_TEXT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}"), r"\1<REDACTED>"),
    (re.compile(r"(?i)(postgres(?:ql)?|rediss?)://([^:/@\s]*):([^@\s]+)@"), r"\1://\2:<REDACTED>@"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "<REDACTED_GH_TOKEN>"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "<REDACTED_GH_TOKEN>"),
)


def set_request_id(request_id: str) -> contextvars.Token[str]:
    """Bind a correlation ID to the current async/thread context."""
    return _REQUEST_ID.set(request_id)


def reset_request_id(token: contextvars.Token[str]) -> None:
    """Restore the previous correlation ID."""
    _REQUEST_ID.reset(token)


def get_request_id() -> str:
    """Return the active correlation ID (empty string if unset)."""
    return _REQUEST_ID.get()


def redact_text(text: str) -> str:
    """Scrub bearer tokens, DSN passwords, and common API tokens from free text."""
    out = text
    for pattern, repl in _SECRET_TEXT_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_value(key: str, value: Any) -> Any:
    """Recursively redact sensitive keys and secret patterns in structured log fields."""
    if _SENSITIVE_KEY_RE.search(key):
        return "<REDACTED>"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {str(k): redact_value(str(k), v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(key, item) for item in value]
    return value


class JsonFormatter(logging.Formatter):
    """Minimal dependency-free JSON log formatter (one object per line)."""

    RESERVED = {
        "name", "msg", "args", "levelname", "levelno", "pathname", "filename",
        "module", "exc_info", "exc_text", "stack_info", "lineno", "funcName",
        "created", "msecs", "relativeCreated", "thread", "threadName",
        "processName", "process", "taskName", "message",
    }

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created))
            + f".{int(record.msecs):03d}Z",
            "level": record.levelname,
            "service": getattr(record, "service", "unknown"),
            "logger": record.name,
            "msg": redact_text(record.getMessage()),
        }
        req_id = getattr(record, "request_id", "") or _REQUEST_ID.get()
        if req_id:
            payload["request_id"] = req_id
        for key, value in record.__dict__.items():
            if key not in self.RESERVED and not key.startswith("_") and key != "request_id":
                safe_val = redact_value(key, value)
                try:
                    json.dumps(safe_val)
                    payload[key] = safe_val
                except (TypeError, ValueError):
                    payload[key] = redact_text(str(safe_val))
        if record.exc_info:
            payload["exc"] = redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False)


def setup_logging(service: str, level: str = "INFO") -> None:
    """Configure the root logger with the JSON formatter."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]

    class _ServiceFilter(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            if not hasattr(record, "service"):
                record.service = service  # type: ignore[attr-defined]
            return True

    handler.addFilter(_ServiceFilter())
    try:
        root.setLevel(level.upper())
    except ValueError:
        root.setLevel(logging.INFO)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
