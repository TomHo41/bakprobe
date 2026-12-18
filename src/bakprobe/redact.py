"""Credential redaction for everything bakprobe prints, logs or writes to JSON.

Two layers are applied to every string that leaves the process:

1. Pattern-based: ``scheme://user:password@host`` URLs and ``password=...`` style
   key/value pairs are masked regardless of where they came from.
2. Secret-based: any secret registered via :func:`register_secret` (passwords
   parsed from ``--mysql-url``, webhook URLs, generated container passwords) is
   replaced verbatim wherever it appears, e.g. inside a client error message.
"""

from __future__ import annotations

import logging
import re
import threading
import urllib.parse
from collections.abc import Mapping, Sequence
from typing import Any

MASK = "***"

_URL_CREDENTIALS_RE = re.compile(
    r"(?P<prefix>\b[a-zA-Z][a-zA-Z0-9+.\-]*://)(?P<user>[^:/@\s]*):(?P<password>[^@/\s]*)@"
)
_KEY_VALUE_RE = re.compile(
    r"(?i)(?P<key>\b(?:password|passwd|pwd|secret|token|api[_-]?key|mysql_pwd)\b"
    r"[\"']?\s*[=:]\s*[\"']?)(?P<value>[^\s,;&'\"}]+)"
)

# Secrets shorter than this are not replaced verbatim (replacing every "a" in a
# message would destroy it); they are still masked by the pattern rules above.
MIN_SECRET_LENGTH = 4


class Redactor:
    """Masks credentials in strings and nested JSON-like structures."""

    def __init__(self) -> None:
        self._secrets: set[str] = set()
        self._lock = threading.Lock()

    def add_secret(self, secret: str | None) -> None:
        """Register a value that must never be shown in output."""
        if not secret or len(secret) < MIN_SECRET_LENGTH:
            return
        with self._lock:
            self._secrets.add(secret)
            # Also catch the percent-encoded form, as it appears inside URLs.
            quoted = urllib.parse.quote(secret, safe="")
            if quoted != secret:
                self._secrets.add(quoted)

    def clear(self) -> None:
        with self._lock:
            self._secrets.clear()

    def redact(self, text: str) -> str:
        if not text:
            return text
        with self._lock:
            secrets = sorted(self._secrets, key=len, reverse=True)
        for secret in secrets:
            if secret in text:
                text = text.replace(secret, MASK)
        text = _URL_CREDENTIALS_RE.sub(lambda m: f"{m['prefix']}{m['user']}:{MASK}@", text)
        return _KEY_VALUE_RE.sub(lambda m: f"{m['key']}{MASK}", text)

    def redact_obj(self, obj: Any) -> Any:
        """Return a copy of a JSON-like structure with every string redacted."""
        if isinstance(obj, str):
            return self.redact(obj)
        if isinstance(obj, Mapping):
            return {self.redact(str(k)): self.redact_obj(v) for k, v in obj.items()}
        if isinstance(obj, Sequence) and not isinstance(obj, bytes | bytearray):
            return [self.redact_obj(v) for v in obj]
        return obj


REDACTOR = Redactor()
"""Process-wide redactor used by reports, the CLI and logging."""


def register_secret(secret: str | None) -> None:
    REDACTOR.add_secret(secret)


def redact(text: str) -> str:
    return REDACTOR.redact(text)


def redact_obj(obj: Any) -> Any:
    return REDACTOR.redact_obj(obj)


def redact_url(url: str) -> str:
    """Mask the password (and secret-looking query parameters) of a URL."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return redact(url)
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, _, hostinfo = netloc.rpartition("@")
        user = userinfo.split(":", 1)[0]
        netloc = f"{user}:{MASK}@{hostinfo}" if ":" in userinfo else f"{user}@{hostinfo}"
    query = parts.query
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        query = "&".join(
            f"{k}={MASK if _KEY_VALUE_RE.match(f'{k}=x') else v}" for k, v in pairs
        )
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def display_webhook(url: str) -> str:
    """Webhook URLs embed their secret in the path; show only scheme and host."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return MASK
    host = parts.hostname or "?"
    return f"{parts.scheme}://{host}/{MASK}"


class RedactingFilter(logging.Filter):
    """Logging filter that redacts the fully formatted message of each record."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        record.msg = redact(message)
        record.args = None
        if record.exc_info:
            # Pre-format the traceback so it is redacted too.
            formatter = logging.Formatter()
            record.exc_text = redact(formatter.formatException(record.exc_info))
            record.exc_info = None
        return True
