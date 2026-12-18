"""Webhook notifications (Slack-compatible ``{"text": ...}`` JSON POST)."""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from bakprobe import __version__
from bakprobe.errors import UsageError
from bakprobe.redact import display_webhook, redact, redact_obj, register_secret

log = logging.getLogger(__name__)


class WebhookError(Exception):
    pass


def validate_webhook_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise UsageError("webhook URL must be an http:// or https:// URL")
    register_secret(url)
    if parts.path and len(parts.path) > 1:
        register_secret(parts.path)
    return url


def send_webhook(url: str, text: str, payload: dict[str, Any], *, timeout: float = 10.0) -> None:
    """POST ``{"text": text, "bakprobe": payload}`` as JSON.

    The body is redacted before sending. Raises :class:`WebhookError` on any
    network or HTTP error; the message never contains the webhook URL.
    """
    validate_webhook_url(url)
    body = json.dumps({"text": redact(text), "bakprobe": redact_obj(payload)}, default=str).encode(
        "utf-8"
    )
    request = urllib.request.Request(  # noqa: S310 - scheme validated above
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": f"bakprobe/{__version__}"},
    )
    where = display_webhook(url)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            status = getattr(response, "status", 200)
            if status >= 300:
                raise WebhookError(f"webhook {where} returned HTTP {status}")
    except urllib.error.HTTPError as exc:
        raise WebhookError(f"webhook {where} returned HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise WebhookError(redact(f"webhook {where} failed: {reason}")) from None
