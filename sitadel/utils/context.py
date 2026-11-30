"""Shared scan context helpers.

Fingerprint plugins receive only ``(headers, content)`` — no URL — so anything
they report had no way to say *which* page it came from. The request factory is
the only component that knows the address currently being scanned, so it is the
single source of truth for attribution.
"""
from __future__ import annotations

from sitadel.utils.container import Services


def current_url():
    """URL of the response being processed, or ``None`` when unknown.

    Registered by the CLI; absent in unit tests that drive plugins directly, so
    callers must treat ``None`` as normal rather than exceptional.
    """
    try:
        return Services.get("request_factory").url
    except (NameError, AttributeError):
        return None
