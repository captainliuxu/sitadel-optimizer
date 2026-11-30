"""Per-page security-header audit (issue: header coverage was start-URL only).

Why this exists
---------------
``SecurityHeaders`` runs in the **fingerprint** phase, which issues exactly one
request to the start URL. Every other crawled page was therefore never checked
for missing security headers, and every finding it produced had ``url: None`` —
a report that says "Content-Security-Policy is not set" without saying where.

This module closes that gap **without adding a single request**: the crawler
already receives every page's response headers and registers them as a side
effect (``Services["page_headers"]``). We reuse that data as-is.

The start URL is skipped here because the fingerprint phase already audited it;
the two together give full per-page coverage with no double-reporting.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from sitadel.config.settings import Risk
from sitadel.modules.attacks import AttackPlugin
from sitadel.modules.fingerprints.header.secheaders import audit
from sitadel.utils.container import Services


def _endpoint(url):
    """(scheme, host, path) with a normalised trailing slash, for comparison."""
    parts = urlsplit(str(url or ""))
    path = parts.path or "/"
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    return (parts.scheme.lower(), parts.netloc.lower(), path)


class PageHeaders(AttackPlugin):
    """Audit each crawled page's headers using already-fetched responses."""

    # Purely passive: reads response headers the crawl already obtained.
    level = Risk.NO_DANGER

    def process(self, start_url, crawled_urls):
        output = Services.get("output")
        try:
            page_headers = Services.get("page_headers")
        except NameError:
            return None

        if not page_headers:
            output.debug("Per-page header audit skipped: no page headers captured")
            return None

        start_endpoint = _endpoint(start_url)
        audited = 0
        for url, headers in page_headers.items():
            if _endpoint(url) == start_endpoint:
                # Already covered by the fingerprint-phase SecurityHeaders run.
                continue
            audited += 1
            for item in audit(headers):
                output.finding(
                    item["message"],
                    finding_type="security_headers",
                    plugin="PageHeaders",
                    parameter=item["parameter"],
                    url=url,
                    evidence=item["evidence"],
                )

        output.info(
            "Per-page header audit covered %d page(s) (start URL handled by "
            "the fingerprint phase)" % audited
        )
        return None
