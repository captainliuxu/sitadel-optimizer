"""Site-level aggregation of findings.

Why this exists
---------------
``Findings`` de-duplicates on ``(type, endpoint, parameter)`` — that is, the URL
is part of the key. Correct for keeping "which page is broken" intact, but it
means a site-wide misconfiguration reported once per page stays as N separate
rows. On the lab target that turned 6 distinct issues into 30 rows and buried
the two that actually mattered.

This module adds the missing second view: collapse across URLs, keeping the
first-seen URL as the representative and recording the rest in ``other_urls``
with a true ``occurrences`` count. Both views are useful, so the caller picks:

* ``endpoint`` — one row per affected page (what an engineer fixing it wants)
* ``site``     — one row per distinct issue (what a reviewer deciding wants)
"""
from __future__ import annotations

from dataclasses import replace

# Bound the URL trail so a 500-page crawl cannot balloon a single finding.
MAX_OTHER_URLS = 20


def _key(finding):
    """Issue identity, independent of which page — or which module — saw it.

    Deliberately excludes ``plugin``: the same missing header is reported by
    ``SecurityHeaders`` on the start URL and by ``PageHeaders`` on every other
    page, and those are one issue, not two. ``title`` already names the issue
    precisely and ``parameter`` distinguishes findings within it, so the pair is
    the identity while ``plugin`` is only provenance (the first-seen producer is
    kept as representative).
    """
    return (
        (finding.title or "").strip(),
        (finding.parameter or "").strip().lower(),
    )


def aggregate_site(findings):
    """Collapse ``findings`` across URLs into one entry per distinct issue.

    Original findings are never mutated: the merged entries are copies, so the
    caller can still serialise the per-endpoint view afterwards.
    """
    merged: dict[tuple, object] = {}
    order: list[tuple] = []

    for finding in findings:
        key = _key(finding)
        existing = merged.get(key)
        if existing is None:
            merged[key] = replace(finding, other_urls=list(finding.other_urls))
            order.append(key)
            continue

        existing.occurrences += finding.occurrences
        url = finding.url
        if not url:
            continue
        if url != existing.url and url not in existing.other_urls:
            if len(existing.other_urls) < MAX_OTHER_URLS:
                existing.other_urls.append(url)

    return [merged[key] for key in order]


def summarize(findings):
    """Counts used for the console line and the report header.

    ``affected_urls`` counts distinct pages across the whole result set, which
    is what tells a reader "this one issue touches 7 pages".
    """
    urls = set()
    for finding in findings:
        if finding.url:
            urls.add(finding.url)
        urls.update(finding.other_urls or ())
    return {
        "entries": len(findings),
        "affected_urls": len(urls),
        "occurrences": sum(f.occurrences for f in findings),
    }
