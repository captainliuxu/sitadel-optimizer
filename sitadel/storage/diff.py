"""Compare two stored scans.

Answers the question the single-file report could never answer: what changed
since last time. Classification is deliberately blunt — new, fixed, still there
— because a diff full of "partially improved" is worse than useless.
"""
from __future__ import annotations

# Severity ordering used to flag a finding whose severity moved between runs.
_SEVERITY_RANK = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def _severity_of(finding):
    severity = getattr(finding, "severity", None)
    return (getattr(severity, "value", severity) or "info").lower()


def issue_key(finding):
    """Identity across runs: same issue, regardless of which page saw it.

    Mirrors the aggregation key on purpose — a comparison that mixed endpoint
    granularity would report fake churn whenever a page appeared or vanished.
    """
    return ((finding.title or "").strip(), (finding.parameter or "").strip().lower())


def compare(previous, current):
    """Return ``{new, fixed, persisting, escalated, eased}``.

    ``persisted`` entries are ``(previous, current)`` pairs so the caller can
    show that the occurrence count or severity changed.
    """
    prev_map = {}
    for finding in previous:
        prev_map[issue_key(finding)] = finding
    curr_map = {}
    for finding in current:
        curr_map[issue_key(finding)] = finding

    new = [curr_map[key] for key in curr_map if key not in prev_map]
    fixed = [prev_map[key] for key in prev_map if key not in curr_map]

    persisting, escalated, eased = [], [], []
    for key, current_finding in curr_map.items():
        previous_finding = prev_map.get(key)
        if previous_finding is None:
            continue
        persisting.append((previous_finding, current_finding))
        before = _SEVERITY_RANK.get(_severity_of(previous_finding), 0)
        after = _SEVERITY_RANK.get(_severity_of(current_finding), 0)
        if after > before:
            escalated.append((previous_finding, current_finding))
        elif after < before:
            eased.append((previous_finding, current_finding))

    return {
        "new": new,
        "fixed": fixed,
        "persisting": persisting,
        "escalated": escalated,
        "eased": eased,
    }


def summary_line(diff):
    """One-line result for the console, shaped like a sentence, not a metric."""
    return (
        "对比结果：新增 %d 条，已修复 %d 条，仍存在 %d 条%s"
        % (
            len(diff["new"]),
            len(diff["fixed"]),
            len(diff["persisting"]),
            "，其中 %d 条严重度上升" % len(diff["escalated"])
            if diff["escalated"] else "",
        )
    )
