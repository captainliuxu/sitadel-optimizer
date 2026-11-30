"""Report views: group findings for a reader, not for a scanner.

A flat list sorted by severity tells you what is worst but not what to do on
Monday morning. These helpers add the two groupings a person actually uses:
"which standard category is this, so I can talk to the right owner" and "what
do I fix this week".
"""
from __future__ import annotations

# Fix windows. Chosen so a single person can plan around them; deliberately
# coarse because a report that says "fix this in 3.4 days" gets ignored.
TIERS = [
    ("本周", ("critical", "high")),
    ("本月", ("medium",)),
    ("本季度", ("low",)),
    ("记录备查", ("info",)),
]

_UNCLASSIFIED = "未映射标准分类"


def severity_of(finding):
    severity = getattr(finding, "severity", None)
    return getattr(severity, "value", severity) or "info"


def group_by_owasp(findings):
    """Group findings by their OWASP Top 10 label.

    Findings without a mapping land in a single bucket rather than being
    dropped: an unmapped finding is a gap in our knowledge base, and hiding it
    would understate the report.
    """
    groups: dict[str, list] = {}
    for finding in findings:
        label = (finding.owasp or "").strip() or _UNCLASSIFIED
        groups.setdefault(label, []).append(finding)
    return groups


def fix_tiers(findings):
    """Split findings into fix windows, ordered by weighted score inside each.

    Returns ``[(tier, [findings]), ...]`` with empty tiers omitted. Relies on
    ``finding.score`` being populated by :mod:`sitadel.report.scoring`; when it
    is not (findings built by hand), ordering falls back to severity rank.
    """
    rank = {name: index for index, (name, _) in enumerate(TIERS)}
    buckets: dict[str, list] = {name: [] for name, _ in TIERS}

    for finding in findings:
        severity = severity_of(finding)
        placed = False
        for tier, severities in TIERS:
            if severity in severities:
                buckets[tier].append(finding)
                placed = True
                break
        if not placed:
            buckets[TIERS[-1][0]].append(finding)

    result = []
    for tier, _ in TIERS:
        items = buckets[tier]
        if not items:
            continue
        items.sort(
            key=lambda f: (getattr(f, "score", 0.0) or 0.0,
                           -rank.get(severity_of(f), 0)),
            reverse=True,
        )
        result.append((tier, items))
    return result
