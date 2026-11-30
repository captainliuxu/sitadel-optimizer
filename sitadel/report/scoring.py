"""Explainable risk scoring.

The original tool had severity labels only. A reader could see "6 low" and still
have no answer to "how exposed is this site, and did it get better or worse than
last week?" — there was no comparable number at all.

Design constraints, in order:

1. **Auditable.** Every input to the number is a field that already exists on a
   finding, and the per-finding contribution is printed alongside it. If someone
   asks "why 68?", the breakdown answers without hand-waving.
2. **Bounded.** Ten thousand criticals must not return 10000. The sum is mapped
   through ``100 * (1 - exp(-total / K))``, so it saturates smoothly.
3. **Monotonic.** Adding a finding never lowers the score; raising a severity
   never lowers it.
4. **Tunable without touching code.** Weights live in
   ``sitadel/data/scoring_weights.yml``.

The formula::

    per-finding  = severity_weight x confidence_factor x exposure_factor
    total        = 100 * (1 - exp(-sum(per-finding) / K))
"""
from __future__ import annotations

import math
import os

# Defaults, mirrored by sitadel/data/scoring_weights.yml. Kept in code as well so
# the scorer works when the data file is missing (pip install without package
# data, tests, direct import).
DEFAULT_WEIGHTS = {
    "severity": {
        "info": 1.0,
        "low": 3.0,
        "medium": 6.0,
        "high": 9.0,
        "critical": 12.0,
    },
    "confidence": {
        "firm": 1.0,
        "tentative": 0.6,
        "unverified": 0.4,
        "unknown": 0.6,
    },
    # Exposure grows with how many endpoints share the issue: a header missing
    # on one page is a mistake, the same header missing on forty is a policy.
    "exposure_base": 1.0,
    "exposure_per_extra_endpoint": 0.1,
    "exposure_cap": 1.5,
    # Decay constant: sum of 60 weighted points maps to ~63/100.
    "k": 60.0,
    "bands": [[0, "none"], [20, "low"], [40, "medium"], [65, "high"], [85, "critical"]],
}


def _weights_path():
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, "data", "scoring_weights.yml")


def load_weights(path=None):
    """Load weights from YAML, falling back to ``DEFAULT_WEIGHTS`` on any error.

    Values are merged shallow-per-section so a partial file (say, only tuning
    ``k``) still works rather than silently discarding the rest.
    """
    weights = {k: (dict(v) if isinstance(v, dict) else v)
               for k, v in DEFAULT_WEIGHTS.items()}
    target = path or _weights_path()
    try:
        import yaml

        with open(target, encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh) or {}
    except Exception:
        return weights

    for section in ("severity", "confidence"):
        if isinstance(loaded.get(section), dict):
            weights[section].update(
                {str(k).lower(): float(v) for k, v in loaded[section].items()}
            )
    for key in ("exposure_base", "exposure_per_extra_endpoint", "exposure_cap", "k"):
        if key in loaded:
            try:
                weights[key] = float(loaded[key])
            except (TypeError, ValueError):
                pass
    if isinstance(loaded.get("bands"), list) and loaded["bands"]:
        weights["bands"] = loaded["bands"]
    return weights


def _severity_of(finding):
    severity = getattr(finding, "severity", None)
    return getattr(severity, "value", severity) or "info"


def band_for(score, bands):
    """Map a 0–100 score onto a label using the (descending) band table."""
    label = "none"
    best = -1.0
    for threshold, name in bands:
        try:
            threshold = float(threshold)
        except (TypeError, ValueError):
            continue
        if score >= threshold and threshold >= best:
            best = threshold
            label = name
    return label


def score_findings(findings, weights=None):
    """Annotate each finding with ``score`` and return an aggregate summary.

    Mutates ``finding.score`` in place (the field is part of the serialised
    finding), and returns a summary dict suitable for the report header.
    """
    weights = weights or load_weights()
    severity_w = weights["severity"]
    confidence_w = weights["confidence"]
    base = weights["exposure_base"]
    step = weights["exposure_per_extra_endpoint"]
    cap = weights["exposure_cap"]
    k = max(weights["k"], 1.0)

    total_points = 0.0
    breakdown = []
    by_severity: dict[str, int] = {}

    for finding in findings:
        severity = _severity_of(finding)
        sw = float(severity_w.get(severity, severity_w.get("info", 1.0)))

        confidence = (finding.confidence or "unknown").lower()
        cf = float(confidence_w.get(confidence, confidence_w.get("unknown", 0.6)))

        extra = max(int(finding.occurrences or 1) - 1, 0)
        ef = min(base + step * extra, cap)

        points = sw * cf * ef
        finding.score = round(points, 2)
        total_points += points

        by_severity[severity] = by_severity.get(severity, 0) + 1
        breakdown.append({
            "plugin": finding.plugin,
            "title": finding.title,
            "severity": severity,
            "confidence": confidence,
            "occurrences": finding.occurrences,
            "severity_weight": sw,
            "confidence_factor": round(cf, 2),
            "exposure_factor": round(ef, 2),
            "points": round(points, 2),
        })

    score = 100.0 * (1.0 - math.exp(-total_points / k))
    breakdown.sort(key=lambda item: item["points"], reverse=True)

    return {
        "score": round(score, 1),
        "band": band_for(score, weights["bands"]),
        "points_total": round(total_points, 2),
        "k": k,
        "findings": len(findings),
        "by_severity": by_severity,
        "breakdown": breakdown,
    }
