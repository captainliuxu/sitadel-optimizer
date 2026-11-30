"""Persistence for scan runs and their findings.

The scanner wrote a single file per run and overwrote it next time, so the most
basic operational question — "is the thing I fixed last week still fixed?" — had
no answer. This module stores each run under its own id and can rebuild a scan
from the database, which is what makes comparison possible.
"""
from __future__ import annotations

import json

from sitadel.report import Finding, Severity
from sitadel.storage.db import connect, init_db


def _other_urls(raw):
    if not raw:
        return []
    try:
        value = json.loads(raw)
        return value if isinstance(value, list) else []
    except (ValueError, TypeError):
        return []


def save_scan(path, meta=None, findings=(), urls=()):
    """Persist one scan and return its id.

    ``meta`` follows the report envelope (``{"tool": {...}, "scan": {...}}``).
    Missing fields are stored as NULL rather than guessed.
    """
    init_db(path)
    meta = meta or {}
    tool = meta.get("tool") or {}
    scan = meta.get("scan") or {}
    scoring = scan.get("scoring") or {}
    requests = scan.get("requests") or {}

    with connect(path) as conn:
        cursor = conn.execute(
            """INSERT INTO scans
               (target, started_at, finished_at, risk_level, tool_name,
                tool_version, total_findings, risk_score, risk_band,
                duration_ms, request_count)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                str(scan.get("target") or ""),
                str(scan.get("started_at") or scan.get("finished_at") or ""),
                scan.get("finished_at"),
                scan.get("risk_level"),
                tool.get("name"),
                tool.get("version"),
                len(findings),
                scan.get("risk_score"),
                scoring.get("band"),
                scan.get("wall_ms"),
                requests.get("total"),
            ),
        )
        scan_id = cursor.lastrowid

        conn.executemany(
            """INSERT INTO findings
               (scan_id, plugin, title, severity, confidence, cwe, owasp, wstg,
                url, parameter, evidence, remediation, occurrences, score,
                other_urls)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            [
                (
                    scan_id,
                    finding.plugin,
                    finding.title,
                    finding.severity.value if isinstance(finding.severity, Severity)
                    else finding.severity,
                    finding.confidence,
                    finding.cwe,
                    finding.owasp,
                    finding.wstg,
                    finding.url,
                    finding.parameter,
                    finding.evidence,
                    finding.remediation,
                    finding.occurrences,
                    finding.score,
                    json.dumps(finding.other_urls or [], ensure_ascii=False),
                )
                for finding in findings
            ],
        )

        conn.executemany(
            "INSERT OR IGNORE INTO scan_urls (scan_id, url) VALUES (?,?)",
            [(scan_id, str(url)) for url in urls],
        )

    return scan_id


def list_scans(path, limit=20):
    """Most recent scans first, for the ``--list`` view."""
    init_db(path)
    with connect(path) as conn:
        rows = conn.execute(
            """SELECT id, target, finished_at, total_findings, risk_score,
                      risk_band, request_count
               FROM scans ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def latest_scan_id(path):
    init_db(path)
    with connect(path) as conn:
        row = conn.execute("SELECT MAX(id) AS id FROM scans").fetchone()
    return row["id"] if row and row["id"] else None


def load_scan(path, scan_id):
    init_db(path)
    with connect(path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return dict(row) if row else None


def load_findings(path, scan_id):
    """Rebuild findings for a scan, newest-stored first ordering preserved."""
    init_db(path)
    with connect(path) as conn:
        rows = conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)
        ).fetchall()

    findings = []
    for row in rows:
        findings.append(Finding(
            title=row["title"],
            severity=Severity(row["severity"]) if row["severity"] else Severity.INFO,
            url=row["url"],
            parameter=row["parameter"],
            evidence=row["evidence"],
            confidence=row["confidence"],
            plugin=row["plugin"],
            cwe=row["cwe"],
            owasp=row["owasp"],
            wstg=row["wstg"],
            remediation=row["remediation"],
            occurrences=row["occurrences"] or 1,
            other_urls=_other_urls(row["other_urls"]),
            score=row["score"] or 0.0,
        ))
    return findings


def delete_scan(path, scan_id):
    init_db(path)
    with connect(path) as conn:
        conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
