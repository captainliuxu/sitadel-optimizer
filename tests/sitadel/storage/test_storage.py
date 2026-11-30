"""Persistence and comparison: store a run, read it back, diff two runs."""
import os

from sitadel.report import Finding, Severity
from sitadel.storage import (
    compare,
    init_db,
    latest_scan_id,
    list_scans,
    load_findings,
    load_scan,
    save_scan,
    schema_version,
    summary_line,
)


def _meta(target="http://t/", score=10.0):
    return {
        "tool": {"name": "Sitadel", "version": "1.14.0"},
        "scan": {
            "target": target,
            "finished_at": "2026-11-30T12:00:00",
            "risk_level": 0,
            "risk_score": score,
            "scoring": {"band": "low"},
            "wall_ms": 120.0,
            "requests": {"total": 9},
        },
    }


def _finding(title="Missing CSP", url="http://t/a", parameter="csp", **kw):
    return Finding(title=title, severity=kw.pop("severity", Severity.LOW),
                   url=url, parameter=parameter, plugin="P",
                   evidence="Header absent", occurrences=kw.pop("occurrences", 1),
                   other_urls=kw.pop("other_urls", []), **kw)


def test_schema_is_initialised_with_current_version(tmp_path):
    db = os.path.join(str(tmp_path), "scan.db")
    init_db(db)
    if schema_version(db) != 1:
        raise AssertionError("expected schema version 1")


def test_save_then_load_roundtrips_findings(tmp_path):
    db = os.path.join(str(tmp_path), "scan.db")
    findings = [_finding(), _finding(title="Missing HSTS", parameter="hsts")]
    scan_id = save_scan(db, meta=_meta(), findings=findings,
                        urls=["http://t/a", "http://t/b"])

    if not scan_id:
        raise AssertionError("save must return the new scan id")

    loaded = load_findings(db, scan_id)
    if len(loaded) != 2:
        raise AssertionError("findings must survive the roundtrip")
    if loaded[0].title != "Missing CSP" or loaded[0].evidence != "Header absent":
        raise AssertionError("fields must be preserved")
    if loaded[0].severity is not Severity.LOW:
        raise AssertionError("severity must come back as the enum")


def test_scan_metadata_and_urls_are_stored(tmp_path):
    db = os.path.join(str(tmp_path), "scan.db")
    scan_id = save_scan(db, meta=_meta(score=42.5), findings=[_finding()],
                        urls=["http://t/a"])
    record = load_scan(db, scan_id)
    if record["risk_score"] != 42.5:
        raise AssertionError("risk score must be stored")
    if record["request_count"] != 9:
        raise AssertionError("request count must be stored")
    if record["tool_version"] != "1.14.0":
        raise AssertionError("tool version must be stored")


def test_list_scans_is_newest_first(tmp_path):
    db = os.path.join(str(tmp_path), "scan.db")
    first = save_scan(db, meta=_meta(), findings=[])
    second = save_scan(db, meta=_meta(score=30.0), findings=[])
    rows = list_scans(db)
    if rows[0]["id"] != second or rows[1]["id"] != first:
        raise AssertionError("most recent scan must come first")
    if latest_scan_id(db) != second:
        raise AssertionError("latest id must be the last saved")


def test_other_urls_survive_as_a_list(tmp_path):
    db = os.path.join(str(tmp_path), "scan.db")
    scan_id = save_scan(db, meta=_meta(), findings=[
        _finding(occurrences=3, other_urls=["http://t/b", "http://t/c"])])
    loaded = load_findings(db, scan_id)[0]
    if loaded.occurrences != 3:
        raise AssertionError("occurrences must persist")
    if loaded.other_urls != ["http://t/b", "http://t/c"]:
        raise AssertionError("other_urls must persist as a list")


def test_compare_identifies_new_fixed_and_persisting():
    previous = [_finding(), _finding(title="Missing HSTS", parameter="hsts")]
    current = [_finding(title="Missing HSTS", parameter="hsts"),
               _finding(title="Weak TLS", parameter="tls")]
    diff = compare(previous, current)
    if len(diff["fixed"]) != 1 or diff["fixed"][0].title != "Missing CSP":
        raise AssertionError("the dropped issue must be reported as fixed")
    if len(diff["new"]) != 1 or diff["new"][0].title != "Weak TLS":
        raise AssertionError("the added issue must be reported as new")
    if len(diff["persisting"]) != 1:
        raise AssertionError("unchanged issues must be listed as persisting")


def test_compare_ignores_url_so_page_churn_is_not_churn():
    # Same issue seen on a different page is not a new finding.
    diff = compare([_finding(url="http://t/a")], [_finding(url="http://t/z")])
    if diff["new"] or diff["fixed"]:
        raise AssertionError("URL changes must not look like new findings")


def test_compare_flags_severity_escalation():
    previous = [_finding(severity=Severity.LOW)]
    current = [_finding(severity=Severity.HIGH)]
    diff = compare(previous, current)
    if len(diff["escalated"]) != 1:
        raise AssertionError("a severity rise must be flagged")
    if diff["eased"]:
        raise AssertionError("nothing eased here")


def test_summary_line_reads_like_a_sentence():
    diff = compare([_finding()], [])
    line = summary_line(diff)
    if "已修复 1 条" not in line:
        raise AssertionError("summary must state the fixed count: %r" % line)
