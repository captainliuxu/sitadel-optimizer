from __future__ import annotations

import html as _html
import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from urllib.parse import urlsplit, urlunsplit


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Finding:
    """A single scan finding reported by a plugin.

    Beyond the core ``title``/``severity``/``url``, findings carry triage
    metadata: ``confidence`` (how sure the detection is), captured
    ``evidence`` (payload + matched marker), a standards mapping
    (``cwe``/``owasp``/``wstg``), ``remediation`` guidance, and an
    ``occurrences`` count maintained by :class:`Findings` when the same issue
    is reported for many URLs. Every field except ``title`` is optional so
    plugins can enrich incrementally.
    """

    title: str
    severity: Severity = Severity.INFO
    url: str | None = None
    parameter: str | None = None
    evidence: str | None = None
    confidence: str | None = None
    plugin: str | None = None
    cwe: str | None = None
    owasp: str | None = None
    wstg: str | None = None
    remediation: str | None = None
    occurrences: int = 1
    # Extra URLs (beyond ``url``) where the same de-duplicated issue was seen.
    other_urls: list[str] = field(default_factory=list)
    # Weighted contribution to the overall risk score (see report/scoring.py).
    # Defaults to 0 so findings built outside a scored run still serialise.
    score: float = 0.0


def _normalize_url(url: str | None) -> str:
    """Collapse a URL to scheme+host+path (drop query/fragment).

    Dedup treats ``/item?id=1`` and ``/item?id=2`` as the same endpoint so the
    same issue crawled across many parameter values reports once. The injected
    ``parameter`` still distinguishes findings on the same path.
    """
    if not url:
        return ""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _signature(finding: Finding) -> tuple[str, str, str]:
    """Stable dedup key: (type, normalized-url, parameter).

    ``type`` prefers the plugin name (stable per attack class) and falls back
    to the title so findings without a plugin still de-duplicate sanely.
    """
    ftype = (finding.plugin or finding.title or "").strip().lower()
    return (ftype, _normalize_url(finding.url), (finding.parameter or ""))


class Findings:
    """Collector for findings, registered in the Services container.

    De-duplicates on insert: repeats of the same (type, endpoint, parameter)
    collapse into the first finding with an incremented ``occurrences`` count,
    so the same issue across 50 crawled URLs is one entry, not 50.
    """

    def __init__(self):
        self._items: list[Finding] = []
        self._index: dict[tuple[str, str, str], Finding] = {}

    def add(self, finding: Finding) -> None:
        sig = _signature(finding)
        existing = self._index.get(sig)
        if existing is not None:
            existing.occurrences += 1
            # Keep a bounded trail of the distinct URLs the issue was seen on.
            is_new_url = bool(finding.url) and finding.url != existing.url
            if is_new_url and finding.url not in existing.other_urls:
                if len(existing.other_urls) < 20:
                    existing.other_urls.append(finding.url)
            return
        self._index[sig] = finding
        self._items.append(finding)

    def all(self) -> list[Finding]:
        return list(self._items)

    def __len__(self) -> int:
        return len(self._items)


def _to_dict(finding: Finding) -> dict:
    data = asdict(finding)
    data["severity"] = (
        finding.severity.value
        if isinstance(finding.severity, Severity)
        else finding.severity
    )
    return data


def to_json(findings: list[Finding]) -> str:
    return json.dumps([_to_dict(f) for f in findings], indent=2)


# SARIF level per severity (SARIF only knows note/warning/error).
_SARIF_LEVEL = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


def to_sarif(findings: list[Finding]) -> str:
    results = []
    rules: dict[str, dict] = {}
    for f in findings:
        severity = f.severity if isinstance(f.severity, Severity) else Severity.INFO
        rule_id = f.plugin or f.title

        # Register one rule per rule_id, carrying remediation + standards.
        if rule_id not in rules:
            rule: dict = {"id": rule_id, "name": rule_id}
            if f.remediation:
                rule["help"] = {"text": f.remediation}
            props = {}
            if f.cwe:
                props["cwe"] = f.cwe
            if f.owasp:
                props["owasp"] = f.owasp
            if f.wstg:
                props["wstg"] = f.wstg
            tags = [t for t in (f.cwe, f.owasp, f.wstg) if t]
            if tags:
                props["tags"] = tags
            if props:
                rule["properties"] = props
            rules[rule_id] = rule

        result = {
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(severity, "note"),
            "message": {"text": f.title},
        }
        props = {}
        if f.confidence:
            props["confidence"] = f.confidence
        if f.occurrences and f.occurrences > 1:
            props["occurrences"] = f.occurrences
        if f.evidence:
            props["evidence"] = f.evidence
        if props:
            result["properties"] = props
        if f.url:
            result["locations"] = [
                {"physicalLocation": {"artifactLocation": {"uri": f.url}}}
            ]
        results.append(result)
    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {"name": "Sitadel", "rules": list(rules.values())}
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2)


def _std_cell(finding: Finding) -> str:
    parts = [p for p in (finding.cwe, finding.owasp, finding.wstg) if p]
    return _html.escape(" / ".join(parts))


def _severity_counts(findings):
    counts: dict[str, int] = {}
    for finding in findings:
        severity = finding.severity.value if isinstance(finding.severity, Severity) else finding.severity
        key = (severity or "info").lower()
        counts[key] = counts.get(key, 0) + 1
    return counts


def _affected_pages(findings):
    urls = set()
    for finding in findings:
        if finding.url:
            urls.add(finding.url)
        urls.update(finding.other_urls or ())
    return urls


def _meta_card(meta, findings):
    """Header block: what was scanned, when, and with what result.

    Without this, a report is an untethered list. The reader cannot tell whether
    it is from this morning or last month, or which target it belongs to.
    """
    meta = meta or {}
    scan = meta.get("scan") or {}
    tool = meta.get("tool") or {}
    pages = _affected_pages(findings)

    score = scan.get("risk_score")
    scoring = scan.get("scoring") or {}
    band = scoring.get("band") or ""
    requests = (scan.get("requests") or {}).get("total")
    phases = scan.get("phases_ms") or {}

    def cell(label, value):
        return (f'<div class="mcell"><span class="mlabel">{_html.escape(label)}</span>'
                f'<span class="mvalue">{_html.escape(str(value))}</span></div>')

    items = [
        cell("目标", scan.get("target") or "（未记录）"),
        cell("完成时间", scan.get("finished_at") or "（未记录）"),
        cell("工具版本", (tool.get("version") and f"{tool.get('name','Sitadel')} {tool['version']}") or "（未记录）"),
        cell("发现数", len(findings)),
        cell("受影响页面", len(pages)),
        cell("HTTP 请求数", requests if requests is not None else "（未采集）"),
        cell("扫描耗时", f"{scan.get('wall_ms', 0):.0f} ms" if scan.get("wall_ms") else "（未采集）"),
        cell("阶段耗时", " / ".join(f"{k} {v:.0f}ms" for k, v in phases.items()) or "（未采集）"),
    ]

    score_html = ""
    if score is not None:
        score_html = (
            '<div class="score"><div class="score-num">'
            f'{score:.1f}</div><div class="score-cap">风险分（0–100）· {_html.escape(band)}</div></div>'
        )

    return (
        '<section class="meta">'
        f'{score_html}<div class="mgrid">{"".join(items)}</div>'
        "</section>"
    )


def _tier_section(findings):
    """Findings grouped into fix windows, with the top contribution per tier."""
    from sitadel.report.prioritize import fix_tiers

    tiers = fix_tiers(findings)
    if not tiers:
        return ""
    blocks = []
    for tier, items in tiers:
        rows = []
        for finding in items[:8]:
            severity = finding.severity.value if isinstance(finding.severity, Severity) else finding.severity
            rows.append(
                "<li>"
                f'<span class="badge sev-{_html.escape(severity or "info")}">{_html.escape(severity or "info")}</span>'
                f'{_html.escape(finding.title or "")}'
                + (f'<span class="occ">×{finding.occurrences}</span>' if finding.occurrences > 1 else "")
                + "</li>"
            )
        more = (f'<li class="more">另有 {len(items) - 8} 条同类项，见明细表</li>'
                if len(items) > 8 else "")
        blocks.append(
            f'<div class="tier"><h3>{_html.escape(tier)}<span class="tier-count">{len(items)}</span></h3>'
            f'<ul>{"".join(rows)}{more}</ul></div>'
        )
    return '<section><h2>修复优先级</h2><div class="tiers">' + "".join(blocks) + "</div></section>"


def _owasp_section(findings):
    from sitadel.report.charts import owasp_bars
    from sitadel.report.prioritize import group_by_owasp

    groups = group_by_owasp(findings)
    if not groups:
        return ""
    bars = owasp_bars(groups)
    return ('<section><h2>按 OWASP Top 10 分类</h2>'
            f'<div class="chart">{bars}</div></section>')


def to_html(findings: list[Finding], meta: dict | None = None) -> str:
    """Render a standalone HTML report.

    ``meta`` is optional so hand-built finding lists still render; when present
    it supplies the scan identity header, the risk score, and the chart data.
    """
    from sitadel.report.charts import donut, severity_legend

    rows = []
    for f in findings:
        severity = f.severity.value if isinstance(f.severity, Severity) else f.severity
        occ = str(f.occurrences) if f.occurrences and f.occurrences > 1 else ""
        cells = [
            _html.escape(severity or ""),
            _html.escape(f.confidence or ""),
            _html.escape(f.title or ""),
            _html.escape(f.url or ""),
            _html.escape(f.parameter or ""),
            occ,
            _html.escape(f.evidence or ""),
            _std_cell(f),
            _html.escape(f.remediation or ""),
        ]
        sev_class = f"sev-{severity}" if severity else ""
        rows.append(
            f'<tr class="{sev_class}">'
            + "".join(f"<td>{c}</td>" for c in cells)
            + "</tr>"
        )
    body = "\n".join(rows) or '<tr><td colspan="9">没有发现</td></tr>'

    counts = _severity_counts(findings)
    charts_html = (
        '<section><h2>风险分布</h2><div class="dist">'
        f'<div class="chart">{donut(counts)}</div>'
        f'<div class="dist-side">{severity_legend(counts)}</div>'
        "</div></section>"
    )

    style = (
        "body{font-family:-apple-system,'Segoe UI',sans-serif;margin:0;padding:28px;"
        "color:#1f2933;background:#fff;line-height:1.6}"
        ".wrap{max-width:1080px;margin:0 auto}"
        "h1{font-size:22px;margin:0 0 4px}"
        "h2{font-size:16px;margin:28px 0 10px;padding-bottom:6px;border-bottom:1px solid #e5e7eb}"
        "h3{font-size:14px;margin:0 0 8px}"
        ".meta{display:flex;gap:24px;align-items:center;background:#f8f9fb;border:1px solid #e5e7eb;"
        "border-radius:10px;padding:18px;margin:16px 0}"
        ".mgrid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px 18px;flex:1}"
        ".mcell{display:flex;flex-direction:column}"
        ".mlabel{font-size:11px;color:#6b7280}"
        ".mvalue{font-size:13px;font-weight:600;word-break:break-all}"
        ".score{text-align:center;min-width:120px}"
        ".score-num{font-size:38px;font-weight:700;color:#3b6ea5;line-height:1}"
        ".score-cap{font-size:11px;color:#6b7280;margin-top:4px}"
        ".dist{display:flex;gap:28px;align-items:center;flex-wrap:wrap}"
        ".legend{display:flex;flex-direction:column;gap:6px;font-size:13px}"
        ".lg-item i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px}"
        ".chart{overflow-x:auto}"
        ".tiers{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px}"
        ".tier{background:#f8f9fb;border:1px solid #e5e7eb;border-radius:8px;padding:12px 14px}"
        ".tier ul{margin:0;padding-left:16px;font-size:13px}"
        ".tier li{margin:5px 0}"
        ".tier-count{float:right;font-weight:400;color:#6b7280;font-size:12px}"
        ".more{color:#6b7280;list-style:none;margin-left:-16px}"
        ".occ{color:#6b7280;font-size:11px;margin-left:6px}"
        "table{border-collapse:collapse;width:100%;font-size:12px}"
        "th,td{border:1px solid #e5e7eb;padding:6px 8px;text-align:left;vertical-align:top}"
        "th{background:#1f2933;color:#fff;font-weight:600}"
        ".badge{display:inline-block;padding:1px 6px;border-radius:3px;font-size:11px;"
        "margin-right:6px;background:#eef1f4}"
        ".sev-critical td:first-child,.sev-critical{background:#b60205;color:#fff}"
        ".sev-high td:first-child,.sev-high{background:#d93f0b;color:#fff}"
        ".sev-medium td:first-child,.sev-medium{background:#fbca04}"
        ".sev-low td:first-child,.sev-low{background:#c2e0c6}"
        "footer{margin-top:28px;color:#6b7280;font-size:11px}"
    )

    return (
        "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Sitadel 扫描报告</title>"
        f"<style>{style}</style></head><body><div class='wrap'>"
        "<h1>Sitadel 扫描报告</h1>"
        f"<div class='sub'>{len(findings)} 条发现，覆盖 {len(_affected_pages(findings))} 个页面</div>"
        f"{_meta_card(meta, findings)}"
        f"{charts_html}"
        f"{_owasp_section(findings)}"
        f"{_tier_section(findings)}"
        "<section><h2>发现明细</h2>"
        "<table><thead><tr><th>严重度</th><th>置信度</th><th>问题</th>"
        "<th>地址</th><th>参数</th><th>次数</th><th>证据</th>"
        "<th>CWE / OWASP / WSTG</th><th>修复建议</th></tr></thead>"
        f"<tbody>{body}</tbody></table></section>"
        "<footer>本报告由 Sitadel 被动扫描生成，未发送任何攻击载荷；"
        "仅可用于已获授权的目标。</footer>"
        "</div></body></html>"
    )


_SERIALIZERS = {"json": to_json, "sarif": to_sarif, "html": to_html}

# Schema version of the enveloped JSON report. Bump on any breaking change so
# downstream consumers (dashboards, CI gates) can detect it.
JSON_SCHEMA_VERSION = "1.1"


def to_json_envelope(findings: list[Finding], meta: dict | None = None) -> str:
    """Serialize findings together with scan metadata.

    The legacy ``to_json`` emits a bare array, which carries no scan identity:
    a consumer cannot tell which target, when, with what tool version, how many
    requests, or how long. The envelope keeps the findings array intact under
    ``findings`` and adds the context around it.
    """
    doc = {
        "schema_version": JSON_SCHEMA_VERSION,
        "tool": (meta or {}).get("tool", {"name": "Sitadel"}),
        "scan": (meta or {}).get("scan", {}),
        "findings": [_to_dict(f) for f in findings],
    }
    return json.dumps(doc, indent=2)


def write_report(findings: list[Finding], fmt: str, path: str,
                 meta: dict | None = None) -> None:
    """Serialize ``findings`` in ``fmt`` and write to ``path``.

    ``meta`` is optional: when omitted (or for non-JSON formats) the legacy
    bare-array output is produced, so existing callers and tests are unaffected.
    """
    if fmt == "json" and meta is not None:
        payload = to_json_envelope(findings, meta)
    elif fmt == "html":
        payload = to_html(findings, meta)
    else:
        payload = _SERIALIZERS[fmt](findings)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(payload)
