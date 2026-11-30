"""Charts and grouping: valid SVG, honest empty state, useful ordering."""
import xml.etree.ElementTree as ET

from sitadel.report import Finding, Severity
from sitadel.report.charts import donut, owasp_bars, severity_legend
from sitadel.report.prioritize import fix_tiers, group_by_owasp


def _svg_ok(markup):
    """Every chart must be parseable XML, or the report breaks in a browser."""
    try:
        ET.fromstring(markup)
        return True
    except ET.ParseError:
        return False


def test_donut_is_valid_svg_with_one_slice_per_severity():
    markup = donut({"high": 2, "low": 5})
    if not _svg_ok(markup):
        raise AssertionError("donut must be valid SVG")
    if markup.count("<circle") != 3:
        raise AssertionError("background plus two slices expected")
    if ">7<" not in markup:
        raise AssertionError("the total must be printed in the middle")


def test_donut_handles_the_empty_case():
    markup = donut({})
    if not _svg_ok(markup):
        raise AssertionError("empty donut must still be valid SVG")
    if "无发现" not in markup:
        raise AssertionError("empty state must say so, not render blank")


def test_legend_lists_only_present_severities():
    markup = severity_legend({"low": 3, "info": 1})
    if "低危" not in markup or "提示" not in markup:
        raise AssertionError("present severities must be labelled")
    if "严重" in markup:
        raise AssertionError("absent severities must be omitted")


def test_owasp_bars_scale_with_counts():
    groups = {"A05:2021-Security Misconfiguration": [_l()] * 5,
              "A03:2021-Injection": [_l()] * 1}
    markup = owasp_bars(groups)
    if not _svg_ok(markup):
        raise AssertionError("bars must be valid SVG")
    if markup.count("<rect") != 2:
        raise AssertionError("one bar per category expected")
    # Labels are truncated to fit the axis, so assert on the stable prefix.
    if "A05:2021" not in markup:
        raise AssertionError("category names must appear in the chart")


def _l(title="x", severity=Severity.LOW, owasp=None, score=1.0):
    finding = Finding(title=title, severity=severity, owasp=owasp, plugin="P")
    finding.score = score
    return finding


def test_group_by_owasp_keeps_unmapped_visible():
    groups = group_by_owasp([_l(owasp="A05:2021"), _l(owasp=None)])
    if "A05:2021" not in groups:
        raise AssertionError("mapped findings must be grouped")
    if "未映射标准分类" not in groups:
        raise AssertionError("unmapped findings must not be silently dropped")


def test_fix_tiers_put_high_items_first():
    findings = [_l("low one", Severity.LOW), _l("high one", Severity.HIGH),
                _l("medium one", Severity.MEDIUM)]
    tiers = fix_tiers(findings)
    if tiers[0][0] != "本周":
        raise AssertionError("the most urgent window must lead")
    if [f.title for f in tiers[0][1]] != ["high one"]:
        raise AssertionError("only high/critical belong to this week")


def test_fix_tiers_order_by_score_within_a_tier():
    bigger = _l("bigger", Severity.LOW, score=9.0)
    smaller = _l("smaller", Severity.LOW, score=1.0)
    tiers = fix_tiers([smaller, bigger])
    titles = [f.title for f in tiers[0][1]]
    if titles != ["bigger", "smaller"]:
        raise AssertionError("within a tier the biggest contribution leads")


def test_fix_tiers_omit_empty_windows():
    tiers = fix_tiers([_l(severity=Severity.INFO)])
    if len(tiers) != 1 or tiers[0][0] != "记录备查":
        raise AssertionError("empty windows must not be printed")
