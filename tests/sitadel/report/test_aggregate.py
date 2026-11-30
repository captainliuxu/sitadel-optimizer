"""Site-level aggregation: one row per issue, pages recorded, originals intact."""
from sitadel.report import Finding, Severity
from sitadel.report.aggregate import aggregate_site, summarize


def _f(title, url, parameter=None, plugin="PageHeaders", occurrences=1):
    return Finding(title=title, url=url, parameter=parameter, plugin=plugin,
                   severity=Severity.LOW, occurrences=occurrences)


def test_same_issue_across_pages_collapses_to_one_entry():
    findings = [_f("Missing CSP", f"http://h/p{i}", parameter="Content-Security-Policy")
                for i in range(3)]
    merged = aggregate_site(findings)
    if len(merged) != 1:
        raise AssertionError("same issue on 3 pages must collapse to 1 entry")
    entry = merged[0]
    if entry.occurrences != 3:
        raise AssertionError("occurrences must count every page")
    if len(entry.other_urls) != 2:
        raise AssertionError("the other pages must be recorded")
    if entry.url != "http://h/p0":
        raise AssertionError("first seen URL stays representative")


def test_same_issue_from_different_plugins_still_collapses():
    # The start URL is audited by SecurityHeaders, every other page by
    # PageHeaders: one issue, two producers, must not produce two rows.
    findings = [
        _f("Missing CSP", "http://h/", parameter="Content-Security-Policy",
           plugin="SecurityHeaders"),
        _f("Missing CSP", "http://h/a", parameter="Content-Security-Policy",
           plugin="PageHeaders"),
    ]
    if len(aggregate_site(findings)) != 1:
        raise AssertionError("plugin is provenance, not identity")


def test_different_parameter_is_a_different_issue():
    findings = [
        _f("Missing header", "http://h/a", parameter="Content-Security-Policy"),
        _f("Missing header", "http://h/a", parameter="X-Frame-Options"),
    ]
    if len(aggregate_site(findings)) != 2:
        raise AssertionError("different header must stay separate")


def test_originals_are_not_mutated():
    findings = [_f("Missing CSP", "http://h/a"), _f("Missing CSP", "http://h/b")]
    aggregate_site(findings)
    for original in findings:
        if original.occurrences != 1 or original.other_urls:
            raise AssertionError("aggregation must not touch the input findings")


def test_other_urls_are_bounded_and_deduplicated():
    findings = [_f("Missing CSP", f"http://h/p{i}") for i in range(60)]
    findings.append(_f("Missing CSP", "http://h/p0"))  # duplicate URL
    entry = aggregate_site(findings)[0]
    if len(entry.other_urls) > 20:
        raise AssertionError("other_urls must stay bounded")
    if len(set(entry.other_urls)) != len(entry.other_urls):
        raise AssertionError("other_urls must not repeat")


def test_summarize_counts_distinct_pages():
    findings = [_f("Missing CSP", "http://h/a"), _f("Missing CSP", "http://h/b"),
                _f("Missing HSTS", "http://h/a")]
    stats = summarize(aggregate_site(findings))
    if stats["entries"] != 2:
        raise AssertionError("two distinct issues expected")
    if stats["affected_urls"] != 2:
        raise AssertionError("two distinct pages expected")
