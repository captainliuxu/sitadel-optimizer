"""Risk scoring: monotonic, bounded, and explainable enough to defend."""
from sitadel.report import Finding, Severity
from sitadel.report.scoring import band_for, load_weights, score_findings


def _f(severity=Severity.LOW, confidence="firm", occurrences=1):
    return Finding(title="issue", severity=severity, confidence=confidence,
                   plugin="P", occurrences=occurrences)


def test_weights_load_from_the_shipped_file():
    weights = load_weights()
    if weights["severity"]["high"] != 9.0:
        raise AssertionError("severity weights must come from scoring_weights.yml")
    if weights["k"] <= 0:
        raise AssertionError("decay constant must be positive")


def test_score_is_monotonic_in_severity():
    scores = []
    for severity in (Severity.INFO, Severity.LOW, Severity.MEDIUM,
                     Severity.HIGH, Severity.CRITICAL):
        findings = [_f(severity)]
        score_findings(findings)
        scores.append(score_findings([_f(severity)])["score"])
    if scores != sorted(scores):
        raise AssertionError("score must rise with severity: %r" % (scores,))
    if len(set(scores)) != len(scores):
        raise AssertionError("each severity step must change the score")


def test_more_findings_never_lower_the_score():
    one = score_findings([_f()])["score"]
    many = score_findings([_f() for _ in range(20)])["score"]
    if many <= one:
        raise AssertionError("adding findings must not lower the score")


def test_score_is_bounded_to_100():
    findings = [_f(Severity.CRITICAL, "firm", 50) for _ in range(500)]
    score = score_findings(findings)["score"]
    if not (0.0 <= score <= 100.0):
        raise AssertionError("score must stay within 0-100, got %r" % score)
    if score < 99.0:
        raise AssertionError("a huge finding count should approach 100")


def test_empty_scan_scores_zero():
    result = score_findings([])
    if result["score"] != 0.0 or result["band"] != "none":
        raise AssertionError("a clean scan must score 0 / none")


def test_confidence_changes_the_score():
    firm = score_findings([_f(confidence="firm")])["score"]
    tentative = score_findings([_f(confidence="tentative")])["score"]
    if tentative >= firm:
        raise AssertionError("lower confidence must lower the score")


def test_occurrences_raise_exposure_but_are_capped():
    single = _f(occurrences=1)
    wide = _f(occurrences=8)
    score_findings([single])
    score_findings([wide])
    if wide.score <= single.score:
        raise AssertionError("an issue on more pages must weigh more")
    huge = _f(occurrences=500)
    score_findings([huge])
    if huge.score > single.score * 1.5 + 0.01:
        raise AssertionError("exposure must be capped, not linear forever")


def test_breakdown_is_sorted_by_contribution():
    findings = [_f(Severity.LOW), _f(Severity.CRITICAL), _f(Severity.INFO)]
    result = score_findings(findings)
    points = [item["points"] for item in result["breakdown"]]
    if points != sorted(points, reverse=True):
        raise AssertionError("breakdown must lead with the biggest contributor")
    if len(result["by_severity"]) != 3:
        raise AssertionError("by_severity must count every severity present")


def test_band_thresholds_are_ordered():
    bands = load_weights()["bands"]
    if band_for(0, bands) != "none":
        raise AssertionError("0 must map to none")
    if band_for(100, bands) != bands[-1][1]:
        raise AssertionError("100 must map to the top band")
