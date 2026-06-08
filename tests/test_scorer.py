"""Tests for the security scorer."""

from reposhield.models import Finding, FindingType, ScanResult, Severity, DependencyFinding
from reposhield.report.scorer import compute_scores


def _secret(severity: Severity) -> Finding:
    return Finding(type=FindingType.SECRET, severity=severity, title="Test", description="Test")


def _dep(severity: Severity) -> DependencyFinding:
    return DependencyFinding(package="pkg", version="1.0", ecosystem="pip", severity=severity)


def test_no_findings_gives_perfect_scores():
    result = ScanResult()
    scores = compute_scores(result)
    assert scores["secrets_management"] == 100
    assert scores["dependency_safety"] == 100
    assert scores["git_hygiene"] == 100


def test_critical_secret_drops_secrets_score():
    result = ScanResult(findings=[_secret(Severity.CRITICAL)])
    scores = compute_scores(result)
    assert scores["secrets_management"] < 100


def test_multiple_criticals_floor_at_zero():
    result = ScanResult(findings=[_secret(Severity.CRITICAL)] * 10)
    scores = compute_scores(result)
    assert scores["secrets_management"] == 0


def test_dependency_finding_drops_dep_score():
    result = ScanResult(dependency_findings=[_dep(Severity.HIGH)])
    scores = compute_scores(result)
    assert scores["dependency_safety"] < 100


def test_overall_is_average_of_categories():
    result = ScanResult()
    scores = compute_scores(result)
    category_scores = [v for k, v in scores.items() if k != "overall"]
    assert scores["overall"] == round(sum(category_scores) / len(category_scores))


def test_info_findings_not_penalised():
    result = ScanResult(findings=[_secret(Severity.INFO)])
    scores = compute_scores(result)
    assert scores["secrets_management"] == 100
