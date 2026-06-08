"""Tests for RepoShield data models."""

from pathlib import Path
from reposhield.models import Finding, FindingType, Severity, ScanResult, AIVerdict


def _finding(severity=Severity.HIGH, ftype=FindingType.SECRET):
    return Finding(type=ftype, severity=severity, title="Test", description="Test")


def test_finding_defaults():
    f = _finding()
    assert f.file is None
    assert f.line is None
    assert f.ai_verdict is None


def test_finding_with_location():
    f = Finding(type=FindingType.SECRET, severity=Severity.HIGH,
                title="T", description="D", file=Path("src/app.py"), line=42)
    assert f.file == Path("src/app.py")
    assert f.line == 42


def test_scan_result_blocked_on_critical():
    result = ScanResult(findings=[_finding(Severity.CRITICAL)])
    assert result.blocked is True


def test_scan_result_blocked_on_high():
    result = ScanResult(findings=[_finding(Severity.HIGH)])
    assert result.blocked is True


def test_scan_result_not_blocked_on_medium():
    result = ScanResult(findings=[_finding(Severity.MEDIUM)])
    assert result.blocked is False


def test_scan_result_not_blocked_when_ai_clears_it():
    f = _finding(Severity.CRITICAL)
    f.ai_verdict = AIVerdict(is_real_secret=False, confidence=0.95,
                             reasoning="placeholder", suggested_action="ignore")
    result = ScanResult(findings=[f])
    assert result.blocked is False


def test_scan_result_total_issues():
    from reposhield.models import DependencyFinding
    result = ScanResult(
        findings=[_finding()],
        dependency_findings=[DependencyFinding(package="p", version="1", ecosystem="pip", severity=Severity.HIGH)],
        git_hygiene_issues=[_finding(ftype=FindingType.GIT_HYGIENE)],
    )
    assert result.total_issues == 3
