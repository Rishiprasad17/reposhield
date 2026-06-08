"""Security health scorer — produces category scores and overall risk score."""

from __future__ import annotations

from reposhield.models import DependencyFinding, Finding, FindingType, ScanResult, Severity

_SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 10,
    Severity.LOW: 3,
    Severity.INFO: 0,
}


def _deduct(score: int, findings: list, weight_map: dict) -> int:
    for f in findings:
        sev = getattr(f, "severity", Severity.MEDIUM)
        score -= weight_map.get(sev, 5)
    return max(0, score)


def compute_scores(result: ScanResult) -> dict[str, int]:
    """Return category scores and mutate result.scores and result.overall_score."""
    secret_findings = [f for f in result.findings if f.type == FindingType.SECRET
                       and (f.ai_verdict is None or f.ai_verdict.is_real_secret)]
    config_findings = [f for f in result.findings if f.type == FindingType.CONFIG]

    scores = {
        "secrets_management": _deduct(100, secret_findings, _SEVERITY_WEIGHTS),
        "dependency_safety": _deduct(100, result.dependency_findings, _SEVERITY_WEIGHTS),
        "git_hygiene": _deduct(100, result.git_hygiene_issues, _SEVERITY_WEIGHTS),
        "configuration": _deduct(100, config_findings, _SEVERITY_WEIGHTS),
    }

    scores["overall"] = round(sum(scores.values()) / len(scores))
    return scores
