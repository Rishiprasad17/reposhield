"""Shared data models for RepoShield."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingType(str, Enum):
    SECRET = "secret"
    DEPENDENCY = "dependency"
    GIT_HYGIENE = "git_hygiene"
    CONFIG = "config"
    CODE_PATTERN = "code_pattern"


@dataclass
class AIVerdict:
    """Result from AI context analysis of a finding."""
    is_real_secret: bool
    confidence: float          # 0.0 – 1.0
    reasoning: str
    suggested_action: str


@dataclass
class Finding:
    """A single security finding from any scanner."""
    type: FindingType
    severity: Severity
    title: str
    description: str
    file: Path | None = None
    line: int | None = None
    line_content: str | None = None
    secret_type: str | None = None
    matched_value: str | None = None   # kept internal, never printed raw
    recommendation: str = ""
    ai_verdict: AIVerdict | None = None


@dataclass
class DependencyFinding:
    """Vulnerable or outdated dependency."""
    package: str
    version: str
    ecosystem: str             # "pip" | "npm"
    severity: Severity
    cve_ids: list[str] = field(default_factory=list)
    description: str = ""
    fix_version: str | None = None


@dataclass
class ScanResult:
    """Aggregated result of a full RepoShield scan."""
    scanned_files: list[Path] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    dependency_findings: list[DependencyFinding] = field(default_factory=list)
    git_hygiene_issues: list[Finding] = field(default_factory=list)
    scores: dict[str, int] = field(default_factory=dict)
    overall_score: int = 100
    ai_enabled: bool = False
    scan_duration_s: float = 0.0

    @property
    def blocked(self) -> bool:
        return any(
            f.severity in (Severity.CRITICAL, Severity.HIGH)
            and (f.ai_verdict is None or f.ai_verdict.is_real_secret)
            for f in self.findings
        )

    @property
    def total_issues(self) -> int:
        return len(self.findings) + len(self.dependency_findings) + len(self.git_hygiene_issues)
