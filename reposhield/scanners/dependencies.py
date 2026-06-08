"""Dependency vulnerability scanner using pip-audit and npm audit."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from reposhield.models import DependencyFinding, Severity

_CVE_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "moderate": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
}


def _run(cmd: list[str], cwd: Path) -> tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        return -1, "", f"Command not found: {cmd[0]}"


# ---------------------------------------------------------------------------
# pip-audit
# ---------------------------------------------------------------------------

def _scan_pip(repo_root: Path) -> list[DependencyFinding]:
    findings: list[DependencyFinding] = []

    req_files = list(repo_root.rglob("requirements*.txt")) + \
                list(repo_root.rglob("pyproject.toml")) + \
                list(repo_root.rglob("Pipfile"))

    if not req_files:
        return findings

    # Try pip-audit with JSON output
    rc, stdout, stderr = _run(
        ["pip-audit", "--format", "json", "--progress-spinner", "off"],
        cwd=repo_root,
    )

    if rc not in (0, 1):  # 1 = vulnerabilities found (still valid JSON)
        # pip-audit not installed or failed hard
        return findings

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return findings

    for dep in data.get("dependencies", []):
        for vuln in dep.get("vulns", []):
            severity_str = vuln.get("fix_versions", [])
            findings.append(
                DependencyFinding(
                    package=dep["name"],
                    version=dep["version"],
                    ecosystem="pip",
                    severity=_CVE_SEVERITY_MAP.get(
                        vuln.get("severity", "").lower(), Severity.MEDIUM
                    ),
                    cve_ids=[vuln.get("id", "")],
                    description=vuln.get("description", ""),
                    fix_version=vuln.get("fix_versions", [None])[0],
                )
            )

    return findings


# ---------------------------------------------------------------------------
# npm audit
# ---------------------------------------------------------------------------

def _scan_npm(repo_root: Path) -> list[DependencyFinding]:
    findings: list[DependencyFinding] = []

    if not (repo_root / "package.json").exists():
        return findings

    rc, stdout, _ = _run(
        ["npm", "audit", "--json"],
        cwd=repo_root,
    )

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return findings

    # npm audit v7+ format
    vulnerabilities = data.get("vulnerabilities", {})
    for pkg_name, vuln_info in vulnerabilities.items():
        severity = _CVE_SEVERITY_MAP.get(vuln_info.get("severity", "").lower(), Severity.MEDIUM)
        via = vuln_info.get("via", [])
        cves = [v.get("url", "") for v in via if isinstance(v, dict)]
        fix_info = vuln_info.get("fixAvailable", False)
        fix_version = None
        if isinstance(fix_info, dict):
            fix_version = fix_info.get("version")

        findings.append(
            DependencyFinding(
                package=pkg_name,
                version=vuln_info.get("range", "unknown"),
                ecosystem="npm",
                severity=severity,
                cve_ids=[c for c in cves if c],
                description=", ".join(
                    v.get("title", "") for v in via if isinstance(v, dict)
                ),
                fix_version=fix_version,
            )
        )

    return findings


def scan_dependencies(repo_root: Path) -> list[DependencyFinding]:
    """Run all dependency scanners and return combined findings."""
    findings: list[DependencyFinding] = []
    findings.extend(_scan_pip(repo_root))
    findings.extend(_scan_npm(repo_root))
    return findings
