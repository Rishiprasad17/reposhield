"""Central scan engine — orchestrates all scanners."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

from reposhield.ai.analyzer import analyze_findings
from reposhield.models import ScanResult
from reposhield.report.scorer import compute_scores
from reposhield.scanners.dependencies import scan_dependencies
from reposhield.scanners.git_hygiene import scan_git_hygiene
from reposhield.scanners.secrets import scan_files


def _get_staged_files(repo_root: Path) -> list[Path]:
    """Return list of staged (added/modified) files."""
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        capture_output=True, text=True, cwd=repo_root,
    )
    if result.returncode != 0:
        return []
    return [repo_root / f for f in result.stdout.splitlines() if f.strip()]


def _get_all_tracked_files(repo_root: Path) -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files"],
        capture_output=True, text=True, cwd=repo_root,
    )
    if result.returncode != 0:
        return []
    return [repo_root / f for f in result.stdout.splitlines() if f.strip()]


def run_scan(
    repo_root: Path,
    staged_only: bool = False,
    ai_enabled: bool = False,
    anthropic_api_key: str | None = None,
    target_files: list[Path] | None = None,
) -> ScanResult:
    """
    Run the full RepoShield scan pipeline.

    Args:
        repo_root:          Root of the git repository.
        staged_only:        Only scan staged files (for pre-commit hook usage).
        ai_enabled:         Whether to call Claude API for context analysis.
        anthropic_api_key:  API key (falls back to ANTHROPIC_API_KEY env var).
        target_files:       Explicit file list (overrides staged_only).
    """
    start = time.monotonic()
    result = ScanResult(ai_enabled=ai_enabled)

    # ── Determine file list ───────────────────────────────────────────────
    if target_files is not None:
        files = target_files
    elif staged_only:
        files = _get_staged_files(repo_root)
    else:
        files = _get_all_tracked_files(repo_root)

    result.scanned_files = files

    # ── Secret scanning ───────────────────────────────────────────────────
    result.findings = scan_files(files)

    # ── AI context analysis ───────────────────────────────────────────────
    if ai_enabled and result.findings:
        result.findings = analyze_findings(
            result.findings,
            api_key=anthropic_api_key,
        )

    # ── Dependency scanning ───────────────────────────────────────────────
    result.dependency_findings = scan_dependencies(repo_root)

    # ── Git hygiene ───────────────────────────────────────────────────────
    result.git_hygiene_issues = scan_git_hygiene(repo_root)

    # ── Scoring ───────────────────────────────────────────────────────────
    result.scores = compute_scores(result)
    result.overall_score = result.scores.get("overall", 100)

    result.scan_duration_s = time.monotonic() - start
    return result
