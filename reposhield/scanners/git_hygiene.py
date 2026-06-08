"""Git hygiene scanner — tracked sensitive files, missing .gitignore entries, etc."""

from __future__ import annotations

import subprocess
from pathlib import Path

from reposhield.models import Finding, FindingType, Severity

# Files that should never be tracked in git
_SENSITIVE_FILENAMES = {
    ".env", ".env.local", ".env.production", ".env.staging", ".env.development",
    ".env.test", ".envrc",
}

_SENSITIVE_EXTENSIONS = {
    ".pem", ".key", ".p12", ".pfx", ".p8", ".der", ".crt", ".cer",
    ".jks", ".keystore",
}

_SENSITIVE_NAME_PATTERNS = {
    "id_rsa", "id_ecdsa", "id_ed25519", "id_dsa",
    "private_key", "privatekey",
}

# Entries every project should have in .gitignore
_RECOMMENDED_GITIGNORE = [
    ".env",
    "*.pem",
    "*.key",
    "*.p12",
    "id_rsa",
    "id_ed25519",
    ".DS_Store",
]


def _git_tracked_files(repo_root: Path) -> list[str]:
    """Return list of all files currently tracked by git."""
    result = subprocess.run(
        ["git", "ls-files"],
        capture_output=True, text=True, cwd=repo_root,
    )
    if result.returncode != 0:
        return []
    return result.stdout.splitlines()


def _read_gitignore(repo_root: Path) -> str:
    gi = repo_root / ".gitignore"
    if gi.exists():
        return gi.read_text(encoding="utf-8", errors="ignore").lower()
    return ""


def scan_git_hygiene(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    tracked = _git_tracked_files(repo_root)
    gitignore_content = _read_gitignore(repo_root)

    # 1. Check for tracked sensitive files
    for filepath in tracked:
        p = Path(filepath)
        name_lower = p.name.lower()
        stem_lower = p.stem.lower()

        is_sensitive = (
            name_lower in _SENSITIVE_FILENAMES
            or p.suffix.lower() in _SENSITIVE_EXTENSIONS
            or stem_lower in _SENSITIVE_NAME_PATTERNS
        )

        if is_sensitive:
            findings.append(
                Finding(
                    type=FindingType.GIT_HYGIENE,
                    severity=Severity.HIGH,
                    title=f"Sensitive file tracked by Git: {p.name}",
                    description=(
                        f"`{filepath}` is committed to the repository. "
                        "This file likely contains secrets or credentials."
                    ),
                    file=repo_root / filepath,
                    recommendation=(
                        f"Run `git rm --cached {filepath}` to untrack it, "
                        f"add `{p.name}` to `.gitignore`, and rotate any exposed credentials."
                    ),
                )
            )

    # 2. Check for .gitignore missing recommended entries
    if not (repo_root / ".gitignore").exists():
        findings.append(
            Finding(
                type=FindingType.GIT_HYGIENE,
                severity=Severity.MEDIUM,
                title="No .gitignore file found",
                description="This repository has no .gitignore file, risking accidental commits of sensitive files.",
                recommendation="Create a .gitignore file. Use https://gitignore.io for templates.",
            )
        )
    else:
        missing = [
            entry for entry in _RECOMMENDED_GITIGNORE
            if entry.lower() not in gitignore_content
        ]
        if missing:
            findings.append(
                Finding(
                    type=FindingType.GIT_HYGIENE,
                    severity=Severity.LOW,
                    title="Missing recommended .gitignore entries",
                    description=f"Your .gitignore is missing: {', '.join(missing)}",
                    recommendation=f"Add these entries to your .gitignore: {', '.join(missing)}",
                )
            )

    # 3. Check if .git/config has credentials baked in remote URL
    git_config = repo_root / ".git" / "config"
    if git_config.exists():
        config_content = git_config.read_text(encoding="utf-8", errors="ignore")
        if "://" in config_content and "@" in config_content:
            # Looks like a remote URL with embedded credentials
            import re
            if re.search(r"https?://[^:]+:[^@]+@", config_content):
                findings.append(
                    Finding(
                        type=FindingType.GIT_HYGIENE,
                        severity=Severity.HIGH,
                        title="Credentials embedded in Git remote URL",
                        description=(
                            "Your .git/config contains a remote URL with embedded credentials "
                            "(username:password@host). These can be logged or leaked."
                        ),
                        recommendation=(
                            "Use SSH keys or a credential manager. "
                            "Remove credentials from the URL: `git remote set-url origin https://github.com/user/repo.git`"
                        ),
                    )
                )

    return findings
