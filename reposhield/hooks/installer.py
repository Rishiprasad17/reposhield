"""
Git pre-commit hook installer and manager.

Installs a pre-commit hook that runs `reposhield scan --staged`
before each commit. Non-destructive: backs up existing hooks.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

_HOOK_TEMPLATE = """\
#!/usr/bin/env bash
# RepoShield pre-commit hook
# Installed by: reposhield init
# Remove with: reposhield uninstall
#
# To bypass (emergency only): git commit --no-verify

set -e

# Check if reposhield is installed
if ! command -v reposhield &> /dev/null; then
    echo "[RepoShield] reposhield not found in PATH. Skipping scan."
    echo "  Install with: pip install reposhield"
    exit 0
fi

# Run the scan on staged files
reposhield scan --staged --exit-code
exit_code=$?

if [ $exit_code -ne 0 ]; then
    echo ""
    echo "[RepoShield] Commit blocked. Fix the issues above or use git commit --no-verify to bypass."
    exit 1
fi

exit 0
"""

_HOOK_MARKER = "# RepoShield pre-commit hook"


def find_git_root(start: Path | None = None) -> Path | None:
    """Walk up from start to find .git directory."""
    current = start or Path.cwd()
    for parent in [current, *current.parents]:
        if (parent / ".git").exists():
            return parent
    return None


def is_hook_installed(repo_root: Path) -> bool:
    hook_path = repo_root / ".git" / "hooks" / "pre-commit"
    if not hook_path.exists():
        return False
    return _HOOK_MARKER in hook_path.read_text(encoding="utf-8", errors="replace")


def install_hook(repo_root: Path, force: bool = False) -> tuple[bool, str]:
    """
    Install the pre-commit hook.
    Returns (success, message).
    """
    hooks_dir = repo_root / ".git" / "hooks"
    hooks_dir.mkdir(exist_ok=True)
    hook_path = hooks_dir / "pre-commit"

    # Back up existing hook if present and not ours
    if hook_path.exists() and not is_hook_installed(repo_root):
        backup_path = hooks_dir / "pre-commit.reposhield-backup"
        if backup_path.exists() and not force:
            return False, f"Backup already exists at {backup_path}. Use --force to overwrite."
        hook_path.rename(backup_path)
        existing_content = backup_path.read_text(encoding="utf-8", errors="replace")
        # Chain: run old hook first, then ours
        combined = (
            f"#!/usr/bin/env bash\n"
            f"# RepoShield pre-commit hook (chained with previous hook)\n"
            f"# RepoShield pre-commit hook\n\n"
            f"# Run original hook first\n"
            f"bash {backup_path}\n\n"
            f"# Then run RepoShield\n"
            + _HOOK_TEMPLATE.split("\n", 3)[3]  # skip shebang + first 2 lines
        )
        hook_path.write_text(combined, encoding="utf-8")
    elif hook_path.exists() and is_hook_installed(repo_root):
        return True, "RepoShield hook is already installed."
    else:
        hook_path.write_text(_HOOK_TEMPLATE, encoding="utf-8")

    # Make executable
    current_mode = hook_path.stat().st_mode
    hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    return True, f"Pre-commit hook installed at {hook_path}"


def uninstall_hook(repo_root: Path) -> tuple[bool, str]:
    """
    Remove the RepoShield pre-commit hook.
    Restores backup if one exists.
    Returns (success, message).
    """
    hook_path = repo_root / ".git" / "hooks" / "pre-commit"
    backup_path = repo_root / ".git" / "hooks" / "pre-commit.reposhield-backup"

    if not hook_path.exists():
        return False, "No pre-commit hook found."

    if not is_hook_installed(repo_root):
        return False, "RepoShield hook not found in pre-commit. Nothing to remove."

    hook_path.unlink()

    if backup_path.exists():
        backup_path.rename(hook_path)
        return True, f"RepoShield hook removed. Previous hook restored from backup."

    return True, "RepoShield hook removed."


def get_staged_files(repo_root: Path) -> list[Path]:
    """Return list of files staged for the current commit."""
    try:
        result = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
            capture_output=True, text=True, cwd=repo_root, timeout=10,
        )
        if result.returncode != 0:
            return []
        return [repo_root / f for f in result.stdout.strip().splitlines() if f.strip()]
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []
