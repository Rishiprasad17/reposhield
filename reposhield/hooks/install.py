"""Git pre-commit hook installer."""

from __future__ import annotations

import os
import stat
from pathlib import Path

_HOOK_SCRIPT = """\
#!/usr/bin/env sh
# RepoShield pre-commit hook — auto-installed by `reposhield init`
# To skip: git commit --no-verify

reposhield scan --staged --hook-mode
exit $?
"""

_HOOK_SCRIPT_AI = """\
#!/usr/bin/env sh
# RepoShield pre-commit hook (AI-enabled) — auto-installed by `reposhield init --ai`
# To skip: git commit --no-verify

reposhield scan --staged --hook-mode --ai
exit $?
"""


def find_repo_root(start: Path = Path.cwd()) -> Path | None:
    """Walk up directories to find the .git folder."""
    current = start.resolve()
    while current != current.parent:
        if (current / ".git").exists():
            return current
        current = current.parent
    return None


def install_hook(repo_root: Path, ai_enabled: bool = False) -> Path:
    """Install the pre-commit hook. Returns the hook path."""
    hooks_dir = repo_root / ".git" / "hooks"
    hooks_dir.mkdir(exist_ok=True)

    hook_path = hooks_dir / "pre-commit"
    script = _HOOK_SCRIPT_AI if ai_enabled else _HOOK_SCRIPT

    if hook_path.exists():
        existing = hook_path.read_text()
        if "RepoShield" in existing:
            return hook_path  # already installed
        # Back up existing hook
        backup = hook_path.with_suffix(".pre-reposhield")
        hook_path.rename(backup)

    hook_path.write_text(script)
    hook_path.chmod(hook_path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)

    return hook_path


def uninstall_hook(repo_root: Path) -> bool:
    """Remove the RepoShield hook. Returns True if removed."""
    hook_path = repo_root / ".git" / "hooks" / "pre-commit"
    if not hook_path.exists():
        return False

    content = hook_path.read_text()
    if "RepoShield" not in content:
        return False

    hook_path.unlink()

    # Restore backup if present
    backup = hook_path.with_suffix(".pre-reposhield")
    if backup.exists():
        backup.rename(hook_path)

    return True
