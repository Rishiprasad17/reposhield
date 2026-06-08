"""RepoShield CLI — entry point for all commands."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Optional

import typer
from rich import print as rprint
from rich.console import Console

from reposhield import __version__
from reposhield.engine import run_scan
from reposhield.hooks.install import find_repo_root, install_hook, uninstall_hook
from reposhield.report.renderer import console, render_full_report

app = typer.Typer(
    name="reposhield",
    help="AI-assisted pre-commit security scanner for Git repositories.",
    no_args_is_help=True,
    rich_markup_mode="rich",
)


def _resolve_repo(path: Optional[Path]) -> Path:
    root = find_repo_root(path or Path.cwd())
    if root is None:
        rprint("[red]Error:[/] Not inside a Git repository.")
        raise typer.Exit(1)
    return root


# ── reposhield scan ─────────────────────────────────────────────────────────

@app.command()
def scan(
    path: Optional[Path] = typer.Argument(None, help="Repository path (defaults to cwd)"),
    staged: bool = typer.Option(False, "--staged", help="Scan only staged files"),
    ai: bool = typer.Option(False, "--ai", help="Enable AI-powered context analysis"),
    api_key: Optional[str] = typer.Option(None, "--api-key", envvar="ANTHROPIC_API_KEY",
                                           help="Anthropic API key for AI analysis"),
    hook_mode: bool = typer.Option(False, "--hook-mode", hidden=True,
                                    help="Exit code controls git commit"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Scan a repository for secrets, vulnerable dependencies, and hygiene issues."""
    repo_root = _resolve_repo(path)

    if ai and not (api_key or os.environ.get("ANTHROPIC_API_KEY")):
        rprint(
            "[yellow]Warning:[/] --ai flag set but ANTHROPIC_API_KEY not found. "
            "AI analysis disabled."
        )
        ai = False

    result = run_scan(
        repo_root=repo_root,
        staged_only=staged,
        ai_enabled=ai,
        anthropic_api_key=api_key,
    )

    if json_output:
        import json, dataclasses
        # Simple JSON dump of scores and counts
        out = {
            "version": __version__,
            "blocked": result.blocked,
            "overall_score": result.overall_score,
            "scores": result.scores,
            "total_issues": result.total_issues,
            "findings": len(result.findings),
            "dependency_findings": len(result.dependency_findings),
            "git_hygiene_issues": len(result.git_hygiene_issues),
        }
        print(json.dumps(out, indent=2))
    else:
        render_full_report(result)

    # In hook mode (called by git pre-commit), exit 1 to block the commit
    if hook_mode and result.blocked:
        raise typer.Exit(1)


# ── reposhield init ─────────────────────────────────────────────────────────

@app.command()
def init(
    path: Optional[Path] = typer.Argument(None, help="Repository path (defaults to cwd)"),
    ai: bool = typer.Option(False, "--ai", help="Install AI-enabled hook variant"),
) -> None:
    """Install RepoShield as a Git pre-commit hook in this repository."""
    repo_root = _resolve_repo(path)
    hook_path = install_hook(repo_root, ai_enabled=ai)
    rprint(f"[green]✓[/] RepoShield hook installed at [bold]{hook_path}[/]")
    rprint("  Every commit will now be scanned automatically.")
    if ai:
        rprint("  [yellow]AI mode enabled[/] — set ANTHROPIC_API_KEY in your environment.")


# ── reposhield uninstall ────────────────────────────────────────────────────

@app.command()
def uninstall(
    path: Optional[Path] = typer.Argument(None, help="Repository path (defaults to cwd)"),
) -> None:
    """Remove the RepoShield pre-commit hook."""
    repo_root = _resolve_repo(path)
    if uninstall_hook(repo_root):
        rprint("[green]✓[/] RepoShield hook removed.")
    else:
        rprint("[yellow]No RepoShield hook found.[/]")


# ── reposhield version ──────────────────────────────────────────────────────

@app.command()
def version() -> None:
    """Show RepoShield version."""
    rprint(f"RepoShield [bold]{__version__}[/]")


if __name__ == "__main__":
    app()
