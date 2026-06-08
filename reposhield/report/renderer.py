"""Rich terminal report renderer."""

from __future__ import annotations

from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from reposhield.models import DependencyFinding, Finding, ScanResult, Severity

console = Console()

_SEV_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_SCORE_COLORS = {
    range(0, 40): "red",
    range(40, 70): "yellow",
    range(70, 90): "green",
    range(90, 101): "bold green",
}


def _score_color(score: int) -> str:
    for r, color in _SCORE_COLORS.items():
        if score in r:
            return color
    return "white"


def _sev_badge(sev: Severity) -> Text:
    label = sev.value.upper()
    color = _SEV_COLORS.get(sev, "white")
    return Text(f" {label} ", style=f"bold {color}")


def render_header(result: ScanResult) -> None:
    status = "[bold red]BLOCKED[/]" if result.blocked else "[bold green]PASSED[/]"
    console.print()
    console.print(
        Panel(
            f"[bold]RepoShield Security Scan[/]  ·  {status}\n"
            f"[dim]Scanned {len(result.scanned_files)} files · "
            f"{result.total_issues} issues found · "
            f"{result.scan_duration_s:.2f}s"
            + (" · AI-assisted" if result.ai_enabled else "") + "[/]",
            border_style="red" if result.blocked else "green",
        )
    )


def render_scores(scores: dict[str, int]) -> None:
    if not scores:
        return
    table = Table(title="Security Health Scores", box=box.ROUNDED, show_header=True)
    table.add_column("Category", style="bold")
    table.add_column("Score", justify="right")
    table.add_column("Rating")

    labels = {
        "secrets_management": "Secrets Management",
        "dependency_safety": "Dependency Safety",
        "git_hygiene": "Git Hygiene",
        "configuration": "Configuration",
        "overall": "Overall",
    }

    for key, label in labels.items():
        score = scores.get(key, 100)
        color = _score_color(score)
        rating = "Excellent" if score >= 90 else "Good" if score >= 70 else "Needs Work" if score >= 40 else "Critical"
        style = "bold" if key == "overall" else ""
        table.add_row(
            Text(label, style=style),
            Text(str(score), style=f"{color} {style}"),
            Text(rating, style=color),
        )

    console.print()
    console.print(table)


def render_findings(findings: list[Finding]) -> None:
    if not findings:
        console.print("\n[green]✓ No secret or code findings.[/]")
        return

    console.print(f"\n[bold]Findings ({len(findings)})[/]")
    for f in findings:
        # Skip AI-confirmed non-secrets in verbose output
        if f.ai_verdict and not f.ai_verdict.is_real_secret and f.ai_verdict.confidence >= 0.75:
            continue

        loc = f"[dim]{f.file}:{f.line}[/]" if f.file and f.line else ""
        console.print()
        console.rule(characters="─", style="dim")
        sev = _sev_badge(f.severity)
        console.print(sev, Text(f.title, style="bold"), loc)

        if f.line_content:
            # Redact the matched value before printing
            display_line = f.line_content
            if f.matched_value and len(f.matched_value) > 8:
                visible = f.matched_value[:4] + "****" + f.matched_value[-2:]
                display_line = display_line.replace(f.matched_value, visible)
            console.print(f"  [dim]→[/] {display_line}")

        console.print(f"  {f.description}")

        if f.ai_verdict:
            icon = "✓" if not f.ai_verdict.is_real_secret else "⚠"
            style = "green" if not f.ai_verdict.is_real_secret else "yellow"
            console.print(
                f"  [bold {style}]AI ({f.ai_verdict.confidence:.0%} confidence):[/] "
                f"{f.ai_verdict.reasoning}"
            )

        if f.recommendation:
            console.print(f"  [bold]Recommendation:[/] {f.recommendation}")


def render_dependencies(findings: list[DependencyFinding]) -> None:
    if not findings:
        console.print("\n[green]✓ No vulnerable dependencies found.[/]")
        return

    table = Table(
        title=f"Vulnerable Dependencies ({len(findings)})",
        box=box.ROUNDED,
    )
    table.add_column("Package")
    table.add_column("Version")
    table.add_column("Ecosystem")
    table.add_column("Severity")
    table.add_column("CVE / Fix")

    for f in findings:
        color = _SEV_COLORS.get(f.severity, "white")
        table.add_row(
            f.package,
            f.version,
            f.ecosystem,
            Text(f.severity.value.upper(), style=color),
            f.fix_version or ", ".join(f.cve_ids) or "—",
        )

    console.print()
    console.print(table)


def render_git_hygiene(findings: list[Finding]) -> None:
    if not findings:
        console.print("\n[green]✓ Git hygiene looks good.[/]")
        return

    console.print(f"\n[bold]Git Hygiene Issues ({len(findings)})[/]")
    for f in findings:
        sev = _sev_badge(f.severity)
        console.print()
        console.print(sev, Text(f.title, style="bold"))
        console.print(f"  {f.description}")
        if f.recommendation:
            console.print(f"  [bold]Fix:[/] {f.recommendation}")


def render_full_report(result: ScanResult) -> None:
    render_header(result)
    render_scores(result.scores)
    render_findings(result.findings)
    render_dependencies(result.dependency_findings)
    render_git_hygiene(result.git_hygiene_issues)

    console.print()
    if result.blocked:
        console.print(
            Panel(
                "[bold red]Commit blocked.[/] Resolve critical/high findings above.\n"
                "To skip (not recommended): [bold]git commit --no-verify[/]",
                border_style="red",
            )
        )
    else:
        console.print(
            Panel("[bold green]All checks passed. Safe to commit.[/]", border_style="green")
        )
    console.print()
