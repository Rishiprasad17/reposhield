"""Pattern-based + entropy secret scanner."""

from __future__ import annotations

import math
import re
from pathlib import Path

from reposhield.models import Finding, FindingType, Severity

# ---------------------------------------------------------------------------
# Secret patterns — (name, compiled_regex, severity)
# ---------------------------------------------------------------------------
_PATTERNS: list[tuple[str, re.Pattern, Severity]] = [
    (
        "AWS Access Key ID",
        re.compile(r"(?<![A-Z0-9])(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
        Severity.CRITICAL,
    ),
    (
        "AWS Secret Access Key",
        re.compile(r'(?i)aws.{0,20}secret.{0,20}["\']?([A-Za-z0-9/+=]{40})["\']?'),
        Severity.CRITICAL,
    ),
    (
        "GitHub Token",
        re.compile(r"gh[pousr]_[A-Za-z0-9]{36,255}"),
        Severity.CRITICAL,
    ),
    (
        "OpenAI API Key",
        re.compile(r"sk-[A-Za-z0-9]{32,}"),
        Severity.CRITICAL,
    ),
    (
        "Anthropic API Key",
        re.compile(r"sk-ant-[A-Za-z0-9\-]{32,}"),
        Severity.CRITICAL,
    ),
    (
        "Google API Key",
        re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        Severity.HIGH,
    ),
    (
        "Slack Token",
        re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
        Severity.HIGH,
    ),
    (
        "Stripe Secret Key",
        re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
        Severity.CRITICAL,
    ),
    (
        "Stripe Publishable Key",
        re.compile(r"pk_live_[0-9a-zA-Z]{24,}"),
        Severity.MEDIUM,
    ),
    (
        "Twilio Account SID",
        re.compile(r"AC[a-z0-9]{32}"),
        Severity.HIGH,
    ),
    (
        "Database URL",
        re.compile(
            r"(?i)(postgres|postgresql|mysql|mongodb|redis|amqp)://[^:]+:[^@]+@[^\s\"'`]+"
        ),
        Severity.CRITICAL,
    ),
    (
        "Private Key Block",
        re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        Severity.CRITICAL,
    ),
    (
        "JWT Secret Assignment",
        re.compile(r'(?i)jwt[_\-\s]*secret\s*[=:]\s*["\']([^"\']{8,})["\']'),
        Severity.HIGH,
    ),
    (
        "Generic Password Assignment",
        re.compile(
            r'(?i)(password|passwd|pwd|secret|token|api_key|apikey)\s*[=:]\s*["\']([^"\']{6,})["\']'
        ),
        Severity.MEDIUM,
    ),
    (
        "SendGrid API Key",
        re.compile(r"SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}"),
        Severity.HIGH,
    ),
    (
        "Mailgun API Key",
        re.compile(r"key-[0-9a-zA-Z]{32}"),
        Severity.HIGH,
    ),
    (
        "Heroku API Key",
        re.compile(r"(?i)heroku.{0,20}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
        Severity.HIGH,
    ),
    (
        "NPM Auth Token",
        re.compile(r"(?i)//registry\.npmjs\.org/:_authToken\s*=\s*[^\s]+"),
        Severity.HIGH,
    ),
    (
        "SSH Private Key Path in Code",
        re.compile(r'(?i)(id_rsa|id_ecdsa|id_ed25519)["\'\s]'),
        Severity.MEDIUM,
    ),
]

# Files to skip entirely
_SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2",
    ".ttf", ".eot", ".mp4", ".mp3", ".pdf", ".zip", ".tar", ".gz",
    ".lock",  # package-lock.json etc contain hashes that look like secrets
    ".pyc", ".pyo", ".pyd",
}

_SKIP_DIRS = {
    "__pycache__", ".git", "node_modules", ".venv", "venv", "env",
    ".tox", ".mypy_cache", ".ruff_cache", "dist", "build",
}

# Files that are likely test/example files — findings get flagged for AI review
_TEST_PATH_HINTS = {
    "test", "tests", "spec", "specs", "fixtures", "examples",
    "example", "mock", "mocks", "fake", "dummy", "sample",
}

_PLACEHOLDER_PATTERNS = re.compile(
    # Match placeholder words only at word boundaries to avoid matching
    # "EXAMPLE" as a suffix in real-looking keys like AKIAIOSFODNN7EXAMPLE
    r"(?<![A-Z0-9])(your_|your-|example_|example-|fake_|fake-|dummy_|dummy-|test_|test-)"
    r"|\b(changeme|placeholder|xxx)\b",
    re.IGNORECASE,
)


def _shannon_entropy(s: str, charset: str) -> float:
    """Compute Shannon entropy of a string over the given character set."""
    if not s:
        return 0.0
    freq = {c: s.count(c) / len(s) for c in charset if c in s}
    return -sum(p * math.log2(p) for p in freq.values())


def _high_entropy_strings(line: str) -> list[str]:
    """Find high-entropy base64/hex strings that might be secrets."""
    results = []
    # Look for long strings in quotes or after = / :
    for m in re.finditer(r'["\']([A-Za-z0-9+/=_\-]{20,})["\']', line):
        candidate = m.group(1)
        entropy = _shannon_entropy(candidate, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
        if entropy > 4.5:  # empirically tuned threshold
            results.append(candidate)
    return results


def _is_likely_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_PATTERNS.search(value))


def _in_test_path(path: Path) -> bool:
    parts = {p.lower() for p in path.parts}
    return bool(parts & _TEST_PATH_HINTS)


def scan_file(path: Path) -> list[Finding]:
    """Scan a single file for secrets. Returns list of Findings."""
    if path.suffix.lower() in _SKIP_EXTENSIONS:
        return []
    # Skip files inside ignored directories
    if any(part in _SKIP_DIRS for part in path.parts):
        return []

    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except (OSError, PermissionError):
        return []

    findings: list[Finding] = []
    in_test = _in_test_path(path)

    for lineno, line in enumerate(content.splitlines(), start=1):
        # Pattern-based detection
        for secret_type, pattern, severity in _PATTERNS:
            m = pattern.search(line)
            if not m:
                continue

            matched = m.group(0)

            # Downgrade severity if it looks like a placeholder
            if _is_likely_placeholder(matched) or _is_likely_placeholder(line):
                severity = Severity.LOW

            # If in a test path, always flag for AI review but don't auto-block
            effective_severity = Severity.LOW if in_test else severity

            findings.append(
                Finding(
                    type=FindingType.SECRET,
                    severity=effective_severity,
                    title=f"Potential {secret_type}",
                    description=f"Found what appears to be a {secret_type} on line {lineno}.",
                    file=path,
                    line=lineno,
                    line_content=line.strip()[:200],
                    secret_type=secret_type,
                    matched_value=matched,
                    recommendation=(
                        f"Remove the {secret_type} from source code. "
                        "Use environment variables or a secrets manager instead."
                    ),
                )
            )

        # Entropy-based detection (catches secrets without known patterns)
        for candidate in _high_entropy_strings(line):
            if _is_likely_placeholder(candidate):
                continue
            # Avoid duplicating findings already caught by pattern scanner
            already_found = any(
                f.line == lineno and f.matched_value and candidate in f.matched_value
                for f in findings
            )
            if not already_found:
                findings.append(
                    Finding(
                        type=FindingType.SECRET,
                        severity=Severity.MEDIUM if not in_test else Severity.LOW,
                        title="High-entropy string (possible secret)",
                        description=(
                            f"A high-entropy string was detected on line {lineno}. "
                            "This may be a secret or cryptographic key."
                        ),
                        file=path,
                        line=lineno,
                        line_content=line.strip()[:200],
                        secret_type="Unknown (high entropy)",
                        matched_value=candidate,
                        recommendation="Verify this is not a secret. If it is, move it to an environment variable.",
                    )
                )

    return findings


def scan_files(paths: list[Path]) -> list[Finding]:
    """Scan multiple files, returning all findings."""
    findings = []
    for path in paths:
        findings.extend(scan_file(path))
    return findings
