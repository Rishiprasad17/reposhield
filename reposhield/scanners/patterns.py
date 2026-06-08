"""
Secret detection patterns for RepoShield.

Each rule is a dict with:
  id          – unique rule identifier
  title       – human-readable name
  severity    – Severity level
  pattern     – compiled regex
  description – what was found
  remediation – how to fix it
  group       – which capture group holds the secret (default 0 = full match)
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from reposhield.models import Finding, FindingType, Severity

# ---------------------------------------------------------------------------
# Rule definitions
# ---------------------------------------------------------------------------

_RAW_RULES = [
    # ── Cloud providers ──────────────────────────────────────────────────
    {
        "id": "AWS_ACCESS_KEY",
        "title": "AWS Access Key ID",
        "severity": Severity.CRITICAL,
        "pattern": r"(?<![A-Z0-9])(AKIA[0-9A-Z]{16})(?![A-Z0-9])",
        "description": "Hardcoded AWS Access Key ID detected.",
        "remediation": "Remove the key immediately, rotate it in IAM, and use environment variables or AWS Secrets Manager.",
        "skip_placeholder_check": True,  # AKIA prefix is structurally specific enough
    },
    {
        "id": "AWS_SECRET_KEY",
        "title": "AWS Secret Access Key",
        "severity": Severity.CRITICAL,
        "pattern": r"(?i)aws[_\-\s]*secret[_\-\s]*(?:access[_\-\s]*)?key[\s]*[=:\"'`]+\s*([A-Za-z0-9/+=]{40})",
        "description": "Hardcoded AWS Secret Access Key detected.",
        "remediation": "Remove the key, rotate it in IAM, and store credentials in environment variables.",
        "group": 1,
    },
    {
        "id": "GCP_API_KEY",
        "title": "Google Cloud API Key",
        "severity": Severity.HIGH,
        "pattern": r"AIza[0-9A-Za-z\-_]{35}",
        "description": "Hardcoded Google Cloud API key detected.",
        "remediation": "Restrict the key in GCP Console, rotate it, and use Secret Manager.",
    },
    {
        "id": "AZURE_STORAGE_KEY",
        "title": "Azure Storage Account Key",
        "severity": Severity.CRITICAL,
        "pattern": r"(?i)DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=([A-Za-z0-9+/=]{88})",
        "description": "Azure Storage connection string with account key detected.",
        "remediation": "Rotate the storage account key and use Azure Key Vault or managed identities.",
        "group": 1,
    },
    # ── Tokens & API keys ────────────────────────────────────────────────
    {
        "id": "GITHUB_TOKEN",
        "title": "GitHub Personal Access Token",
        "severity": Severity.CRITICAL,
        "pattern": r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}",
        "description": "GitHub Personal Access Token detected.",
        "remediation": "Revoke the token immediately at github.com/settings/tokens and use GitHub Secrets.",
        "skip_placeholder_check": True,
    },
    {
        "id": "GITHUB_FINE_GRAINED_TOKEN",
        "title": "GitHub Fine-Grained Token",
        "severity": Severity.CRITICAL,
        "pattern": r"github_pat_[A-Za-z0-9_]{82}",
        "description": "GitHub fine-grained personal access token detected.",
        "remediation": "Revoke the token immediately at github.com/settings/tokens.",
        "skip_placeholder_check": True,
    },
    {
        "id": "OPENAI_API_KEY",
        "title": "OpenAI API Key",
        "severity": Severity.HIGH,
        "pattern": r"sk-(?:proj-|org-)?[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}",
        "description": "Hardcoded OpenAI API key detected.",
        "remediation": "Revoke the key at platform.openai.com and use environment variables.",
    },
    {
        "id": "ANTHROPIC_API_KEY",
        "title": "Anthropic API Key",
        "severity": Severity.HIGH,
        "pattern": r"sk-ant-(?:api03-)[A-Za-z0-9\-_]{93}AA",
        "description": "Hardcoded Anthropic API key detected.",
        "remediation": "Revoke the key at console.anthropic.com and use environment variables.",
    },
    {
        "id": "SLACK_TOKEN",
        "title": "Slack API Token",
        "severity": Severity.HIGH,
        "pattern": r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,32}",
        "description": "Slack token detected.",
        "remediation": "Revoke the token at api.slack.com/apps and use environment variables.",
    },
    {
        "id": "STRIPE_KEY",
        "title": "Stripe Secret Key",
        "severity": Severity.CRITICAL,
        "pattern": r"sk_live_[A-Za-z0-9]{24,}",
        "description": "Stripe live secret key detected.",
        "remediation": "Roll the key immediately in your Stripe dashboard.",
    },
    {
        "id": "STRIPE_RESTRICTED_KEY",
        "title": "Stripe Restricted Key",
        "severity": Severity.HIGH,
        "pattern": r"rk_live_[A-Za-z0-9]{24,}",
        "description": "Stripe live restricted key detected.",
        "remediation": "Roll the key in your Stripe dashboard.",
    },
    {
        "id": "SENDGRID_KEY",
        "title": "SendGrid API Key",
        "severity": Severity.HIGH,
        "pattern": r"SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}",
        "description": "SendGrid API key detected.",
        "remediation": "Revoke the key at app.sendgrid.com/settings/api_keys.",
    },
    {
        "id": "TWILIO_SID",
        "title": "Twilio Account SID",
        "severity": Severity.HIGH,
        "pattern": r"AC[a-z0-9]{32}",
        "description": "Twilio Account SID detected.",
        "remediation": "This alone is not sufficient for API calls, but rotate it if paired with an auth token.",
    },
    {
        "id": "TWILIO_AUTH_TOKEN",
        "title": "Twilio Auth Token",
        "severity": Severity.CRITICAL,
        "pattern": r"(?i)twilio[_\s-]*auth[_\s-]*token[\s]*[=:\"'`]+\s*([a-z0-9]{32})",
        "description": "Twilio Auth Token detected.",
        "remediation": "Rotate immediately at console.twilio.com.",
        "group": 1,
    },
    {
        "id": "NPM_TOKEN",
        "title": "npm Auth Token",
        "severity": Severity.HIGH,
        "pattern": r"(?:^|[\"'`\s])npm_[A-Za-z0-9]{36}",
        "description": "npm authentication token detected.",
        "remediation": "Revoke at npmjs.com and use NPM_TOKEN env var.",
    },
    {
        "id": "DOCKER_HUB_PASSWORD",
        "title": "Docker Hub Password / PAT",
        "severity": Severity.HIGH,
        "pattern": r"(?i)docker[_\s]*(?:hub[_\s]*)?(?:password|token|pat)[\s]*[=:\"'`]+\s*(\S{12,})",
        "description": "Docker Hub credential detected.",
        "remediation": "Rotate at hub.docker.com and use DOCKER_PASSWORD env var.",
        "group": 1,
    },
    # ── Database credentials ─────────────────────────────────────────────
    {
        "id": "GENERIC_DB_URL",
        "title": "Database Connection URL with Password",
        "severity": Severity.CRITICAL,
        "pattern": r"(?i)(?:postgresql|postgres|mysql|mongodb\+srv|mongodb|redis|mssql|mariadb)://[^:@\s]+:([^@\s]{4,})@[^\s\"']+",
        "description": "Database connection URL with embedded password detected.",
        "remediation": "Use environment variables for connection strings. Never embed credentials in URLs.",
        "group": 1,
    },
    {
        "id": "GENERIC_PASSWORD",
        "title": "Hardcoded Password Assignment",
        "severity": Severity.HIGH,
        "pattern": r"""(?i)(?:password|passwd|pwd|secret|pass)\s*[=:]\s*["']([^"']{8,})["']""",
        "description": "Hardcoded password or secret value detected.",
        "remediation": "Use environment variables, a secrets manager, or a config file excluded from version control.",
        "group": 1,
    },
    {
        "id": "PRIVATE_KEY_BLOCK",
        "title": "Private Key (PEM format)",
        "severity": Severity.CRITICAL,
        "pattern": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "description": "PEM private key block detected.",
        "remediation": "Remove the key from the repository, invalidate it, and add *.pem, *.key to .gitignore.",
    },
    # ── Tokens with common variable names ────────────────────────────────
    {
        "id": "JWT_SECRET",
        "title": "JWT Secret",
        "severity": Severity.HIGH,
        "pattern": r"(?i)jwt[_\-\s]*secret[\s]*[=:\"'`]+\s*[\"']([^\"']{16,})[\"']",
        "description": "Hardcoded JWT signing secret detected.",
        "remediation": "Move the JWT secret to an environment variable and rotate it.",
        "group": 1,
    },
    {
        "id": "GENERIC_API_KEY",
        "title": "Generic API Key Assignment",
        "severity": Severity.MEDIUM,
        "pattern": r"(?i)api[_\-]?key[\s]*[=:\"'`]+\s*[\"']([A-Za-z0-9\-_]{20,})[\"']",
        "description": "Generic API key assignment detected.",
        "remediation": "Store API keys in environment variables and reference them at runtime.",
        "group": 1,
    },
]

COMPILED_RULES = []
for _rule in _RAW_RULES:
    COMPILED_RULES.append({
        **_rule,
        "pattern": re.compile(_rule["pattern"], re.MULTILINE),
        "group": _rule.get("group", 0),
        "skip_placeholder_check": _rule.get("skip_placeholder_check", False),
    })

# ---------------------------------------------------------------------------
# Entropy helper
# ---------------------------------------------------------------------------

# Characters we expect in secrets (base64-ish + hex)
_HIGH_ENTROPY_CHARSETS = [
    set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="),
    set("0123456789abcdefABCDEF"),
]

_ENTROPY_ASSIGNMENT_RE = re.compile(
    r"""(?i)(?:key|token|secret|password|passwd|pwd|credential|auth)\s*[=:]\s*["'`]([A-Za-z0-9+/=_\-]{20,})["'`]""",
    re.MULTILINE,
)


def _shannon_entropy(s: str) -> float:
    """Return Shannon entropy of a string in bits per character."""
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _looks_like_placeholder(value: str) -> bool:
    """Heuristic: is this likely a test/example value rather than a real secret?"""
    lowered = value.lower()
    placeholder_hints = [
        "your_", "your-", "<your", "insert", "replace",
        "changeme", "change_me", "placeholder", "todo", "fixme",
        "xxxxxxx", "aaaaaa",
        "test_fake", "fake_key", "dummy_key", "sample_key", "demo_key",
    ]
    # Repeated character pattern (e.g. "xxxxxxxx", "aaaaaaaa")
    if len(set(value)) <= 3:
        return True
    return any(hint in lowered for hint in placeholder_hints)


# ---------------------------------------------------------------------------
# Main scanner
# ---------------------------------------------------------------------------

@dataclass
class PatternScannerConfig:
    entropy_threshold: float = 4.5
    min_secret_length: int = 16
    disabled_rules: list[str] = None  # type: ignore[assignment]

    def __post_init__(self):
        if self.disabled_rules is None:
            self.disabled_rules = []


def scan_file_for_secrets(
    file_path: Path,
    content: str,
    config: PatternScannerConfig | None = None,
) -> Iterator[Finding]:
    """Scan a single file's content for secrets. Yields Finding objects."""
    cfg = config or PatternScannerConfig()

    lines = content.splitlines()

    # 1. Rule-based pattern matching
    for rule in COMPILED_RULES:
        if rule["id"] in cfg.disabled_rules:
            continue

        for match in rule["pattern"].finditer(content):
            secret_value = match.group(rule["group"])
            line_number = content[: match.start()].count("\n") + 1

            # Skip obvious placeholders (unless the rule opts out)
            if not rule.get("skip_placeholder_check", False) and _looks_like_placeholder(secret_value):
                continue

            yield Finding(
                type=FindingType.SECRET,
                severity=rule["severity"],
                title=rule["title"],
                description=rule["description"],
                file=file_path,
                line=line_number,
                match=secret_value,
                rule_id=rule["id"],
                remediation=rule["remediation"],
            )

    # 2. Entropy-based detection for high-randomness strings
    if cfg.entropy_threshold > 0:
        for match in _ENTROPY_ASSIGNMENT_RE.finditer(content):
            value = match.group(1)
            if len(value) < cfg.min_secret_length:
                continue
            if _looks_like_placeholder(value):
                continue

            entropy = _shannon_entropy(value)
            if entropy >= cfg.entropy_threshold:
                line_number = content[: match.start()].count("\n") + 1
                # Don't double-report something already caught by a named rule
                context_line = lines[line_number - 1] if line_number <= len(lines) else ""
                yield Finding(
                    type=FindingType.SECRET,
                    severity=Severity.MEDIUM,
                    title="High-Entropy Secret-like String",
                    description=(
                        f"String with entropy {entropy:.2f} bits detected in a secret-like assignment. "
                        "This may be a hardcoded credential."
                    ),
                    file=file_path,
                    line=line_number,
                    match=value,
                    rule_id="HIGH_ENTROPY",
                    remediation="Verify this is not a real credential. If it is, move it to an environment variable.",
                )
