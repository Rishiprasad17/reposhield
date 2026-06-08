"""AI-powered context analysis using Claude to reduce false positives."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import anthropic

from reposhield.models import AIVerdict, Finding, Severity

# ---------------------------------------------------------------------------
# Simple on-disk cache so we don't re-analyze identical code snippets
# ---------------------------------------------------------------------------

_CACHE_DIR = Path.home() / ".reposhield" / "ai_cache"


def _cache_key(content: str) -> str:
    return hashlib.sha256(content.encode()).hexdigest()


def _load_cache(key: str) -> AIVerdict | None:
    cache_file = _CACHE_DIR / f"{key}.json"
    if cache_file.exists():
        try:
            data = json.loads(cache_file.read_text())
            return AIVerdict(**data)
        except Exception:
            pass
    return None


def _save_cache(key: str, verdict: AIVerdict) -> None:
    _CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_file = _CACHE_DIR / f"{key}.json"
    cache_file.write_text(
        json.dumps({
            "is_real_secret": verdict.is_real_secret,
            "confidence": verdict.confidence,
            "reasoning": verdict.reasoning,
            "suggested_action": verdict.suggested_action,
        })
    )


# ---------------------------------------------------------------------------
# Prompt construction
# ---------------------------------------------------------------------------

_SYSTEM_PROMPT = """You are a senior application security engineer reviewing code for secrets and credentials.

Your job is to analyze code snippets and determine whether a flagged value is:
1. A REAL secret (actual credential, API key, token, or password that would provide access)
2. A PLACEHOLDER (test value, example, dummy data, documentation sample)

You must respond ONLY with a JSON object in this exact format:
{
  "is_real_secret": true or false,
  "confidence": 0.0 to 1.0,
  "reasoning": "one or two sentence explanation",
  "suggested_action": "specific recommendation"
}

Key heuristics:
- Values like "your_api_key_here", "changeme", "example", "test_", "fake_", "xxx", "placeholder" are NOT real secrets
- Values in files under test/, tests/, fixtures/, examples/ directories are LIKELY not real secrets
- Actual secrets have high entropy (look random), specific formats (e.g. AKIA... for AWS), and appear in non-test code
- Documentation and README files often contain example keys that are not real
- Configuration files in production paths (config/, src/, app/) are higher risk
- Hardcoded test strings like "password123" in test files are low risk
"""


def _build_prompt(finding: Finding, surrounding_context: str | None = None) -> str:
    lines = [
        f"Secret type flagged: {finding.secret_type or 'Unknown'}",
        f"File path: {finding.file}",
        f"Line {finding.line}: {finding.line_content or '(unavailable)'}",
    ]
    if surrounding_context:
        lines.append(f"\nSurrounding context:\n{surrounding_context}")

    lines.append(
        f"\nThe matched value was: [{finding.matched_value[:80] if finding.matched_value else 'N/A'}]"
        f" (truncated for safety)"
    )
    lines.append("\nIs this a real secret? Respond only with JSON.")
    return "\n".join(lines)


def _get_surrounding_context(finding: Finding, window: int = 5) -> str | None:
    """Read lines around the finding for better context."""
    if not finding.file or not finding.line:
        return None
    try:
        lines = finding.file.read_text(encoding="utf-8", errors="ignore").splitlines()
        start = max(0, finding.line - 1 - window)
        end = min(len(lines), finding.line + window)
        numbered = [f"{i+1}: {lines[i]}" for i in range(start, end)]
        return "\n".join(numbered)
    except OSError:
        return None


# ---------------------------------------------------------------------------
# Main analysis function
# ---------------------------------------------------------------------------

def analyze_finding(finding: Finding, client: anthropic.Anthropic) -> AIVerdict:
    """Call Claude to determine if a finding is a real secret."""
    context = _get_surrounding_context(finding)
    prompt = _build_prompt(finding, context)

    cache_key = _cache_key(prompt)
    cached = _load_cache(cache_key)
    if cached:
        return cached

    try:
        message = client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=256,
            system=_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": prompt}],
        )
        raw = message.content[0].text.strip()

        # Strip markdown code fences if present
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]

        data = json.loads(raw)
        verdict = AIVerdict(
            is_real_secret=bool(data["is_real_secret"]),
            confidence=float(data["confidence"]),
            reasoning=str(data["reasoning"]),
            suggested_action=str(data["suggested_action"]),
        )
        _save_cache(cache_key, verdict)
        return verdict

    except (json.JSONDecodeError, KeyError, IndexError, anthropic.APIError) as e:
        # Fail safe: if AI analysis fails, assume it could be real
        return AIVerdict(
            is_real_secret=True,
            confidence=0.5,
            reasoning=f"AI analysis failed ({type(e).__name__}). Treating as potential secret to be safe.",
            suggested_action="Manually review this finding.",
        )


def analyze_findings(
    findings: list[Finding],
    api_key: str | None = None,
    skip_low_severity: bool = True,
) -> list[Finding]:
    """
    Enrich findings with AI verdicts.
    Findings that the AI classifies as non-secrets are downgraded to INFO severity.
    """
    key = api_key or os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return findings  # AI disabled, return as-is

    client = anthropic.Anthropic(api_key=key)

    for finding in findings:
        if skip_low_severity and finding.severity == Severity.LOW:
            continue  # don't spend API calls on already-low-severity items

        verdict = analyze_finding(finding, client)
        finding.ai_verdict = verdict

        # Downgrade findings the AI is confident are not real secrets
        if not verdict.is_real_secret and verdict.confidence >= 0.75:
            finding.severity = Severity.INFO

    return findings
