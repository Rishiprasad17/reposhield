"""Tests for the secrets scanner."""

from pathlib import Path

import pytest

from reposhield.models import Severity
from reposhield.scanners.secrets import scan_file


FIXTURES = Path(__file__).parent / "fixtures" / "fake_secrets"


def test_detects_aws_key():
    findings = scan_file(FIXTURES / "sample_leaky.py")
    types = [f.secret_type for f in findings]
    assert any("AWS" in t for t in types), f"Expected AWS key finding, got: {types}"


def test_detects_github_token():
    findings = scan_file(FIXTURES / "sample_leaky.py")
    types = [f.secret_type for f in findings]
    assert any("GitHub" in t for t in types), f"Expected GitHub token finding, got: {types}"


def test_detects_database_url():
    findings = scan_file(FIXTURES / "sample_leaky.py")
    types = [f.secret_type for f in findings]
    assert any("Database" in t for t in types), f"Expected DB URL finding, got: {types}"


def test_placeholder_gets_low_severity():
    findings = scan_file(FIXTURES / "sample_leaky.py")
    # "your_api_key_here", "changeme", etc. should be LOW severity
    low_findings = [f for f in findings if f.severity == Severity.LOW]
    assert low_findings, "Expected at least one LOW severity finding for placeholders"


def test_skips_binary_extensions(tmp_path):
    png = tmp_path / "image.png"
    png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"AKIAIOSFODNN7EXAMPLE")
    findings = scan_file(png)
    assert findings == [], "Should skip binary files"


def test_no_findings_on_clean_file(tmp_path):
    clean = tmp_path / "clean.py"
    clean.write_text("import os\n\nprint('Hello, world!')\n")
    findings = scan_file(clean)
    assert findings == [], f"Expected no findings, got: {findings}"


def test_high_entropy_detection(tmp_path):
    f = tmp_path / "config.py"
    f.write_text('TOKEN = "aB3xK9mN2pQ7rT1vW4yZ6cE8hJ0lO5sU"\n')
    findings = scan_file(f)
    assert findings, "Should detect high-entropy string"
