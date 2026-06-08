"""Tests for the secrets pattern scanner."""

from pathlib import Path
from reposhield.models import Severity
from reposhield.scanners.secrets import scan_file, _shannon_entropy, _is_likely_placeholder


# ── Entropy ───────────────────────────────────────────────────────────────────

def test_high_entropy_random_string():
    assert _shannon_entropy("aB3xZ9pQ2mN7rT1vW4", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") > 3.5

def test_low_entropy_repeated_chars():
    assert _shannon_entropy("aaaaaaaaaa", "abcdefghijklmnopqrstuvwxyz") < 1.0

def test_empty_string_entropy():
    assert _shannon_entropy("", "abc") == 0.0


# ── Placeholder detection ─────────────────────────────────────────────────────

def test_placeholder_your_key():
    assert _is_likely_placeholder("your_api_key_here")

def test_placeholder_changeme():
    assert _is_likely_placeholder("changeme")

def test_placeholder_example():
    assert _is_likely_placeholder("example_token")

def test_real_looking_key_not_placeholder():
    assert not _is_likely_placeholder("AKIAIOSFODNN7EXAMPLE")


# ── Pattern matching ──────────────────────────────────────────────────────────

def test_aws_key_detected(tmp_path):
    f = tmp_path / "config.py"
    f.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    findings = scan_file(f)
    assert any("AWS" in (fi.secret_type or "") for fi in findings)

def test_github_token_detected(tmp_path):
    f = tmp_path / "config.py"
    f.write_text('TOKEN = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"\n')
    findings = scan_file(f)
    assert any("GitHub" in (fi.secret_type or "") for fi in findings)

def test_database_url_detected(tmp_path):
    f = tmp_path / "config.py"
    f.write_text('DB = "postgresql://admin:pass@host:5432/db"\n')
    findings = scan_file(f)
    assert any("Database" in (fi.secret_type or "") for fi in findings)

def test_private_key_block_detected(tmp_path):
    f = tmp_path / "key.txt"
    f.write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAK...\n")
    findings = scan_file(f)
    assert any("Private Key" in (fi.secret_type or "") for fi in findings)

def test_placeholder_value_is_low_severity(tmp_path):
    f = tmp_path / "config.py"
    f.write_text('PASSWORD = "your_password_here"\n')
    findings = scan_file(f)
    assert all(fi.severity == Severity.LOW for fi in findings)

def test_clean_file_no_findings(tmp_path):
    f = tmp_path / "clean.py"
    f.write_text("import os\nprint('hello')\n")
    assert scan_file(f) == []

def test_skips_pyc_files(tmp_path):
    f = tmp_path / "module.pyc"
    f.write_bytes(b"\x00AKIAIOSFODNN7EXAMPLE")
    assert scan_file(f) == []

def test_skips_png_files(tmp_path):
    f = tmp_path / "image.png"
    f.write_bytes(b"\x89PNG\r\n" + b"AKIAIOSFODNN7EXAMPLE")
    assert scan_file(f) == []

def test_test_path_findings_are_low_severity(tmp_path):
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    f = tests_dir / "test_auth.py"
    f.write_text('TOKEN = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"\n')
    findings = scan_file(f)
    assert findings
    assert all(fi.severity == Severity.LOW for fi in findings)

def test_high_entropy_string_detected(tmp_path):
    f = tmp_path / "config.py"
    f.write_text('TOKEN = "aB3xK9mN2pQ7rT1vW4yZ6cE8hJ0lO5sU"\n')
    assert scan_file(f)
