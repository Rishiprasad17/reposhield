"""Tests for git hygiene scanner."""

import subprocess
from pathlib import Path

import pytest

from reposhield.scanners.git_hygiene import scan_git_hygiene


@pytest.fixture
def fake_repo(tmp_path):
    """Create a minimal fake git repo."""
    subprocess.run(["git", "init"], cwd=tmp_path, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@test.com"], cwd=tmp_path, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, capture_output=True)
    return tmp_path


def test_detects_tracked_env_file(fake_repo):
    env = fake_repo / ".env"
    env.write_text("SECRET=abc\n")
    subprocess.run(["git", "add", ".env"], cwd=fake_repo, capture_output=True)
    subprocess.run(["git", "commit", "-m", "add env", "--allow-empty-message"],
                   cwd=fake_repo, capture_output=True)

    findings = scan_git_hygiene(fake_repo)
    titles = [f.title for f in findings]
    assert any(".env" in t for t in titles), f"Expected .env finding, got: {titles}"


def test_missing_gitignore(fake_repo):
    findings = scan_git_hygiene(fake_repo)
    titles = [f.title for f in findings]
    assert any("gitignore" in t.lower() for t in titles), f"Expected gitignore finding, got: {titles}"
