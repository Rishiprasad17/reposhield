"""Configuration loader for RepoShield."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # type: ignore[no-redef]

DEFAULT_CONFIG: dict[str, Any] = {
    "general": {
        "block_on_critical": True,
        "block_on_high": True,
        "warn_on_medium": True,
        "max_file_size_kb": 512,
        "exclude_patterns": [
            "*.test.*",
            "*.spec.*",
            "tests/**",
            "test/**",
            "__pycache__/**",
            ".git/**",
            "node_modules/**",
            "*.min.js",
        ],
    },
    "ai": {
        "enabled": True,           # Only activates when ANTHROPIC_API_KEY is set
        "model": "claude-sonnet-4-20250514",
        "max_findings_to_verify": 20,
        "cache_results": True,
    },
    "secrets": {
        "enabled": True,
        "entropy_threshold": 4.5,  # Shannon entropy threshold for flagging random strings
        "min_secret_length": 16,
    },
    "dependencies": {
        "enabled": True,
        "fail_on_critical": True,
        "check_outdated": False,   # Slower; opt-in
    },
    "git_hygiene": {
        "enabled": True,
        "check_gitignore": True,
        "sensitive_extensions": [
            ".env", ".env.local", ".env.production",
            ".pem", ".key", ".p12", ".pfx", ".cer",
            "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
            ".jks", ".keystore",
        ],
    },
    "ignore": {
        "rules": [],     # e.g. ["AWS_ACCESS_KEY_ID"] to skip a specific rule
        "files": [],     # e.g. ["fixtures/example.env"]
        "paths": [],
    },
}


def load_config(repo_root: Path | None = None) -> dict[str, Any]:
    """Load config, merging project .reposhield.toml over defaults."""
    config = _deep_merge({}, DEFAULT_CONFIG)

    search_paths = []
    if repo_root:
        search_paths.append(repo_root / ".reposhield.toml")
    search_paths.append(Path.cwd() / ".reposhield.toml")

    for config_path in search_paths:
        if config_path.exists():
            with open(config_path, "rb") as f:
                user_config = tomllib.load(f)
            config = _deep_merge(config, user_config)
            break

    return config


def _deep_merge(base: dict, override: dict) -> dict:
    result = dict(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result
