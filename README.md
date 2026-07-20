<div align="center">

# 🔐 RepoShield

### AI-assisted pre-commit security scanner for Git repositories

RepoShield catches secrets, vulnerable dependencies, and hygiene issues before
they reach your repository — with optional AI-powered false-positive reduction
via Claude.

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green)](#-license)
[![PyPI](https://img.shields.io/pypi/v/reposhield?color=blue)](https://pypi.org/project/reposhield/)
[![Scan Speed](https://img.shields.io/badge/Scan%20Speed-%3C2s-brightgreen)](#features)

**[Install](#-installation) · [Quick Start](#-quick-start) · [Usage](#-usage) · [AI Mode](#-ai-mode) · [Configuration](#-configuration) · [How It Works](#-how-it-works)**

</div>

---

## ⚠️ The problem

Developers accidentally commit API keys, passwords, private certificates, and cloud credentials every day. One leaked secret can mean a compromised AWS account, a data breach, or worse.

RepoShield sits at the last line of defense — the pre-commit hook — and stops secrets before they ever touch your Git history.

---

## ✨ Features

| | |
|---|---|
| 🔑 **Secret Detection** | AWS keys, GitHub tokens, OpenAI keys, database URLs, private keys, JWT secrets, Stripe keys, and 15+ other patterns |
| 🧠 **AI Context Analysis** | Claude distinguishes real secrets from test fixtures and placeholders, eliminating false positives |
| 📦 **Dependency Scanning** | CVE detection via `pip-audit` and `npm audit` |
| 🧹 **Git Hygiene** | Detects tracked `.env` files, missing `.gitignore` entries, credentials in remote URLs |
| 📊 **Security Health Score** | Category scores across Secrets, Dependencies, Git Hygiene, and Configuration |
| ⚡ **Fast** | Non-AI path completes in under 2 seconds for typical repos |
| 🪟 **Cross-platform** | Works on Windows, macOS, and Linux |

---

## 📦 Installation

```bash
pip install reposhield
```

Or with `pipx` for an isolated global install:

```bash
pipx install reposhield
```

---

## 🚀 Quick Start

```bash
# Install the pre-commit hook in your repo
cd your-project
reposhield init

# That's it — every git commit is now scanned automatically
git commit -m "update config"   # RepoShield runs before the commit is created
```

---

## 🛠️ Usage

```bash
reposhield scan                 # scan all tracked files
reposhield scan --staged        # scan only staged files
reposhield scan --ai            # enable AI false-positive filtering
reposhield scan --json          # machine-readable output for CI
reposhield init                 # install pre-commit hook
reposhield init --ai            # install AI-enabled hook
reposhield uninstall            # remove the hook
reposhield version              # show version
```

---

## 📟 Example output

```
╭─────────────────────────────────────────────────╮
│ RepoShield Security Scan  ·  BLOCKED            │
│ Scanned 2 files · 9 issues found · 0.06s        │
╰─────────────────────────────────────────────────╯

  Security Health Scores
╭────────────────────┬───────┬────────────╮
│ Secrets Management │     0 │ Critical   │
│ Dependency Safety  │   100 │ Excellent  │
│ Git Hygiene        │    70 │ Good       │
│ Overall            │    68 │ Needs Work │
╰────────────────────┴───────┴────────────╯

 CRITICAL  Potential AWS Access Key ID — config.py:1
 CRITICAL  Potential Database URL — config.py:3
 HIGH      Sensitive file tracked by Git: .env

Commit blocked. Resolve critical/high findings above.
To skip (not recommended): git commit --no-verify
```

---

## 🧠 AI Mode

Set your Anthropic API key to enable AI-powered context analysis:

```bash
export ANTHROPIC_API_KEY=sk-ant-...
reposhield scan --ai
```

The AI analyzes each finding in context and determines whether it's a real secret or a harmless placeholder — for example, distinguishing `api_key = "your_key_here"` (fake) from `api_key = "sk-proj-xK9m..."` (real).

Verdicts are cached locally at `~/.reposhield/ai_cache/` to avoid redundant API calls.

---

## ⚙️ Configuration

Create `.reposhield.toml` in your repository root to customize behaviour:

```toml
[general]
block_on_critical = true
block_on_high = true
exclude_patterns = ["docs/**", "*.md"]

[ai]
enabled = false   # override with --ai flag or ANTHROPIC_API_KEY

[ignore]
files = ["tests/fixtures/sample_secrets.py"]
rules = ["HIGH_ENTROPY"]
```

---

## 🏗️ How it works

```
git commit
    ↓
pre-commit hook
    ↓
┌──────────────────────────────────────┐
│  Pattern scanner (regex + entropy)   │
│  Dependency auditor (pip/npm)        │
│  Git hygiene checker                 │
│  AI context analyzer (optional)      │
└──────────────────────────────────────┘
    ↓
Risk scorer → Terminal report
    ↓
Block or pass
```

---

## 🔢 Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean — no blocking issues found |
| `1` | Blocked — critical/high findings require attention |

---

## 🤝 Contributing

Contributions are welcome. Please open an issue first to discuss major changes.

```bash
git clone https://github.com/Rishiprasad17/reposhield.git
cd reposhield
pip install -e ".[dev]"
pytest -v
```

---

## 📜 License

MIT — see [LICENSE](LICENSE) for details.

<div align="center">

---

Built by **Rishi Prasad Vagu**

</div>
