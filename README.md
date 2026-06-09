# 🔍 Warden-AI Agent Toolkit

**Production-grade automated code audits — in your CLI, CI/CD, and IDE.**

[![PyPI version](https://img.shields.io/badge/pypi-v1.0.0-blue)](https://pypi.org/project/warden-ai/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Code Grade](https://img.shields.io/badge/warden-A%2B-brightgreen)](https://warden-ai.dev)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-%F0%9F%92%96-brightgreen)](https://github.com/sponsors/warden-ai)

---

## 🚀 What Is This?

Warden-AI is a **drop-in code audit tool** that catches security vulnerabilities, hardcoded secrets, SQL injections, and code quality issues **before they reach production**.

- **Zero config**: `pip install warden-ai && warden audit .` — done.
- **CI-native**: Exits non-zero on findings. Plug into GitHub Actions in 2 minutes.
- **13+ built-in rules**: Hardcoded secrets, SQL injection, eval/exec, command injection, debug code, unpinned deps, long lines, missing docs, unused code, TODOs, and more.
- **Multi-language**: Python, JavaScript/TypeScript, Go, Rust, Java, PHP, Ruby, Shell, YAML, JSON, Dockerfiles, and more.
- **Multiple output formats**: Rich terminal output, JSON, SARIF (VS Code/GitHub), or standalone HTML reports.

---

## 💰 Why Buy This?

| Problem | Solution |
|---------|----------|
| 💸 **Security breaches cost $$$** | Catch secrets, injections, and RCE vectors before attackers do |
| ⏱️ **Manual code reviews take hours** | Automated audits in < 2 seconds per project |
| 🔄 **CI pipeline gaps** | Full GitHub Actions integration out of the box |
| 📋 **Compliance requirements** | Generate SARIF reports (VS Code, GitHub Advanced Security) |
| 👥 **Onboarding new devs** | Instant code quality feedback without hand-holding |

---

## ⚡ Quick Start

```bash
# Install
pip install warden-ai

# Run a full audit
warden audit .

# Quick scan (critical & high only)
warden quick .

# Generate config
warden init

# List all available rules
warden list-rules
```

### CI Integration (GitHub Actions)

```yaml
# .github/workflows/warden-audit.yml
name: Warden-AI Audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Warden-AI
        uses: warden-ai/warden-action@v1
```

---

## 📊 Output Formats

```bash
# Terminal (rich, colorized)
warden audit . --output rich

# JSON (CI pipeline integration)
warden audit . --output json

# SARIF (VS Code / GitHub Advanced Security)
warden audit . --output sarif

# HTML (shareable report)
warden audit . --output html
# → Opens warden-report.html
```

---

## 🛡️ Built-in Security Rules

| ID | Rule | Severity |
|----|------|----------|
| WRN-SEC-001 | Hardcoded Secrets Detection | 🔴 Critical |
| WRN-SEC-002 | SQL Injection Vulnerability | 🔴 Critical |
| WRN-SEC-003 | Command Injection Risk | 🟠 High |
| WRN-SEC-004 | Insecure Python Code Execution | 🔴 Critical |
| WRN-SEC-005 | Unpinned Dependencies | 🟡 Medium |
| WRN-SEC-006 | Debug Code in Production | 🟡 Medium |
| WRN-SEC-007 | Hardcoded Host References | 🔵 Low |
| WRN-QLT-001 | Long Lines | 🔵 Low |
| WRN-QLT-002 | Unresolved TODOs | 🟡 Medium |
| WRN-QLT-003 | Excessive File Length | 🔵 Low |
| WRN-QLT-004 | Duplicate Imports | 🔵 Low |
| WRN-QLT-005 | Unused Definitions | 🟡 Medium |
| WRN-QLT-006 | Missing Documentation | 🔵 Low |

---

## 📦 Package Structure

```
warden-ai/
├── warden_ai/
│   ├── __init__.py          # Package init + version
│   ├── cli.py               # CLI entry point (click + rich)
│   ├── scanner.py           # Multi-threaded scanning engine
│   ├── reporter.py          # HTML/JSON/SARIF report builder
│   └── rules/
│       ├── __init__.py      # Rule registry
│       ├── security.py      # 7 security rules (AST + regex)
│       └── quality.py       # 6 quality rules
├── .github/workflows/       # CI/CD integration
├── pyproject.toml           # Modern Python packaging
├── setup.py                 # Legacy setup fallback
├── LICENSE                  # MIT License
├── README.md                # ← You are here
└── .warden.yml              # Generated config template
```

---

## 🏢 For Teams

Warden-AI is built for **engineering teams** that ship code daily:

- **CI gating**: Block PRs with critical/high severity findings
- **Custom rules**: Extend the registry with your own checks
- **Consistent standards**: Enforce the same rules across all repositories
- **Audit trail**: Generate HTML reports for compliance documentation

---

## 💖 Support Development

If Warden-AI saves you time or catches a security issue before it reaches production:

[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-%F0%9F%92%96-brightgreen?style=for-the-badge&logo=github)](https://github.com/sponsors/warden-ai)

Or buy a copy on [Gumroad](https://warden-ai.gumroad.com) — every purchase funds new rules and features.

---

## 📄 License

MIT License — free for personal and commercial use.  
Copyright © 2026 Warden AI
