"""Security audit rules — detect vulnerabilities, secrets, and unsafe patterns."""

import re
from pathlib import Path
from typing import List, Dict, Callable, Optional

# ---------------------------------------------------------------------------
# Helper: regex-based line matcher
# ---------------------------------------------------------------------------

def _line_matches(content: str, patterns: List[str], context_lines: int = 0) -> List[Dict]:
    """Find all lines matching any of the given regex patterns."""
    findings = []
    compiled = [re.compile(p, re.IGNORECASE) for p in patterns]
    lines = content.splitlines()

    for lineno, line in enumerate(lines, 1):
        for pattern in compiled:
            match = pattern.search(line)
            if match:
                start = max(0, lineno - context_lines - 1)
                end = min(len(lines), lineno + context_lines)
                context = "\n".join(lines[start:end])

                findings.append({
                    "line": lineno,
                    "column": match.start() + 1,
                    "message": f"Matches pattern: {pattern.pattern[:60]}",
                    "context": context.strip(),
                })
                break  # One finding per line

    return findings


def _python_ast_check(content: str, file_path: Path) -> List[Dict]:
    """AST-based checks for Python files — detect unsafe code patterns."""
    findings = []

    if not content.strip():
        return findings

    try:
        tree = ast.parse(content, filename=str(file_path))
    except SyntaxError:
        return [{
            "line": 0,
            "message": "File contains syntax errors",
            "recommendation": "Fix syntax errors before deployment",
        }]

    for node in ast.walk(tree):
        # Detect eval/exec usage
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                findings.append({
                    "line": getattr(node, "lineno", 0),
                    "message": f"Use of `{node.func.id}()` — can lead to code injection",
                    "recommendation": "Replace with safer alternatives like `ast.literal_eval()`",
                })

        # Detect hardcoded passwords
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and any(
                    kw in target.id.lower() for kw in ["password", "passwd", "secret", "api_key", "apikey", "token"]
                ):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and node.value.value:
                        findings.append({
                            "line": getattr(node, "lineno", 0),
                            "message": f"Possible hardcoded credential in variable '{target.id}'",
                            "recommendation": "Use environment variables or a secrets manager",
                        })

    return findings


def _check_secret_patterns(content: str, file_path: Path) -> List[Dict]:
    """Find potential secrets, tokens, and API keys in code."""
    patterns = [
        # AWS keys
        r'(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])',
        # GitHub tokens
        r'ghp_[A-Za-z0-9]{36}',
        r'gho_[A-Za-z0-9]{36}',
        r'github_pat_[A-Za-z0-9]{22,}',
        # Generic API keys
        r'(?i)(api[_-]?key|apikey|secret[_-]?key|secretkey)["\s:=]+\s*["\'][A-Za-z0-9_\-]{16,}["\']',
        # Discord tokens
        r'(?i)(discord)["\s:=]+\s*["\'](?:mfa\.)?[A-Za-z0-9_\-\.]{24,}["\']',
        # Slack tokens
        r'xox[baprs]-[A-Za-z0-9\-]{10,}',
        # Stripe keys
        r'(?i)sk_live_[0-9a-zA-Z]{24,}',
        r'(?i)pk_live_[0-9a-zA-Z]{24,}',
        # Generic token (high entropy strings)
        r'(?i)(token|bearer)["\s:=]+\s*["\'][A-Za-z0-9_\-\.=]{20,}["\']',
    ]

    return _line_matches(content, patterns)


def _check_sql_injection(content: str, file_path: Path) -> List[Dict]:
    """Detect raw SQL queries using string concatenation — SQL injection risk."""
    patterns = [
        r'(?i)(execute|query|raw)\(.*["\'][^"\']*["\']\s*[%+]',
        r'(?i)(execute|query|raw)\(.*f["\'].*\{.*\}.*["\']',
        r'(?i)(\.format\(|%\(|f["\'].*\{).*\b(select|insert|update|delete|drop)\b',
    ]
    return _line_matches(content, patterns, context_lines=1)


def _check_command_injection(content: str, file_path: Path) -> List[Dict]:
    """Detect unsafe command execution patterns (shell=True, os.system, subprocess)."""
    patterns = [
        r'(?i)(subprocess|Popen)\(.*shell\s*=\s*True',
        r'(?i)os\.system\(',
        r'(?i)os\.popen\(',
        r'(?i)exec\(["\']',
        r'(?i)eval\(["\']',
        r'(?i)__import__\(',
        r'(?i)compile\(.*["\']',
    ]
    return _line_matches(content, patterns)


def _check_insecure_dependencies(content: str, file_path: Path) -> List[Dict]:
    """Check for pinned dependency versions and known dangerous packages."""
    findings = []

    # Check requirements.txt / Pipfile / pyproject.toml
    if file_path.name in ("requirements.txt", "Pipfile", "Pipfile.lock"):
        pinned_patterns = [
            r'[><=]=?\s*[\d\.]+\s*$',
        ]
        has_pinned = any(re.search(p, line) for line in content.splitlines() if line.strip() and not line.startswith(("#", "-")))
        if not has_pinned:
            findings.append({
                "line": 1,
                "message": "Dependencies are not pinned to specific versions",
                "recommendation": "Pin all dependency versions to ensure reproducible builds",
            })

        for lineno, line in enumerate(content.splitlines(), 1):
            if line.strip().lower().startswith("pytz"):
                findings.append({
                    "line": lineno,
                    "message": "Consider using `zoneinfo` (Python 3.9+) instead of pytz",
                    "recommendation": "Replace pytz with zoneinfo from the standard library",
                })

    # Check package.json for dangerous packages
    if file_path.name == "package.json":
        if '"devDependencies"' in content:
            findings.append({
                "line": 1,
                "message": "Package.json may have vulnerabilities in dependencies",
                "recommendation": "Run `npm audit` or `yarn audit` to check for known vulnerabilities",
            })

    return findings


def _check_debug_code(content: str, file_path: Path) -> List[Dict]:
    """Find leftover debug/print statements that shouldn't be in production."""
    patterns = [
        r'(?i)(console\.log|console\.debug|console\.dir)\s*\(',
        r'(?i)(print\(|pprint\(|pprint\.pprint)\s*',
        r'(?i)(#\s*TODO|#\s*FIXME|#\s*HACK|#\s*XXX|#\s*FIX)',
        r'(?i)pdb\.set_trace\(',
        r'(?i)breakpoint\s*\(\s*\)',
        r'(?i)debugger;',
        r'(?i)import ipdb',
        r'(?i)import pdb',
    ]
    return _line_matches(content, patterns)


def _check_hardcoded_hosts(content: str, file_path: Path) -> List[Dict]:
    """Find hardcoded IP addresses and host URLs that should be configured."""
    # Skip generated/lock files
    if file_path.suffix in (".lock", ".svg", ".png", ".jpg", ".ico"):
        return []

    # Only check source files, not generated ones
    if not file_path.suffix in (".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rs", ".java", ".rb", ".php", ".env", ".cfg", ".conf"):
        return []

    patterns = [
        r'(?i)(localhost|127\.0\.0\.1|0\.0\.0\.0)["\']?\s*$',
    ]
    return _line_matches(content, patterns, context_lines=0)


# ---------------------------------------------------------------------------
# Rule definitions
# ---------------------------------------------------------------------------

SECURITY_RULES = [
    {
        "id": "WRN-SEC-001",
        "name": "Hardcoded Secrets Detection",
        "severity": "critical",
        "category": "Security",
        "description": "Detects hardcoded API keys, tokens, passwords, and other secrets in code",
        "recommendation": "Move secrets to environment variables or a secrets manager (e.g., HashiCorp Vault, AWS Secrets Manager)",
        "applies_to": ["*.py", "*.js", "*.ts", "*.jsx", "*.tsx", "*.env", "*.yml", "*.yaml", "*.json", "*.sh"],
        "check": _check_secret_patterns,
    },
    {
        "id": "WRN-SEC-002",
        "name": "SQL Injection Vulnerability",
        "severity": "critical",
        "category": "Security",
        "description": "Detects raw SQL query construction via string concatenation or formatting",
        "recommendation": "Use parameterized queries (e.g., `cursor.execute(sql, params)`) or an ORM",
        "applies_to": ["*.py", "*.php", "*.rb", "*.java", "*.go", "*.js", "*.ts"],
        "check": _check_sql_injection,
    },
    {
        "id": "WRN-SEC-003",
        "name": "Command Injection Risk",
        "severity": "high",
        "category": "Security",
        "description": "Detects unsafe command execution patterns that could lead to RCE",
        "recommendation": "Avoid shell=True and os.system(); use `subprocess.run()` with a list of arguments",
        "applies_to": ["*.py", "*.php", "*.rb", "*.java", "*.go", "*.sh", "*.bash"],
        "check": _check_command_injection,
    },
    {
        "id": "WRN-SEC-004",
        "name": "Insecure Python Code Execution",
        "severity": "critical",
        "category": "Security",
        "description": "Detects eval(), exec(), and compile() calls that allow arbitrary code execution",
        "recommendation": "Replace with safer alternatives; use ast.literal_eval() for safe expression parsing",
        "applies_to": ["*.py"],
        "check": _python_ast_check,
    },
    {
        "id": "WRN-SEC-005",
        "name": "Unpinned Dependencies",
        "severity": "medium",
        "category": "Security",
        "description": "Dependencies without version pins can introduce supply-chain vulnerabilities",
        "recommendation": "Pin all dependencies to specific versions in requirements.txt, Pipfile, or pyproject.toml",
        "applies_to": ["requirements.txt", "Pipfile", "Pipfile.lock", "package.json"],
        "check": _check_insecure_dependencies,
    },
    {
        "id": "WRN-SEC-006",
        "name": "Debug Code in Production",
        "severity": "medium",
        "category": "Security",
        "description": "Leftover debug statements, breakpoints, and TODO markers in production code",
        "recommendation": "Remove debug statements and console logs before deploying to production",
        "applies_to": ["*.py", "*.js", "*.ts", "*.jsx", "*.tsx", "*.php", "*.rb"],
        "check": _check_debug_code,
    },
    {
        "id": "WRN-SEC-007",
        "name": "Hardcoded Host References",
        "severity": "low",
        "category": "Security",
        "description": "Hardcoded localhost or IP address references that should be configurable",
        "recommendation": "Use environment variables or config files for host/port configuration",
        "applies_to": ["*.py", "*.js", "*.ts", "*.go", "*.rs", "*.env", "*.cfg", "*.conf"],
        "check": _check_hardcoded_hosts,
    },
]
