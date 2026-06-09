"""Code quality audit rules — best practices, style, and maintainability."""

import re
import ast
from pathlib import Path
from typing import List, Dict


def _check_long_lines(content: str, file_path: Path) -> List[Dict]:
    """Find lines that exceed recommended length limits."""
    max_length = 120 if file_path.suffix in (".py", ".js", ".ts") else 200
    findings = []
    lines = content.splitlines()

    for lineno, line in enumerate(lines, 1):
        if len(line) > max_length and not line.startswith(("#", "//", "/*", "*", "--")):
            findings.append({
                "line": lineno,
                "column": 0,
                "message": f"Line exceeds {max_length} characters ({len(line)})",
                "recommendation": f"Break this line into multiple lines for better readability",
            })

    return findings


def _check_todo_comments(content: str, file_path: Path) -> List[Dict]:
    """Flag TODO/FIXME/HACK comments that represent unfinished work."""
    patterns = [
        r'(#|//|--|<!--|%|--)\s*(TODO|FIXME|HACK|XXX|FIX)\b',
    ]
    findings = []
    lines = content.splitlines()

    for lineno, line in enumerate(lines, 1):
        for pattern in patterns:
            match = re.search(pattern, line, re.IGNORECASE)
            if match:
                findings.append({
                    "line": lineno,
                    "column": match.start() + 1,
                    "message": f"Unresolved {match.group(2)} in code: {line.strip()[:80]}",
                    "recommendation": "Resolve before release or convert to a tracked issue",
                })
                break

    return findings


def _check_file_length(content: str, file_path: Path) -> List[Dict]:
    """Flag files that exceed recommended length thresholds."""
    lines = content.splitlines()
    threshold = 500

    if len(lines) > threshold:
        return [{
            "line": 1,
            "message": f"File is {len(lines)} lines long (recommended max: {threshold})",
            "recommendation": "Consider splitting into smaller modules for better maintainability",
        }]
    return []


def _check_duplicate_imports(content: str, file_path: Path) -> List[Dict]:
    """Detect duplicate import statements in Python files."""
    if file_path.suffix != ".py":
        return []

    try:
        tree = ast.parse(content, filename=str(file_path))
    except SyntaxError:
        return []

    imports = []
    findings = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name
                if name in imports:
                    findings.append({
                        "line": getattr(node, "lineno", 0),
                        "message": f"Duplicate import: '{name}'",
                        "recommendation": "Remove the duplicate import statement",
                    })
                imports.append(name)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                full = f"{module}.{alias.name}"
                if full in imports:
                    findings.append({
                        "line": getattr(node, "lineno", 0),
                        "message": f"Duplicate import: '{full}'",
                        "recommendation": "Remove the duplicate import statement",
                    })
                imports.append(full)

    return findings


def _check_unused_variables(content: str, file_path: Path) -> List[Dict]:
    """Check for unused variables and imports in Python files (basic static analysis)."""
    if file_path.suffix != ".py":
        return []

    try:
        tree = ast.parse(content, filename=str(file_path))
    except SyntaxError:
        return []

    # Collect defined names
    defined = set()
    used = set()
    findings = []

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            defined.add(node.name)
            # Arguments are used
            for arg in node.args.args:
                used.add(arg.arg)
        elif isinstance(node, ast.ClassDef):
            defined.add(node.name)
        elif isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Store):
                if not node.id.startswith("_"):
                    defined.add(node.id)
            elif isinstance(node.ctx, ast.Load):
                used.add(node.id)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    defined.add(target.id)

    # Variables defined but not used (excluding __init__ and common patterns)
    unused = defined - used
    for name in sorted(unused):
        if name.startswith("_") or name in ("self", "cls", "kwargs", "args"):
            continue

        # Find where it's defined
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == name:
                findings.append({
                    "line": getattr(node, "lineno", 0),
                    "message": f"Function '{name}' is defined but never used",
                    "recommendation": f"Remove '{name}' or add a TODO if it's for future use",
                })
                break
            elif isinstance(node, ast.ClassDef) and node.name == name:
                findings.append({
                    "line": getattr(node, "lineno", 0),
                    "message": f"Class '{name}' is defined but never used",
                    "recommendation": f"Remove '{name}' or add a TODO if it's for future use",
                })
                break

    return findings


def _check_missing_docstrings(content: str, file_path: Path) -> List[Dict]:
    """Check for missing docstrings on public modules, classes, and functions."""
    if file_path.suffix != ".py":
        return []

    try:
        tree = ast.parse(content, filename=str(file_path))
    except SyntaxError:
        return []

    findings = []

    # Check module-level docstring
    if not ast.get_docstring(tree):
        findings.append({
            "line": 1,
            "message": "Module is missing a docstring",
            "recommendation": "Add a module-level docstring describing the module's purpose",
        })

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # Skip private and dunder methods
            if node.name.startswith("__") and node.name.endswith("__"):
                continue
            if not ast.get_docstring(node):
                findings.append({
                    "line": getattr(node, "lineno", 0),
                    "message": f"Function '{node.name}' is missing a docstring",
                    "recommendation": "Add a docstring describing parameters, return values, and purpose",
                })
        elif isinstance(node, ast.ClassDef):
            if not ast.get_docstring(node):
                findings.append({
                    "line": getattr(node, "lineno", 0),
                    "message": f"Class '{node.name}' is missing a docstring",
                    "recommendation": "Add a class-level docstring describing the class's purpose",
                })

    return findings


# ---------------------------------------------------------------------------
# Quality rule definitions
# ---------------------------------------------------------------------------

QUALITY_RULES = [
    {
        "id": "WRN-QLT-001",
        "name": "Long Lines",
        "severity": "low",
        "category": "Quality",
        "description": "Lines exceeding the recommended character limit reduce readability",
        "recommendation": "Break long lines into multiple lines or use string concatenation",
        "applies_to": [],
        "check": _check_long_lines,
    },
    {
        "id": "WRN-QLT-002",
        "name": "Unresolved TODOs",
        "severity": "medium",
        "category": "Quality",
        "description": "Unresolved TODO, FIXME, HACK comments represent unfinished or incomplete work",
        "recommendation": "Address each TODO before release or convert to a GitHub issue",
        "applies_to": [],
        "check": _check_todo_comments,
    },
    {
        "id": "WRN-QLT-003",
        "name": "Excessive File Length",
        "severity": "low",
        "category": "Quality",
        "description": "Files that are too long are harder to maintain and understand",
        "recommendation": "Split large files into smaller, focused modules (aim for < 500 lines)",
        "applies_to": [],
        "check": _check_file_length,
    },
    {
        "id": "WRN-QLT-004",
        "name": "Duplicate Imports",
        "severity": "low",
        "category": "Quality",
        "description": "Duplicate import statements clutter the code and may hide dependency issues",
        "recommendation": "Consolidate imports into a single statement per module",
        "applies_to": ["*.py"],
        "check": _check_duplicate_imports,
    },
    {
        "id": "WRN-QLT-005",
        "name": "Unused Definitions",
        "severity": "medium",
        "category": "Quality",
        "description": "Functions, classes, or variables that are defined but never referenced",
        "recommendation": "Remove dead code or add a comment explaining why it exists",
        "applies_to": ["*.py"],
        "check": _check_unused_variables,
    },
    {
        "id": "WRN-QLT-006",
        "name": "Missing Documentation",
        "severity": "low",
        "category": "Quality",
        "description": "Public modules, classes, and functions should have docstrings",
        "recommendation": "Add descriptive docstrings following PEP 257 conventions",
        "applies_to": ["*.py"],
        "check": _check_missing_docstrings,
    },
]
