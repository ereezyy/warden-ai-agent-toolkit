"""Core scanning engine — analyzes codebases against security and quality rules."""

import os
import re
import ast
import fnmatch
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Optional

from warden_ai.rules import RULE_REGISTRY


class CodeScanner:
    """Multi-threaded code scanner that checks files against registered rules."""

    SUPPORTED_EXTENSIONS = {
        ".py", ".js", ".ts", ".jsx", ".tsx", ".yml", ".yaml",
        ".json", ".env", ".sh", ".bash", ".dockerfile", ".ini",
        ".cfg", ".conf", ".toml", ".xml", ".html", ".php", ".rb",
        ".java", ".go", ".rs", ".swift", ".kt", ".scala",
    }

    def __init__(
        self,
        path: str,
        min_severity: int = 0,
        rule_ids: Optional[List[str]] = None,
        exclude_patterns: Optional[List[str]] = None,
        verbose: bool = False,
        max_workers: int = 8,
    ):
        self.path = Path(path)
        self.min_severity = min_severity
        self.rule_ids = rule_ids
        self.exclude_patterns = exclude_patterns or []
        self.verbose = verbose
        self.max_workers = max_workers

        # Filter rules
        self.active_rules = self._filter_rules()

    def _filter_rules(self):
        """Filter rules by ID and minimum severity."""
        severity_map = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        rules = RULE_REGISTRY

        if self.rule_ids:
            rules = [r for r in rules if r["id"] in self.rule_ids]

        rules = [
            r for r in rules
            if severity_map.get(r["severity"], 0) >= self.min_severity
        ]

        return rules

    def _should_exclude(self, file_path: Path) -> bool:
        """Check if a file matches any exclusion pattern."""
        rel = str(file_path.relative_to(self.path).as_posix())
        for pattern in self.exclude_patterns:
            if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(file_path.name, pattern):
                return True
        return False

    def _find_files(self) -> List[Path]:
        """Recursively find all supported files in the target path."""
        files = []
        if self.path.is_file():
            return [self.path]

        for root, dirs, fnames in os.walk(self.path):
            # Skip common non-source directories
            dirs[:] = [d for d in dirs if not d.startswith((".", "__")) and d not in (
                "node_modules", "venv", ".venv", "env", ".env", "dist",
                "build", ".git", ".svn", "vendor", ".eggs", "eggs"
            )]

            for fname in fnames:
                file_path = Path(root) / fname
                if file_path.suffix in self.SUPPORTED_EXTENSIONS:
                    if not self._should_exclude(file_path):
                        files.append(file_path)

        return files

    def scan(self) -> List[Dict]:
        """Run all active rules against the codebase. Returns list of findings."""
        files = self._find_files()
        findings = []

        if self.verbose:
            print(f"  Files to scan: {len(files)}")
            print(f"  Active rules: {len(self.active_rules)}")

        # Process each file with applicable rules
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = []
            for file_path in files:
                for rule in self.active_rules:
                    if self._rule_applies_to_file(rule, file_path):
                        futures.append(
                            executor.submit(self._check_file, file_path, rule)
                        )

            for future in as_completed(futures):
                result = future.result()
                if result:
                    findings.extend(result)

        # Sort by severity (critical first)
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings.sort(key=lambda f: severity_order.get(f.get("severity", "low"), 99))

        return findings

    def _rule_applies_to_file(self, rule: Dict, file_path: Path) -> bool:
        """Check if a rule applies to the given file based on extension or pattern."""
        applies_to = rule.get("applies_to", [])
        if not applies_to:
            return True  # Applies to everything

        ext = file_path.suffix.lower()
        for pattern in applies_to:
            if fnmatch.fnmatch(file_path.name, pattern) or fnmatch.fnmatch(ext, pattern):
                return True
        return False

    def _check_file(self, file_path: Path, rule: Dict) -> List[Dict]:
        """Apply a single rule to a single file."""
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            if self.verbose:
                print(f"  ⚠ Could not read {file_path}: {e}")
            return []

        findings = []
        checker = rule.get("check")

        if checker:
            try:
                result = checker(content, file_path)
                if result:
                    for match in result:
                        findings.append({
                            "rule_id": rule["id"],
                            "severity": rule["severity"],
                            "category": rule["category"],
                            "file": str(file_path),
                            "line": match.get("line", 0),
                            "column": match.get("column", 0),
                            "message": match.get("message", rule["description"]),
                            "recommendation": match.get("recommendation", rule.get("recommendation", "")),
                            "context": match.get("context", ""),
                        })
            except Exception as e:
                if self.verbose:
                    print(f"  ⚠ Rule {rule['id']} failed on {file_path}: {e}")

        return findings

    def generate_badge(self, findings: List[Dict]) -> str:
        """Generate a shields.io badge URL for the audit result."""
        if not findings:
            grade = "A"
            color = "brightgreen"
        else:
            critical = sum(1 for f in findings if f["severity"] == "critical")
            high = sum(1 for f in findings if f["severity"] == "high")
            total = len(findings)

            if critical > 0:
                grade = "F"
                color = "red"
            elif high > 0:
                grade = "D"
                color = "orange"
            elif total > 10:
                grade = "C"
                color = "yellow"
            elif total > 5:
                grade = "B"
                color = "yellowgreen"
            else:
                grade = "A"
                color = "brightgreen"

        return f"https://img.shields.io/badge/warden-{grade}-{color}"
