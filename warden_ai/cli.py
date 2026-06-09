"""Warden-AI CLI — audit your codebase from the terminal."""

import os
import sys
import json
from pathlib import Path
from datetime import datetime

import click
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.panel import Panel
from rich.markdown import Markdown

from warden_ai.scanner import CodeScanner
from warden_ai.reporter import ReportBuilder

console = Console()
CONTEXT_SETTINGS = dict(help_option_names=["-h", "--help"])


@click.group(context_settings=CONTEXT_SETTINGS)
@click.version_option(version="1.0.0", prog_name="Warden-AI")
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose output")
@click.option("--config", "-c", type=click.Path(exists=True), help="Path to config file")
@click.pass_context
def cli(ctx, verbose, config):
    """🔍 Warden-AI — AI-powered code audit toolkit.

    Scan, analyze, and harden your codebase with production-grade
    security rules and quality checks.
    """
    ctx.ensure_object(dict)
    ctx.obj["verbose"] = verbose
    ctx.obj["config"] = config


@cli.command()
@click.argument("path", type=click.Path(exists=True), default=".")
@click.option("--output", "-o", type=click.Choice(["rich", "json", "sarif", "html"]),
              default="rich", help="Output format")
@click.option("--severity", "-s", type=click.Choice(["low", "medium", "high", "critical"]),
              default="low", help="Minimum severity to report")
@click.option("--rules", "-r", multiple=True, help="Specific rule IDs to run")
@click.option("--exclude", "-e", multiple=True, help="Glob patterns to exclude")
@click.option("--ci", is_flag=True, help="CI mode — exits non-zero on findings")
@click.pass_context
def audit(ctx, path, output, severity, rules, exclude, ci):
    """Run a full code audit on PATH (default: current directory)."""
    severity_map = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    min_level = severity_map.get(severity, 0)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("[cyan]Scanning codebase...", total=None)

        scanner = CodeScanner(
            path=path,
            min_severity=min_level,
            rule_ids=list(rules) if rules else None,
            exclude_patterns=list(exclude) if exclude else [],
            verbose=ctx.obj.get("verbose", False),
        )
        findings = scanner.scan()
        progress.update(task, completed=True)

    count = len(findings)
    severity_counts = {}
    for f in findings:
        sev = f.get("severity", "unknown")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    if output == "rich" or output == "html":
        _display_rich_report(findings, severity_counts, path)
    elif output == "json":
        report = {
            "tool": "warden-ai",
            "version": "1.0.0",
            "scan_time": datetime.utcnow().isoformat(),
            "target": path,
            "summary": {"total": count, **severity_counts},
            "findings": findings,
        }
        print(json.dumps(report, indent=2, default=str))
    elif output == "sarif":
        _output_sarif(findings, path)

    # Build HTML report if requested
    if output == "html":
        builder = ReportBuilder(findings, severity_counts)
        html = builder.build_html(path)
        report_path = Path.cwd() / "warden-report.html"
        report_path.write_text(html, encoding="utf-8")
        console.print(f"\n[bold green]✔ Report saved:[/] {report_path}")

    console.print(f"\n[bold]Summary:[/] {count} finding(s) found")
    for sev in ["critical", "high", "medium", "low"]:
        if sev in severity_counts:
            console.print(f"  [{_severity_color(sev)}]{sev.capitalize()}:[/] {severity_counts[sev]}")

    if ci and count > 0:
        console.print("\n[bold red]✖ CI check failed — findings detected[/]")
        raise SystemExit(1)


@cli.command()
@click.argument("path", type=click.Path(exists=True), default=".")
@click.option("--output", "-o", type=click.Choice(["rich", "json"]), default="rich")
@click.pass_context
def quick(ctx, path, output):
    """Quick scan — runs only critical and high severity rules."""
    ctx.invoke(audit, path=path, output=output, severity="high")


@cli.command("list-rules")
def list_rules():
    """List all available audit rules with descriptions."""
    from warden_ai.rules import RULE_REGISTRY

    table = Table(title="Available Warden-AI Rules", title_style="bold cyan")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Severity", style="yellow")
    table.add_column("Category", style="green")
    table.add_column("Description")

    for rule in sorted(RULE_REGISTRY, key=lambda r: (r["severity"], r["id"])):
        table.add_row(
            rule["id"],
            rule["severity"].capitalize(),
            rule["category"],
            rule["description"],
        )

    console.print(table)
    console.print(f"\n[dim]Total rules: {len(RULE_REGISTRY)}[/]")


@cli.command()
def init():
    """Generate a .warden.yml config file in the current directory."""
    config_path = Path.cwd() / ".warden.yml"
    if config_path.exists():
        console.print(f"[yellow]⚠ .warden.yml already exists at {config_path}[/]")
        return

    template = """# Warden-AI Configuration
# Generated by `warden init`

strict_mode: true
max_severity: critical
exclude:
  - "*.min.js"
  - "vendor/**"
  - "node_modules/**"
  - "__pycache__/**"

rules:
  enabled:
    - WRN-SEC-001
    - WRN-SEC-002
    - WRN-SEC-003
    - WRN-SEC-004
    - WRN-SEC-005
    - WRN-QLT-001
    - WRN-QLT-002
  disabled: []

reporting:
  format: rich
  output_dir: ./warden-reports
"""
    config_path.write_text(template, encoding="utf-8")
    console.print(f"[bold green]✔ Created[/] {config_path}")
    console.print("Run [bold]warden audit[/] to scan your codebase.")


def _display_rich_report(findings, severity_counts, path):
    """Render findings in the terminal using rich."""
    if not findings:
        console.print(Panel("[bold green]✨ No issues found! Your code passes all checks.[/]",
                            title="Warden-AI Audit", border_style="green"))
        return

    console.print(Panel(f"[bold]Warden-AI Audit Report[/]\nTarget: {path}",
                        border_style="cyan"))
    console.print(f"Total: {len(findings)} finding(s)", style="bold")

    for idx, finding in enumerate(findings, 1):
        sev = finding.get("severity", "low")
        color = _severity_color(sev)
        rule_id = finding.get("rule_id", "N/A")
        file_path = finding.get("file", "unknown")
        line = finding.get("line", "")
        msg = finding.get("message", "")
        recommendation = finding.get("recommendation", "")

        header = f"[bold {color}][{idx}/{len(findings)}][/] [{color}]{sev.upper()}[/] {rule_id} — {file_path}"
        if line:
            header += f":{line}"

        console.print(f"\n{header}")
        console.print(f"  {msg}")
        if recommendation:
            console.print(f"  [dim]→ Fix: {recommendation}[/]")

    console.print(f"\n[bold]Breakdown:[/]")
    for sev in ["critical", "high", "medium", "low"]:
        if sev in severity_counts:
            console.print(f"  [{_severity_color(sev)}]{sev.capitalize()}:[/] {severity_counts[sev]}")


def _output_sarif(findings, path):
    """Generate SARIF-compatible output for GitHub/VS Code integration."""
    log = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Warden-AI", "version": "1.0.0"}},
            "results": []
        }]
    }
    for f in findings:
        log["runs"][0]["results"].append({
            "ruleId": f["rule_id"],
            "level": "error" if f["severity"] in ("critical", "high") else "warning",
            "message": {"text": f["message"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": {"startLine": f.get("line", 0)}
                }
            }]
        })
    print(json.dumps(log, indent=2))


def _severity_color(severity):
    mapping = {"critical": "red", "high": "yellow", "medium": "blue", "low": "cyan"}
    return mapping.get(severity, "white")


if __name__ == "__main__":
    cli()
