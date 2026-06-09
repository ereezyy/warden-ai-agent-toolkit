"""Report builder — generates HTML, JSON, and Markdown audit reports."""

import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict


class ReportBuilder:
    """Generates formatted audit reports in multiple output formats."""

    def __init__(self, findings: List[Dict], severity_counts: Dict[str, int]):
        self.findings = findings
        self.severity_counts = severity_counts
        self.timestamp = datetime.utcnow().isoformat()

    def build_html(self, target_path: str) -> str:
        """Generate a standalone HTML audit report."""
        findings_json = json.dumps(self.findings, indent=2)

        severity_bars = ""
        bar_colors = {"critical": "#dc3545", "high": "#fd7e14",
                      "medium": "#ffc107", "low": "#17a2b8"}
        for sev in ["critical", "high", "medium", "low"]:
            count = self.severity_counts.get(sev, 0)
            if count > 0:
                bar_width = min(100, max(5, count * 5))
                severity_bars += f"""
                <div class="severity-bar">
                    <span class="sev-label">{sev.capitalize()}</span>
                    <div class="bar-bg"><div class="bar-fill" style="width:{bar_width}%;background:{bar_colors[sev]}"></div></div>
                    <span class="sev-count">{count}</span>
                </div>"""

        findings_rows = ""
        for f in self.findings:
            severity_colors = {"critical": "danger", "high": "warning",
                               "medium": "info", "low": "secondary"}
            sev_class = severity_colors.get(f.get("severity", "low"), "secondary")
            findings_rows += f"""
            <tr class="severity-{f.get('severity', 'low')}">
                <td><span class="badge badge-{sev_class}">{f.get('severity', 'N/A').upper()}</span></td>
                <td><code>{f.get('rule_id', 'N/A')}</code></td>
                <td>{f.get('category', 'N/A')}</td>
                <td class="file-cell"><code>{f.get('file', 'N/A')}</code>{f.get('line') and f':{f["line"]}' or ''}</td>
                <td>{f.get('message', '')}</td>
            </tr>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Warden-AI Audit Report</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Oxygen,Ubuntu,sans-serif; background: #f8f9fa; color: #333; padding: 20px; }}
.container {{ max-width: 1200px; margin: 0 auto; }}
.header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 10px; margin-bottom: 24px; }}
.header h1 {{ font-size: 28px; margin-bottom: 8px; }}
.header p {{ opacity: 0.9; }}
.summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 16px; margin-bottom: 24px; }}
.summary-card {{ background: white; padding: 20px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); text-align: center; }}
.summary-card .number {{ font-size: 32px; font-weight: bold; }}
.summary-card .label {{ color: #666; font-size: 14px; margin-top: 4px; }}
.severity-breakdown {{ background: white; padding: 20px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); margin-bottom: 24px; }}
.severity-bar {{ display: flex; align-items: center; margin: 8px 0; }}
.sev-label {{ width: 80px; font-weight: 600; }}
.bar-bg {{ flex: 1; height: 20px; background: #e9ecef; border-radius: 10px; margin: 0 12px; overflow: hidden; }}
.bar-fill {{ height: 100%; border-radius: 10px; transition: width 0.3s; }}
.sev-count {{ width: 40px; text-align: right; font-weight: 600; }}
table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
th {{ background: #f1f3f5; padding: 12px 16px; text-align: left; font-weight: 600; font-size: 12px; text-transform: uppercase; color: #666; border-bottom: 2px solid #dee2e6; }}
td {{ padding: 12px 16px; border-bottom: 1px solid #f1f3f5; }}
tr:hover {{ background: #f8f9fa; }}
.badge {{ display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
.badge-danger {{ background: #dc3545; color: white; }}
.badge-warning {{ background: #fd7e14; color: white; }}
.badge-info {{ background: #17a2b8; color: white; }}
.badge-secondary {{ background: #6c757d; color: white; }}
.file-cell {{ max-width: 400px; overflow: hidden; text-overflow: ellipsis; }}
code {{ background: #f1f3f5; padding: 2px 6px; border-radius: 3px; font-size: 13px; }}
.severity-critical td {{ border-left: 3px solid #dc3545; }}
.severity-high td {{ border-left: 3px solid #fd7e14; }}
.severity-medium td {{ border-left: 3px solid #ffc107; }}
.severity-low td {{ border-left: 3px solid #17a2b8; }}
.footer {{ text-align: center; color: #999; font-size: 13px; margin-top: 32px; padding: 16px; }}
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>🔍 Warden-AI Audit Report</h1>
        <p>Target: <strong>{target_path}</strong> &mdash; Scan completed: {self.timestamp}</p>
    </div>

    <div class="summary-grid">
        <div class="summary-card">
            <div class="number" style="color:#667eea">{len(self.findings)}</div>
            <div class="label">Total Findings</div>
        </div>
        <div class="summary-card">
            <div class="number" style="color:#dc3545">{self.severity_counts.get('critical', 0)}</div>
            <div class="label">Critical</div>
        </div>
        <div class="summary-card">
            <div class="number" style="color:#fd7e14">{self.severity_counts.get('high', 0)}</div>
            <div class="label">High</div>
        </div>
        <div class="summary-card">
            <div class="number" style="color:#ffc107">{self.severity_counts.get('medium', 0)}</div>
            <div class="label">Medium</div>
        </div>
        <div class="summary-card">
            <div class="number" style="color:#17a2b8">{self.severity_counts.get('low', 0)}</div>
            <div class="label">Low</div>
        </div>
    </div>

    {f'<div class="severity-breakdown"><h3>Severity Breakdown</h3>{severity_bars}</div>' if severity_bars else ''}

    <h3 style="margin-bottom: 12px;">Findings Detail</h3>
    <table>
        <thead>
            <tr>
                <th>Severity</th>
                <th>Rule</th>
                <th>Category</th>
                <th>File</th>
                <th>Message</th>
            </tr>
        </thead>
        <tbody>
            {findings_rows if findings_rows else '<tr><td colspan="5" style="text-align:center;padding:40px;color:#999;">✨ No issues found!</td></tr>'}
        </tbody>
    </table>

    <div class="footer">
        Generated by <strong>Warden-AI v1.0.0</strong> &mdash; <a href="https://warden-ai.dev">warden-ai.dev</a>
    </div>
</div>
</body>
</html>"""
