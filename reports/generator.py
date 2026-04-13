"""Report generator for HTML, JSON, and Markdown output."""

import json
import html
from datetime import datetime
from typing import Optional

from core.config import ScanResults, ScanConfig


class ReportGenerator:
    """Generate scan reports in multiple formats."""

    def __init__(self, results: ScanResults, config: ScanConfig, elapsed: float):
        self.results = results
        self.config = config
        self.elapsed = elapsed

    def save_json(self, path: str):
        """Save JSON report."""
        report = self.results.to_dict()
        report["scan_config"] = {
            "modules": self.config.modules,
            "crawl_depth": self.config.crawl_depth,
            "max_urls": self.config.max_urls,
            "elapsed_seconds": round(self.elapsed, 2),
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

    def save_markdown(self, path: str):
        """Save Markdown report."""
        counts = self.results.severity_counts
        lines = [
            f"# VXRay Scan Report",
            f"",
            f"**Target:** {self.results.target}",
            f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"**Duration:** {self.elapsed:.1f}s",
            f"**URLs Crawled:** {self.results.urls_crawled}",
            f"",
            f"## Summary",
            f"",
            f"| Severity | Count |",
            f"|----------|-------|",
            f"| Critical | {counts['critical']} |",
            f"| High | {counts['high']} |",
            f"| Medium | {counts['medium']} |",
            f"| Low | {counts['low']} |",
            f"| Info | {counts['info']} |",
            f"| **Total** | **{len(self.results.findings)}** |",
            f"",
        ]

        if self.results.technologies:
            lines.append("## Technologies Detected")
            lines.append("")
            for tech in self.results.technologies:
                lines.append(f"- {tech.name}")
            lines.append("")

        # Group findings by severity
        for severity in ["critical", "high", "medium", "low", "info"]:
            severity_findings = [f for f in self.results.findings if f.severity == severity]
            if not severity_findings:
                continue

            lines.append(f"## {severity.upper()} Findings")
            lines.append("")

            for i, f in enumerate(severity_findings, 1):
                lines.append(f"### {i}. {f.title}")
                lines.append(f"")
                lines.append(f"- **URL:** {f.url}")
                lines.append(f"- **Module:** {f.module}")
                if f.param:
                    lines.append(f"- **Parameter:** {f.param}")
                if f.cwe:
                    lines.append(f"- **CWE:** {f.cwe}")
                if f.owasp:
                    lines.append(f"- **OWASP:** {f.owasp}")
                lines.append(f"")
                lines.append(f"{f.description}")
                lines.append(f"")
                if f.evidence:
                    lines.append(f"**Evidence:** `{f.evidence[:200]}`")
                    lines.append(f"")
                if f.remediation:
                    lines.append(f"**Remediation:** {f.remediation}")
                    lines.append(f"")
                lines.append("---")
                lines.append("")

        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

    def save_html(self, path: str):
        """Save HTML report."""
        counts = self.results.severity_counts
        total = len(self.results.findings)

        severity_colors = {
            "critical": "#dc2626",
            "high": "#ea580c",
            "medium": "#d97706",
            "low": "#2563eb",
            "info": "#6b7280",
        }

        findings_html = ""
        for f in sorted(self.results.findings, key=lambda x: ["critical","high","medium","low","info"].index(x.severity)):
            color = severity_colors.get(f.severity, "#6b7280")
            findings_html += f"""
            <div class="finding" style="border-left: 4px solid {color};">
                <div class="finding-header">
                    <span class="severity-badge" style="background:{color};">{html.escape(f.severity.upper())}</span>
                    <span class="finding-title">{html.escape(f.title)}</span>
                </div>
                <div class="finding-body">
                    <p><strong>URL:</strong> <a href="{html.escape(f.url)}" target="_blank">{html.escape(f.url)}</a></p>
                    <p><strong>Module:</strong> {html.escape(f.module)}</p>
                    {"<p><strong>Parameter:</strong> <code>" + html.escape(f.param) + "</code></p>" if f.param else ""}
                    <p>{html.escape(f.description)}</p>
                    {"<p><strong>Evidence:</strong> <code>" + html.escape(f.evidence[:300]) + "</code></p>" if f.evidence else ""}
                    {"<p><strong>Payload:</strong> <code>" + html.escape(f.payload[:200]) + "</code></p>" if f.payload else ""}
                    {"<p><strong>Remediation:</strong> " + html.escape(f.remediation) + "</p>" if f.remediation else ""}
                    {"<p><strong>CWE:</strong> " + html.escape(f.cwe) + " | <strong>OWASP:</strong> " + html.escape(f.owasp) + "</p>" if f.cwe else ""}
                </div>
            </div>"""

        tech_html = ""
        if self.results.technologies:
            tech_list = ", ".join(html.escape(t.name) for t in self.results.technologies)
            tech_html = f'<p><strong>Technologies:</strong> {tech_list}</p>'

        report_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VXRay Scan Report - {html.escape(self.results.target)}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
               background: #0f172a; color: #e2e8f0; line-height: 1.6; padding: 2rem; }}
        .container {{ max-width: 1000px; margin: 0 auto; }}
        h1 {{ font-size: 2rem; margin-bottom: 0.5rem; color: #38bdf8; }}
        .subtitle {{ color: #94a3b8; margin-bottom: 2rem; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
                  gap: 1rem; margin-bottom: 2rem; }}
        .stat-card {{ background: #1e293b; border-radius: 8px; padding: 1.25rem; text-align: center; }}
        .stat-value {{ font-size: 2rem; font-weight: 700; }}
        .stat-label {{ color: #94a3b8; font-size: 0.875rem; }}
        .severity-bar {{ display: flex; gap: 0.5rem; margin-bottom: 2rem; flex-wrap: wrap; }}
        .sev-item {{ background: #1e293b; border-radius: 6px; padding: 0.5rem 1rem;
                     display: flex; align-items: center; gap: 0.5rem; }}
        .sev-dot {{ width: 12px; height: 12px; border-radius: 50%; }}
        .finding {{ background: #1e293b; border-radius: 8px; margin-bottom: 1rem;
                    overflow: hidden; }}
        .finding-header {{ padding: 1rem 1.25rem; display: flex; align-items: center; gap: 0.75rem;
                          background: #1e293b; border-bottom: 1px solid #334155; }}
        .severity-badge {{ padding: 0.2rem 0.6rem; border-radius: 4px; color: white;
                          font-size: 0.7rem; font-weight: 700; letter-spacing: 0.05em; }}
        .finding-title {{ font-weight: 600; font-size: 1rem; }}
        .finding-body {{ padding: 1.25rem; color: #cbd5e1; }}
        .finding-body p {{ margin-bottom: 0.5rem; }}
        .finding-body code {{ background: #334155; padding: 0.15rem 0.4rem; border-radius: 3px;
                             font-size: 0.85rem; word-break: break-all; }}
        .finding-body a {{ color: #38bdf8; }}
        .tech-info {{ background: #1e293b; border-radius: 8px; padding: 1.25rem; margin-bottom: 2rem; }}
        .footer {{ text-align: center; color: #64748b; margin-top: 3rem; padding-top: 2rem;
                   border-top: 1px solid #1e293b; }}
    </style>
</head>
<body>
<div class="container">
    <h1>VXRay Scan Report</h1>
    <p class="subtitle">{html.escape(self.results.target)} &mdash; {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>

    <div class="stats">
        <div class="stat-card">
            <div class="stat-value" style="color:#dc2626;">{counts['critical']}</div>
            <div class="stat-label">Critical</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" style="color:#ea580c;">{counts['high']}</div>
            <div class="stat-label">High</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" style="color:#d97706;">{counts['medium']}</div>
            <div class="stat-label">Medium</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" style="color:#2563eb;">{counts['low']}</div>
            <div class="stat-label">Low</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" style="color:#6b7280;">{counts['info']}</div>
            <div class="stat-label">Info</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" style="color:#38bdf8;">{total}</div>
            <div class="stat-label">Total</div>
        </div>
    </div>

    <div class="stats">
        <div class="stat-card">
            <div class="stat-value" style="color:#38bdf8;">{self.results.urls_crawled}</div>
            <div class="stat-label">URLs Crawled</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" style="color:#38bdf8;">{self.elapsed:.1f}s</div>
            <div class="stat-label">Duration</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" style="color:#38bdf8;">{len(self.results.subdomains)}</div>
            <div class="stat-label">Subdomains</div>
        </div>
    </div>

    {f'<div class="tech-info">{tech_html}</div>' if tech_html else ''}

    <h2 style="margin-bottom:1rem; color:#f1f5f9;">Findings ({total})</h2>
    {findings_html if findings_html else '<p style="color:#94a3b8;">No vulnerabilities found.</p>'}

    <div class="footer">
        <p>Generated by VXRay v1.0.0 &mdash; Modern Web Vulnerability Scanner</p>
        <p>OWASP Top 10 2025 Compliant &bull; For authorized testing only</p>
    </div>
</div>
</body>
</html>"""

        with open(path, "w", encoding="utf-8") as f:
            f.write(report_html)
