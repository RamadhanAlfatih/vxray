"""Scan configuration and data models."""

from dataclasses import dataclass, field
from typing import List, Dict, Optional
from enum import Enum
import json
from datetime import datetime


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class ScanConfig:
    target_url: str
    modules: List[str] = field(default_factory=list)
    crawl_depth: int = 3
    max_urls: int = 200
    timeout: int = 15
    delay: float = 0.1
    threads: int = 10
    js_crawl: bool = False
    stealth: bool = False
    subdomain_scan: bool = False
    scope: str = "strict"
    custom_headers: Dict[str, str] = field(default_factory=dict)
    cookies: str = ""
    proxy: str = ""
    user_agent: str = ""
    verify_ssl: bool = True
    verbose: bool = False
    quiet: bool = False
    scan_mode: str = "normal"  # passive, normal, aggressive


@dataclass
class Finding:
    """A single vulnerability finding."""
    module: str
    severity: str  # critical, high, medium, low, info
    title: str
    url: str
    description: str
    evidence: str = ""
    param: str = ""
    payload: str = ""
    remediation: str = ""
    cwe: str = ""
    owasp: str = ""
    cvss: float = 0.0
    references: List[str] = field(default_factory=list)
    timestamp: str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()

    def to_dict(self) -> dict:
        return {
            "module": self.module,
            "severity": self.severity,
            "title": self.title,
            "url": self.url,
            "description": self.description,
            "evidence": self.evidence,
            "param": self.param,
            "payload": self.payload,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "cvss": self.cvss,
            "references": self.references,
            "timestamp": self.timestamp,
        }

    @property
    def severity_icon(self) -> str:
        icons = {
            "critical": "🔴",
            "high": "🟠",
            "medium": "🟡",
            "low": "🔵",
            "info": "⚪",
        }
        return icons.get(self.severity, "⚪")


@dataclass
class TechInfo:
    """Detected technology."""
    name: str
    version: str = ""
    category: str = ""
    confidence: int = 100


@dataclass
class ScanResults:
    """Complete scan results."""
    target: str
    start_time: str = ""
    end_time: str = ""
    urls_crawled: int = 0
    subdomains: List[str] = field(default_factory=list)
    technologies: List[TechInfo] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    crawled_urls: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def __post_init__(self):
        if not self.start_time:
            self.start_time = datetime.now().isoformat()

    def add_finding(self, finding: Finding):
        # Deduplicate
        for existing in self.findings:
            if (existing.module == finding.module
                    and existing.url == finding.url
                    and existing.title == finding.title
                    and existing.param == finding.param):
                return
        self.findings.append(finding)

    @property
    def severity_counts(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "urls_crawled": self.urls_crawled,
            "subdomains": self.subdomains,
            "technologies": [{"name": t.name, "version": t.version, "category": t.category} for t in self.technologies],
            "findings": [f.to_dict() for f in self.findings],
            "severity_summary": self.severity_counts,
            "total_findings": len(self.findings),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)
