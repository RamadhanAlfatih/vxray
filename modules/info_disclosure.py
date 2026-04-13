"""Information Disclosure detection module."""

import re
from typing import List
from modules.base import BaseModule
from core.config import Finding


# Patterns for sensitive information in responses
INFO_PATTERNS = [
    # API Keys & Tokens
    {
        "name": "AWS Access Key",
        "pattern": r"(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}",
        "severity": "critical",
        "cwe": "CWE-312",
    },
    {
        "name": "AWS Secret Key",
        "pattern": r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key['\"\s:=]+[A-Za-z0-9/+=]{40}",
        "severity": "critical",
        "cwe": "CWE-312",
    },
    {
        "name": "Google API Key",
        "pattern": r"AIza[0-9A-Za-z_-]{35}",
        "severity": "high",
        "cwe": "CWE-312",
    },
    {
        "name": "GitHub Token",
        "pattern": r"gh[pousr]_[A-Za-z0-9_]{36,}",
        "severity": "critical",
        "cwe": "CWE-312",
    },
    {
        "name": "Slack Token",
        "pattern": r"xox[baprs]-[0-9A-Za-z-]+",
        "severity": "high",
        "cwe": "CWE-312",
    },
    {
        "name": "Private Key",
        "pattern": r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
        "severity": "critical",
        "cwe": "CWE-312",
    },
    # Database Credentials
    {
        "name": "Database Connection String",
        "pattern": r"(?i)(?:mysql|postgres|mongodb|redis|mssql):\/\/[^\s<>\"']+:[^\s<>\"']+@[^\s<>\"']+",
        "severity": "critical",
        "cwe": "CWE-312",
    },
    {
        "name": "Hardcoded Password",
        "pattern": r'(?i)(?:password|passwd|pwd)\s*[=:]\s*["\'][^"\'\s]{4,}["\']',
        "severity": "high",
        "cwe": "CWE-798",
    },
    # Email addresses
    {
        "name": "Email Addresses",
        "pattern": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        "severity": "info",
        "cwe": "CWE-200",
        "min_matches": 3,  # Only flag if multiple found
    },
    # Internal IPs
    {
        "name": "Internal IP Address",
        "pattern": r"(?:^|\s|[\"'=])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?:\s|[\"'<]|$)",
        "severity": "low",
        "cwe": "CWE-200",
    },
    # Debug / Stack traces
    {
        "name": "Stack Trace",
        "pattern": r"(?:Traceback \(most recent call last\)|at [\w.$]+\([\w]+\.java:\d+\)|Fatal error:.*on line \d+|Unhandled Exception)",
        "severity": "medium",
        "cwe": "CWE-209",
    },
    {
        "name": "SQL Error Message",
        "pattern": r"(?i)(?:SQL syntax|mysql_fetch|ORA-\d{5}|PostgreSQL.*ERROR|Microsoft OLE DB)",
        "severity": "medium",
        "cwe": "CWE-209",
    },
    # Source code / Debug info
    {
        "name": "Source Map File Reference",
        "pattern": r"//[#@]\s*sourceMappingURL=\S+\.map",
        "severity": "low",
        "cwe": "CWE-540",
    },
    {
        "name": "HTML Comment with Sensitive Info",
        "pattern": r"<!--\s*(?:TODO|FIXME|HACK|BUG|password|secret|key|token|admin|debug|test)[^>]{5,}-->",
        "severity": "low",
        "cwe": "CWE-615",
    },
    # Version disclosure
    {
        "name": "WordPress Version",
        "pattern": r'<meta name=["\']generator["\'] content=["\']WordPress ([\d.]+)',
        "severity": "info",
        "cwe": "CWE-200",
    },
]


class InfoDisclosureModule(BaseModule):
    name = "info"
    description = "Sensitive Information Disclosure Detection"

    async def scan(self, url: str) -> List[Finding]:
        findings = []

        resp = await self.http.get(url, cache=True)
        if resp.error:
            return findings

        for pattern_info in INFO_PATTERNS:
            matches = re.findall(pattern_info["pattern"], resp.text)
            min_matches = pattern_info.get("min_matches", 1)

            if len(matches) >= min_matches:
                # Deduplicate matches
                unique_matches = list(set(matches))[:5]

                # Redact sensitive values
                evidence = ", ".join(
                    self._redact(m) if pattern_info["severity"] in ("critical", "high") else m[:50]
                    for m in unique_matches
                )

                findings.append(self._make_finding(
                    severity=pattern_info["severity"],
                    title=f"Information Disclosure: {pattern_info['name']}",
                    url=url,
                    description=f"Found {len(matches)} instance(s) of {pattern_info['name']} in the response.",
                    evidence=evidence,
                    remediation="Remove sensitive information from responses. Use environment variables "
                                "for secrets. Implement proper error handling to prevent stack traces.",
                    cwe=pattern_info["cwe"],
                    owasp="A02:2025 Security Misconfiguration",
                ))

        return findings

    def _redact(self, value: str) -> str:
        """Redact sensitive values for safe display."""
        if len(value) <= 8:
            return value[:2] + "***"
        return value[:4] + "***" + value[-4:]
