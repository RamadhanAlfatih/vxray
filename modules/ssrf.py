"""Server-Side Request Forgery (SSRF) detection."""

import re
from typing import List
from modules.base import BaseModule
from core.config import Finding


class SSRFModule(BaseModule):
    name = "ssrf"
    description = "Server-Side Request Forgery Detection"

    async def scan(self, url: str) -> List[Finding]:
        findings = []
        params = self._extract_params(url)
        if not params:
            return findings

        url_params = [p for p in params if any(
            kw in p.lower() for kw in
            ["url", "uri", "link", "src", "href", "path", "redirect",
             "next", "target", "dest", "destination", "rurl", "return",
             "fetch", "site", "html", "load", "feed", "host", "port",
             "proxy", "callback", "ping", "domain", "api", "endpoint"]
        )]

        test_params = url_params if url_params else list(params.keys())[:3]

        for param in test_params:
            finding = await self._test_ssrf(url, param)
            if finding:
                findings.append(finding)

        return findings

    async def _test_ssrf(self, url: str, param: str) -> Finding | None:
        """Test for SSRF using external canary."""
        # Test with example.com (safe external target)
        payloads = [
            ("http://example.com", "<h1>Example Domain</h1>", "direct"),
            ("http://127.0.0.1:80", None, "localhost"),
            ("http://[::1]", None, "ipv6_localhost"),
            ("http://0x7f000001", None, "hex_ip"),
            ("http://017700000001", None, "octal_ip"),
            ("http://169.254.169.254/latest/meta-data/", "ami-id", "aws_metadata"),
            ("http://metadata.google.internal/computeMetadata/v1/", None, "gcp_metadata"),
        ]

        for payload, expected_content, technique in payloads:
            test_url = self._replace_param(url, param, payload)
            resp = await self.http.get(test_url)

            if resp.error:
                continue

            # Check for example.com content
            if expected_content and expected_content in resp.text:
                return self._make_finding(
                    severity="high",
                    title=f"Server-Side Request Forgery ({technique})",
                    url=url,
                    description=f"SSRF detected in parameter '{param}'. The server fetches "
                                f"attacker-controlled URLs, potentially accessing internal services.",
                    evidence=f"Response contains content from {payload}",
                    param=param,
                    payload=payload,
                    remediation="Validate and whitelist allowed URLs/domains. Block internal IPs. "
                                "Use network-level controls to prevent internal access.",
                    cwe="CWE-918",
                    owasp="A01:2025 Broken Access Control",
                    cvss=7.5,
                )

            # Check if cloud metadata was accessed
            if technique in ("aws_metadata", "gcp_metadata"):
                if resp.status == 200 and len(resp.text) > 10:
                    return self._make_finding(
                        severity="critical",
                        title=f"SSRF - Cloud Metadata Access ({technique})",
                        url=url,
                        description=f"SSRF allows access to cloud instance metadata via '{param}'. "
                                    f"This can expose IAM credentials, API keys, and infrastructure details.",
                        evidence=resp.text[:200],
                        param=param,
                        payload=payload,
                        remediation="Block access to metadata endpoints (169.254.169.254). "
                                    "Use IMDSv2 on AWS. Implement URL validation.",
                        cwe="CWE-918",
                        owasp="A01:2025 Broken Access Control",
                        cvss=9.1,
                    )

        return None
