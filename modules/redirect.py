"""Open Redirect detection."""

from typing import List
from urllib.parse import urlparse
from modules.base import BaseModule
from core.config import Finding


REDIRECT_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "/\\evil.com",
    "https://evil.com%2f%2f",
    "////evil.com",
    "https:///evil.com",
    "//%09/evil.com",
    "https://evil.com/.{target_domain}",
    "https://{target_domain}@evil.com",
    "https://evil.com#{target_domain}",
    "https://evil.com%00{target_domain}",
    "//evil%E3%80%82com",  # Fullwidth dot bypass
]


class OpenRedirectModule(BaseModule):
    name = "redirect"
    description = "Open Redirect Detection"

    async def scan(self, url: str) -> List[Finding]:
        findings = []
        params = self._extract_params(url)
        if not params:
            return findings

        redirect_params = [p for p in params if any(
            kw in p.lower() for kw in
            ["redirect", "url", "next", "return", "rurl", "dest",
             "destination", "redir", "redirect_uri", "redirect_url",
             "target", "link", "goto", "continue", "forward", "out",
             "callback", "path", "to", "ref", "site"]
        )]

        test_params = redirect_params if redirect_params else list(params.keys())[:2]
        target_domain = urlparse(self.config.target_url).hostname or ""

        for param in test_params:
            for payload_template in REDIRECT_PAYLOADS[:6]:
                payload = payload_template.replace("{target_domain}", target_domain)
                test_url = self._replace_param(url, param, payload)

                resp = await self.http.get(test_url, allow_redirects=False)
                if resp.error:
                    continue

                # Check for redirect to evil.com
                if resp.status in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location", "")
                    if "evil.com" in location:
                        findings.append(self._make_finding(
                            severity="medium",
                            title="Open Redirect",
                            url=url,
                            description=f"Open redirect via parameter '{param}'. An attacker can redirect "
                                        f"users to malicious sites for phishing attacks.",
                            evidence=f"Redirects to: {location}",
                            param=param,
                            payload=payload,
                            remediation="Validate redirect URLs against a whitelist. Use relative URLs only. "
                                        "Never redirect to user-supplied external URLs.",
                            cwe="CWE-601",
                            owasp="A01:2025 Broken Access Control",
                            cvss=4.7,
                        ))
                        break

                # Check meta refresh
                if "evil.com" in resp.text and "refresh" in resp.text.lower():
                    findings.append(self._make_finding(
                        severity="medium",
                        title="Open Redirect (Meta Refresh)",
                        url=url,
                        description=f"Open redirect via meta refresh tag in parameter '{param}'.",
                        evidence=f"Response contains redirect to evil.com",
                        param=param,
                        payload=payload,
                        remediation="Validate redirect destinations server-side.",
                        cwe="CWE-601",
                        owasp="A01:2025 Broken Access Control",
                        cvss=4.7,
                    ))
                    break

        return findings
