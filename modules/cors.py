"""CORS Misconfiguration detection."""

from typing import List
from urllib.parse import urlparse
from modules.base import BaseModule
from core.config import Finding


class CORSModule(BaseModule):
    name = "cors"
    description = "CORS Misconfiguration Detection"

    async def scan(self, url: str) -> List[Finding]:
        findings = []
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        # Test 1: Arbitrary origin reflection
        evil_origin = "https://evil.com"
        resp = await self.http.get(
            base_url,
            headers={"Origin": evil_origin},
        )
        if not resp.error:
            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "")

            if acao == evil_origin:
                severity = "high" if acac.lower() == "true" else "medium"
                findings.append(self._make_finding(
                    severity=severity,
                    title="CORS: Arbitrary Origin Reflection" + (" with Credentials" if acac else ""),
                    url=base_url,
                    description="The server reflects arbitrary Origin headers in Access-Control-Allow-Origin. "
                                + ("Combined with Allow-Credentials, this allows any site to steal authenticated data." if acac else ""),
                    evidence=f"ACAO: {acao}, ACAC: {acac}",
                    remediation="Whitelist specific allowed origins. Never reflect the Origin header blindly.",
                    cwe="CWE-942",
                    owasp="A02:2025 Security Misconfiguration",
                    cvss=7.5 if acac else 5.3,
                ))

            elif acao == "*" and acac.lower() == "true":
                findings.append(self._make_finding(
                    severity="medium",
                    title="CORS: Wildcard with Credentials",
                    url=base_url,
                    description="CORS allows all origins (*) with credentials. While browsers block this "
                                "combination, it indicates misconfiguration.",
                    evidence=f"ACAO: {acao}, ACAC: {acac}",
                    remediation="Use specific origins instead of wildcard when credentials are needed.",
                    cwe="CWE-942",
                    owasp="A02:2025 Security Misconfiguration",
                    cvss=5.3,
                ))

        # Test 2: Null origin
        resp2 = await self.http.get(base_url, headers={"Origin": "null"})
        if not resp2.error:
            acao2 = resp2.headers.get("access-control-allow-origin", "")
            if acao2 == "null":
                findings.append(self._make_finding(
                    severity="medium",
                    title="CORS: Null Origin Allowed",
                    url=base_url,
                    description="The server accepts 'null' as a valid origin. Sandboxed iframes and "
                                "data: URIs send null origin, enabling exploitation.",
                    evidence=f"ACAO: null",
                    remediation="Do not allow null origin in CORS configuration.",
                    cwe="CWE-942",
                    owasp="A02:2025 Security Misconfiguration",
                    cvss=5.3,
                ))

        # Test 3: Subdomain/prefix bypass
        target_domain = parsed.hostname
        bypass_origins = [
            f"https://evil-{target_domain}",
            f"https://{target_domain}.evil.com",
            f"https://not{target_domain}",
        ]
        for bypass in bypass_origins:
            resp3 = await self.http.get(base_url, headers={"Origin": bypass})
            if not resp3.error:
                acao3 = resp3.headers.get("access-control-allow-origin", "")
                if acao3 == bypass:
                    findings.append(self._make_finding(
                        severity="medium",
                        title="CORS: Origin Validation Bypass",
                        url=base_url,
                        description=f"CORS origin validation can be bypassed with '{bypass}'. "
                                    f"The server uses substring matching instead of exact domain comparison.",
                        evidence=f"Bypass origin '{bypass}' accepted. ACAO: {acao3}",
                        remediation="Use exact origin matching, not substring/prefix/suffix matching.",
                        cwe="CWE-942",
                        owasp="A02:2025 Security Misconfiguration",
                        cvss=5.3,
                    ))
                    break

        return findings
