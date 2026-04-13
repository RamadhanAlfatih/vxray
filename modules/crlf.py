"""CRLF Injection detection."""

from typing import List
from modules.base import BaseModule
from core.config import Finding


class CRLFModule(BaseModule):
    name = "crlf"
    description = "CRLF Injection / HTTP Response Splitting"

    async def scan(self, url: str) -> List[Finding]:
        findings = []
        params = self._extract_params(url)
        if not params:
            return findings

        rand = self._random_string(8)
        payloads = [
            f"%0d%0aX-VXRay-Test:{rand}",
            f"%0aX-VXRay-Test:{rand}",
            f"%0d%0a%0d%0a<vxray>{rand}</vxray>",
            f"\\r\\nX-VXRay-Test:{rand}",
            f"%E5%98%8A%E5%98%8DX-VXRay-Test:{rand}",  # Unicode CRLF
        ]

        for param in list(params.keys())[:3]:
            for payload in payloads:
                test_url = self._replace_param(url, param, payload)
                resp = await self.http.get(test_url, allow_redirects=False)
                if resp.error:
                    continue

                if f"x-vxray-test" in resp.headers and resp.headers.get("x-vxray-test") == rand:
                    findings.append(self._make_finding(
                        severity="medium",
                        title="CRLF Injection / HTTP Response Splitting",
                        url=url,
                        description=f"CRLF injection in parameter '{param}' allows injecting arbitrary HTTP headers.",
                        evidence=f"Injected header X-VXRay-Test: {rand} reflected in response",
                        param=param,
                        payload=payload,
                        remediation="Strip or encode CR/LF characters from user input before including in HTTP headers.",
                        cwe="CWE-113",
                        owasp="A05:2025 Injection",
                        cvss=6.1,
                    ))
                    break

                # Check if CRLF in body (response splitting)
                if f"<vxray>{rand}</vxray>" in resp.text:
                    findings.append(self._make_finding(
                        severity="high",
                        title="HTTP Response Splitting",
                        url=url,
                        description=f"HTTP response splitting via CRLF injection in parameter '{param}'.",
                        evidence=f"Injected HTML body content reflected",
                        param=param,
                        payload=payload,
                        remediation="Sanitize all CRLF sequences in user input.",
                        cwe="CWE-113",
                        owasp="A05:2025 Injection",
                        cvss=7.5,
                    ))
                    break

        return findings
