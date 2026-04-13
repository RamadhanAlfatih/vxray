"""JWT Misconfiguration detection."""

import re
import json
import base64
from typing import List
from modules.base import BaseModule
from core.config import Finding


class JWTModule(BaseModule):
    name = "jwt"
    description = "JWT Misconfiguration Detection"

    async def scan(self, url: str) -> List[Finding]:
        findings = []

        resp = await self.http.get(url, cache=True)
        if resp.error:
            return findings

        # Find JWTs in response headers and body
        jwts = self._find_jwts(resp)

        for jwt_token in jwts:
            jwt_findings = self._analyze_jwt(jwt_token, url)
            findings.extend(jwt_findings)

        return findings

    def _find_jwts(self, resp) -> List[str]:
        """Find JWT tokens in response."""
        jwts = []
        jwt_pattern = r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'

        # Check headers
        for header_name in ["authorization", "set-cookie", "x-auth-token", "x-access-token"]:
            value = resp.headers.get(header_name, "")
            matches = re.findall(jwt_pattern, value)
            jwts.extend(matches)

        # Check body
        matches = re.findall(jwt_pattern, resp.text)
        jwts.extend(matches)

        return list(set(jwts))

    def _analyze_jwt(self, token: str, url: str) -> List[Finding]:
        """Analyze a JWT for misconfigurations."""
        findings = []
        parts = token.split(".")
        if len(parts) != 3:
            return findings

        try:
            header_b64 = parts[0] + "=" * (4 - len(parts[0]) % 4)
            header = json.loads(base64.urlsafe_b64decode(header_b64))

            payload_b64 = parts[1] + "=" * (4 - len(parts[1]) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))
        except Exception:
            return findings

        alg = header.get("alg", "")

        # Check alg: none
        if alg.lower() == "none" or alg == "":
            findings.append(self._make_finding(
                severity="critical",
                title="JWT: Algorithm None Accepted",
                url=url,
                description="JWT uses 'none' algorithm, meaning signatures are not verified. "
                            "An attacker can forge tokens with arbitrary claims.",
                evidence=f"JWT header: {json.dumps(header)}",
                remediation="Reject tokens with 'none' algorithm. Enforce specific algorithms server-side.",
                cwe="CWE-347",
                owasp="A07:2025 Authentication Failures",
                cvss=9.1,
            ))

        # Check for weak algorithms
        if alg in ("HS256", "HS384", "HS512"):
            findings.append(self._make_finding(
                severity="low",
                title=f"JWT: Symmetric Algorithm ({alg})",
                url=url,
                description=f"JWT uses symmetric algorithm {alg}. If the secret key is weak or shared, "
                            f"tokens can be forged. Consider using asymmetric algorithms (RS256/ES256).",
                evidence=f"Algorithm: {alg}",
                remediation="Use asymmetric algorithms (RS256, ES256) for better key management.",
                cwe="CWE-327",
                owasp="A04:2025 Cryptographic Failures",
                cvss=3.7,
            ))

        # Check for sensitive data in payload
        sensitive_keys = ["password", "passwd", "secret", "ssn", "credit_card", "cc_number", "api_key"]
        for key in sensitive_keys:
            if key in payload:
                findings.append(self._make_finding(
                    severity="high",
                    title="JWT: Sensitive Data in Payload",
                    url=url,
                    description=f"JWT payload contains sensitive field '{key}'. JWT payloads are "
                                f"base64-encoded (not encrypted) and readable by anyone.",
                    evidence=f"Sensitive key found: {key}",
                    remediation="Never store sensitive data in JWT payloads. Use encrypted JWE if needed.",
                    cwe="CWE-312",
                    owasp="A04:2025 Cryptographic Failures",
                    cvss=6.5,
                ))

        # Check for missing expiration
        if "exp" not in payload:
            findings.append(self._make_finding(
                severity="medium",
                title="JWT: Missing Expiration",
                url=url,
                description="JWT does not contain an expiration claim (exp). "
                            "Tokens without expiry are valid indefinitely if compromised.",
                evidence=f"JWT payload keys: {list(payload.keys())}",
                remediation="Always include 'exp' claim with a reasonable expiry time.",
                cwe="CWE-613",
                owasp="A07:2025 Authentication Failures",
                cvss=5.3,
            ))

        return findings
