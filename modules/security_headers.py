"""Security Headers analysis module."""

import re
from typing import List
from modules.base import BaseModule
from core.config import Finding


# Required security headers and their analysis
SECURITY_HEADERS = {
    "strict-transport-security": {
        "title": "Missing HSTS Header",
        "severity": "medium",
        "description": "HTTP Strict Transport Security (HSTS) header is missing. "
                       "This allows man-in-the-middle attacks via SSL stripping.",
        "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'",
        "cwe": "CWE-319",
    },
    "content-security-policy": {
        "title": "Missing Content-Security-Policy",
        "severity": "medium",
        "description": "No Content-Security-Policy header. CSP prevents XSS, clickjacking, "
                       "and other code injection attacks.",
        "remediation": "Implement a strict CSP. Start with: Content-Security-Policy: default-src 'self'",
        "cwe": "CWE-693",
    },
    "x-content-type-options": {
        "title": "Missing X-Content-Type-Options",
        "severity": "low",
        "description": "X-Content-Type-Options header is missing. Browsers may MIME-sniff responses "
                       "away from the declared content-type, enabling XSS attacks.",
        "remediation": "Add 'X-Content-Type-Options: nosniff'",
        "cwe": "CWE-693",
    },
    "x-frame-options": {
        "title": "Missing X-Frame-Options",
        "severity": "medium",
        "description": "X-Frame-Options header is missing. The page can be embedded in iframes, "
                       "enabling clickjacking attacks.",
        "remediation": "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN'. Also use CSP frame-ancestors.",
        "cwe": "CWE-1021",
    },
    "permissions-policy": {
        "title": "Missing Permissions-Policy",
        "severity": "low",
        "description": "Permissions-Policy (formerly Feature-Policy) is missing. "
                       "Browser features like camera, microphone, geolocation are not restricted.",
        "remediation": "Add Permissions-Policy header to restrict browser features.",
        "cwe": "CWE-693",
    },
    "referrer-policy": {
        "title": "Missing Referrer-Policy",
        "severity": "low",
        "description": "No Referrer-Policy header. The browser may leak full URLs in the Referer header.",
        "remediation": "Add 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'",
        "cwe": "CWE-200",
    },
}

# Headers that should NOT be present
BAD_HEADERS = {
    "server": {
        "title": "Server Version Disclosure",
        "severity": "info",
        "check": lambda v: bool(re.search(r'[\d.]+', v)),
    },
    "x-powered-by": {
        "title": "Technology Disclosure (X-Powered-By)",
        "severity": "low",
    },
    "x-aspnet-version": {
        "title": "ASP.NET Version Disclosure",
        "severity": "low",
    },
    "x-aspnetmvc-version": {
        "title": "ASP.NET MVC Version Disclosure",
        "severity": "low",
    },
}


class SecurityHeadersModule(BaseModule):
    name = "headers"
    description = "Security Headers Analysis (OWASP A02:2025)"

    async def scan(self, url: str) -> List[Finding]:
        findings = []

        resp = await self.http.get(url, cache=True)
        if resp.error:
            return findings

        headers = resp.headers

        # Check for missing security headers
        for header_name, info in SECURITY_HEADERS.items():
            if header_name not in headers:
                findings.append(self._make_finding(
                    severity=info["severity"],
                    title=info["title"],
                    url=url,
                    description=info["description"],
                    remediation=info["remediation"],
                    cwe=info["cwe"],
                    owasp="A02:2025 Security Misconfiguration",
                ))

        # Check for bad/information-leaking headers
        for header_name, info in BAD_HEADERS.items():
            if header_name in headers:
                check_fn = info.get("check")
                if check_fn and not check_fn(headers[header_name]):
                    continue
                findings.append(self._make_finding(
                    severity=info["severity"],
                    title=info["title"],
                    url=url,
                    description=f"Header '{header_name}' exposes technology information: {headers[header_name]}",
                    evidence=f"{header_name}: {headers[header_name]}",
                    remediation=f"Remove or suppress the '{header_name}' header in production.",
                    cwe="CWE-200",
                    owasp="A02:2025 Security Misconfiguration",
                ))

        # CSP analysis if present
        csp = headers.get("content-security-policy", "")
        if csp:
            csp_findings = self._analyze_csp(csp, url)
            findings.extend(csp_findings)

        # HSTS analysis if present
        hsts = headers.get("strict-transport-security", "")
        if hsts:
            hsts_findings = self._analyze_hsts(hsts, url)
            findings.extend(hsts_findings)

        # Check for insecure cookies
        cookie_findings = self._analyze_cookies(headers, url)
        findings.extend(cookie_findings)

        return findings

    def _analyze_csp(self, csp: str, url: str) -> List[Finding]:
        """Analyze CSP header for weaknesses."""
        findings = []

        dangerous_directives = [
            ("'unsafe-inline'", "CSP allows inline scripts/styles, significantly reducing XSS protection."),
            ("'unsafe-eval'", "CSP allows eval(), reducing protection against XSS and code injection."),
            ("data:", "CSP allows data: URIs which can be used for XSS bypass."),
            ("*", "CSP uses wildcard (*) allowing resources from any origin."),
        ]

        for directive, desc in dangerous_directives:
            if directive in csp:
                findings.append(self._make_finding(
                    severity="medium" if directive == "*" else "low",
                    title=f"Weak CSP: {directive}",
                    url=url,
                    description=desc,
                    evidence=f"CSP: {csp[:200]}",
                    remediation=f"Remove {directive} from CSP. Use nonces or hashes for inline scripts.",
                    cwe="CWE-693",
                    owasp="A02:2025 Security Misconfiguration",
                ))

        return findings

    def _analyze_hsts(self, hsts: str, url: str) -> List[Finding]:
        """Analyze HSTS header."""
        findings = []

        max_age_match = re.search(r'max-age=(\d+)', hsts)
        if max_age_match:
            max_age = int(max_age_match.group(1))
            if max_age < 15768000:  # Less than 6 months
                findings.append(self._make_finding(
                    severity="low",
                    title="HSTS: Short Max-Age",
                    url=url,
                    description=f"HSTS max-age is {max_age}s ({max_age//86400} days). "
                                f"Recommended minimum is 6 months (15768000s).",
                    evidence=f"HSTS: {hsts}",
                    remediation="Set max-age to at least 31536000 (1 year).",
                    cwe="CWE-319",
                    owasp="A02:2025 Security Misconfiguration",
                ))

        if "includesubdomains" not in hsts.lower():
            findings.append(self._make_finding(
                severity="info",
                title="HSTS: Missing includeSubDomains",
                url=url,
                description="HSTS does not include subdomains, leaving them vulnerable to SSL stripping.",
                evidence=f"HSTS: {hsts}",
                remediation="Add 'includeSubDomains' to HSTS header.",
                cwe="CWE-319",
                owasp="A02:2025 Security Misconfiguration",
            ))

        return findings

    def _analyze_cookies(self, headers: dict, url: str) -> List[Finding]:
        """Analyze Set-Cookie headers for security flags."""
        findings = []
        cookies = headers.get("set-cookie", "")
        if not cookies:
            return findings

        is_https = url.startswith("https")

        if "httponly" not in cookies.lower():
            findings.append(self._make_finding(
                severity="medium",
                title="Cookie Missing HttpOnly Flag",
                url=url,
                description="Cookies are set without the HttpOnly flag, making them accessible to JavaScript "
                            "and vulnerable to theft via XSS attacks.",
                evidence=f"Set-Cookie: {cookies[:100]}",
                remediation="Add the HttpOnly flag to all session cookies.",
                cwe="CWE-1004",
                owasp="A02:2025 Security Misconfiguration",
            ))

        if is_https and "secure" not in cookies.lower():
            findings.append(self._make_finding(
                severity="medium",
                title="Cookie Missing Secure Flag",
                url=url,
                description="HTTPS site sets cookies without the Secure flag. "
                            "Cookies may be transmitted over unencrypted HTTP.",
                evidence=f"Set-Cookie: {cookies[:100]}",
                remediation="Add the Secure flag to all cookies on HTTPS sites.",
                cwe="CWE-614",
                owasp="A02:2025 Security Misconfiguration",
            ))

        if "samesite" not in cookies.lower():
            findings.append(self._make_finding(
                severity="low",
                title="Cookie Missing SameSite Attribute",
                url=url,
                description="Cookies lack SameSite attribute, potentially enabling CSRF attacks.",
                evidence=f"Set-Cookie: {cookies[:100]}",
                remediation="Add 'SameSite=Strict' or 'SameSite=Lax' to cookies.",
                cwe="CWE-1275",
                owasp="A02:2025 Security Misconfiguration",
            ))

        return findings
