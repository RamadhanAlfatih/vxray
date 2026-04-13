"""Technology detection / Web fingerprinting module."""

import re
from typing import List
from modules.base import BaseModule
from core.config import Finding


# Technology signatures: (name, patterns_dict)
TECH_SIGNATURES = [
    # Web Servers
    ("Nginx", {
        "headers": {"server": r"nginx/?(\d[\d.]*)?"},
    }),
    ("Apache", {
        "headers": {"server": r"Apache/?(\d[\d.]*)?"},
    }),
    ("IIS", {
        "headers": {"server": r"Microsoft-IIS/?(\d[\d.]*)?"},
    }),
    ("LiteSpeed", {
        "headers": {"server": r"LiteSpeed"},
    }),
    ("Cloudflare", {
        "headers": {"server": r"cloudflare", "cf-ray": r".+"},
    }),
    # Languages / Frameworks
    ("PHP", {
        "headers": {"x-powered-by": r"PHP/?(\d[\d.]*)?", "set-cookie": r"PHPSESSID"},
        "body": [r"\.php[\?\s\"']"],
    }),
    ("ASP.NET", {
        "headers": {"x-powered-by": r"ASP\.NET", "x-aspnet-version": r"(\d[\d.]*)"},
        "body": [r"__VIEWSTATE", r"__EVENTVALIDATION"],
    }),
    ("Java/Spring", {
        "headers": {"x-application-context": r".+", "set-cookie": r"JSESSIONID"},
        "body": [r"org\.springframework", r"Whitelabel Error Page"],
    }),
    ("Django", {
        "headers": {"set-cookie": r"csrftoken", "x-frame-options": r"SAMEORIGIN"},
        "body": [r"csrfmiddlewaretoken", r"django"],
    }),
    ("Flask", {
        "headers": {"server": r"Werkzeug"},
        "body": [r"flask"],
    }),
    ("Ruby on Rails", {
        "headers": {"x-powered-by": r"Phusion Passenger", "set-cookie": r"_.*_session"},
        "body": [r"rails", r"csrf-token"],
    }),
    ("Express.js", {
        "headers": {"x-powered-by": r"Express"},
    }),
    ("Next.js", {
        "headers": {"x-powered-by": r"Next\.js", "x-nextjs": r".+"},
        "body": [r"__NEXT_DATA__", r"_next/static"],
    }),
    ("Nuxt.js", {
        "body": [r"__NUXT__", r"_nuxt/"],
    }),
    ("Laravel", {
        "headers": {"set-cookie": r"laravel_session"},
        "body": [r"laravel", r"csrf-token"],
    }),
    ("WordPress", {
        "body": [r"wp-content/", r"wp-includes/", r"wp-json", r"/xmlrpc\.php"],
    }),
    ("Drupal", {
        "headers": {"x-generator": r"Drupal"},
        "body": [r"Drupal\.settings", r"/sites/default/files"],
    }),
    ("Joomla", {
        "body": [r"/media/jui/", r"Joomla!", r"/administrator/"],
    }),
    # JavaScript frameworks
    ("React", {
        "body": [r"react\.production\.min\.js", r"data-reactroot", r"__REACT"],
    }),
    ("Angular", {
        "body": [r"ng-version=", r"angular\.(min\.)?js", r"ng-app="],
    }),
    ("Vue.js", {
        "body": [r"vue\.(?:min\.)?js", r"data-v-[a-f0-9]+", r"__vue__"],
    }),
    # CMS / Platforms
    ("Shopify", {
        "body": [r"cdn\.shopify\.com", r"Shopify\.theme"],
    }),
    ("Magento", {
        "body": [r"Mage\.Cookies", r"/skin/frontend/", r"magento"],
    }),
    # Security
    ("WAF: Cloudflare", {
        "headers": {"cf-ray": r".+", "cf-cache-status": r".+"},
    }),
    ("WAF: AWS WAF", {
        "headers": {"x-amzn-requestid": r".+"},
    }),
    ("WAF: Akamai", {
        "headers": {"x-akamai-transformed": r".+"},
    }),
    # Load Balancers / CDN
    ("Varnish", {
        "headers": {"via": r"varnish", "x-varnish": r"\d+"},
    }),
    ("AWS ELB", {
        "headers": {"set-cookie": r"AWSALB"},
    }),
]


class TechDetectModule(BaseModule):
    name = "techdetect"
    description = "Technology Fingerprinting / Stack Detection"

    async def scan(self, url: str) -> List[Finding]:
        findings = []

        resp = await self.http.get(url, cache=True)
        if resp.error:
            return findings

        detected = []

        for tech_name, signatures in TECH_SIGNATURES:
            confidence = 0

            # Check headers
            header_patterns = signatures.get("headers", {})
            for header_name, pattern in header_patterns.items():
                header_val = resp.headers.get(header_name, "")
                if header_val and re.search(pattern, header_val, re.IGNORECASE):
                    confidence += 50

            # Check body
            body_patterns = signatures.get("body", [])
            for pattern in body_patterns:
                if re.search(pattern, resp.text, re.IGNORECASE):
                    confidence += 30

            if confidence >= 30:
                detected.append((tech_name, confidence))

        for tech_name, confidence in detected:
            findings.append(self._make_finding(
                severity="info",
                title=f"{tech_name}",
                url=url,
                description=f"Technology detected: {tech_name} (confidence: {min(confidence, 100)}%)",
                evidence=f"Confidence: {min(confidence, 100)}%",
                remediation="Consider hiding technology information headers in production.",
                cwe="CWE-200",
                owasp="A02:2025 Security Misconfiguration",
            ))

        return findings
