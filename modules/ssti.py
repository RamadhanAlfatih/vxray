"""Server-Side Template Injection (SSTI) detection."""

import re
from typing import List
from modules.base import BaseModule
from core.config import Finding


SSTI_PAYLOADS = [
    # Math-based detection (universal)
    {"payload": "{{{{7*7}}}}", "expected": "49", "engine": "Jinja2/Twig/Generic"},
    {"payload": "${{{7*7}}}", "expected": "49", "engine": "Mako/FreeMarker"},
    {"payload": "#{{{7*7}}}", "expected": "49", "engine": "Ruby ERB/Java EL"},
    {"payload": "<%= 7*7 %>", "expected": "49", "engine": "ERB/JSP"},
    {"payload": "{{{{7*'7'}}}}", "expected": "7777777", "engine": "Jinja2"},
    {"payload": "${{{7*'7'}}}", "expected": "7777777", "engine": "Mako"},
    # Specific engine detection
    {"payload": "{{{{config}}}}", "expected": "SECRET_KEY", "engine": "Flask/Jinja2"},
    {"payload": "{{{{self.__class__}}}}", "expected": "TemplateReference", "engine": "Jinja2"},
    {"payload": "${{{class.getResource('/')}}}".replace("{{{", "{").replace("}}}", "}"), "expected": "file:/", "engine": "Java EL"},
    # Freemarker
    {"payload": "${{'freemarker.template.utility.Execute'?new()('id')}", "expected": "uid=", "engine": "FreeMarker"},
    # Pebble
    {"payload": "{% set cmd = 'id' %}{{{{ cmd }}}}", "expected": "id", "engine": "Pebble"},
    # Smarty
    {"payload": "{php}echo 7*7;{/php}", "expected": "49", "engine": "Smarty (PHP)"},
    # Velocity
    {"payload": "#set($x=7*7)$x", "expected": "49", "engine": "Apache Velocity"},
    # Handlebars
    {"payload": "{{{{#with 'constructor'}}}}{{{{#with split}}}}{{{{this (pop (push 'return 7*7'))}}}}{{{/with}}}{{{/with}}}",
     "expected": "49", "engine": "Handlebars"},
]


class SSTIModule(BaseModule):
    name = "ssti"
    description = "Server-Side Template Injection Detection"

    async def scan(self, url: str) -> List[Finding]:
        findings = []
        params = self._extract_params(url)
        if not params:
            return findings

        for param in params:
            finding = await self._test_ssti(url, param)
            if finding:
                findings.append(finding)
                break  # One finding per URL is enough

        return findings

    async def _test_ssti(self, url: str, param: str) -> Finding | None:
        """Test for SSTI using math-based detection."""
        r1 = self._random_int(1000, 9999)
        r2 = self._random_int(100, 999)
        expected = str(r1 * r2)

        # Dynamic payloads with random numbers for accuracy
        dynamic_payloads = [
            (f"{{{{{r1}*{r2}}}}}", expected, "Jinja2/Twig"),
            (f"${{{r1}*{r2}}}", expected, "Mako/FreeMarker/EL"),
            (f"#{{{r1}*{r2}}}", expected, "Ruby ERB/Spring EL"),
            (f"<%= {r1}*{r2} %>", expected, "ERB/JSP"),
            (f"#{{{r1}*{r2}}}", expected, "Thymeleaf"),
        ]

        for payload, expect, engine in dynamic_payloads:
            test_url = self._replace_param(url, param, payload)
            resp = await self.http.get(test_url)

            if resp.error:
                continue

            if expect in resp.text:
                # Verify it's not just reflected as text
                verify_url = self._replace_param(url, param, f"VXRAY{self._random_string(4)}")
                verify_resp = await self.http.get(verify_url)
                if verify_resp.error or expect in verify_resp.text:
                    continue  # False positive

                return self._make_finding(
                    severity="critical",
                    title=f"Server-Side Template Injection ({engine})",
                    url=url,
                    description=f"SSTI detected in parameter '{param}'. The application evaluates "
                                f"template expressions from user input. This typically leads to "
                                f"Remote Code Execution on the server.",
                    evidence=f"Expression {r1}*{r2}={expect} was computed server-side",
                    param=param,
                    payload=payload,
                    remediation="Never pass user input directly into template engines. "
                                "Use sandboxed template rendering. Implement strict input validation.",
                    cwe="CWE-1336",
                    owasp="A05:2025 Injection",
                    cvss=9.8,
                    references=[
                        "https://portswigger.net/web-security/server-side-template-injection",
                    ],
                )

        # Static payload tests
        for test in SSTI_PAYLOADS[:5]:
            test_url = self._replace_param(url, param, test["payload"])
            resp = await self.http.get(test_url)
            if resp.error:
                continue

            if test["expected"] in resp.text:
                return self._make_finding(
                    severity="high",
                    title=f"Potential SSTI ({test['engine']})",
                    url=url,
                    description=f"Potential SSTI detected in parameter '{param}' using {test['engine']} patterns.",
                    evidence=f"Expected '{test['expected']}' found in response",
                    param=param,
                    payload=test["payload"],
                    remediation="Audit template rendering logic. Do not use user input in template expressions.",
                    cwe="CWE-1336",
                    owasp="A05:2025 Injection",
                    cvss=8.6,
                )

        return None
