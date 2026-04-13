"""Default Credentials testing module for common admin panels and services."""

import re
import base64
from typing import List
from urllib.parse import urljoin
from modules.base import BaseModule
from core.config import Finding

# (path, method, body_template_or_header, success_check, product_name)
# body_template uses {user} and {pass} placeholders
DEFAULT_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "admin123"),
    ("admin", "123456"), ("root", "root"), ("root", "toor"),
    ("admin", ""), ("test", "test"), ("user", "user"),
    ("administrator", "administrator"), ("admin", "admin@123"),
    ("admin", "P@ssw0rd"), ("guest", "guest"), ("demo", "demo"),
]

# Target-specific panels: (path_to_check, login_path, content_type, body_format, success_patterns, fail_patterns, product)
LOGIN_PANELS = [
    {
        "name": "WordPress",
        "detect_path": "/wp-login.php",
        "detect_pattern": r"wp-login|WordPress",
        "login_path": "/wp-login.php",
        "method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "body": "log={user}&pwd={pass}&wp-submit=Log+In",
        "success": [r"wp-admin", r"Dashboard"],
        "fail": [r"login_error", r"incorrect", r"ERROR"],
        "creds": [("admin", "admin"), ("admin", "password"), ("admin", "admin123"), ("admin", "123456")],
    },
    {
        "name": "Tomcat Manager",
        "detect_path": "/manager/html",
        "detect_pattern": r"401|tomcat|Apache Tomcat",
        "login_path": "/manager/html",
        "method": "GET",
        "auth_type": "basic",
        "success": [r"Tomcat Web Application Manager", r"Server Information"],
        "fail": [r"401", r"Unauthorized"],
        "creds": [("tomcat", "tomcat"), ("admin", "admin"), ("tomcat", "s3cret"),
                  ("admin", "tomcat"), ("tomcat", ""), ("manager", "manager"),
                  ("role1", "role1"), ("both", "tomcat"), ("admin", "admin123")],
    },
    {
        "name": "Jenkins",
        "detect_path": "/login",
        "detect_pattern": r"Jenkins|j_acegi_security_check",
        "login_path": "/j_acegi_security_check",
        "method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "body": "j_username={user}&j_password={pass}&Submit=Sign+in",
        "success": [r"/manage", r"Dashboard", r"jenkins-home"],
        "fail": [r"loginError", r"Invalid"],
        "creds": [("admin", "admin"), ("admin", "password"), ("admin", "jenkins"),
                  ("admin", ""), ("jenkins", "jenkins")],
    },
    {
        "name": "phpMyAdmin",
        "detect_path": "/phpmyadmin/",
        "detect_pattern": r"phpMyAdmin|pma_username",
        "login_path": "/phpmyadmin/index.php",
        "method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "body": "pma_username={user}&pma_password={pass}&server=1",
        "success": [r"server_databases", r"phpmyadmin-head", r"navigation"],
        "fail": [r"Cannot log in", r"#1045", r"Access denied"],
        "creds": [("root", ""), ("root", "root"), ("root", "toor"), ("root", "password"),
                  ("admin", "admin"), ("root", "mysql"), ("root", "123456")],
    },
    {
        "name": "Grafana",
        "detect_path": "/login",
        "detect_pattern": r"Grafana|grafana",
        "login_path": "/api/login",
        "method": "POST",
        "content_type": "application/json",
        "body": '{{"user":"{user}","password":"{pass}"}}',
        "success": [r'"message":\s*"Logged in"'],
        "fail": [r"Invalid", r"Unauthorized"],
        "creds": [("admin", "admin"), ("admin", "grafana"), ("admin", "password")],
    },
    {
        "name": "Spring Boot Actuator",
        "detect_path": "/actuator",
        "detect_pattern": r'"_links"|"self"',
        "login_path": "/actuator/env",
        "method": "GET",
        "auth_type": "basic",
        "success": [r"activeProfiles", r"propertySources"],
        "fail": [r"401", r"Unauthorized"],
        "creds": [("admin", "admin"), ("user", "password"), ("actuator", "actuator")],
    },
    {
        "name": "Adminer",
        "detect_path": "/adminer.php",
        "detect_pattern": r"Adminer|adminer",
        "login_path": "/adminer.php",
        "method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "body": "auth[driver]=server&auth[server]=localhost&auth[username]={user}&auth[password]={pass}&auth[db]=",
        "success": [r"logout", r"Database:"],
        "fail": [r"Invalid credentials", r"Access denied"],
        "creds": [("root", ""), ("root", "root"), ("root", "password"), ("admin", "admin")],
    },
    {
        "name": "Generic Basic Auth",
        "detect_path": "/admin/",
        "detect_pattern": r"401|WWW-Authenticate",
        "login_path": "/admin/",
        "method": "GET",
        "auth_type": "basic",
        "success": [r"200 OK", r"admin", r"dashboard", r"panel"],
        "fail": [r"401", r"Unauthorized"],
        "creds": DEFAULT_CREDS[:8],
    },
]


class DefaultCredsModule(BaseModule):
    name = "defaultcreds"
    description = "Default Credentials Testing (WordPress, Tomcat, Jenkins, etc.)"

    async def scan(self, url: str) -> List[Finding]:
        findings = []
        parsed_url = url.rstrip("/")

        for panel in LOGIN_PANELS:
            # Phase 1: Detect if this panel exists
            detect_url = urljoin(parsed_url + "/", panel["detect_path"].lstrip("/"))
            self._log_payload(f"detect-{panel['name']}", detect_url)

            resp = await self.http.get(detect_url)
            if resp.error:
                continue

            # Check if panel is detected (200 or 401 for basic auth)
            detected = False
            if resp.status in (200, 401, 403):
                if re.search(panel["detect_pattern"], resp.text, re.IGNORECASE):
                    detected = True
                elif resp.status == 401 and "auth_type" in panel:
                    detected = True

            if not detected:
                continue

            Logger.info(f"Detected {panel['name']} panel at {detect_url}")

            # Phase 2: Try credentials
            login_url = urljoin(parsed_url + "/", panel["login_path"].lstrip("/"))
            creds_list = panel.get("creds", DEFAULT_CREDS[:6])

            for username, password in creds_list:
                self._log_payload(f"creds-{panel['name']}-{username}", login_url)

                try:
                    if panel.get("auth_type") == "basic":
                        # HTTP Basic Auth
                        auth_str = base64.b64encode(f"{username}:{password}".encode()).decode()
                        cred_resp = await self.http.request(
                            panel.get("method", "GET"), login_url,
                            headers={"Authorization": f"Basic {auth_str}"},
                        )
                    else:
                        # Form-based login
                        body = panel["body"].format(user=username, **{"pass": password})
                        headers = {}
                        if "content_type" in panel:
                            headers["Content-Type"] = panel["content_type"]
                        cred_resp = await self.http.request(
                            panel["method"], login_url,
                            headers=headers, data=body,
                            allow_redirects=True,
                        )

                    if cred_resp.error:
                        continue

                    # Check for success
                    is_success = False
                    for pattern in panel.get("success", []):
                        if re.search(pattern, cred_resp.text, re.IGNORECASE):
                            is_success = True
                            break

                    # Double-check it's not a failure page
                    if is_success:
                        for fail_pattern in panel.get("fail", []):
                            if re.search(fail_pattern, cred_resp.text, re.IGNORECASE):
                                is_success = False
                                break

                    # Also check status code
                    if panel.get("auth_type") == "basic":
                        is_success = cred_resp.status == 200 and is_success

                    if is_success:
                        self._log_hit(f"creds-{panel['name']}-{username}:{password}", login_url)
                        findings.append(self._make_finding(
                            severity="critical",
                            title=f"Default Credentials: {panel['name']} ({username}:{password})",
                            url=login_url,
                            description=f"Default credentials accepted on {panel['name']}. "
                                        f"Username: '{username}', Password: '{'*' * len(password) if password else '(empty)'}'. "
                                        f"An attacker can gain full administrative access.",
                            evidence=f"HTTP {cred_resp.status}, login successful with {username}:{password}",
                            param=f"{username}:{password}",
                            payload=f"{username}:{password}",
                            remediation=f"Change default credentials for {panel['name']} immediately. "
                                        f"Use strong, unique passwords. Enable MFA where possible.",
                            cwe="CWE-798",
                            owasp="A07:2025 Authentication Failures",
                            cvss=9.8,
                        ))
                        break  # Found valid creds, stop testing this panel

                except Exception as e:
                    self._log_payload_err(f"creds-{panel['name']}", str(e))

        return findings
