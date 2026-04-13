"""Directory and sensitive file brute-force module."""

import asyncio
from typing import List
from urllib.parse import urljoin
from modules.base import BaseModule
from core.config import Finding


# Sensitive paths categorized by risk
SENSITIVE_PATHS = {
    "critical": [
        # Git/SVN exposure
        ("/.git/config", "Git repository config exposed", "CWE-538"),
        ("/.git/HEAD", "Git repository HEAD exposed", "CWE-538"),
        ("/.svn/entries", "SVN repository exposed", "CWE-538"),
        # Environment files
        ("/.env", "Environment file with secrets exposed", "CWE-312"),
        ("/.env.local", "Local environment file exposed", "CWE-312"),
        ("/.env.production", "Production environment file exposed", "CWE-312"),
        ("/.env.backup", "Environment backup exposed", "CWE-312"),
        # Backups
        ("/backup.sql", "SQL database backup exposed", "CWE-530"),
        ("/dump.sql", "SQL dump exposed", "CWE-530"),
        ("/database.sql", "Database file exposed", "CWE-530"),
        ("/db.sql", "Database dump exposed", "CWE-530"),
        # Config files
        ("/wp-config.php.bak", "WordPress config backup", "CWE-530"),
        ("/web.config", "IIS web.config exposed", "CWE-538"),
        ("/config.php.bak", "PHP config backup exposed", "CWE-530"),
        ("/configuration.php.bak", "Configuration backup", "CWE-530"),
    ],
    "high": [
        # Admin panels
        ("/admin/", "Admin panel accessible", "CWE-284"),
        ("/administrator/", "Administrator panel", "CWE-284"),
        ("/admin/login", "Admin login page", "CWE-284"),
        ("/wp-admin/", "WordPress admin panel", "CWE-284"),
        ("/phpmyadmin/", "phpMyAdmin panel exposed", "CWE-284"),
        ("/adminer.php", "Adminer database tool exposed", "CWE-284"),
        # Debug / Dev
        ("/debug/", "Debug endpoint exposed", "CWE-215"),
        ("/_debug/", "Debug endpoint exposed", "CWE-215"),
        ("/console", "Debug console exposed", "CWE-215"),
        ("/elmah.axd", "ELMAH error log exposed", "CWE-215"),
        ("/trace.axd", "ASP.NET trace exposed", "CWE-215"),
        # API docs
        ("/swagger-ui.html", "Swagger API docs exposed", "CWE-200"),
        ("/swagger/", "Swagger exposed", "CWE-200"),
        ("/api-docs", "API documentation exposed", "CWE-200"),
        ("/graphql", "GraphQL endpoint", "CWE-200"),
        ("/graphiql", "GraphiQL interface exposed", "CWE-200"),
        # Docker / K8s
        ("/docker-compose.yml", "Docker Compose file exposed", "CWE-538"),
        ("/.dockerenv", "Docker environment file", "CWE-538"),
    ],
    "medium": [
        # Info disclosure
        ("/server-status", "Apache server-status exposed", "CWE-200"),
        ("/server-info", "Apache server-info exposed", "CWE-200"),
        ("/info.php", "PHP info page exposed", "CWE-200"),
        ("/phpinfo.php", "PHP info page exposed", "CWE-200"),
        ("/test.php", "Test PHP file exposed", "CWE-200"),
        ("/.htaccess", "htaccess file readable", "CWE-538"),
        ("/.htpasswd", "htpasswd file readable", "CWE-538"),
        ("/robots.txt", "Robots.txt found", "CWE-200"),
        ("/sitemap.xml", "Sitemap found", "CWE-200"),
        ("/crossdomain.xml", "Cross-domain policy file", "CWE-942"),
        ("/clientaccesspolicy.xml", "Silverlight cross-domain policy", "CWE-942"),
        # Actuator / Health endpoints
        ("/actuator/", "Spring Boot Actuator exposed", "CWE-200"),
        ("/actuator/env", "Spring Actuator env exposed", "CWE-200"),
        ("/actuator/health", "Spring health endpoint", "CWE-200"),
        ("/health", "Health check endpoint", "CWE-200"),
        ("/metrics", "Metrics endpoint exposed", "CWE-200"),
        # CI/CD
        ("/.github/", "GitHub directory exposed", "CWE-538"),
        ("/.gitlab-ci.yml", "GitLab CI config exposed", "CWE-538"),
        ("/Jenkinsfile", "Jenkinsfile exposed", "CWE-538"),
        # Package files
        ("/package.json", "package.json exposed", "CWE-200"),
        ("/composer.json", "Composer config exposed", "CWE-200"),
        ("/Gemfile", "Gemfile exposed", "CWE-200"),
        ("/requirements.txt", "Python requirements exposed", "CWE-200"),
        # Backup patterns
        ("/backup/", "Backup directory", "CWE-530"),
        ("/old/", "Old directory", "CWE-530"),
        ("/temp/", "Temp directory", "CWE-530"),
        ("/tmp/", "Tmp directory", "CWE-530"),
    ],
}

# Content patterns that confirm file exists (not just a custom 404)
CONFIRM_PATTERNS = {
    "/.git/config": ["[core]", "[remote", "repositoryformatversion"],
    "/.git/HEAD": ["ref: refs/"],
    "/.env": ["DB_", "APP_", "SECRET", "KEY=", "PASSWORD=", "TOKEN="],
    "/phpinfo.php": ["PHP Version", "phpinfo()"],
    "/info.php": ["PHP Version", "phpinfo()"],
    "/server-status": ["Apache Server Status", "Server uptime"],
    "/actuator/env": ["activeProfiles", "propertySources"],
    "/actuator/health": ['"status"'],
    "/swagger-ui.html": ["swagger", "Swagger UI"],
    "/package.json": ['"name"', '"version"', '"dependencies"'],
    "/composer.json": ['"require"'],
    "/robots.txt": ["User-agent", "Disallow", "Allow"],
}


class DirBruteModule(BaseModule):
    name = "dirbrute"
    description = "Sensitive File/Directory Discovery"

    async def scan(self, url: str) -> List[Finding]:
        findings = []

        # Get a baseline 404 response
        not_found_resp = await self.http.get(
            urljoin(url, f"/vxray_nonexistent_{self._random_string(12)}"),
            cache=True,
        )
        not_found_length = len(not_found_resp.text) if not not_found_resp.error else 0
        not_found_status = not_found_resp.status if not not_found_resp.error else 404

        # Scan all severity levels
        semaphore = asyncio.Semaphore(self.config.threads)
        tasks = []

        for severity, paths in SENSITIVE_PATHS.items():
            for path_info in paths:
                tasks.append(self._check_path(
                    semaphore, url, path_info, severity,
                    not_found_length, not_found_status,
                ))

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, Finding):
                findings.append(result)

        return findings

    async def _check_path(
        self, semaphore, base_url, path_info, severity,
        not_found_length, not_found_status,
    ) -> Finding | None:
        """Check a single path."""
        async with semaphore:
            path, description, cwe = path_info
            full_url = urljoin(base_url, path)

            if self.config.delay > 0:
                await asyncio.sleep(self.config.delay)

            resp = await self.http.get(full_url)
            if resp.error:
                return None

            # Skip if same as 404
            if resp.status == not_found_status and abs(len(resp.text) - not_found_length) < 100:
                return None

            # Must be 200 or 403 (forbidden = exists but restricted)
            if resp.status not in (200, 403):
                return None

            # Additional confirmation for known files
            if path in CONFIRM_PATTERNS:
                patterns = CONFIRM_PATTERNS[path]
                if resp.status == 200 and not any(p in resp.text for p in patterns):
                    return None  # Custom 404 page

            # Don't flag 403 as critical/high
            if resp.status == 403:
                severity = "info"
                description += " (403 Forbidden - exists but restricted)"

            return self._make_finding(
                severity=severity,
                title=f"Sensitive Path: {path}",
                url=full_url,
                description=description,
                evidence=f"Status: {resp.status}, Size: {len(resp.text)} bytes",
                remediation="Remove sensitive files from web root. Restrict access via web server configuration. "
                            "Use .gitignore and ensure build artifacts are not deployed.",
                cwe=cwe,
                owasp="A02:2025 Security Misconfiguration",
            )
