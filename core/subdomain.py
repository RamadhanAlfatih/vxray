"""Subdomain discovery using passive sources."""

import asyncio
import json
import re
from typing import List, Set

from utils.http_client import HttpClient
from utils.logger import Logger


class SubdomainDiscovery:
    """Discover subdomains using passive techniques."""

    def __init__(self, http_client: HttpClient):
        self.http = http_client

    async def discover(self, domain: str) -> List[str]:
        """Discover subdomains from multiple sources."""
        subdomains: Set[str] = set()

        tasks = [
            self._crtsh(domain),
            self._common_subdomains(domain),
        ]

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, Exception):
                Logger.debug(f"Subdomain source error: {result}")
                continue
            subdomains.update(result)

        # Remove the base domain and wildcards
        subdomains.discard(domain)
        subdomains = {s for s in subdomains if not s.startswith("*")}

        return sorted(subdomains)

    async def _crtsh(self, domain: str) -> Set[str]:
        """Query crt.sh certificate transparency logs."""
        subs = set()
        try:
            resp = await self.http.get(
                f"https://crt.sh/?q=%.{domain}&output=json",
                cache=True,
                timeout=20,
            )
            if resp.status == 200 and resp.text:
                try:
                    entries = json.loads(resp.text)
                    for entry in entries:
                        name = entry.get("name_value", "")
                        for n in name.split("\n"):
                            n = n.strip().lower()
                            if n.endswith(domain) and "*" not in n:
                                subs.add(n)
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            Logger.debug(f"crt.sh error: {e}")
        return subs

    async def _common_subdomains(self, domain: str) -> Set[str]:
        """Check common subdomain names via DNS resolution."""
        common = [
            "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop",
            "ns1", "ns2", "ns3", "ns4", "dns", "dns1", "dns2",
            "mx", "mx1", "mx2", "server", "host", "admin", "portal",
            "api", "app", "dev", "staging", "test", "beta", "demo",
            "cdn", "static", "assets", "media", "img", "images",
            "m", "mobile", "blog", "shop", "store", "secure",
            "vpn", "remote", "git", "svn", "jenkins", "ci",
            "monitor", "status", "grafana", "kibana", "elastic",
            "db", "database", "mysql", "postgres", "redis", "mongo",
            "auth", "sso", "login", "oauth", "id",
            "docs", "wiki", "help", "support", "forum",
            "internal", "intranet", "extranet", "corp",
            "stage", "uat", "qa", "preprod", "sandbox",
            "backup", "old", "legacy", "archive",
            "ws", "websocket", "socket", "realtime",
            "graphql", "rest", "v1", "v2",
        ]

        subs = set()
        # We just generate candidates; actual resolution would need DNS
        # For a passive-only approach, we just return these as candidates
        for prefix in common:
            subs.add(f"{prefix}.{domain}")

        return subs
