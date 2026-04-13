"""Core scan engine - orchestrates crawling and module execution with xray-style logging."""

import asyncio
import time
from urllib.parse import urlparse
from datetime import datetime
from typing import List, Optional

from core.config import ScanConfig, ScanResults, Finding
from core.crawler import Crawler
from core.subdomain import SubdomainDiscovery
from utils.logger import Logger, stats as scan_stats
from utils.http_client import HttpClient

# Module imports
from modules.tech_detect import TechDetectModule
from modules.security_headers import SecurityHeadersModule
from modules.sqli import SQLiModule
from modules.xss import XSSModule
from modules.rce import RCEModule
from modules.lfi import LFIModule
from modules.ssrf import SSRFModule
from modules.redirect import OpenRedirectModule
from modules.crlf import CRLFModule
from modules.cors import CORSModule
from modules.jwt import JWTModule
from modules.ssti import SSTIModule
from modules.xxe import XXEModule
from modules.dir_brute import DirBruteModule
from modules.info_disclosure import InfoDisclosureModule
from modules.upload import UploadModule
from modules.default_creds import DefaultCredsModule


MODULE_MAP = {
    "techdetect": TechDetectModule,
    "headers": SecurityHeadersModule,
    "sqli": SQLiModule,
    "xss": XSSModule,
    "rce": RCEModule,
    "lfi": LFIModule,
    "ssrf": SSRFModule,
    "redirect": OpenRedirectModule,
    "crlf": CRLFModule,
    "cors": CORSModule,
    "jwt": JWTModule,
    "ssti": SSTIModule,
    "xxe": XXEModule,
    "dirbrute": DirBruteModule,
    "info": InfoDisclosureModule,
    "upload": UploadModule,
    "defaultcreds": DefaultCredsModule,
}


class ScanEngine:
    """Main scan engine that orchestrates all scanning activities."""

    def __init__(self, config: ScanConfig):
        self.config = config
        self.results = ScanResults(target=config.target_url)
        self.http_client: Optional[HttpClient] = None
        self._partial_results = self.results
        self._status_task: Optional[asyncio.Task] = None

    def get_partial_results(self) -> ScanResults:
        return self._partial_results

    async def _periodic_status(self):
        """Print xray-style status line every 5 seconds."""
        try:
            while True:
                await asyncio.sleep(5)
                Logger.status_line()
        except asyncio.CancelledError:
            pass

    async def run(self) -> ScanResults:
        """Execute the full scan pipeline."""
        self.results.start_time = datetime.now().isoformat()
        scan_stats.reset()

        # Create HTTP client
        self.http_client = HttpClient(self.config)

        try:
            async with self.http_client:
                # Start periodic status reporting
                self._status_task = asyncio.create_task(self._periodic_status())

                # Phase 1: Subdomain discovery (if enabled)
                if self.config.subdomain_scan:
                    await self._discover_subdomains()

                # Phase 2: Crawling
                crawled_urls = await self._crawl()
                self.results.crawled_urls = crawled_urls
                self.results.urls_crawled = len(crawled_urls)

                scan_stats.set_progress(scanned=0, pending=len(crawled_urls))

                # Phase 3: Technology detection (runs first to inform other modules)
                if "techdetect" in self.config.modules:
                    await self._run_tech_detect(crawled_urls)

                # Phase 4: Run all scan modules
                await self._run_modules(crawled_urls)

                # Final status
                Logger.status_line()

        except Exception as e:
            Logger.error(f"Engine error: {e}")
            self.results.errors.append(str(e))
        finally:
            if self._status_task:
                self._status_task.cancel()
                try:
                    await self._status_task
                except asyncio.CancelledError:
                    pass

        self.results.end_time = datetime.now().isoformat()
        self._partial_results = self.results
        return self.results

    async def _discover_subdomains(self):
        """Discover subdomains and probe live ones."""
        Logger.section("Subdomain Discovery")
        parsed = urlparse(self.config.target_url)
        domain = parsed.hostname

        discovery = SubdomainDiscovery(self.http_client)
        subdomains = await discovery.discover(domain)

        if not subdomains:
            Logger.info("No subdomains discovered")
            return

        Logger.info(f"Discovered {len(subdomains)} subdomains, probing live hosts...")

        # Probe each subdomain to check if it's alive
        scheme = parsed.scheme
        live_subdomains = []
        sem = asyncio.Semaphore(10)

        async def probe(sub):
            async with sem:
                probe_url = f"{scheme}://{sub}"
                resp = await self.http.get(probe_url, allow_redirects=True, timeout=8)
                return sub, resp

        tasks = [probe(sub) for sub in subdomains[:50]]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Display results table
        from utils.logger import Colors
        Logger.detail("")
        Logger.detail(f"  {'Subdomain':<45} {'Status':<8} {'Title':<30}")
        Logger.detail(f"  {'─' * 45} {'─' * 8} {'─' * 30}")

        for result in results:
            if isinstance(result, Exception):
                continue
            sub, resp = result
            if resp.error:
                continue

            status = resp.status
            title = ""
            # Extract page title
            import re
            title_match = re.search(r'<title[^>]*>(.*?)</title>', resp.text[:2000], re.IGNORECASE | re.DOTALL)
            if title_match:
                title = title_match.group(1).strip()[:28]

            # Color-code status
            if status == 200:
                status_str = f"{Colors.GREEN}{status}{Colors.RESET}"
                marker = f"{Colors.GREEN}◉{Colors.RESET}"
            elif status in (301, 302, 307, 308):
                status_str = f"{Colors.YELLOW}{status}{Colors.RESET}"
                marker = f"{Colors.YELLOW}◎{Colors.RESET}"
            elif status == 403:
                status_str = f"{Colors.RED}{status}{Colors.RESET}"
                marker = f"{Colors.RED}◎{Colors.RESET}"
            else:
                status_str = f"{Colors.GRAY}{status}{Colors.RESET}"
                marker = f"{Colors.GRAY}○{Colors.RESET}"

            Logger.detail(f"  {marker} {sub:<43} {status_str:<20} {title}")

            # Track live subdomains (interesting for scanning)
            if status in (200, 301, 302, 307, 403):
                live_subdomains.append(sub)

        Logger.detail("")
        Logger.info(f"Live subdomains: {len(live_subdomains)} / {len(subdomains)}")

        # Only keep live ones for scanning
        self.results.subdomains = live_subdomains

    async def _crawl(self) -> List[str]:
        """Crawl the target and collect URLs."""
        Logger.section("Crawling")

        targets = [self.config.target_url]

        if self.results.subdomains:
            parsed = urlparse(self.config.target_url)
            scheme = parsed.scheme
            for sub in self.results.subdomains[:10]:
                targets.append(f"{scheme}://{sub}")

        crawler = Crawler(self.config, self.http_client)
        all_urls = []

        for target in targets:
            urls = await crawler.crawl(target)
            all_urls.extend(urls)

        all_urls = list(dict.fromkeys(all_urls))

        if len(all_urls) > self.config.max_urls:
            all_urls = all_urls[: self.config.max_urls]

        Logger.info(f"Collected {len(all_urls)} unique URLs")
        return all_urls

    async def _run_tech_detect(self, urls: List[str]):
        """Run technology detection."""
        Logger.section("Technology Detection")
        module = TechDetectModule(self.config, self.http_client)

        root_urls = list(set(
            f"{urlparse(u).scheme}://{urlparse(u).netloc}" for u in urls
        ))

        for url in root_urls[:5]:
            Logger.payload("vxray-tech-detect", "fingerprint", url)
            findings = await module.scan(url)
            for f in findings:
                self.results.add_finding(f)

        for f in self.results.findings:
            if f.module == "techdetect":
                from core.config import TechInfo
                self.results.technologies.append(
                    TechInfo(name=f.title, category="web")
                )

        if self.results.technologies:
            techs = ", ".join(t.name for t in self.results.technologies)
            Logger.info(f"Detected: {techs}")

    async def _run_modules(self, urls: List[str]):
        """Run all configured scan modules against crawled URLs."""
        active_modules = []

        for mod_name in self.config.modules:
            if mod_name == "techdetect":
                continue
            if mod_name in MODULE_MAP:
                mod_class = MODULE_MAP[mod_name]
                mod_instance = mod_class(self.config, self.http_client)
                active_modules.append((mod_name, mod_instance))
            else:
                Logger.warning(f"Unknown module: {mod_name}")

        if not active_modules:
            Logger.warning("No scan modules to run")
            return

        root_modules = {"headers", "cors", "dirbrute", "info", "jwt", "defaultcreds"}
        total_urls = len(urls)
        scanned_count = 0

        for mod_name, mod_instance in active_modules:
            Logger.section(f"Module: {mod_instance.name} [{mod_instance.description}]")

            try:
                if mod_name in root_modules:
                    root_urls = list(set(
                        f"{urlparse(u).scheme}://{urlparse(u).netloc}"
                        for u in urls
                    ))
                    target = self.config.target_url.rstrip("/")
                    parsed_t = urlparse(target)
                    target_root = f"{parsed_t.scheme}://{parsed_t.netloc}"
                    if target_root not in root_urls:
                        root_urls.insert(0, target_root)
                    scan_targets = root_urls[:10]
                    if target not in scan_targets and target != target_root:
                        scan_targets.insert(0, target)
                else:
                    scan_targets = urls

                scan_stats.set_progress(
                    scanned=scanned_count,
                    pending=len(scan_targets),
                )

                # Run scans with concurrency control
                semaphore = asyncio.Semaphore(self.config.threads)
                tasks = []

                for url in scan_targets:
                    tasks.append(self._scan_url_with_module(
                        semaphore, mod_name, mod_instance, url
                    ))

                results = await asyncio.gather(*tasks, return_exceptions=True)

                finding_count = 0
                for result in results:
                    if isinstance(result, Exception):
                        if self.config.verbose:
                            Logger.debug(f"Module error: {result}")
                        continue
                    if result:
                        for finding in result:
                            self.results.add_finding(finding)
                            finding_count += 1
                            scan_stats.add_finding()
                            self._print_finding(finding)

                scanned_count += len(scan_targets)
                scan_stats.set_progress(scanned=scanned_count)

                if finding_count == 0:
                    Logger.detail("No findings")

            except Exception as e:
                Logger.error(f"Module {mod_name} failed: {e}")
                self.results.errors.append(f"{mod_name}: {str(e)}")

    async def _scan_url_with_module(self, semaphore, mod_name, module, url):
        """Scan a single URL with a module, respecting concurrency limits."""
        async with semaphore:
            if self.config.delay > 0:
                await asyncio.sleep(self.config.delay)

            # Log xray-style payload info
            url_short = url[:70]
            Logger.payload(f"vxray-{mod_name}", "scan", url_short)
            scan_stats.set_current(module=mod_name, url=url)

            try:
                result = await module.scan(url)
                return result
            except Exception as e:
                Logger.payload_error(f"vxray-{mod_name}", "scan", str(e))
                raise

    def _print_finding(self, finding: Finding):
        """Print a finding to console using xray-style formatting."""
        Logger.vuln_found(
            severity=finding.severity,
            title=finding.title,
            url=finding.url,
            param=finding.param,
            evidence=finding.evidence,
        )
