#!/usr/bin/env python3
"""
VXRay - Modern Web Penetration Testing Tool
A comprehensive vulnerability scanner inspired by xray, built for modern web security.
Covers OWASP Top 10 2025, latest CVEs, and advanced detection techniques.

Author: VXRay Project
License: MIT - For authorized security testing only.
"""

import argparse
import asyncio
import sys
import os
import json
import time
from datetime import datetime

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.engine import ScanEngine
from core.config import ScanConfig
from utils.banner import print_banner, print_summary
from utils.logger import setup_logger, Logger

__version__ = "1.0.0"


def parse_args():
    parser = argparse.ArgumentParser(
        prog="vxray",
        description="VXRay - Modern Web Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -u https://example.com
  %(prog)s -u https://example.com --modules all --depth 3
  %(prog)s -u https://example.com --subdomain --output report.html
  %(prog)s -u https://example.com --modules sqli,xss,rce --stealth
  %(prog)s -u https://example.com --js-crawl --timeout 30
        """,
    )

    # Target
    target = parser.add_argument_group("Target")
    target.add_argument("-u", "--url", required=True, help="Target URL to scan")
    target.add_argument(
        "--subdomain",
        action="store_true",
        default=False,
        help="Enable subdomain discovery and scanning",
    )

    # Scan options
    scan = parser.add_argument_group("Scan Options")
    scan.add_argument(
        "--modules",
        default="all",
        help="Comma-separated modules: sqli,xss,rce,lfi,ssrf,redirect,crlf,headers,dirbrute,cors,jwt,ssti,xxe,upload,info,techdetect (default: all)",
    )
    scan.add_argument(
        "--depth", type=int, default=3, help="Crawl depth (default: 3)"
    )
    scan.add_argument(
        "--max-urls", type=int, default=200, help="Max URLs to crawl (default: 200)"
    )
    scan.add_argument(
        "--timeout", type=int, default=15, help="Request timeout in seconds (default: 15)"
    )
    scan.add_argument(
        "--delay", type=float, default=0.1, help="Delay between requests in seconds (default: 0.1)"
    )
    scan.add_argument(
        "--threads", type=int, default=10, help="Concurrent threads (default: 10)"
    )
    scan.add_argument(
        "--js-crawl",
        action="store_true",
        default=False,
        help="Enable JavaScript rendering for crawling (requires playwright)",
    )
    scan.add_argument(
        "--stealth",
        action="store_true",
        default=False,
        help="Stealth mode: random UA, longer delays, less aggressive",
    )
    scan.add_argument(
        "--aggressive",
        action="store_true",
        default=False,
        help="Aggressive mode: more payloads, time-based checks, brute-force, lower delays",
    )
    scan.add_argument(
        "--passive",
        action="store_true",
        default=False,
        help="Passive mode: no active injection, only header/info/tech/dirbrute checks",
    )

    # Output
    output = parser.add_argument_group("Output")
    output.add_argument(
        "-o", "--output", help="Output file (auto-detects format: .html, .json, .md)"
    )
    output.add_argument(
        "--json-output", help="JSON output file path"
    )
    output.add_argument(
        "--html-output", help="HTML report output file path"
    )
    output.add_argument(
        "-v", "--verbose", action="store_true", help="Verbose output"
    )
    output.add_argument(
        "-q", "--quiet", action="store_true", help="Quiet mode - only show findings"
    )

    # Advanced
    advanced = parser.add_argument_group("Advanced")
    advanced.add_argument(
        "--headers",
        help='Custom headers as JSON: \'{"Authorization": "Bearer xxx"}\'',
    )
    advanced.add_argument(
        "--cookies", help="Cookies string: 'session=abc; token=xyz'"
    )
    advanced.add_argument(
        "--proxy", help="HTTP proxy: http://127.0.0.1:8080"
    )
    advanced.add_argument(
        "--user-agent", help="Custom User-Agent string"
    )
    advanced.add_argument(
        "--scope",
        choices=["strict", "subdomain", "loose"],
        default="strict",
        help="Crawl scope: strict (same domain), subdomain (include subdomains), loose (same TLD)",
    )
    advanced.add_argument(
        "--no-verify-ssl",
        action="store_true",
        default=False,
        help="Disable SSL certificate verification",
    )

    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    return parser.parse_args()


def build_config(args) -> ScanConfig:
    """Build scan configuration from CLI arguments."""
    custom_headers = {}
    if args.headers:
        try:
            custom_headers = json.loads(args.headers)
        except json.JSONDecodeError:
            Logger.error("Invalid JSON for --headers")
            sys.exit(1)

    modules = []
    if args.modules == "all":
        modules = [
            "techdetect", "headers", "dirbrute", "info",
            "sqli", "xss", "rce", "lfi", "ssrf",
            "redirect", "crlf", "cors", "jwt",
            "ssti", "xxe", "upload", "defaultcreds",
        ]
    else:
        modules = [m.strip() for m in args.modules.split(",")]

    # Determine scan mode
    scan_mode = "normal"
    if args.passive:
        scan_mode = "passive"
        # Passive: only non-injection modules
        passive_allowed = {"techdetect", "headers", "dirbrute", "info", "cors", "jwt", "defaultcreds"}
        modules = [m for m in modules if m in passive_allowed]
    elif args.aggressive:
        scan_mode = "aggressive"

    # If subdomain flag, override scope
    scope = args.scope
    if args.subdomain:
        scope = "subdomain"

    config = ScanConfig(
        target_url=args.url,
        modules=modules,
        crawl_depth=args.depth,
        max_urls=args.max_urls,
        timeout=args.timeout,
        delay=args.delay if not args.aggressive else max(args.delay * 0.3, 0.01),
        threads=args.threads if not args.aggressive else min(args.threads * 2, 30),
        js_crawl=args.js_crawl,
        stealth=args.stealth,
        subdomain_scan=args.subdomain,
        scope=scope,
        custom_headers=custom_headers,
        cookies=args.cookies or "",
        proxy=args.proxy or "",
        user_agent=args.user_agent or "",
        verify_ssl=not args.no_verify_ssl,
        verbose=args.verbose,
        quiet=args.quiet,
        scan_mode=scan_mode,
    )
    return config


async def main():
    args = parse_args()

    if not args.quiet:
        print_banner(__version__)

    config = build_config(args)
    logger = setup_logger(verbose=args.verbose, quiet=args.quiet)

    Logger.info(f"Target: {config.target_url}")
    Logger.info(f"Scan mode: {config.scan_mode.upper()}")
    Logger.info(f"Modules: {', '.join(config.modules)}")
    Logger.info(f"Crawl depth: {config.crawl_depth} | Max URLs: {config.max_urls} | Threads: {config.threads}")
    if config.subdomain_scan:
        Logger.info("Subdomain discovery: ENABLED")
    if config.js_crawl:
        Logger.info("JavaScript crawling: ENABLED")
    if config.stealth:
        Logger.info("Stealth mode: ENABLED")
    if config.cookies:
        Logger.info("Authenticated scan: ENABLED (cookies provided)")

    print()

    engine = ScanEngine(config)
    start_time = time.time()

    try:
        results = await engine.run()
    except KeyboardInterrupt:
        Logger.warning("\nScan interrupted by user")
        results = engine.get_partial_results()
    except Exception as e:
        Logger.error(f"Scan failed: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)

    elapsed = time.time() - start_time

    # Print summary
    if not args.quiet:
        print_summary(results, elapsed)

    # Save outputs
    output_path = args.output or args.html_output or args.json_output
    if output_path:
        from reports.generator import ReportGenerator
        gen = ReportGenerator(results, config, elapsed)

        if args.json_output:
            gen.save_json(args.json_output)
            Logger.info(f"JSON report saved: {args.json_output}")

        if args.html_output:
            gen.save_html(args.html_output)
            Logger.info(f"HTML report saved: {args.html_output}")

        if args.output:
            ext = os.path.splitext(args.output)[1].lower()
            if ext == ".json":
                gen.save_json(args.output)
            elif ext == ".html":
                gen.save_html(args.output)
            elif ext == ".md":
                gen.save_markdown(args.output)
            else:
                gen.save_json(args.output)
            Logger.info(f"Report saved: {args.output}")

    # Exit code based on findings
    critical_high = [f for f in results.findings if f.severity in ("critical", "high")]
    return 1 if critical_high else 0


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
