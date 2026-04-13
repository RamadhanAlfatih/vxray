"""Banner and summary display utilities."""

from datetime import datetime
from utils.logger import Colors


def print_banner(version: str):
    banner = f"""{Colors.CYAN}
 ██╗   ██╗██╗  ██╗██████╗  █████╗ ██╗   ██╗
 ██║   ██║╚██╗██╔╝██╔══██╗██╔══██╗╚██╗ ██╔╝
 ██║   ██║ ╚███╔╝ ██████╔╝███████║ ╚████╔╝
 ╚██╗ ██╔╝ ██╔██╗ ██╔══██╗██╔══██║  ╚██╔╝
  ╚████╔╝ ██╔╝ ██╗██║  ██║██║  ██║   ██║
   ╚═══╝  ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝{Colors.RESET}

  {Colors.WHITE}{Colors.BOLD}VXRay — Modern Web Vulnerability Scanner{Colors.RESET}
  {Colors.GRAY}Version {version} | OWASP Top 10 2025{Colors.RESET}
  {Colors.GRAY}16 Modules | 200+ Payloads | Async Engine{Colors.RESET}
  {Colors.YELLOW}⚠  For authorized security testing only{Colors.RESET}
  {Colors.GRAY}Started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.RESET}
"""
    print(banner)


def print_summary(results, elapsed: float):
    """Print scan summary with xray-style formatting."""
    counts = results.severity_counts
    total = len(results.findings)

    from utils.logger import stats as scan_stats

    print(f"\n{Colors.BLUE}{'═' * 65}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.WHITE}  SCAN COMPLETE{Colors.RESET}")
    print(f"{Colors.BLUE}{'═' * 65}{Colors.RESET}")
    print()

    # Stats table
    print(f"  {Colors.CYAN}Target:{Colors.RESET}          {results.target}")
    print(f"  {Colors.CYAN}Duration:{Colors.RESET}        {elapsed:.1f}s")
    print(f"  {Colors.CYAN}URLs Crawled:{Colors.RESET}    {results.urls_crawled}")
    print(f"  {Colors.CYAN}Requests Sent:{Colors.RESET}   {scan_stats.requests_sent}")
    print(f"  {Colors.CYAN}Avg Latency:{Colors.RESET}     {scan_stats.avg_latency:.2f}ms")
    print(f"  {Colors.CYAN}Failed Ratio:{Colors.RESET}    {scan_stats.failed_ratio:.2f}%")

    if results.subdomains:
        print(f"  {Colors.CYAN}Subdomains:{Colors.RESET}      {len(results.subdomains)}")
    if results.technologies:
        techs = ", ".join(t.name for t in results.technologies[:10])
        print(f"  {Colors.CYAN}Technologies:{Colors.RESET}    {techs}")

    print()

    # Findings box
    print(f"  {Colors.BOLD}┌─────────────────────────────┐{Colors.RESET}")
    print(f"  {Colors.BOLD}│  Findings: {total:<17} │{Colors.RESET}")
    print(f"  {Colors.BOLD}├─────────────────────────────┤{Colors.RESET}")
    if counts["critical"] > 0:
        print(f"  {Colors.BOLD}│{Colors.RESET}  {Colors.RED}● Critical:  {counts['critical']:<14}{Colors.RESET}{Colors.BOLD}│{Colors.RESET}")
    if counts["high"] > 0:
        print(f"  {Colors.BOLD}│{Colors.RESET}  {Colors.YELLOW}● High:      {counts['high']:<14}{Colors.RESET}{Colors.BOLD}│{Colors.RESET}")
    if counts["medium"] > 0:
        print(f"  {Colors.BOLD}│{Colors.RESET}  {Colors.WHITE}● Medium:    {counts['medium']:<14}{Colors.RESET}{Colors.BOLD}│{Colors.RESET}")
    if counts["low"] > 0:
        print(f"  {Colors.BOLD}│{Colors.RESET}  {Colors.BLUE}● Low:       {counts['low']:<14}{Colors.RESET}{Colors.BOLD}│{Colors.RESET}")
    if counts["info"] > 0:
        print(f"  {Colors.BOLD}│{Colors.RESET}  {Colors.GRAY}● Info:      {counts['info']:<14}{Colors.RESET}{Colors.BOLD}│{Colors.RESET}")
    if total == 0:
        print(f"  {Colors.BOLD}│{Colors.RESET}  {Colors.GREEN}✓ No vulnerabilities     {Colors.RESET}{Colors.BOLD}│{Colors.RESET}")
    print(f"  {Colors.BOLD}└─────────────────────────────┘{Colors.RESET}")

    print()
    print(f"{Colors.BLUE}{'═' * 65}{Colors.RESET}")

    # Risk assessment
    if counts["critical"] > 0:
        print(f"\n  {Colors.BG_RED}{Colors.WHITE}{Colors.BOLD} ⚠ CRITICAL RISK — Immediate action required {Colors.RESET}")
    elif counts["high"] > 0:
        print(f"\n  {Colors.BG_YELLOW}{Colors.WHITE}{Colors.BOLD} ⚠ HIGH RISK — Remediation recommended {Colors.RESET}")
    elif counts["medium"] > 0:
        print(f"\n  {Colors.YELLOW}{Colors.BOLD}  ⚡ MODERATE RISK — Review findings{Colors.RESET}")
    else:
        print(f"\n  {Colors.GREEN}{Colors.BOLD}  ✓ LOW RISK — Minor issues only{Colors.RESET}")

    print()
