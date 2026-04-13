"""Logging utilities with colored terminal output and xray-style process info."""

import sys
import threading
import time
from datetime import datetime


class Colors:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    GRAY = "\033[90m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE = "\033[44m"


class ScanStats:
    """Thread-safe scan statistics tracker (xray-style)."""

    def __init__(self):
        self._lock = threading.Lock()
        self.scanned_urls = 0
        self.pending_urls = 0
        self.requests_sent = 0
        self.requests_failed = 0
        self.findings_count = 0
        self.current_module = ""
        self.current_payload = ""
        self.current_url = ""
        self._latencies = []
        self._start_time = time.time()

    def reset(self):
        with self._lock:
            self.scanned_urls = 0
            self.pending_urls = 0
            self.requests_sent = 0
            self.requests_failed = 0
            self.findings_count = 0
            self._latencies = []
            self._start_time = time.time()

    def add_request(self, latency_ms: float = 0, failed: bool = False):
        with self._lock:
            self.requests_sent += 1
            if failed:
                self.requests_failed += 1
            if latency_ms > 0:
                self._latencies.append(latency_ms)
                if len(self._latencies) > 500:
                    self._latencies = self._latencies[-500:]

    def set_progress(self, scanned: int = None, pending: int = None):
        with self._lock:
            if scanned is not None:
                self.scanned_urls = scanned
            if pending is not None:
                self.pending_urls = pending

    def add_finding(self):
        with self._lock:
            self.findings_count += 1

    def set_current(self, module: str = "", payload: str = "", url: str = ""):
        with self._lock:
            if module:
                self.current_module = module
            if payload:
                self.current_payload = payload
            if url:
                self.current_url = url

    @property
    def avg_latency(self) -> float:
        with self._lock:
            if not self._latencies:
                return 0
            return sum(self._latencies) / len(self._latencies)

    @property
    def failed_ratio(self) -> float:
        with self._lock:
            if self.requests_sent == 0:
                return 0
            return (self.requests_failed / self.requests_sent) * 100

    @property
    def elapsed(self) -> float:
        return time.time() - self._start_time

    def format_status_line(self) -> str:
        """Format xray-style status line."""
        return (
            f"scanned: {self.scanned_urls}, "
            f"pending: {self.pending_urls}, "
            f"requestSent: {self.requests_sent}, "
            f"latency: {self.avg_latency:.2f}ms, "
            f"failedRatio: {self.failed_ratio:.2f}%, "
            f"findings: {self.findings_count}"
        )


# Global stats instance
stats = ScanStats()


class Logger:
    """Static logger with colored output and xray-style process info."""
    _verbose = False
    _quiet = False

    @classmethod
    def configure(cls, verbose=False, quiet=False):
        cls._verbose = verbose
        cls._quiet = quiet

    @classmethod
    def _timestamp(cls):
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    @classmethod
    def _short_ts(cls):
        return datetime.now().strftime("%H:%M:%S")

    # ── xray-style log lines ───────────────────────────────────────────

    @classmethod
    def info(cls, msg: str):
        if not cls._quiet:
            print(f"{Colors.CYAN}[INFO]{Colors.RESET} {Colors.GRAY}{cls._timestamp()}{Colors.RESET} {msg}")

    @classmethod
    def success(cls, msg: str):
        if not cls._quiet:
            print(f"{Colors.GREEN}[ OK ]{Colors.RESET} {Colors.GRAY}{cls._timestamp()}{Colors.RESET} {msg}")

    @classmethod
    def warning(cls, msg: str):
        print(f"{Colors.YELLOW}[WARN]{Colors.RESET} {Colors.GRAY}{cls._timestamp()}{Colors.RESET} {msg}")

    @classmethod
    def error(cls, msg: str):
        print(f"{Colors.RED}[ERRO]{Colors.RESET} {Colors.GRAY}{cls._timestamp()}{Colors.RESET} {msg}", file=sys.stderr)

    @classmethod
    def debug(cls, msg: str):
        if cls._verbose:
            print(f"{Colors.GRAY}[DBUG] {cls._timestamp()} {msg}{Colors.RESET}")

    # ── xray-style payload/script info ─────────────────────────────────

    @classmethod
    def payload(cls, module: str, payload_name: str, url: str = ""):
        """Log payload execution like xray does."""
        if cls._quiet:
            return
        url_short = url[:80] + "..." if len(url) > 80 else url
        if url_short:
            print(
                f"{Colors.CYAN}[INFO]{Colors.RESET} {Colors.GRAY}{cls._timestamp()}{Colors.RESET} "
                f"script {Colors.WHITE}{module}{Colors.RESET} "
                f"run payload {Colors.YELLOW}{payload_name}{Colors.RESET} "
                f"-> {Colors.GRAY}{url_short}{Colors.RESET}"
            )
        else:
            print(
                f"{Colors.CYAN}[INFO]{Colors.RESET} {Colors.GRAY}{cls._timestamp()}{Colors.RESET} "
                f"script {Colors.WHITE}{module}{Colors.RESET} "
                f"run payload {Colors.YELLOW}{payload_name}{Colors.RESET}"
            )

    @classmethod
    def payload_error(cls, module: str, payload_name: str, error: str):
        """Log payload error like xray does."""
        print(
            f"{Colors.RED}[ERRO]{Colors.RESET} {Colors.GRAY}{cls._timestamp()}{Colors.RESET} "
            f"script {Colors.WHITE}{module}{Colors.RESET} "
            f"run payload {Colors.YELLOW}{payload_name}{Colors.RESET} "
            f"err: {Colors.RED}{error[:120]}{Colors.RESET}"
        )

    @classmethod
    def payload_hit(cls, module: str, payload_name: str, url: str = ""):
        """Log successful payload hit."""
        url_short = url[:80] + "..." if len(url) > 80 else url
        print(
            f"{Colors.GREEN}[VULN]{Colors.RESET} {Colors.GRAY}{cls._timestamp()}{Colors.RESET} "
            f"script {Colors.WHITE}{module}{Colors.RESET} "
            f"payload {Colors.YELLOW}{payload_name}{Colors.RESET} "
            f"{Colors.GREEN}HIT{Colors.RESET} {Colors.GRAY}{url_short}{Colors.RESET}"
        )

    # ── xray-style status line ─────────────────────────────────────────

    @classmethod
    def status_line(cls):
        """Print xray-style periodic status line: [*] scanned: X, pending: Y, ..."""
        if cls._quiet:
            return
        line = stats.format_status_line()
        print(f"{Colors.MAGENTA}[*]{Colors.RESET} {line}")

    # ── Finding output ─────────────────────────────────────────────────

    @classmethod
    def finding(cls, msg: str):
        print(f"{Colors.GREEN}[VULN]{Colors.RESET} {Colors.GRAY}{cls._timestamp()}{Colors.RESET} {msg}")

    @classmethod
    def vuln_found(cls, severity: str, title: str, url: str, param: str = "", evidence: str = ""):
        """Pretty-print a vulnerability finding."""
        sev_display = {
            "critical": f"{Colors.BG_RED}{Colors.WHITE}{Colors.BOLD} CRITICAL {Colors.RESET}",
            "high":     f"{Colors.RED}{Colors.BOLD}[  HIGH  ]{Colors.RESET}",
            "medium":   f"{Colors.YELLOW}{Colors.BOLD}[ MEDIUM ]{Colors.RESET}",
            "low":      f"{Colors.BLUE}{Colors.BOLD}[  LOW   ]{Colors.RESET}",
            "info":     f"{Colors.GRAY}{Colors.BOLD}[  INFO  ]{Colors.RESET}",
        }
        badge = sev_display.get(severity, f"[{severity.upper()}]")

        print(
            f"\n{Colors.GREEN}[VULN]{Colors.RESET} {Colors.GRAY}{cls._timestamp()}{Colors.RESET} "
            f"{badge} {Colors.BOLD}{title}{Colors.RESET}"
        )
        print(f"       {Colors.CYAN}URL:{Colors.RESET}      {url}")
        if param:
            print(f"       {Colors.CYAN}Param:{Colors.RESET}    {param}")
        if evidence:
            print(f"       {Colors.CYAN}Evidence:{Colors.RESET} {evidence[:150]}")
        print()

    # ── Section headers ────────────────────────────────────────────────

    @classmethod
    def section(cls, title: str):
        if not cls._quiet:
            width = 60
            line = "─" * width
            print(f"\n{Colors.BLUE}{line}{Colors.RESET}")
            print(f"{Colors.BOLD}{Colors.WHITE}  ► {title}{Colors.RESET}")
            print(f"{Colors.BLUE}{line}{Colors.RESET}")

    @classmethod
    def detail(cls, msg: str):
        if not cls._quiet:
            print(f"  {Colors.GRAY}{msg}{Colors.RESET}")


def setup_logger(verbose=False, quiet=False):
    Logger.configure(verbose=verbose, quiet=quiet)
    return Logger
