"""Base scanner module class."""

from abc import ABC, abstractmethod
from typing import List, Optional
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import asyncio
import random
import string

from core.config import ScanConfig, Finding
from utils.http_client import HttpClient
from utils.logger import Logger


class BaseModule(ABC):
    """Base class for all scan modules."""

    name: str = "base"
    description: str = ""

    def __init__(self, config: ScanConfig, http_client: HttpClient):
        self.config = config
        self.http = http_client

    @abstractmethod
    async def scan(self, url: str) -> List[Finding]:
        """Scan a URL and return findings."""
        pass

    def _log_payload(self, payload_name: str, url: str = ""):
        """Log payload execution xray-style."""
        Logger.payload(f"vxray-{self.name}", payload_name, url)

    def _log_payload_err(self, payload_name: str, error: str):
        """Log payload error xray-style."""
        Logger.payload_error(f"vxray-{self.name}", payload_name, error)

    def _log_hit(self, payload_name: str, url: str = ""):
        """Log payload hit xray-style."""
        Logger.payload_hit(f"vxray-{self.name}", payload_name, url)

    def _extract_params(self, url: str) -> dict:
        """Extract query parameters from URL."""
        parsed = urlparse(url)
        return {k: v[0] if len(v) == 1 else v for k, v in parse_qs(parsed.query).items()}

    def _replace_param(self, url: str, param: str, value: str) -> str:
        """Replace a specific parameter value in URL."""
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        params[param] = [value]
        new_query = urlencode({k: v[0] for k, v in params.items()})
        return urlunparse((
            parsed.scheme, parsed.netloc, parsed.path,
            parsed.params, new_query, parsed.fragment,
        ))

    def _random_string(self, length: int = 8) -> str:
        return ''.join(random.choices(string.ascii_lowercase, k=length))

    def _random_int(self, low: int = 100000, high: int = 999999) -> int:
        return random.randint(low, high)

    async def _get_baseline(self, url: str) -> 'HttpResponse':
        """Get baseline response for false-positive comparison."""
        return await self.http.get(url, cache=True)

    async def _verify_not_false_positive(self, url: str, param: str, marker: str,
                                          baseline_text: str = "") -> bool:
        """Verify finding is not a false positive by checking if marker appears
        in a clean request (canary test). Returns True if it's a REAL finding."""
        canary = f"vxray_fp_check_{self._random_string(6)}"
        canary_url = self._replace_param(url, param, canary)
        canary_resp = await self.http.get(canary_url)

        if canary_resp.error:
            return True  # Can't verify, assume real

        # If the marker appears in the canary response too, it's a false positive
        if marker in canary_resp.text:
            self._log_payload_err("fp-check", f"marker '{marker[:30]}' found in canary response, likely FP")
            return False

        return True

    async def _verify_response_differs(self, url: str, param: str,
                                         resp_a_text: str, resp_b_text: str,
                                         min_diff: int = 50) -> bool:
        """Verify two responses are genuinely different (not just timestamps/tokens).
        Used for boolean-based detection FP reduction."""
        if abs(len(resp_a_text) - len(resp_b_text)) < min_diff:
            return False

        # Check with a neutral request to see if responses vary naturally
        neutral1 = await self.http.get(url)
        await asyncio.sleep(0.2)
        neutral2 = await self.http.get(url)

        if neutral1.error or neutral2.error:
            return True

        # If neutral responses vary as much as our test, it's natural variance
        natural_variance = abs(len(neutral1.text) - len(neutral2.text))
        test_variance = abs(len(resp_a_text) - len(resp_b_text))

        if natural_variance > 0 and test_variance <= natural_variance * 1.5:
            self._log_payload_err("fp-check", f"natural variance {natural_variance} vs test {test_variance}, likely FP")
            return False

        return True

    @property
    def is_aggressive(self) -> bool:
        return self.config.scan_mode == "aggressive"

    @property
    def is_passive(self) -> bool:
        return self.config.scan_mode == "passive"

    def _make_finding(
        self,
        severity: str,
        title: str,
        url: str,
        description: str,
        evidence: str = "",
        param: str = "",
        payload: str = "",
        remediation: str = "",
        cwe: str = "",
        owasp: str = "",
        cvss: float = 0.0,
        references: List[str] = None,
    ) -> Finding:
        return Finding(
            module=self.name,
            severity=severity,
            title=title,
            url=url,
            description=description,
            evidence=evidence,
            param=param,
            payload=payload,
            remediation=remediation,
            cwe=cwe,
            owasp=owasp,
            cvss=cvss,
            references=references or [],
        )
