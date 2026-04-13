"""HTTP client wrapper with stealth features, retries, and connection pooling."""

import aiohttp
import asyncio
import ssl
import random
import hashlib
from urllib.parse import urlparse, urljoin
from typing import Optional, Dict, Any, Tuple
from dataclasses import dataclass, field

from core.config import ScanConfig
from utils.logger import Logger

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
]


@dataclass
class HttpResponse:
    """Parsed HTTP response."""
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    text: str = ""
    url: str = ""
    redirect_url: str = ""
    content_type: str = ""
    latency_ms: float = 0
    error: str = ""

    @property
    def is_success(self) -> bool:
        return 200 <= self.status < 400

    @property
    def body_hash(self) -> str:
        return hashlib.md5(self.body).hexdigest()


class HttpClient:
    """Async HTTP client with scanning-specific features."""

    def __init__(self, config: ScanConfig):
        self.config = config
        self.session: Optional[aiohttp.ClientSession] = None
        self._request_count = 0
        self._cache: Dict[str, HttpResponse] = {}

    async def __aenter__(self):
        await self._create_session()
        return self

    async def __aexit__(self, *args):
        await self.close()

    async def _create_session(self):
        """Create aiohttp session with proper settings."""
        ssl_ctx = None
        if not self.config.verify_ssl:
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

        connector = aiohttp.TCPConnector(
            limit=self.config.threads * 2,
            limit_per_host=self.config.threads,
            ssl=ssl_ctx,
            ttl_dns_cache=300,
            enable_cleanup_closed=True,
        )

        timeout = aiohttp.ClientTimeout(
            total=self.config.timeout,
            connect=10,
            sock_read=self.config.timeout,
        )

        headers = self._build_headers()

        self.session = aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers=headers,
            cookie_jar=aiohttp.CookieJar(unsafe=True),
        )

        # Set cookies if provided
        if self.config.cookies:
            for cookie_pair in self.config.cookies.split(";"):
                cookie_pair = cookie_pair.strip()
                if "=" in cookie_pair:
                    name, value = cookie_pair.split("=", 1)
                    self.session.cookie_jar.update_cookies({name.strip(): value.strip()})

    def _build_headers(self) -> Dict[str, str]:
        """Build request headers."""
        headers = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
        }

        if self.config.user_agent:
            headers["User-Agent"] = self.config.user_agent
        elif self.config.stealth:
            headers["User-Agent"] = random.choice(USER_AGENTS)
        else:
            headers["User-Agent"] = f"VXRay/1.0 (Security Scanner)"

        # Merge custom headers
        headers.update(self.config.custom_headers)
        return headers

    def _get_ua(self) -> str:
        """Get User-Agent for this request."""
        if self.config.stealth:
            return random.choice(USER_AGENTS)
        return self.config.user_agent or "VXRay/1.0 (Security Scanner)"

    async def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[str] = None,
        json_data: Optional[dict] = None,
        allow_redirects: bool = True,
        cache: bool = False,
        timeout: Optional[int] = None,
    ) -> HttpResponse:
        """Make an HTTP request and return parsed response."""
        if not self.session:
            await self._create_session()

        # Check cache
        cache_key = f"{method}:{url}:{data or ''}"
        if cache and cache_key in self._cache:
            return self._cache[cache_key]

        response = HttpResponse(url=url)

        try:
            req_headers = dict(self.session.headers) if self.session.headers else {}
            if self.config.stealth:
                req_headers["User-Agent"] = self._get_ua()
            if headers:
                req_headers.update(headers)

            req_timeout = None
            if timeout:
                req_timeout = aiohttp.ClientTimeout(total=timeout)

            proxy = self.config.proxy or None

            import time
            start = time.monotonic()

            async with self.session.request(
                method=method.upper(),
                url=url,
                headers=req_headers,
                data=data,
                json=json_data,
                allow_redirects=allow_redirects,
                proxy=proxy,
                timeout=req_timeout,
            ) as resp:
                elapsed = (time.monotonic() - start) * 1000

                body = await resp.read()

                response.status = resp.status
                response.headers = {k.lower(): v for k, v in resp.headers.items()}
                response.body = body
                response.content_type = resp.content_type or ""
                response.latency_ms = elapsed
                response.url = str(resp.url)
                response.redirect_url = str(resp.url) if str(resp.url) != url else ""

                try:
                    response.text = body.decode("utf-8", errors="replace")
                except Exception:
                    response.text = body.decode("latin-1", errors="replace")

            self._request_count += 1

            # Track stats
            from utils.logger import stats as scan_stats
            scan_stats.add_request(latency_ms=response.latency_ms, failed=False)

            if cache:
                self._cache[cache_key] = response

        except asyncio.TimeoutError:
            response.error = "timeout"
            response.latency_ms = self.config.timeout * 1000
            from utils.logger import stats as scan_stats
            scan_stats.add_request(latency_ms=response.latency_ms, failed=True)
        except aiohttp.ClientError as e:
            response.error = str(e)
            from utils.logger import stats as scan_stats
            scan_stats.add_request(failed=True)
        except Exception as e:
            response.error = str(e)
            from utils.logger import stats as scan_stats
            scan_stats.add_request(failed=True)

        return response

    async def get(self, url: str, **kwargs) -> HttpResponse:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs) -> HttpResponse:
        return await self.request("POST", url, **kwargs)

    async def head(self, url: str, **kwargs) -> HttpResponse:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str, **kwargs) -> HttpResponse:
        return await self.request("OPTIONS", url, **kwargs)

    async def close(self):
        if self.session:
            await self.session.close()
            self.session = None

    @property
    def request_count(self) -> int:
        return self._request_count
