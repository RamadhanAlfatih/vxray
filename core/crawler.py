"""Web crawler with deep endpoint discovery, JS parsing, robots/sitemap extraction."""

import asyncio
import re
from urllib.parse import urlparse, urljoin, parse_qs, urlencode, urlunparse
from typing import List, Set, Dict, Optional
from html.parser import HTMLParser

from core.config import ScanConfig
from utils.http_client import HttpClient
from utils.logger import Logger


class LinkExtractor(HTMLParser):
    """Extract links, forms, scripts, and hidden data from HTML."""

    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.links: Set[str] = set()
        self.forms: List[Dict] = []
        self.scripts: Set[str] = set()
        self.comments: List[str] = []
        self._current_form = None
        self._page_title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        attr_dict = dict(attrs)

        if tag == "title":
            self._in_title = True

        if tag == "a" and "href" in attr_dict:
            self.links.add(urljoin(self.base_url, attr_dict["href"]))

        elif tag in ("link", "area") and "href" in attr_dict:
            self.links.add(urljoin(self.base_url, attr_dict["href"]))

        elif tag == "script" and "src" in attr_dict:
            self.scripts.add(urljoin(self.base_url, attr_dict["src"]))

        elif tag in ("img", "iframe", "embed", "source", "video", "audio") and "src" in attr_dict:
            self.links.add(urljoin(self.base_url, attr_dict["src"]))

        elif tag == "form":
            action = attr_dict.get("action", self.base_url)
            method = attr_dict.get("method", "GET").upper()
            self._current_form = {
                "action": urljoin(self.base_url, action),
                "method": method,
                "inputs": [],
            }

        elif tag in ("input", "textarea", "select") and self._current_form is not None:
            input_info = {
                "name": attr_dict.get("name", ""),
                "type": attr_dict.get("type", "text"),
                "value": attr_dict.get("value", ""),
            }
            if input_info["name"]:
                self._current_form["inputs"].append(input_info)

        # data-* attributes often contain URLs/endpoints
        for attr_name, attr_val in attrs:
            if attr_name.startswith("data-") and attr_val and ("/" in attr_val or "http" in attr_val):
                try:
                    full = urljoin(self.base_url, attr_val)
                    if full.startswith("http"):
                        self.links.add(full)
                except Exception:
                    pass

        # Meta refresh
        if tag == "meta" and attr_dict.get("http-equiv", "").lower() == "refresh":
            content = attr_dict.get("content", "")
            match = re.search(r'url=(.+)', content, re.IGNORECASE)
            if match:
                self.links.add(urljoin(self.base_url, match.group(1).strip("'\"")))

    def handle_endtag(self, tag):
        if tag == "form" and self._current_form:
            self.forms.append(self._current_form)
            self._current_form = None
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self._page_title += data.strip()

    def handle_comment(self, data):
        self.comments.append(data.strip())
        urls = re.findall(r'(?:https?://[^\s<>"\']+|/[a-zA-Z0-9_\-/.?=&]+)', data)
        for url in urls:
            try:
                self.links.add(urljoin(self.base_url, url))
            except Exception:
                pass


class Crawler:
    """Async web crawler with deep endpoint discovery."""

    def __init__(self, config: ScanConfig, http_client: HttpClient):
        self.config = config
        self.http = http_client
        self.visited: Set[str] = set()
        self.found_urls: List[str] = []
        self.forms: List[Dict] = []
        self.js_files: Set[str] = set()
        self.endpoints: Set[str] = set()

    def _normalize_url(self, url: str) -> str:
        parsed = urlparse(url)
        normalized = urlunparse((
            parsed.scheme, parsed.netloc,
            parsed.path.rstrip("/") or "/",
            parsed.params, parsed.query, "",
        ))
        return normalized

    def _is_in_scope(self, url: str) -> bool:
        parsed_target = urlparse(self.config.target_url)
        parsed_url = urlparse(url)
        if parsed_url.scheme not in ("http", "https"):
            return False
        target_domain = parsed_target.hostname or ""
        url_domain = parsed_url.hostname or ""
        if self.config.scope == "strict":
            return url_domain == target_domain
        elif self.config.scope == "subdomain":
            return url_domain == target_domain or url_domain.endswith(f".{target_domain}")
        elif self.config.scope == "loose":
            target_parts = target_domain.rsplit(".", 2)
            url_parts = url_domain.rsplit(".", 2)
            target_base = ".".join(target_parts[-2:]) if len(target_parts) >= 2 else target_domain
            url_base = ".".join(url_parts[-2:]) if len(url_parts) >= 2 else url_domain
            return url_base == target_base
        return False

    def _should_skip(self, url: str) -> bool:
        skip_extensions = {
            ".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".webp",
            ".css", ".woff", ".woff2", ".ttf", ".eot",
            ".mp4", ".mp3", ".avi", ".mov", ".wmv",
            ".pdf", ".zip", ".tar", ".gz", ".rar",
            ".exe", ".dll", ".bin",
        }
        parsed = urlparse(url)
        path_lower = parsed.path.lower()
        for ext in skip_extensions:
            if path_lower.endswith(ext):
                return True
        skip_patterns = ["logout", "signout", "delete", "remove", "unsubscribe"]
        for pattern in skip_patterns:
            if pattern in path_lower:
                return True
        return False

    async def crawl(self, start_url: str) -> List[str]:
        """Crawl with deep endpoint discovery."""
        Logger.info(f"Crawling: {start_url}")
        queue = [(start_url, 0)]
        self.visited.clear()

        # Phase 1: Discover endpoints from robots.txt and sitemap.xml
        seed_urls = await self._discover_seed_urls(start_url)
        for seed in seed_urls:
            if self._normalize_url(seed) not in self.visited:
                queue.append((seed, 1))

        # Phase 2: Standard crawl
        while queue and len(self.found_urls) < self.config.max_urls:
            url, depth = queue.pop(0)
            if depth > self.config.crawl_depth:
                continue
            normalized = self._normalize_url(url)
            if normalized in self.visited:
                continue
            if not self._is_in_scope(url):
                continue
            if self._should_skip(url):
                continue

            self.visited.add(normalized)

            try:
                resp = await self.http.get(url, cache=True)
                if resp.error:
                    continue
                self.found_urls.append(url)

                if not resp.content_type or "html" not in resp.content_type:
                    # If it's a JS file, parse for endpoints
                    if "javascript" in (resp.content_type or ""):
                        js_urls = self._extract_js_endpoints(resp.text, url)
                        self.endpoints.update(js_urls)
                    continue

                extractor = LinkExtractor(url)
                try:
                    extractor.feed(resp.text)
                except Exception:
                    pass

                self.forms.extend(extractor.forms)
                self.js_files.update(extractor.scripts)

                # Extract from inline JS
                js_urls = self._extract_js_endpoints(resp.text, url)

                for link in extractor.links | js_urls:
                    link_normalized = self._normalize_url(link)
                    if link_normalized not in self.visited and self._is_in_scope(link):
                        queue.append((link, depth + 1))

                # Extract from HTML comments (often contain hidden endpoints)
                for comment in extractor.comments:
                    comment_urls = re.findall(r'(?:https?://[^\s<>"\']+|/[a-zA-Z0-9_\-/.?=&]+)', comment)
                    for cu in comment_urls:
                        full = urljoin(url, cu)
                        if self._is_in_scope(full):
                            self.endpoints.add(full)

                for form in extractor.forms:
                    form_url = self._form_to_url(form)
                    if form_url and self._is_in_scope(form_url):
                        self.found_urls.append(form_url)

                if self.config.delay > 0:
                    await asyncio.sleep(self.config.delay)

            except Exception as e:
                if self.config.verbose:
                    Logger.debug(f"Crawl error on {url}: {e}")

        # Phase 3: Parse external JS files for endpoints
        await self._parse_js_files(start_url)

        # Add discovered endpoints
        for ep in self.endpoints:
            if ep not in self.found_urls and self._is_in_scope(ep):
                self.found_urls.append(ep)

        if start_url not in self.found_urls:
            self.found_urls.insert(0, start_url)

        # Deduplicate
        self.found_urls = list(dict.fromkeys(self.found_urls))

        Logger.detail(f"  Found {len(self.found_urls)} URLs, {len(self.forms)} forms, "
                      f"{len(self.js_files)} JS files, {len(self.endpoints)} API endpoints")
        return self.found_urls

    async def _discover_seed_urls(self, base_url: str) -> List[str]:
        """Discover URLs from robots.txt and sitemap.xml."""
        seeds = []
        parsed = urlparse(base_url)
        root = f"{parsed.scheme}://{parsed.netloc}"

        # robots.txt
        try:
            resp = await self.http.get(f"{root}/robots.txt", cache=True)
            if resp.status == 200 and not resp.error:
                for line in resp.text.splitlines():
                    line = line.strip()
                    if line.lower().startswith(("disallow:", "allow:", "sitemap:")):
                        path = line.split(":", 1)[1].strip()
                        if path.startswith("http"):
                            seeds.append(path)
                        elif path and path != "/":
                            seeds.append(urljoin(root, path.replace("*", "")))
                Logger.detail(f"  robots.txt: {len(seeds)} paths discovered")
        except Exception:
            pass

        # sitemap.xml
        try:
            resp = await self.http.get(f"{root}/sitemap.xml", cache=True)
            if resp.status == 200 and not resp.error:
                urls = re.findall(r'<loc>(.*?)</loc>', resp.text)
                for u in urls[:50]:
                    if self._is_in_scope(u):
                        seeds.append(u)
                if urls:
                    Logger.detail(f"  sitemap.xml: {len(urls)} URLs discovered")
        except Exception:
            pass

        return seeds

    async def _parse_js_files(self, base_url: str):
        """Fetch and parse JS files for hidden API endpoints."""
        if not self.js_files:
            return

        Logger.detail(f"  Parsing {len(self.js_files)} JS files for endpoints...")
        sem = asyncio.Semaphore(5)

        async def fetch_js(js_url):
            async with sem:
                resp = await self.http.get(js_url, cache=True)
                if not resp.error and resp.status == 200:
                    endpoints = self._extract_js_endpoints(resp.text, base_url)
                    self.endpoints.update(endpoints)

        tasks = [fetch_js(js) for js in list(self.js_files)[:30]]
        await asyncio.gather(*tasks, return_exceptions=True)

        if self.endpoints:
            Logger.detail(f"  JS parsing: {len(self.endpoints)} endpoints found")

    def _extract_js_endpoints(self, text: str, base_url: str) -> Set[str]:
        """Extract API endpoints and URLs from JavaScript code."""
        urls = set()
        patterns = [
            r'["\'](\/api\/[a-zA-Z0-9_\-/.?=&%]+)["\']',
            r'["\'](\/v[12]\/[a-zA-Z0-9_\-/.?=&%]+)["\']',
            r'["\'](\/graphql[a-zA-Z0-9_\-/.?=&%]*)["\']',
            r'["\'](\/rest\/[a-zA-Z0-9_\-/.?=&%]+)["\']',
            r'["\'](\/ajax\/[a-zA-Z0-9_\-/.?=&%]+)["\']',
            r'["\'](\/[a-zA-Z0-9_\-]+\/[a-zA-Z0-9_\-]+\.(?:php|asp|aspx|jsp|json|xml)(?:\?[^"\']*)?)["\']',
            r'["\'](\/[a-zA-Z0-9_\-/.]+\?[a-zA-Z0-9_\-=&%]+)["\']',
            r'["\'](https?://[^\s"\'<>]+)["\']',
            r'fetch\s*\(\s*["\']([^"\']+)["\']',
            r'\.(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']',
            r'axios\s*[\.\(]\s*["\']?([^"\')\s,]+)',
            r'url\s*:\s*["\']([^"\']+)["\']',
            r'endpoint\s*:\s*["\']([^"\']+)["\']',
            r'href\s*:\s*["\']([^"\']+)["\']',
            r'path\s*:\s*["\'](\/?[a-zA-Z0-9_\-/.]+)["\']',
        ]

        for pattern in patterns:
            matches = re.findall(pattern, text)
            for match in matches:
                if match.startswith("http"):
                    if self._is_in_scope(match):
                        urls.add(match)
                elif match.startswith("/") and len(match) > 1:
                    full = urljoin(base_url, match)
                    if self._is_in_scope(full):
                        urls.add(full)

        return urls

    def _form_to_url(self, form: Dict) -> Optional[str]:
        action = form.get("action", "")
        method = form.get("method", "GET")
        inputs = form.get("inputs", [])
        if not inputs:
            return None
        params = {}
        for inp in inputs:
            name = inp.get("name", "")
            value = inp.get("value", "") or "test"
            if name:
                params[name] = value
        if method == "GET":
            parsed = urlparse(action)
            query = urlencode(params)
            return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", query, ""))
        else:
            parsed = urlparse(action)
            query = urlencode(params)
            return f"{action}?{query}"
