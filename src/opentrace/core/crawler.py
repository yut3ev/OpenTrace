"""Safe, bounded, and SSRF-hardened web crawler for OSINT profile discovery and public document indexing."""

from __future__ import annotations

import asyncio
import re
import time
import urllib.parse
import urllib.robotparser
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.html_extractor import extract_html_metadata, is_captcha_or_bot_challenge
from opentrace.core.ssrf import is_safe_target_host, validate_safe_url

DOCUMENT_EXTENSIONS = {
    ".pdf": "pdf",
    ".docx": "docx",
    ".doc": "doc",
    ".xlsx": "xlsx",
    ".xls": "xls",
    ".pptx": "pptx",
    ".csv": "csv",
    ".txt": "txt",
    ".xml": "xml",
}

A_HREF_PATTERN = re.compile(
    r'<a\s+[^>]*href=["\'](.*?)["\'][^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)
STRIP_TAGS_PATTERN = re.compile(r"<[^>]+>")


@dataclass
class CrawlPolicy:
    """Configurable boundaries and compliance rules for web crawling."""

    max_depth: int = 1
    max_pages: int = 10
    max_response_bytes: int = 2 * 1024 * 1024  # 2 MB limit
    allowed_domains: list[str] = field(default_factory=list)
    denied_domains: list[str] = field(default_factory=list)
    respect_robots_txt: bool = True
    rate_limit_per_host_seconds: float = 1.0
    timeout_seconds: float = 8.0
    user_agent: str = (
        "OpenTrace-OSINT/2.0 (Public Research Bot; +https://github.com/yut3ev/OpenTrace-OSINT)"
    )


@dataclass
class CrawlDocumentRef:
    """Discovered public document reference."""

    url: str
    doc_type: str
    anchor_text: str = ""


@dataclass
class CrawlPageResult:
    """Extracted public intelligence from a single crawled web page."""

    url: str
    status_code: int
    depth: int
    title: str = ""
    meta_description: str = ""
    display_name: str = ""
    avatar_url: str = ""
    site_name: str = ""
    opengraph: dict[str, str] = field(default_factory=dict)
    json_ld: dict[str, Any] = field(default_factory=dict)
    discovered_links: list[str] = field(default_factory=list)
    document_refs: list[CrawlDocumentRef] = field(default_factory=list)
    content_length: int = 0
    is_bot_challenge: bool = False
    evidence_hash: str = ""
    retrieved_at: str = ""
    error: str = ""


@dataclass
class CrawlJobSummary:
    """Summary metrics of an executed crawl job."""

    start_url: str
    pages_crawled: int = 0
    pages_blocked_ssrf: int = 0
    pages_blocked_robots: int = 0
    pages_blocked_domain: int = 0
    pages_failed: int = 0
    documents_discovered: int = 0
    results: list[CrawlPageResult] = field(default_factory=list)


class ControlledWebCrawler:
    """Controlled, SSRF-safe, polite web crawler for OSINT public footprint mapping."""

    def __init__(self, policy: CrawlPolicy | None = None) -> None:
        self.policy = policy or CrawlPolicy()
        self._robots_cache: dict[str, urllib.robotparser.RobotFileParser] = {}
        self._last_request_time: dict[str, float] = {}

    def _is_domain_allowed(self, hostname: str) -> bool:
        """Check whether hostname passes allowlist and denylist filters."""
        hostname = hostname.lower()
        if self.policy.denied_domains:
            for denied in self.policy.denied_domains:
                d = denied.strip().lower()
                if hostname == d or hostname.endswith(f".{d}"):
                    return False

        if self.policy.allowed_domains:
            for allowed in self.policy.allowed_domains:
                a = allowed.strip().lower()
                if hostname == a or hostname.endswith(f".{a}"):
                    return True
            return False

        return True

    async def _rate_limit_host(self, hostname: str) -> None:
        """Enforce per-host cooldown delay to prevent server flooding."""
        if self.policy.rate_limit_per_host_seconds <= 0:
            return

        last_time = self._last_request_time.get(hostname, 0.0)
        elapsed = time.time() - last_time
        if elapsed < self.policy.rate_limit_per_host_seconds:
            await asyncio.sleep(self.policy.rate_limit_per_host_seconds - elapsed)

        self._last_request_time[hostname] = time.time()

    async def _get_robots_parser(
        self, client: httpx.AsyncClient, origin: str, hostname: str
    ) -> urllib.robotparser.RobotFileParser | None:
        """Safely fetch and parse robots.txt for a host."""
        if not self.policy.respect_robots_txt:
            return None

        if hostname in self._robots_cache:
            return self._robots_cache[hostname]

        robots_url = f"{origin}/robots.txt"
        rp = urllib.robotparser.RobotFileParser()
        try:
            validate_safe_url(robots_url)
            await self._rate_limit_host(hostname)
            resp = await client.get(
                robots_url,
                timeout=self.policy.timeout_seconds,
                headers={"User-Agent": self.policy.user_agent},
            )
            if resp.status_code == 200:
                rp.parse(resp.text.splitlines()[:5000])  # limit lines parsed
            elif resp.status_code in (401, 403):
                # Forbidden robots.txt disallows automated crawling
                rp.parse(["User-agent: *", "Disallow: /"])
            else:
                rp.parse(["User-agent: *", "Allow: /"])
        except Exception:
            rp.parse(["User-agent: *", "Allow: /"])

        self._robots_cache[hostname] = rp
        return rp

    def _is_url_allowed_by_robots(
        self, rp: urllib.robotparser.RobotFileParser | None, url: str
    ) -> bool:
        """Check if target URL is permitted by robots.txt rules."""
        if not rp:
            return True
        return rp.can_fetch(self.policy.user_agent, url)

    async def crawl(self, start_url: str) -> CrawlJobSummary:
        """Execute a controlled crawl starting from start_url within policy bounds."""
        summary = CrawlJobSummary(start_url=start_url)

        try:
            validate_safe_url(start_url)
        except Exception:
            summary.pages_blocked_ssrf += 1
            return summary

        # Queue items: (url, current_depth)
        queue: list[tuple[str, int]] = [(start_url, 0)]
        visited: set[str] = set()

        limits = httpx.Limits(max_keepalive_connections=5, max_connections=10)
        async with httpx.AsyncClient(
            verify=True,
            follow_redirects=True,
            limits=limits,
            headers={
                "User-Agent": self.policy.user_agent,
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
            },
        ) as client:
            while queue and summary.pages_crawled < self.policy.max_pages:
                current_url, depth = queue.pop(0)

                # Clean URL and check visited
                clean_url = current_url.split("#")[0].strip()
                if not clean_url or clean_url in visited:
                    continue
                visited.add(clean_url)

                parsed = urllib.parse.urlsplit(clean_url)
                hostname = parsed.hostname or ""
                origin = f"{parsed.scheme}://{parsed.netloc}"

                # 1. SSRF Safety Check
                if not is_safe_target_host(hostname):
                    summary.pages_blocked_ssrf += 1
                    continue

                # 2. Domain Scope Check
                if not self._is_domain_allowed(hostname):
                    summary.pages_blocked_domain += 1
                    continue

                # 3. robots.txt Check
                if self.policy.respect_robots_txt:
                    rp = await self._get_robots_parser(client, origin, hostname)
                    if not self._is_url_allowed_by_robots(rp, clean_url):
                        summary.pages_blocked_robots += 1
                        continue

                # 4. Fetch Page with streaming size limit
                await self._rate_limit_host(hostname)
                now_iso = datetime.now(UTC).isoformat()
                page_result = CrawlPageResult(
                    url=clean_url,
                    status_code=0,
                    depth=depth,
                    retrieved_at=now_iso,
                )

                try:
                    async with client.stream(
                        "GET", clean_url, timeout=self.policy.timeout_seconds
                    ) as response:
                        page_result.status_code = response.status_code

                        # Reject non-HTML or binary media responses
                        content_type = response.headers.get("content-type", "").lower()
                        if (
                            "text/html" not in content_type
                            and "application/xhtml+xml" not in content_type
                        ):
                            page_result.error = (
                                f"Non-HTML content type skipped: {content_type.split(';')[0]}"
                            )
                            summary.results.append(page_result)
                            summary.pages_crawled += 1
                            continue

                        # Read stream with strict size ceiling
                        chunks: list[bytes] = []
                        total_bytes = 0
                        async for chunk in response.aiter_bytes():
                            total_bytes += len(chunk)
                            if total_bytes > self.policy.max_response_bytes:
                                page_result.error = f"Response exceeded size ceiling ({self.policy.max_response_bytes} bytes)"
                                break
                            chunks.append(chunk)

                        raw_bytes = b"".join(chunks)
                        page_result.content_length = len(raw_bytes)

                except Exception as exc:
                    page_result.error = f"Fetch error: {exc}"
                    summary.pages_failed += 1
                    summary.results.append(page_result)
                    continue

                # Decode HTML safely
                html_text = raw_bytes.decode("utf-8", errors="replace")

                # Check anti-bot / CAPTCHA challenge
                is_challenge, challenge_reason = is_captcha_or_bot_challenge(
                    html_text, page_result.status_code
                )
                if is_challenge:
                    page_result.is_bot_challenge = True
                    page_result.error = f"Bot barrier detected: {challenge_reason}"

                # Extract metadata
                meta = extract_html_metadata(html_text, base_url=clean_url)
                page_result.title = meta.get("title") or ""
                page_result.meta_description = meta.get("bio") or meta.get("description") or ""
                page_result.display_name = meta.get("display_name") or ""
                page_result.avatar_url = meta.get("avatar_url") or ""
                page_result.site_name = meta.get("site_name") or ""
                page_result.opengraph = meta.get("raw_meta") or {}
                page_result.json_ld = meta.get("json_ld") or {}

                # Evidence cryptographic audit hash
                page_result.evidence_hash = compute_evidence_hash(
                    source_url=clean_url,
                    status_code=page_result.status_code,
                    summary=page_result.title or page_result.meta_description,
                )

                # Extract Links and Public Document References
                discovered_links: list[str] = []
                document_refs: list[CrawlDocumentRef] = []

                for match in A_HREF_PATTERN.finditer(html_text):
                    href, anchor_raw = match.group(1).strip(), match.group(2).strip()
                    if not href or href.startswith(("javascript:", "mailto:", "tel:", "#")):
                        continue

                    # Absolute URL resolution
                    try:
                        abs_url = urllib.parse.urljoin(clean_url, href).split("#")[0].strip()
                        parsed_link = urllib.parse.urlsplit(abs_url)
                    except Exception:
                        continue

                    if parsed_link.scheme not in ("http", "https"):
                        continue

                    # Check if document reference
                    path_lower = parsed_link.path.lower()
                    doc_ext = next(
                        (ext for ext in DOCUMENT_EXTENSIONS if path_lower.endswith(ext)), None
                    )
                    clean_anchor = STRIP_TAGS_PATTERN.sub("", anchor_raw).strip()

                    if doc_ext:
                        doc_ref = CrawlDocumentRef(
                            url=abs_url,
                            doc_type=DOCUMENT_EXTENSIONS[doc_ext],
                            anchor_text=clean_anchor[:100],
                        )
                        document_refs.append(doc_ref)
                    else:
                        discovered_links.append(abs_url)
                        # Queue for traversal if depth allows
                        if depth + 1 <= self.policy.max_depth and abs_url not in visited:
                            # SSRF pre-check
                            if is_safe_target_host(parsed_link.hostname or ""):
                                if self._is_domain_allowed(parsed_link.hostname or ""):
                                    queue.append((abs_url, depth + 1))

                page_result.discovered_links = list(dict.fromkeys(discovered_links))[:50]
                page_result.document_refs = document_refs[:25]
                summary.documents_discovered += len(page_result.document_refs)

                summary.results.append(page_result)
                summary.pages_crawled += 1

        return summary
