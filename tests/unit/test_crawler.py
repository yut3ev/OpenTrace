"""Unit tests for the ControlledWebCrawler subsystem."""

from __future__ import annotations

import httpx
import pytest
import respx

from opentrace.core.crawler import ControlledWebCrawler, CrawlPolicy


@pytest.mark.asyncio
async def test_crawler_blocks_ssrf() -> None:
    """Ensure crawler immediately aborts requests targeting private/loopback/cloud metadata."""
    crawler = ControlledWebCrawler()

    # Loopback
    summary_loopback = await crawler.crawl("http://127.0.0.1:8000/secret")
    assert summary_loopback.pages_crawled == 0
    assert summary_loopback.pages_blocked_ssrf == 1

    # Cloud metadata
    summary_meta = await crawler.crawl("http://169.254.169.254/latest/meta-data")
    assert summary_meta.pages_crawled == 0
    assert summary_meta.pages_blocked_ssrf == 1

    # Localhost
    summary_local = await crawler.crawl("http://localhost:3000/admin")
    assert summary_local.pages_crawled == 0
    assert summary_local.pages_blocked_ssrf == 1


@pytest.mark.asyncio
async def test_crawler_respects_domain_allowlist_and_denylist() -> None:
    """Ensure crawler filters domains strictly per policy."""
    policy = CrawlPolicy(
        allowed_domains=["example.org"],
        denied_domains=["bad.example.org"],
        rate_limit_per_host_seconds=0.0,
        respect_robots_txt=False,
    )
    crawler = ControlledWebCrawler(policy=policy)

    # Denied subdomain
    summary_denied = await crawler.crawl("https://bad.example.org/page")
    assert summary_denied.pages_blocked_domain == 1
    assert summary_denied.pages_crawled == 0

    # Unlisted domain when allowed_domains is set
    summary_unlisted = await crawler.crawl("https://other-domain.com/profile")
    assert summary_unlisted.pages_blocked_domain == 1
    assert summary_unlisted.pages_crawled == 0


@pytest.mark.asyncio
async def test_crawler_extracts_metadata_and_document_refs() -> None:
    """Ensure crawler safely parses HTML, extracts metadata, documents, and evidence hash."""
    policy = CrawlPolicy(
        max_depth=1,
        max_pages=5,
        rate_limit_per_host_seconds=0.0,
        respect_robots_txt=False,
    )
    crawler = ControlledWebCrawler(policy=policy)

    mock_html = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>John Doe Research Portfolio</title>
        <meta property="og:title" content="John Doe">
        <meta property="og:description" content="Principal OSINT Investigator and Analyst.">
        <meta property="og:site_name" content="Investigator Hub">
    </head>
    <body>
        <h1>Welcome</h1>
        <p>Download our public whitepaper:</p>
        <a href="/docs/report-2026.pdf">Annual OSINT Analysis (PDF)</a>
        <a href="/data/export.xlsx">Source Catalog Spreadsheet</a>
        <a href="https://example.com/about">About the Institute</a>
    </body>
    </html>
    """

    async with respx.mock as respx_mock:
        respx_mock.get("https://example.com/profile").mock(
            return_value=httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                text=mock_html,
            )
        )
        respx_mock.get("https://example.com/about").mock(
            return_value=httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                text="<html><head><title>About</title></head><body>About Page</body></html>",
            )
        )

        summary = await crawler.crawl("https://example.com/profile")

        assert summary.pages_crawled >= 1
        page1 = summary.results[0]
        assert page1.url == "https://example.com/profile"
        assert page1.status_code == 200
        assert page1.display_name == "John Doe"
        assert "Principal OSINT Investigator" in page1.meta_description
        assert page1.site_name == "Investigator Hub"
        assert len(page1.evidence_hash) == 16

        # Verify document extraction
        doc_urls = [d.url for d in page1.document_refs]
        assert "https://example.com/docs/report-2026.pdf" in doc_urls
        assert "https://example.com/data/export.xlsx" in doc_urls
        assert summary.documents_discovered >= 2


@pytest.mark.asyncio
async def test_crawler_enforces_robots_txt() -> None:
    """Ensure crawler halts when target URL is disallowed by robots.txt."""
    policy = CrawlPolicy(
        respect_robots_txt=True,
        rate_limit_per_host_seconds=0.0,
    )
    crawler = ControlledWebCrawler(policy=policy)

    mock_robots = """
    User-agent: *
    Disallow: /private/
    Disallow: /restricted/
    """

    async with respx.mock as respx_mock:
        respx_mock.get("https://example.com/robots.txt").mock(
            return_value=httpx.Response(200, text=mock_robots)
        )

        summary = await crawler.crawl("https://example.com/private/profile")
        assert summary.pages_blocked_robots == 1
        assert summary.pages_crawled == 0
