"""Unit tests for Search Provider Abstraction Layer."""

from __future__ import annotations

from urllib.parse import urlparse

import httpx
import pytest
import respx

from opentrace.core.search_providers import (
    CrossrefSearchProvider,
    DuckDuckGoInstantSearchProvider,
    GoogleCustomSearchProvider,
    SearchProviderManager,
    WikipediaSearchProvider,
)


@pytest.mark.asyncio
async def test_duckduckgo_instant_search() -> None:
    """Verify DuckDuckGo Instant search parsing."""
    provider = DuckDuckGoInstantSearchProvider()
    mock_payload = {
        "Heading": "OpenTrace Intelligence",
        "AbstractText": "OpenTrace is an open-source OSINT framework.",
        "AbstractURL": "https://opentrace.dev/about",
        "RelatedTopics": [
            {
                "Text": "OpenTrace Documentation - User Guide",
                "FirstURL": "https://opentrace.dev/docs",
            }
        ],
    }

    async with respx.mock(base_url="https://api.duckduckgo.com") as respx_mock:
        respx_mock.get("/").mock(return_value=httpx.Response(200, json=mock_payload))
        results = await provider.search("OpenTrace", max_results=5)

    assert len(results) >= 2
    assert results[0].provider_id == "search.duckduckgo_instant"
    assert "opentrace.dev" in results[0].url
    assert results[0].title == "OpenTrace Intelligence"


@pytest.mark.asyncio
async def test_wikipedia_search() -> None:
    """Verify Wikipedia API search parsing."""
    provider = WikipediaSearchProvider()
    mock_payload = {
        "query": {
            "search": [
                {
                    "title": "Alan Turing",
                    "snippet": '<span class="searchmatch">English</span> mathematician and computer scientist',
                },
                {
                    "title": "Alan Turing bibliography",
                    "snippet": "Publications and papers",
                },
            ]
        }
    }

    async with respx.mock(base_url="https://en.wikipedia.org") as respx_mock:
        respx_mock.get("/w/api.php").mock(return_value=httpx.Response(200, json=mock_payload))
        results = await provider.search("Alan Turing", max_results=2)

    assert len(results) == 2
    assert results[0].title == "Alan Turing"
    assert "https://en.wikipedia.org/wiki/Alan_Turing" == results[0].url
    assert "English mathematician" in results[0].snippet


@pytest.mark.asyncio
async def test_crossref_search() -> None:
    """Verify Crossref scholarly metadata search."""
    provider = CrossrefSearchProvider()
    mock_payload = {
        "message": {
            "items": [
                {
                    "title": ["OSINT Graph Analytics"],
                    "URL": "https://doi.org/10.1000/182",
                    "DOI": "10.1000/182",
                    "author": [{"given": "Jane", "family": "Doe"}],
                }
            ]
        }
    }

    async with respx.mock(base_url="https://api.crossref.org") as respx_mock:
        respx_mock.get("/works").mock(return_value=httpx.Response(200, json=mock_payload))
        results = await provider.search("OSINT Graph", max_results=1)

    assert len(results) == 1
    assert results[0].title == "OSINT Graph Analytics"
    assert "https://doi.org/10.1000/182" == results[0].url
    assert results[0].extra_metadata["doi"] == "10.1000/182"


def test_google_custom_search_unconfigured(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify that Google Custom search respects missing API keys."""
    monkeypatch.delenv("GOOGLE_SEARCH_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_SEARCH_CX", raising=False)
    provider = GoogleCustomSearchProvider()
    assert provider.is_configured is False


@pytest.mark.asyncio
async def test_search_provider_manager_multi_search() -> None:
    """Verify multi-provider aggregation and URL deduplication."""
    manager = SearchProviderManager()

    ddg = DuckDuckGoInstantSearchProvider()
    wiki = WikipediaSearchProvider()

    manager.register_provider(ddg)
    manager.register_provider(wiki)

    async with respx.mock as respx_mock:
        respx_mock.get("https://api.duckduckgo.com/").mock(
            return_value=httpx.Response(
                200,
                json={
                    "Heading": "Example Target",
                    "AbstractText": "Target summary.",
                    "AbstractURL": "https://example.com/target",
                    "RelatedTopics": [],
                },
            )
        )
        respx_mock.get("https://en.wikipedia.org/w/api.php").mock(
            return_value=httpx.Response(
                200,
                json={
                    "query": {
                        "search": [
                            {
                                "title": "Example Target",
                                "snippet": "Target summary.",
                            }
                        ]
                    }
                },
            )
        )

        results = await manager.multi_search("Target", max_results_per_provider=2)

    assert len(results) >= 1
    assert any(
        (
            (parsed := urlparse(r.url)).hostname == "example.com" and parsed.path == "/target"
        )
        or (
            parsed.hostname == "wikipedia.org" or parsed.hostname.endswith(".wikipedia.org")
        )
        for r in results
    )

    status_matrix = await manager.get_status_matrix()
    assert len(status_matrix) >= 2
