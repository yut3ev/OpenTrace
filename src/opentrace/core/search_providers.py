"""Search provider abstraction layer supporting public APIs, key-managed search, and result normalization."""

from __future__ import annotations

import abc
import os
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from opentrace.core.ssrf import create_safe_client, validate_safe_url


@dataclass(frozen=True)
class SearchResult:
    """Normalized search engine or public index observation."""

    title: str
    url: str
    snippet: str
    provider_id: str
    provider_name: str
    rank: int = 1
    observed_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    extra_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class SearchProviderConfig:
    """Operational settings for a search intelligence provider."""

    provider_id: str
    name: str
    enabled: bool = True
    requires_api_key: bool = False
    api_key_env_var: str | None = None
    rate_limit_per_second: float = 1.0
    timeout_seconds: float = 8.0
    max_daily_queries: int = 1000


class BaseSearchProvider(abc.ABC):
    """Abstract interface for all public and API-driven search engines."""

    def __init__(self, config: SearchProviderConfig) -> None:
        self.config = config
        self._query_count = 0

    @property
    def provider_id(self) -> str:
        return self.config.provider_id

    @property
    def name(self) -> str:
        return self.config.name

    @property
    def is_configured(self) -> bool:
        if not self.config.enabled:
            return False
        if self.config.requires_api_key and self.config.api_key_env_var:
            return bool(os.getenv(self.config.api_key_env_var))
        return True

    @abc.abstractmethod
    async def search(self, query: str, max_results: int = 10) -> list[SearchResult]:
        """Execute a normalized search query and return parsed results."""
        ...

    async def health_check(self) -> dict[str, Any]:
        """Return provider operational status."""
        return {
            "provider_id": self.provider_id,
            "name": self.name,
            "enabled": self.config.enabled,
            "configured": self.is_configured,
            "requires_key": self.config.requires_api_key,
            "queries_executed": self._query_count,
        }


class DuckDuckGoInstantSearchProvider(BaseSearchProvider):
    """Zero-cost public search provider using DuckDuckGo Instant Answer API."""

    def __init__(self) -> None:
        super().__init__(
            SearchProviderConfig(
                provider_id="search.duckduckgo_instant",
                name="DuckDuckGo Instant Answer API",
                enabled=True,
                requires_api_key=False,
                timeout_seconds=6.0,
            )
        )

    async def search(self, query: str, max_results: int = 10) -> list[SearchResult]:
        if not self.is_configured:
            return []
        self._query_count += 1
        encoded = urllib.parse.quote(query)
        url = f"https://api.duckduckgo.com/?q={encoded}&format=json&no_html=1&skip_disambig=1"
        validate_safe_url(url)

        results: list[SearchResult] = []
        try:
            async with create_safe_client(timeout=self.config.timeout_seconds) as client:
                res = await client.get(url)
                if res.status_code == 200:
                    data = res.json()
                    # Check abstract
                    if data.get("AbstractURL") and data.get("Heading"):
                        results.append(
                            SearchResult(
                                title=data["Heading"],
                                url=data["AbstractURL"],
                                snippet=data.get("AbstractText") or data.get("Abstract", ""),
                                provider_id=self.provider_id,
                                provider_name=self.name,
                                rank=1,
                            )
                        )
                    # Check related topics
                    for i, topic in enumerate(
                        data.get("RelatedTopics", []), start=len(results) + 1
                    ):
                        if isinstance(topic, dict) and topic.get("FirstURL") and topic.get("Text"):
                            results.append(
                                SearchResult(
                                    title=topic["Text"][:60],
                                    url=topic["FirstURL"],
                                    snippet=topic["Text"],
                                    provider_id=self.provider_id,
                                    provider_name=self.name,
                                    rank=i,
                                )
                            )
                        if len(results) >= max_results:
                            break
        except Exception:
            pass
        return results


class WikipediaSearchProvider(BaseSearchProvider):
    """Zero-cost public entity and article search provider using MediaWiki API."""

    def __init__(self) -> None:
        super().__init__(
            SearchProviderConfig(
                provider_id="search.wikipedia_public",
                name="Wikipedia MediaWiki Search API",
                enabled=True,
                requires_api_key=False,
                timeout_seconds=6.0,
            )
        )

    async def search(self, query: str, max_results: int = 10) -> list[SearchResult]:
        if not self.is_configured:
            return []
        self._query_count += 1
        encoded = urllib.parse.quote(query)
        url = f"https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={encoded}&format=json&utf8=1&srlimit={max_results}"
        validate_safe_url(url)

        results: list[SearchResult] = []
        try:
            async with create_safe_client(timeout=self.config.timeout_seconds) as client:
                res = await client.get(url)
                if res.status_code == 200:
                    data = res.json()
                    search_items = data.get("query", {}).get("search", [])
                    for i, item in enumerate(search_items, start=1):
                        title = item.get("title", "")
                        page_url = f"https://en.wikipedia.org/wiki/{urllib.parse.quote(title.replace(' ', '_'))}"
                        # Strip HTML tags from snippet
                        clean_snippet = (
                            item.get("snippet", "")
                            .replace('<span class="searchmatch">', "")
                            .replace("</span>", "")
                        )
                        results.append(
                            SearchResult(
                                title=title,
                                url=page_url,
                                snippet=clean_snippet,
                                provider_id=self.provider_id,
                                provider_name=self.name,
                                rank=i,
                                extra_metadata={"pageid": item.get("pageid")},
                            )
                        )
        except Exception:
            pass
        return results


class CrossrefSearchProvider(BaseSearchProvider):
    """Scholarly author and paper discovery via public Crossref API."""

    def __init__(self) -> None:
        super().__init__(
            SearchProviderConfig(
                provider_id="search.crossref_public",
                name="Crossref Academic Index API",
                enabled=True,
                requires_api_key=False,
                timeout_seconds=8.0,
            )
        )

    async def search(self, query: str, max_results: int = 10) -> list[SearchResult]:
        if not self.is_configured:
            return []
        self._query_count += 1
        encoded = urllib.parse.quote(query)
        url = f"https://api.crossref.org/works?query={encoded}&rows={max_results}"
        validate_safe_url(url)

        results: list[SearchResult] = []
        try:
            async with create_safe_client(timeout=self.config.timeout_seconds) as client:
                res = await client.get(url)
                if res.status_code == 200:
                    data = res.json()
                    items = data.get("message", {}).get("items", [])
                    for i, item in enumerate(items, start=1):
                        title_list = item.get("title", [])
                        title = title_list[0] if title_list else "Academic Publication"
                        pub_url = item.get("URL") or f"https://doi.org/{item.get('DOI', '')}"
                        results.append(
                            SearchResult(
                                title=title,
                                url=pub_url,
                                snippet=f"Published in {item.get('container-title', ['Journal'])[0]} ({item.get('issued', {}).get('date-parts', [['']])[0][0]})",
                                provider_id=self.provider_id,
                                provider_name=self.name,
                                rank=i,
                                extra_metadata={"doi": item.get("DOI")},
                            )
                        )
        except Exception:
            pass
        return results


class GoogleCustomSearchProvider(BaseSearchProvider):
    """Optional commercial search provider via Google Custom Search JSON API."""

    def __init__(self) -> None:
        super().__init__(
            SearchProviderConfig(
                provider_id="search.google_custom",
                name="Google Custom Search JSON API",
                enabled=True,
                requires_api_key=True,
                api_key_env_var="GOOGLE_SEARCH_API_KEY",
                timeout_seconds=6.0,
            )
        )

    async def search(self, query: str, max_results: int = 10) -> list[SearchResult]:
        api_key = os.getenv("GOOGLE_SEARCH_API_KEY")
        cx = os.getenv("GOOGLE_SEARCH_CX")
        if not api_key or not cx:
            return []
        self._query_count += 1

        encoded = urllib.parse.quote(query)
        url = f"https://customsearch.googleapis.com/customsearch/v1?key={api_key}&cx={cx}&q={encoded}&num={min(max_results, 10)}"
        validate_safe_url(url)

        results: list[SearchResult] = []
        try:
            async with create_safe_client(timeout=self.config.timeout_seconds) as client:
                res = await client.get(url)
                if res.status_code == 200:
                    data = res.json()
                    for i, item in enumerate(data.get("items", []), start=1):
                        results.append(
                            SearchResult(
                                title=item.get("title", ""),
                                url=item.get("link", ""),
                                snippet=item.get("snippet", ""),
                                provider_id=self.provider_id,
                                provider_name=self.name,
                                rank=i,
                            )
                        )
        except Exception:
            pass
        return results


class SearchProviderManager:
    """Manages search provider registration, health status, and multi-provider fan-out."""

    def __init__(self) -> None:
        self._providers: dict[str, BaseSearchProvider] = {}
        # Register default builtin search providers
        self.register_provider(DuckDuckGoInstantSearchProvider())
        self.register_provider(WikipediaSearchProvider())
        self.register_provider(CrossrefSearchProvider())
        self.register_provider(GoogleCustomSearchProvider())

    def register_provider(self, provider: BaseSearchProvider) -> None:
        self._providers[provider.provider_id] = provider

    def list_providers(self) -> list[BaseSearchProvider]:
        return list(self._providers.values())

    async def multi_search(
        self, query: str, max_results_per_provider: int = 5
    ) -> list[SearchResult]:
        """Fan out query concurrently across all configured, active search providers."""
        import asyncio

        active = [p for p in self._providers.values() if p.is_configured]
        if not active:
            return []

        tasks = [p.search(query, max_results=max_results_per_provider) for p in active]
        nested_results = await asyncio.gather(*tasks, return_exceptions=True)

        aggregated: list[SearchResult] = []
        seen_urls: set[str] = set()

        for res_list in nested_results:
            if isinstance(res_list, list):
                for item in res_list:
                    canon_url = item.url.lower().rstrip("/")
                    if canon_url not in seen_urls:
                        seen_urls.add(canon_url)
                        aggregated.append(item)

        return aggregated

    async def get_status_matrix(self) -> list[dict[str, Any]]:
        """Return operational health status for all registered providers."""
        import asyncio

        tasks = [p.health_check() for p in self._providers.values()]
        return list(await asyncio.gather(*tasks))
