"""Extended people, academic research, and public search provider modules."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.config import get_settings
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule


class CrossrefAuthorModule(OSINTModule):
    """Searches CrossRef scholarly database for authors by full name."""

    metadata = ModuleMetadata(
        id="people.crossref",
        name="CrossRef Author Search",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="CrossRef",
        source_url="https://api.crossref.org/works",
        description="Searches international published scholarly articles and author citations by name.",
        category="people",
        access_type="public_api",
        limitations=[
            "Common names may yield multiple distinct individuals (disambiguation required)"
        ],
        timeout=10.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        fid = str(uuid.uuid4())
        url = f"https://api.crossref.org/works?query.author={quote(target)}&rows=5"

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.name.value,
            "search_type": TargetType.name.value,
            "matched_identifier": target,
            "observed_at": observed_at,
            "source_url": "https://search.crossref.org",
            "limitations": self.metadata.limitations,
        }

        headers = {"User-Agent": f"{settings.user_agent} (mailto:research@opentrace-osint.local)"}

        try:
            async with httpx.AsyncClient(timeout=8.0, headers=headers) as client:
                res = await client.get(url)

            if res.status_code == 200:
                data = res.json()
                total_results = data.get("message", {}).get("total-results", 0)
                items = data.get("message", {}).get("items", [])

                if total_results > 0 and items:
                    sample_titles = [" ".join(i.get("title", ["Untitled"])) for i in items[:3]]
                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "title": f"Indexed author in CrossRef ({total_results} works)",
                            "evidence": (
                                f"Found {total_results} scholarly work(s) authored by '{target}'. "
                                f"Recent: '{sample_titles[0]}'."
                            ),
                            "confidence": Confidence.high.value,
                            "confidence_reasons": [
                                "Peer-reviewed publication indexed in official CrossRef repository"
                            ],
                            "data": {
                                "total_works": total_results,
                                "sample_titles": sample_titles,
                            },
                            "evidence_hash": compute_evidence_hash(
                                url, 200, f"works:{total_results}"
                            ),
                        }
                    ]
                else:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "title": f"No CrossRef publications for '{target}'",
                            "evidence": "CrossRef author search returned zero publications.",
                            "confidence": Confidence.high.value,
                            "confidence_reasons": ["Total results is 0 in CrossRef"],
                            "data": {"total_works": 0},
                            "evidence_hash": compute_evidence_hash(url, 200, "total:0"),
                        }
                    ]
            else:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.unavailable.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"CrossRef API error HTTP {res.status_code}",
                        "evidence": "Remote server returned non-200 status code.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": ["API response code"],
                        "data": {"status_code": res.status_code},
                        "evidence_hash": compute_evidence_hash(url, res.status_code, None),
                    }
                ]
        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": "CrossRef author API temporarily unavailable",
                    "evidence": f"Request failed: {type(exc).__name__}: {str(exc) or 'timeout'}",
                    "confidence": Confidence.none.value,
                    "confidence_reasons": ["Upstream API unavailable"],
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'timeout'}"},
                    "evidence_hash": compute_evidence_hash(url, None, "error"),
                }
            ]


class ArxivAuthorModule(OSINTModule):
    """Searches scientific preprints on arXiv.org for author matches."""

    metadata = ModuleMetadata(
        id="people.arxiv",
        name="arXiv Scientific Preprints",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="arXiv",
        source_url="https://arxiv.org",
        description="Searches open scientific preprints in physics, math, computer science, and quantitative biology.",
        category="people",
        access_type="public_api",
        limitations=["Returns matching authors across historical preprint archive"],
        timeout=10.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = get_settings()
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        fid = str(uuid.uuid4())
        url = f"https://export.arxiv.org/api/query?search_query=au:{quote(target)}&max_results=3"

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.name.value,
            "search_type": TargetType.name.value,
            "matched_identifier": target,
            "observed_at": observed_at,
            "source_url": f"https://arxiv.org/search/?searchtype=author&query={quote(target)}",
            "limitations": self.metadata.limitations,
        }

        headers = {"User-Agent": settings.user_agent}

        try:
            async with httpx.AsyncClient(timeout=8.0, headers=headers) as client:
                res = await client.get(url)

            if res.status_code == 200:
                body = res.text
                has_entry = "<entry>" in body
                if has_entry:
                    # Extract sample paper title
                    import re

                    titles = re.findall(r"<title>(.*?)</title>", body, re.DOTALL)
                    paper_title = titles[-1].strip() if titles else "Scientific Preprint"

                    return [
                        {
                            **base,
                            "status": FindingStatus.found.value,
                            "source_status": SourceStatus.succeeded.value,
                            "verification_status": VerificationStatus.verified.value,
                            "title": f"Preprint author on arXiv ('{paper_title}')",
                            "evidence": f"Found preprint author record on arXiv.org for '{target}'. Paper: '{paper_title}'.",
                            "confidence": Confidence.high.value,
                            "confidence_reasons": [
                                "Preprint metadata in Cornell University arXiv repository"
                            ],
                            "data": {"sample_paper": paper_title},
                            "evidence_hash": compute_evidence_hash(url, 200, paper_title),
                        }
                    ]
                else:
                    return [
                        {
                            **base,
                            "status": FindingStatus.not_found.value,
                            "source_status": SourceStatus.no_match.value,
                            "verification_status": VerificationStatus.unverified.value,
                            "title": f"No arXiv preprints found for '{target}'",
                            "evidence": "arXiv query returned zero author matches.",
                            "confidence": Confidence.high.value,
                            "confidence_reasons": ["arXiv Atom feed contains zero entry items"],
                            "data": {},
                            "evidence_hash": compute_evidence_hash(url, 200, "no_entries"),
                        }
                    ]
            else:
                return [
                    {
                        **base,
                        "status": FindingStatus.unknown.value,
                        "source_status": SourceStatus.unavailable.value,
                        "verification_status": VerificationStatus.unverified.value,
                        "title": f"arXiv API error HTTP {res.status_code}",
                        "evidence": "Remote arXiv API returned non-200 status code.",
                        "confidence": Confidence.none.value,
                        "confidence_reasons": ["API response code"],
                        "data": {"status_code": res.status_code},
                        "evidence_hash": compute_evidence_hash(url, res.status_code, None),
                    }
                ]
        except Exception as exc:
            return [
                {
                    **base,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "title": "arXiv API temporarily unavailable",
                    "evidence": f"Request failed: {type(exc).__name__}: {str(exc) or 'timeout'}",
                    "confidence": Confidence.none.value,
                    "confidence_reasons": ["Upstream API unavailable"],
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'timeout'}"},
                    "evidence_hash": compute_evidence_hash(url, None, "error"),
                }
            ]


class SearchQueryGeneratorModule(OSINTModule):
    """Generates targeted, lawful public web search engine queries and direct verification URLs."""

    metadata = ModuleMetadata(
        id="people.search_query",
        name="Public Search Engine Query Generator",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Public Web Query Generator",
        source_url="https://duckduckgo.com",
        description="Generates precision search dorks and lawful public web links for Google, DuckDuckGo, and LinkedIn.",
        category="people",
        access_type="local_analysis",
        limitations=[
            "Provides query formulas and search links; does not scrape private search results"
        ],
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        inv_id = (context or {}).get("investigation_id", "")
        observed_at = datetime.now(UTC)
        fid = str(uuid.uuid4())

        base: dict[str, Any] = {
            "id": fid,
            "investigation_id": inv_id,
            "module_id": self.metadata.id,
            "source_id": self.metadata.id,
            "source_name": self.metadata.source_name,
            "target_type": TargetType.name.value,
            "search_type": TargetType.name.value,
            "matched_identifier": target,
            "observed_at": observed_at,
            "source_url": self.metadata.source_url,
            "limitations": self.metadata.limitations,
        }

        clean_name = target.strip()
        encoded = quote(f'"{clean_name}"')
        ddg_url = f"https://duckduckgo.com/?q={encoded}"
        google_url = f"https://www.google.com/search?q={encoded}"
        linkedin_query = f"https://www.google.com/search?q=site%3Alinkedin.com%2Fin+{encoded}"
        github_query = f"https://github.com/search?q={quote(clean_name)}&type=users"

        return [
            {
                **base,
                "status": FindingStatus.found.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": VerificationStatus.verified.value,
                "title": f"Public search engine queries formulated for '{clean_name}'",
                "evidence": (
                    f"Generated structured precision search queries for '{clean_name}'. "
                    f"Direct verification links prepared for DuckDuckGo, Google, LinkedIn, and GitHub."
                ),
                "confidence": Confidence.high.value,
                "confidence_reasons": [
                    "Syntactically verified precision search query formulations"
                ],
                "data": {
                    "duckduckgo_url": ddg_url,
                    "google_url": google_url,
                    "linkedin_search_url": linkedin_query,
                    "github_search_url": github_query,
                },
                "evidence_hash": compute_evidence_hash("search:queries", 200, clean_name),
            }
        ]


class PubmedAuthorModule(OSINTModule):
    """Query NCBI PubMed public biomedical author database."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="people.pubmed",
            name="PubMed Author Bibliography",
            version="1.0.0",
            supported_targets=[TargetType.name],
            source_name="NCBI PubMed E-Utilities",
            source_url="https://pubmed.ncbi.nlm.nih.gov",
            description="Searches National Library of Medicine PubMed open catalog for published scientific works.",
            category="academic",
            access_type="public_api",
            license="Open Data",
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean_name = target.strip()
        url = f"https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi?db=pubmed&term={quote(clean_name)}[Author]&retmode=json"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                esearch = data.get("esearchresult", {})
                count = int(esearch.get("count", "0"))
                idlist = esearch.get("idlist", [])
                if count > 0:
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.name.value,
                            "target_value": clean_name,
                            "source_url": f"https://pubmed.ncbi.nlm.nih.gov/?term={quote(clean_name)}",
                            "title": f"PubMed publication author: {clean_name} ({count} works)",
                            "evidence": f"Found {count} PubMed indexed publications for author '{clean_name}'.",
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {"work_count": count, "pmids": idlist[:10]},
                            "evidence_hash": compute_evidence_hash(url, 200, str(count)),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": f"No PubMed author records found matching '{clean_name}'."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'network error'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'network error'}"},
                }
            ]


class OpenLibraryAuthorModule(OSINTModule):
    """Query Internet Archive Open Library public author registry."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="people.open_library",
            name="Open Library Author Registry",
            version="1.0.0",
            supported_targets=[TargetType.name],
            source_name="Open Library",
            source_url="https://openlibrary.org",
            description="Searches open internet book and literature author catalog maintained by the Internet Archive.",
            category="academic",
            access_type="public_api",
            license="Open Data",
            is_free=True,
            requires_api_key=False,
            timeout=8.0,
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean_name = target.strip()
        url = f"https://openlibrary.org/search/authors.json?q={quote(clean_name)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                docs = data.get("docs", [])
                if docs:
                    top = docs[0]
                    aname = top.get("name", clean_name)
                    top_work = top.get("top_work")
                    work_count = top.get("work_count", 0)
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.name.value,
                            "target_value": clean_name,
                            "source_url": f"https://openlibrary.org/authors/{top.get('key')}",
                            "title": f"Open Library Author: {aname} ({work_count} works)",
                            "evidence": f"Found author entry on Open Library for '{aname}'. Top work: '{top_work or 'N/A'}'.",
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {
                                "author_key": top.get("key"),
                                "name": aname,
                                "top_work": top_work,
                                "work_count": work_count,
                                "birth_date": top.get("birth_date"),
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, str(top.get("key"))),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": f"No Open Library author record found for '{clean_name}'."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'network error'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'network error'}"},
                }
            ]


class ZenodoAuthorModule(OSINTModule):
    """European Open Science CERN Zenodo research archive author and deposit search."""

    metadata = ModuleMetadata(
        id="people.zenodo",
        name="Zenodo Open Science Research Archive",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Zenodo Research Repository",
        source_url="https://zenodo.org/",
        description="Searches public research papers, datasets, software, and academic deposits by creator full name.",
        category="academic",
        access_type="public_api",
        license="Creative Commons",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean_name = target.strip()
        url = f"https://zenodo.org/api/records?q=metadata.creators.person_or_org.name:{quote(clean_name)}&size=3"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                hits = data.get("hits", {}).get("hits", [])
                if hits:
                    top = hits[0]
                    meta = top.get("metadata", {})
                    title = meta.get("title", "Research Deposit")
                    doi = top.get("doi")
                    pub_date = meta.get("publication_date")
                    rec_id = str(top.get("id"))
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.name.value,
                            "target_value": clean_name,
                            "source_url": top.get("links", {}).get("html")
                            or f"https://zenodo.org/records/{rec_id}",
                            "title": f"Zenodo Record: {title}",
                            "evidence": f"Found research deposit authored by or credited to '{clean_name}'. Title: '{title}'.",
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {
                                "record_id": rec_id,
                                "title": title,
                                "doi": doi,
                                "publication_date": pub_date,
                                "resource_type": meta.get("resource_type", {}).get("title"),
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, str(doi or rec_id)),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": f"No Zenodo open science record found for '{clean_name}'."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'network error'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'network error'}"},
                }
            ]


class EuropePmcAuthorModule(OSINTModule):
    """Europe PubMed Central (EMBL-EBI) open biomedical and life science author search."""

    metadata = ModuleMetadata(
        id="people.europe_pmc",
        name="Europe PMC Biomedical Literature",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Europe PMC / EMBL-EBI",
        source_url="https://europepmc.org/",
        description="Searches peer-reviewed life sciences and biomedical publications by author full name.",
        category="academic",
        access_type="public_api",
        license="Open Access",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean_name = target.strip()
        url = (
            "https://www.ebi.ac.uk/europepmc/webservices/rest/search"
            f"?query=AUTH:{quote(clean_name)}&format=json&pageSize=3"
        )
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                results = data.get("resultList", {}).get("result", [])
                if results:
                    top = results[0]
                    title = top.get("title", "Biomedical Publication")
                    pmid = top.get("pmid") or top.get("id")
                    author_str = top.get("authorString", clean_name)
                    journal = top.get("journalTitle")
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.name.value,
                            "target_value": clean_name,
                            "source_url": f"https://europepmc.org/article/MED/{pmid}"
                            if pmid
                            else "https://europepmc.org/",
                            "title": f"Europe PMC: {title}",
                            "evidence": f"Found biomedical literature record matching author '{clean_name}'. Journal: '{journal or 'N/A'}'.",
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {
                                "pmid": pmid,
                                "title": title,
                                "author_string": author_str,
                                "journal": journal,
                                "pub_year": top.get("pubYear"),
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, str(pmid or title)),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.no_match.value,
                    "data": {
                        "reason": f"No Europe PMC literature record found for '{clean_name}'."
                    },
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'network error'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'network error'}"},
                }
            ]


class HalScienceAuthorModule(OSINTModule):
    """HAL Open Science National European academic archive author query."""

    metadata = ModuleMetadata(
        id="people.hal_science",
        name="HAL Open Science European Archive",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="HAL Open Science / CNRS",
        source_url="https://hal.science/",
        description="Queries European national academic archive for research publications and lab affiliations by author name.",
        category="academic",
        access_type="public_api",
        license="Open Data",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean_name = target.strip()
        url = f"https://api.archives-ouvertes.fr/search/?q=authFullName_t:{quote(clean_name)}&wt=json&rows=3"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                docs = data.get("response", {}).get("docs", [])
                if docs:
                    top = docs[0]
                    hal_id = top.get("halId_s") or str(top.get("docid"))
                    title = (
                        top.get("title_s", ["Publication"])[0]
                        if isinstance(top.get("title_s"), list)
                        else str(top.get("title_s") or "Publication")
                    )
                    doc_type = top.get("docType_s", "Article")
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.name.value,
                            "target_value": clean_name,
                            "source_url": top.get("uri_s") or f"https://hal.science/{hal_id}",
                            "title": f"HAL Archive: {title}",
                            "evidence": f"Found research deposit in HAL Archive for author '{clean_name}'. Document type: '{doc_type}'.",
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {
                                "hal_id": hal_id,
                                "title": title,
                                "doc_type": doc_type,
                                "produced_date": top.get("producedDate_s"),
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, str(hal_id)),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": f"No HAL open science record found for '{clean_name}'."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'network error'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'network error'}"},
                }
            ]


class OpenCorporatesOfficerModule(OSINTModule):
    """OpenCorporates global public company officer and corporate director directory."""

    metadata = ModuleMetadata(
        id="people.opencorporates_officers",
        name="OpenCorporates Corporate Officers",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="OpenCorporates Global Registry",
        source_url="https://opencorporates.com/",
        description="Searches global corporate registries for company directorships, officer appointments, and executive roles.",
        category="corporate",
        access_type="public_api",
        license="ODbL 1.0",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean_name = target.strip()
        url = f"https://api.opencorporates.com/v1/officers/search?q={quote(clean_name)}&per_page=3"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                officers = (
                    data.get("results", {}).get("officers", [])
                    if isinstance(data.get("results"), dict)
                    else []
                )
                if officers:
                    top = (
                        officers[0].get("officer", {}) if "officer" in officers[0] else officers[0]
                    )
                    officer_name = top.get("name", clean_name)
                    company = top.get("company", {})
                    company_name = company.get("name", "Registered Entity")
                    jurisdiction = company.get("jurisdiction_code", "global")
                    position = top.get("position", "Director/Officer")
                    officer_url = (
                        top.get("opencorporates_url")
                        or f"https://opencorporates.com/officers/{top.get('id')}"
                    )
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.name.value,
                            "target_value": clean_name,
                            "source_url": officer_url,
                            "title": f"Corporate Officer: {officer_name} ({company_name})",
                            "evidence": (
                                f"Identified corporate officer appointment for '{officer_name}' "
                                f"at '{company_name}' ({jurisdiction}). Role: '{position}'."
                            ),
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {
                                "officer_name": officer_name,
                                "company_name": company_name,
                                "jurisdiction": jurisdiction,
                                "position": position,
                                "start_date": top.get("start_date"),
                                "end_date": top.get("end_date"),
                            },
                            "evidence_hash": compute_evidence_hash(
                                url, 200, str(top.get("id") or company_name)
                            ),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.no_match.value,
                    "data": {
                        "reason": f"No OpenCorporates officer appointment found for '{clean_name}'."
                    },
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'network error'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'network error'}"},
                }
            ]


class CompaniesHouseOfficerModule(OSINTModule):
    """UK Companies House official public corporate officer and director search."""

    metadata = ModuleMetadata(
        id="people.companies_house",
        name="UK Companies House Officer Register",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Companies House (UK Government)",
        source_url="https://find-and-update.company-information.service.gov.uk/",
        description="Queries official UK government register of company directors, corporate appointments, and officers.",
        category="corporate",
        access_type="public_web",
        license="Open Government Licence v3.0",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean_name = target.strip()
        url = f"https://find-and-update.company-information.service.gov.uk/search/officers?q={quote(clean_name)}"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200 and "results-list" in res.text:
                return [
                    {
                        "status": FindingStatus.found.value,
                        "target_type": TargetType.name.value,
                        "target_value": clean_name,
                        "source_url": url,
                        "title": f"UK Companies House: Officer match for {clean_name}",
                        "evidence": f"Found public officer and directorship listings on UK Companies House for '{clean_name}'.",
                        "confidence": Confidence.high.value,
                        "verification_status": VerificationStatus.verified.value,
                        "source_status": SourceStatus.succeeded.value,
                        "data": {
                            "query": clean_name,
                            "registry": "Companies House UK",
                            "has_listings": True,
                        },
                        "evidence_hash": compute_evidence_hash(url, 200, clean_name),
                    }
                ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.no_match.value,
                    "data": {
                        "reason": f"No UK Companies House officer record found for '{clean_name}'."
                    },
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'network error'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'network error'}"},
                }
            ]


class SecEdgarOfficerInsiderModule(OSINTModule):
    """US Securities and Exchange Commission (SEC) EDGAR executive and insider ownership records."""

    metadata = ModuleMetadata(
        id="people.sec_edgar_officers",
        name="SEC EDGAR Executive & Insider Filings",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="US Securities and Exchange Commission",
        source_url="https://www.sec.gov/edgar/searchedgar/companysearch",
        description="Searches SEC EDGAR Form 3, 4, and 5 filings for corporate officers, directors, and institutional insiders.",
        category="corporate",
        access_type="public_api",
        license="Public Domain",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean_name = target.strip()
        url = f'https://efts.sec.gov/LATEST/search-index?q="{quote(clean_name)}"&forms=3,4,5'
        headers = {"User-Agent": "OpenTrace-OSINT/1.0 (compliance@opentrace.dev)"}
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(url, headers=headers)
            if res.status_code == 200:
                data = res.json()
                hits = data.get("hits", {}).get("hits", [])
                if hits:
                    top = hits[0].get("_source", {})
                    entity = top.get("entity_name", "Public Reporting Issuer")
                    form_type = top.get("form", "Form 4")
                    file_date = top.get("file_date")
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.name.value,
                            "target_value": clean_name,
                            "source_url": "https://www.sec.gov/edgar/searchedgar/companysearch",
                            "title": f"SEC Insider Filing: {entity} ({form_type})",
                            "evidence": (
                                f"SEC EDGAR insider ownership record identified for '{clean_name}'. "
                                f"Issuer: '{entity}', Filing: '{form_type}', Date: '{file_date}'."
                            ),
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {
                                "entity_name": entity,
                                "form": form_type,
                                "filing_date": file_date,
                                "cik": top.get("cik"),
                            },
                            "evidence_hash": compute_evidence_hash(
                                url, 200, str(top.get("cik") or entity)
                            ),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.no_match.value,
                    "data": {
                        "reason": f"No SEC insider ownership filing found for '{clean_name}'."
                    },
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'network error'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'network error'}"},
                }
            ]


class GleifLeiEntityOfficerModule(OSINTModule):
    """Global Legal Entity Identifier Foundation (GLEIF) institutional entity directory."""

    metadata = ModuleMetadata(
        id="people.gleif_lei",
        name="GLEIF Global Legal Entity Register",
        version="1.0.0",
        supported_targets=[TargetType.name],
        source_name="Global Legal Entity Identifier Foundation",
        source_url="https://www.gleif.org/",
        description="Searches global ISO 17442 Legal Entity Identifier records for named corporate entities and managing organizations.",
        category="corporate",
        access_type="public_api",
        license="CC0 1.0",
        is_free=True,
        requires_api_key=False,
        timeout=8.0,
    )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean_name = target.strip()
        url = f"https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]={quote(clean_name)}&page[size]=1"
        try:
            await validate_safe_url_async(url)
            async with create_safe_client(timeout=httpx.Timeout(8.0, connect=3.0)) as client:
                res = await client.get(url)
            if res.status_code == 200:
                data = res.json()
                records = data.get("data", [])
                if records:
                    top = records[0]
                    lei = top.get("id")
                    attrs = top.get("attributes", {})
                    entity = attrs.get("entity", {})
                    legal_name = entity.get("legalName", {}).get("name", clean_name)
                    jur = entity.get("jurisdiction")
                    status = entity.get("status")
                    return [
                        {
                            "status": FindingStatus.found.value,
                            "target_type": TargetType.name.value,
                            "target_value": clean_name,
                            "source_url": f"https://search.gleif.org/#/record/{lei}",
                            "title": f"GLEIF LEI Record: {legal_name}",
                            "evidence": (
                                f"ISO 17442 Legal Entity Identifier matched for '{legal_name}' "
                                f"(LEI: {lei}, Jurisdiction: {jur}, Status: {status})."
                            ),
                            "confidence": Confidence.high.value,
                            "verification_status": VerificationStatus.verified.value,
                            "source_status": SourceStatus.succeeded.value,
                            "data": {
                                "lei": lei,
                                "legal_name": legal_name,
                                "jurisdiction": jur,
                                "entity_status": status,
                            },
                            "evidence_hash": compute_evidence_hash(url, 200, str(lei)),
                        }
                    ]
            return [
                {
                    "status": FindingStatus.not_found.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.no_match.value,
                    "data": {"reason": f"No GLEIF entity record found for '{clean_name}'."},
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.unknown.value,
                    "target_type": TargetType.name.value,
                    "target_value": clean_name,
                    "source_status": SourceStatus.unavailable.value,
                    "title": f"{self.metadata.source_name} temporarily unavailable",
                    "evidence": f"{type(exc).__name__}: {str(exc) or 'network error'}",
                    "data": {"reason": f"{type(exc).__name__}: {str(exc) or 'network error'}"},
                }
            ]
