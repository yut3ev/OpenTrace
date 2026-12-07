"""Site-Wide Public PDF & DOCX Metadata Crawler for Author/Software Forensics."""

from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET
import zipfile
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule

_DOC_LINK_RE = re.compile(
    r"""(?:href=["']|<loc>)\s*([^"'<>\s]+\.(?:pdf|docx)(?:\?[^"'<>\s]*)?)""",
    re.IGNORECASE,
)
_OS_USER_PATH_RE = re.compile(
    r"(?:C:\\Users\\|/Users/|/home/)([A-Za-z0-9._-]{2,32})",
    re.IGNORECASE,
)
_PDF_INFO_KEYS = ("Author", "Creator", "Producer", "Title", "CreationDate", "ModDate")


def extract_docx_metadata(content: bytes) -> dict[str, Any]:
    """Extract internal author, modifier, software, and timestamps from a DOCX ZIP archive."""
    meta: dict[str, Any] = {"format": "docx", "authors": [], "system_usernames": []}
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            if "docProps/core.xml" in zf.namelist():
                raw_core = zf.read("docProps/core.xml")[:262144]
                root = ET.fromstring(raw_core)
                for elem in root.iter():
                    tag = elem.tag.split("}")[-1].lower()
                    val = (elem.text or "").strip()
                    if not val:
                        continue
                    if tag in ("creator", "lastmodifiedby"):
                        meta[tag] = val
                        if val not in meta["authors"]:
                            meta["authors"].append(val)
                    elif tag in ("title", "created", "modified", "subject"):
                        meta[tag] = val
            if "docProps/app.xml" in zf.namelist():
                raw_app = zf.read("docProps/app.xml")[:131072]
                root = ET.fromstring(raw_app)
                for elem in root.iter():
                    tag = elem.tag.split("}")[-1].lower()
                    val = (elem.text or "").strip()
                    if tag in ("application", "company", "appversion") and val:
                        meta[tag] = val
    except Exception as exc:
        meta["parse_error"] = type(exc).__name__

    # Scan extracted values for embedded local OS usernames
    joined = " ".join(str(v) for v in meta.values() if isinstance(v, str))
    meta["system_usernames"] = sorted(set(_OS_USER_PATH_RE.findall(joined)))
    return meta


def extract_pdf_metadata(content: bytes) -> dict[str, Any]:
    """Extract /Author, /Creator, /Producer, XMP tags, and embedded OS paths from PDF bytes."""
    meta: dict[str, Any] = {"format": "pdf", "authors": [], "system_usernames": []}
    text = content[:524288].decode("latin-1", errors="ignore")

    for key in _PDF_INFO_KEYS:
        m = re.search(rf"/{key}\s*\(([^()]{{1,200}})\)", text)
        if m:
            val = m.group(1).strip()
            if val:
                meta[key.lower()] = val
                if key == "Author" and val not in meta["authors"]:
                    meta["authors"].append(val)

    # XMP dc:creator fallback
    m_xmp = re.search(r"<dc:creator[^>]*>.*?<rdf:li[^>]*>([^<]{1,120})</rdf:li>", text, re.DOTALL)
    if m_xmp:
        xmp_author = m_xmp.group(1).strip()
        if xmp_author and xmp_author not in meta["authors"]:
            meta["authors"].append(xmp_author)

    meta["system_usernames"] = sorted(set(_OS_USER_PATH_RE.findall(text)))[:10]
    return meta


class WebDocumentMetadataCrawlerModule(OSINTModule):
    """Discovers public PDF/DOCX documents on a domain and extracts internal author/software metadata."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.document_metadata_crawler",
            name="Site-Wide PDF/DOCX Metadata Extractor",
            version="1.0.0",
            supported_targets=[TargetType.web],
            source_name="Domain Document Forensics",
            source_url="https://example.com",
            description=(
                "Crawls homepage and sitemap.xml for public .pdf and .docx documents on the target "
                "domain, extracting internal Author, Creator, LastModifiedBy, software, and OS path usernames."
            ),
            category="domain",
            access_type="public_web",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=15.0,
            max_requests=8,
            limitations=[
                "Bounded to at most 5 same-domain PDF/DOCX files (max 3 MB each) discovered via homepage or sitemap.xml.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()

        raw = target.strip()
        if not raw:
            return []
        base_url = raw if raw.startswith(("http://", "https://")) else f"https://{raw}"
        parsed = urlparse(base_url)
        domain = (parsed.hostname or "").lower()
        if not domain:
            return []

        home_url = f"https://{domain}/"
        sitemap_url = f"https://{domain}/sitemap.xml"
        await validate_safe_url_async(home_url)
        await validate_safe_url_async(sitemap_url)

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(6.0, connect=3.5),
            "follow_redirects": True,
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0"},
        }
        if ctx.get("doc_crawler_transport") is not None:
            client_kwargs["transport"] = ctx["doc_crawler_transport"]

        discovered_urls: list[str] = []
        documents: list[dict[str, Any]] = []
        all_authors: set[str] = set()
        all_software: set[str] = set()
        all_sys_users: set[str] = set()

        async with create_safe_client(**client_kwargs) as client:
            for seed in (home_url, sitemap_url):
                try:
                    resp = await client.get(seed)
                    if resp.status_code == 200 and resp.text:
                        for m in _DOC_LINK_RE.findall(resp.text[:262144]):
                            full = urljoin(seed, m)
                            p = urlparse(full)
                            host = (p.hostname or "").lower()
                            if (
                                host == domain or host.endswith(f".{domain}")
                            ) and full not in discovered_urls:
                                discovered_urls.append(full)
                except Exception:
                    pass

            for doc_url in discovered_urls[:5]:
                try:
                    await validate_safe_url_async(doc_url)
                    dr = await client.get(doc_url)
                    if dr.status_code != 200 or not dr.content or len(dr.content) > 3 * 1024 * 1024:
                        continue
                    if doc_url.lower().split("?")[0].endswith(".docx"):
                        meta = extract_docx_metadata(dr.content)
                    else:
                        meta = extract_pdf_metadata(dr.content)

                    for a in meta.get("authors") or []:
                        all_authors.add(str(a))
                    for sw_key in ("creator", "producer", "application"):
                        if (
                            meta.get(sw_key)
                            and sw_key != "creator"
                            or (
                                sw_key == "creator"
                                and meta.get("format") == "pdf"
                                and meta.get("creator")
                            )
                        ):
                            all_software.add(str(meta[sw_key]))
                    for su in meta.get("system_usernames") or []:
                        all_sys_users.add(str(su))

                    documents.append({"url": doc_url, **meta})
                except Exception:
                    continue

        has_hits = bool(documents)
        ev = (
            f"Document metadata crawl for {domain}: discovered {len(discovered_urls)} PDF/DOCX link(s), "
            f"inspected {len(documents)} file(s), authors={sorted(all_authors)}, "
            f"system_users={sorted(all_sys_users)}."
        )

        return [
            {
                "id": f"web-docmeta-{domain}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Domain PDF/DOCX Metadata Crawler",
                "source_url": documents[0]["url"] if documents else home_url,
                "public_evidence_url": documents[0]["url"] if documents else home_url,
                "target_type": TargetType.web.value,
                "matched_identifier": domain,
                "status": FindingStatus.found.value if has_hits else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if has_hits
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "domain_document_metadata",
                "title": (
                    f"Public Document Metadata ({len(documents)} docs, {len(all_authors)} authors)"
                    if has_hits
                    else f"No Public PDF/DOCX Documents Found ({domain})"
                ),
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value
                if all_authors or all_sys_users
                else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(home_url, 200, ev),
                "data": {
                    "domain": domain,
                    "discovered_document_count": len(discovered_urls),
                    "inspected_count": len(documents),
                    "authors": sorted(all_authors),
                    "software": sorted(all_software),
                    "system_usernames": sorted(all_sys_users),
                    "documents": documents,
                },
            }
        ]
