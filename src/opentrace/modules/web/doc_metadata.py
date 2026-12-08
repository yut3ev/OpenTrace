"""Public Document & PDF Metadata OSINT module."""

from __future__ import annotations

import re
import urllib.parse
import uuid
from datetime import UTC, datetime
from typing import Any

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

_PDF_HREF_RE = re.compile(r'href=["\']([^"\']+\.pdf(?:\?[^"\']*)?)["\']', re.IGNORECASE)
_PDF_INFO_RE = re.compile(
    rb"/(Author|Creator|Producer|Title|CreationDate|ModDate)\s*\(([^)]{1,200})\)"
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class WebPdfMetadataModule(OSINTModule):
    """Discovers public PDFs on a domain and extracts Author/Creator/Date metadata."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.pdf_metadata",
            name="Public PDF Document Metadata",
            version="1.0.0",
            supported_targets=[TargetType.web],
            source_name="Public PDF Metadata",
            source_url="https://pdfa.org/",
            description="Scans a target domain for public PDF links and extracts Author, Creator, Producer, and dates.",
            category="web",
            access_type="public_web",
            timeout=10.0,
            is_free=True,
            requires_api_key=False,
            limitations=["Inspects up to 3 same-host PDF links per domain (first 512KB each)."],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip().removeprefix("https://").removeprefix("http://").split("/")[0]
        base_url = f"https://{clean}/"
        headers = {"User-Agent": get_settings().user_agent}
        inv_id = (context or {}).get("investigation_id", "")

        try:
            await validate_safe_url_async(base_url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0),
                headers=headers,
            ) as client:
                res = await client.get(base_url)
                if res.status_code != 200:
                    return [
                        {
                            "status": FindingStatus.not_found,
                            "target_type": TargetType.web,
                            "target_value": clean,
                            "source_status": SourceStatus.succeeded,
                            "data": {"reason": f"Homepage returned HTTP {res.status_code}."},
                        }
                    ]

                pdf_urls: list[str] = []
                for raw_href in _PDF_HREF_RE.findall(res.text):
                    abs_url = urllib.parse.urljoin(base_url, raw_href)
                    if urllib.parse.urlsplit(abs_url).netloc.lower().endswith(clean.lower()):
                        if abs_url not in pdf_urls:
                            pdf_urls.append(abs_url)
                    if len(pdf_urls) >= 3:
                        break

                if not pdf_urls:
                    return [
                        {
                            "status": FindingStatus.not_found,
                            "target_type": TargetType.web,
                            "target_value": clean,
                            "source_status": SourceStatus.succeeded,
                            "data": {"reason": f"No public PDF links discovered on {clean}."},
                        }
                    ]

                extracted_docs: list[dict[str, Any]] = []
                found_emails: list[str] = []
                for p_url in pdf_urls:
                    try:
                        await validate_safe_url_async(p_url)
                        p_res = await client.get(p_url)
                        if p_res.status_code != 200:
                            continue
                        chunk = p_res.content[:524288]
                        meta: dict[str, str] = {}
                        for k_b, v_b in _PDF_INFO_RE.findall(chunk):
                            k_s = k_b.decode("latin-1", errors="ignore")
                            v_s = v_b.decode("latin-1", errors="ignore").strip()
                            if v_s and k_s not in meta:
                                meta[k_s] = v_s
                        text_ascii = chunk.decode("latin-1", errors="ignore")
                        for em in _EMAIL_RE.findall(text_ascii)[:5]:
                            if em not in found_emails:
                                found_emails.append(em)
                        extracted_docs.append({"url": p_url, "metadata": meta})
                    except Exception:
                        continue

                if not extracted_docs:
                    return [
                        {
                            "status": FindingStatus.not_found,
                            "target_type": TargetType.web,
                            "target_value": clean,
                            "source_status": SourceStatus.succeeded,
                            "data": {"reason": "Public PDF links could not be retrieved."},
                        }
                    ]

                authors = [
                    d["metadata"].get("Author")
                    for d in extracted_docs
                    if d["metadata"].get("Author")
                ]
                summary = f"Extracted metadata from {len(extracted_docs)} public PDF(s) on {clean}"
                if authors:
                    summary += f" · Authors: {', '.join(authors[:3])}"
                return [
                    {
                        "id": str(uuid.uuid4()),
                        "investigation_id": inv_id,
                        "status": FindingStatus.found,
                        "target_type": TargetType.web,
                        "target_value": clean,
                        "source_url": extracted_docs[0]["url"],
                        "title": summary,
                        "evidence": summary,
                        "data": {
                            "domain": clean,
                            "documents": extracted_docs,
                            "commit_emails": found_emails,
                        },
                        "confidence": Confidence.high,
                        "verification_status": VerificationStatus.verified,
                        "source_status": SourceStatus.succeeded,
                        "observed_at": datetime.now(UTC),
                        "evidence_hash": compute_evidence_hash(base_url, 200, summary),
                    }
                ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error,
                    "target_type": TargetType.web,
                    "target_value": clean,
                    "source_status": SourceStatus.error,
                    "data": {"error": str(exc)},
                }
            ]


_GA4_RE = re.compile(r"\b(G-[A-Z0-9]{6,14}|UA-\d{4,10}-\d{1,4}|GTM-[A-Z0-9]{5,10})\b")
_ADSENSE_RE = re.compile(r"\b(ca-pub-\d{10,20}|pub-\d{10,20})\b")


def _mmh3_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python 32-bit signed MurmurHash3 matching Shodan's http.favicon.hash."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    nblocks = length // 4
    for i in range(nblocks):
        k1 = int.from_bytes(data[i * 4 : i * 4 + 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[nblocks * 4 :]
    k1 = 0
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    if h1 >= 0x80000000:
        h1 -= 0x100000000
    return h1


def compute_shodan_favicon_hash(favicon_bytes: bytes) -> int:
    """Encode favicon bytes with 76-char wrapped base64 and compute signed mmh3 hash."""
    import base64

    b64 = base64.encodebytes(favicon_bytes)
    return _mmh3_32(b64)


class WebAnalyticsFaviconModule(OSINTModule):
    """Extracts Analytics/AdSense IDs and Shodan-compatible Favicon MurmurHash3 for domain pivoting."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.analytics_favicon",
            name="Analytics ID & Favicon Hash Pivot",
            version="1.0.0",
            supported_targets=[TargetType.web],
            source_name="Analytics & Favicon Pivot",
            source_url="https://urlscan.io/",
            description="Extracts GA/GTM/AdSense tracking IDs and Shodan Favicon MurmurHash3 to pivot to co-owned domains.",
            category="web",
            access_type="public_web",
            timeout=10.0,
            is_free=True,
            requires_api_key=False,
            limitations=["Inspects public homepage HTML and /favicon.ico only."],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        clean = target.strip().removeprefix("https://").removeprefix("http://").split("/")[0]
        base_url = f"https://{clean}/"
        fav_url = f"https://{clean}/favicon.ico"
        headers = {"User-Agent": get_settings().user_agent}
        inv_id = (context or {}).get("investigation_id", "")

        tracking_ids: list[str] = []
        favicon_hash: int | None = None

        try:
            await validate_safe_url_async(base_url)
            async with create_safe_client(
                timeout=httpx.Timeout(6.0, connect=3.0),
                headers=headers,
            ) as client:
                try:
                    res = await client.get(base_url)
                    if res.status_code == 200:
                        for tid in _GA4_RE.findall(res.text) + _ADSENSE_RE.findall(res.text):
                            if tid not in tracking_ids:
                                tracking_ids.append(tid)
                except Exception:
                    pass

                try:
                    await validate_safe_url_async(fav_url)
                    f_res = await client.get(fav_url)
                    if f_res.status_code == 200 and len(f_res.content) > 0:
                        favicon_hash = compute_shodan_favicon_hash(f_res.content[:262144])
                except Exception:
                    pass

            if not tracking_ids and favicon_hash is None:
                return [
                    {
                        "status": FindingStatus.not_found,
                        "target_type": TargetType.web,
                        "target_value": clean,
                        "source_status": SourceStatus.succeeded,
                        "data": {"reason": f"No tracking IDs or favicon found on {clean}."},
                    }
                ]

            pivots: dict[str, str] = {}
            if favicon_hash is not None:
                pivots["shodan_favicon"] = (
                    f"https://www.shodan.io/search?query=http.favicon.hash%3A{favicon_hash}"
                )
            for tid in tracking_ids[:3]:
                pivots[f"urlscan_{tid}"] = (
                    f"https://urlscan.io/search/#%22{urllib.parse.quote(tid)}%22"
                )

            parts = []
            if tracking_ids:
                parts.append(f"Tracking IDs: {', '.join(tracking_ids[:5])}")
            if favicon_hash is not None:
                parts.append(f"Favicon Hash: {favicon_hash}")
            summary = " · ".join(parts)

            return [
                {
                    "id": str(uuid.uuid4()),
                    "investigation_id": inv_id,
                    "status": FindingStatus.found,
                    "target_type": TargetType.web,
                    "target_value": clean,
                    "source_url": next(iter(pivots.values()), base_url),
                    "title": f"Domain Pivot Fingerprints for {clean}",
                    "evidence": summary,
                    "data": {
                        "domain": clean,
                        "tracking_ids": tracking_ids,
                        "favicon_hash": favicon_hash,
                        "pivot_urls": pivots,
                    },
                    "confidence": Confidence.high,
                    "verification_status": VerificationStatus.verified,
                    "source_status": SourceStatus.succeeded,
                    "observed_at": datetime.now(UTC),
                    "evidence_hash": compute_evidence_hash(base_url, 200, summary),
                }
            ]
        except Exception as exc:
            return [
                {
                    "status": FindingStatus.error,
                    "target_type": TargetType.web,
                    "target_value": clean,
                    "source_status": SourceStatus.error,
                    "data": {"error": str(exc)},
                }
            ]
