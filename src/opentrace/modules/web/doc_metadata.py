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
from opentrace.core.ssrf import create_safe_client, validate_safe_url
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
            validate_safe_url(base_url)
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
                        validate_safe_url(p_url)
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
