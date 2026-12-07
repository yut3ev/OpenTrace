"""Link-in-Bio Deep Extractor: Crawls Linktree, Carrd, Bento, About.me, and Bio.link hubs."""

from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlparse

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

_HUB_TEMPLATES: tuple[tuple[str, str], ...] = (
    ("Linktree", "https://linktr.ee/{u}"),
    ("About.me", "https://about.me/{u}"),
    ("Bento.me", "https://bento.me/{u}"),
    ("Bio.link", "https://bio.link/{u}"),
    ("Carrd", "https://{u}.carrd.co/"),
)

_HREF_RE = re.compile(r"""href=["']((?:https?://|mailto:|tel:)[^"'<>\s]+)["']""", re.IGNORECASE)
_IGNORED_HOSTS = frozenset(
    {
        "linktr.ee",
        "about.me",
        "bento.me",
        "bio.link",
        "carrd.co",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "cdn.jsdelivr.net",
        "cdnjs.cloudflare.com",
        "www.w3.org",
        "schema.org",
        "googletagmanager.com",
        "google-analytics.com",
    }
)


def extract_hub_links(html_text: str, hub_host: str) -> dict[str, list[str]]:
    """Extract outbound social/web links, mailto emails, and tel numbers from a Link-in-Bio page."""
    outbound: list[str] = []
    emails: list[str] = []
    phones: list[str] = []

    for raw in _HREF_RE.findall(html_text[:262144]):
        low = raw.lower()
        if low.startswith("mailto:"):
            em = raw[7:].split("?")[0].strip().lower()
            if "@" in em and em not in emails:
                emails.append(em)
        elif low.startswith("tel:"):
            ph = raw[4:].strip()
            if len(re.sub(r"[^\d]", "", ph)) >= 7 and ph not in phones:
                phones.append(ph)
        elif low.startswith(("http://", "https://")):
            host = (urlparse(raw).hostname or "").lower()
            if (
                not host
                or host == hub_host
                or host.endswith(f".{hub_host}")
                or host in _IGNORED_HOSTS
                or any(host.endswith(f".{ig}") for ig in _IGNORED_HOSTS)
            ):
                continue
            if any(
                ext in low.split("?")[0]
                for ext in (".css", ".js", ".png", ".jpg", ".svg", ".ico", ".woff")
            ):
                continue
            if raw not in outbound:
                outbound.append(raw)

    return {
        "outbound_links": outbound[:25],
        "emails": emails[:10],
        "phones": phones[:10],
    }


class UsernameLinkInBioExtractorModule(OSINTModule):
    """Checks Linktree, Carrd, Bento, About.me, and Bio.link for a handle and extracts hidden links."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="username.link_in_bio_extractor",
            name="Link-in-Bio Deep Extractor",
            version="1.0.0",
            supported_targets=[TargetType.username],
            source_name="Linktree / Carrd / Bento / About.me / Bio.link",
            source_url="https://linktr.ee",
            description=(
                "Probes major Link-in-Bio aggregator hubs for the target handle and extracts "
                "all embedded outbound social links, websites, mailto emails, and phone numbers."
            ),
            category="social",
            access_type="public_web",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=14.0,
            max_requests=5,
            limitations=[],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        handle = target.strip().lstrip("@")
        if not handle or not re.match(r"^[A-Za-z0-9._-]{2,50}$", handle):
            return []

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(6.0, connect=3.5),
            "follow_redirects": True,
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0"},
        }
        if ctx.get("link_in_bio_transport") is not None:
            client_kwargs["transport"] = ctx["link_in_bio_transport"]

        hubs_found: list[dict[str, Any]] = []
        all_links: list[str] = []
        all_emails: list[str] = []
        all_phones: list[str] = []

        async def _check_hub(
            client: httpx.AsyncClient, hub_name: str, tmpl: str
        ) -> dict[str, Any] | None:
            url = tmpl.replace("{u}", quote(handle, safe="._-"))
            await validate_safe_url_async(url)
            try:
                resp = await client.get(url)
            except Exception:
                return None
            if resp.status_code != 200 or not resp.text:
                return None
            # Reject generic 404/not-found soft pages
            low_body = resp.text[:8192].lower()
            if "page not found" in low_body or "doesn't exist" in low_body:
                return None
            host = (urlparse(url).hostname or "").lower()
            extracted = extract_hub_links(resp.text, host)
            if not (extracted["outbound_links"] or extracted["emails"] or extracted["phones"]):
                return None
            return {"hub": hub_name, "url": url, **extracted}

        async with create_safe_client(**client_kwargs) as client:
            results = await asyncio.gather(
                *[_check_hub(client, name, tmpl) for name, tmpl in _HUB_TEMPLATES]
            )
            for item in results:
                if item is None:
                    continue
                hubs_found.append(item)
                for lnk in item["outbound_links"]:
                    if lnk not in all_links:
                        all_links.append(lnk)
                for em in item["emails"]:
                    if em not in all_emails:
                        all_emails.append(em)
                for ph in item["phones"]:
                    if ph not in all_phones:
                        all_phones.append(ph)

        found_any = bool(hubs_found)
        ev = (
            f"Link-in-Bio deep extraction for @{handle}: {len(hubs_found)} active hub(s), "
            f"{len(all_links)} outbound link(s), {len(all_emails)} email(s), {len(all_phones)} phone(s)."
        )
        primary_url = hubs_found[0]["url"] if hubs_found else f"https://linktr.ee/{quote(handle)}"

        return [
            {
                "id": f"link-in-bio-{handle.lower()}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Link-in-Bio Deep Extractor",
                "source_url": primary_url,
                "public_evidence_url": primary_url,
                "target_type": TargetType.username.value,
                "matched_identifier": handle,
                "status": FindingStatus.found.value if found_any else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if found_any
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "link_in_bio_extraction",
                "title": (
                    f"Link-in-Bio Hubs Found ({len(hubs_found)} hubs, {len(all_links)} links)"
                    if found_any
                    else f"No Public Link-in-Bio Hubs Found (@{handle})"
                ),
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if found_any else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(primary_url, 200, ev),
                "data": {
                    "username": handle,
                    "hubs_found": hubs_found,
                    "outbound_links": all_links[:30],
                    "bio_links": all_links[:30],
                    "discovered_emails": all_emails,
                    "discovered_phones": all_phones,
                },
            }
        ]
