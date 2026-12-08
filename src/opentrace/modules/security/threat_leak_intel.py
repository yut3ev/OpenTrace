"""Sanctions (OpenSanctions), Ransomware Victim Leaks, and Public Paste OSINT Modules."""

from __future__ import annotations

import asyncio
import html
import os
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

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

_CODEPEN_ITEM_RE = re.compile(
    r'href="(https://codepen\.io/[A-Za-z0-9_.-]+/pen/[A-Za-z0-9]+)"',
    re.IGNORECASE,
)


def _clean_query_domain_or_name(target: str) -> str:
    raw = target.strip()
    if raw.startswith(("http://", "https://")):
        host = urlsplit(raw).hostname
        if host:
            return host.lower().removeprefix("www.")
    if "@" in raw and " " not in raw:
        return raw.lower()
    return raw.strip()


class OpenSanctionsModule(OSINTModule):
    """Screen person names and organizations against OpenSanctions & PEP registries."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="security.opensanctions",
            name="OpenSanctions & PEP Screening",
            version="1.0.0",
            supported_targets=[TargetType.name, TargetType.web],
            source_name="OpenSanctions",
            source_url="https://www.opensanctions.org",
            description=(
                "Searches global sanctions lists, politically exposed persons (PEPs), "
                "and regulatory debarment entities via OpenSanctions API."
            ),
            category="security",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=10.0,
            max_requests=2,
            limitations=[
                "OpenSanctions unauthenticated search may enforce rate limits or API key policy on heavy usage; BYOK OPENSANCTIONS_API_KEY is used automatically if stored in the Vault.",
                "Name matches are candidate correlations requiring corroboration via birth dates, countries, or entity identifiers.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()

        query = _clean_query_domain_or_name(target)
        if len(query) < 3:
            return []

        url = f"https://api.opensanctions.org/search/default?q={quote(query)}&limit=10"
        await validate_safe_url_async(url)

        headers: dict[str, str] = {
            "User-Agent": "OpenTrace-OSINT/1.0",
            "Accept": "application/json",
        }
        api_key = os.environ.get("OPENSANCTIONS_API_KEY", "").strip()
        if api_key:
            headers["Authorization"] = f"ApiKey {api_key}"

        async with create_safe_client(timeout=8.0, headers=headers) as client:
            resp = await client.get(url)

        if resp.status_code in (401, 403):
            return [
                {
                    "id": f"opensanctions-auth-{inv_id[:8]}",
                    "investigation_id": inv_id,
                    "module_id": self.metadata.id,
                    "source_id": self.metadata.id,
                    "source_name": "OpenSanctions",
                    "source_url": "https://www.opensanctions.org/search/",
                    "target_type": str(ctx.get("target_type") or TargetType.name.value),
                    "matched_identifier": query,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.blocked.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "finding_type": "blocked",
                    "title": f"OpenSanctions API restricted (HTTP {resp.status_code})",
                    "evidence": (
                        f"OpenSanctions endpoint returned HTTP {resp.status_code}. "
                        "Configure optional OPENSANCTIONS_API_KEY in BYOK Settings if required by upstream quota policy."
                    ),
                    "observed_at": observed_at,
                    "confidence": Confidence.none.value,
                    "data": {"http_status": resp.status_code, "query": query},
                }
            ]

        if resp.status_code == 429:
            return [
                {
                    "id": f"opensanctions-rl-{inv_id[:8]}",
                    "investigation_id": inv_id,
                    "module_id": self.metadata.id,
                    "source_id": self.metadata.id,
                    "source_name": "OpenSanctions",
                    "source_url": "https://www.opensanctions.org/search/",
                    "target_type": str(ctx.get("target_type") or TargetType.name.value),
                    "matched_identifier": query,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.rate_limited.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "finding_type": "rate_limited",
                    "title": "OpenSanctions API rate-limited (HTTP 429)",
                    "evidence": "OpenSanctions public API rate limit exceeded.",
                    "observed_at": observed_at,
                    "confidence": Confidence.none.value,
                    "data": {"http_status": 429, "query": query},
                }
            ]

        if resp.status_code != 200:
            return []

        payload = resp.json()
        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list) or not results:
            return []

        findings: list[dict[str, Any]] = []
        for item in results[:8]:
            if not isinstance(item, dict):
                continue
            eid = str(item.get("id") or "")
            caption = str(item.get("caption") or item.get("name") or query)
            schema = str(item.get("schema") or "Entity")
            datasets = [str(d) for d in (item.get("datasets") or []) if isinstance(d, str)]
            raw_props = item.get("properties")
            props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
            raw_countries = props.get("country")
            countries = (
                [str(c) for c in raw_countries if isinstance(c, str)]
                if isinstance(raw_countries, list)
                else []
            )
            raw_topics = props.get("topics")
            topics = (
                [str(t) for t in raw_topics if isinstance(t, str)]
                if isinstance(raw_topics, list)
                else []
            )
            ent_url = (
                f"https://www.opensanctions.org/entities/{eid}/"
                if eid
                else f"https://www.opensanctions.org/search/?q={quote(query)}"
            )
            is_high_risk = any(t in ("sanction", "crime", "pep", "wanted") for t in topics)
            ev = (
                f"OpenSanctions match '{caption}' ({schema}); topics={topics or ['none']}; "
                f"datasets={datasets[:5]}; countries={countries[:4]}."
            )
            findings.append(
                {
                    "id": f"opensanctions-{eid[:16] or inv_id[:8]}",
                    "investigation_id": inv_id,
                    "module_id": self.metadata.id,
                    "source_id": f"security.opensanctions.{eid[:16]}" if eid else self.metadata.id,
                    "source_name": "OpenSanctions",
                    "source_url": ent_url,
                    "public_evidence_url": ent_url,
                    "target_type": str(ctx.get("target_type") or TargetType.name.value),
                    "matched_identifier": caption,
                    "display_name": caption,
                    "status": FindingStatus.found.value,
                    "source_status": SourceStatus.succeeded.value,
                    "verification_status": VerificationStatus.candidate.value,
                    "finding_type": "sanctions_pep_candidate",
                    "title": f"OpenSanctions ({schema}): {caption}",
                    "evidence": ev,
                    "observed_at": observed_at,
                    "confidence": Confidence.high.value
                    if is_high_risk
                    else Confidence.medium.value,
                    "evidence_hash": compute_evidence_hash(ent_url, 200, ev),
                    "data": {
                        "entity_id": eid,
                        "caption": caption,
                        "schema": schema,
                        "topics": topics,
                        "datasets": datasets,
                        "countries": countries,
                        "birth_date": (props.get("birthDate") or [None])[0]
                        if isinstance(props.get("birthDate"), list)
                        else None,
                    },
                }
            )
        return findings


class RansomwareLeaksModule(OSINTModule):
    """Checks domains and organizations against Ransomware.live public victim leak database."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="security.ransomware_leaks",
            name="Ransomware.live Victim Exposure",
            version="1.0.0",
            supported_targets=[TargetType.web, TargetType.name],
            source_name="Ransomware.live",
            source_url="https://api.ransomware.live",
            description=(
                "Queries Ransomware.live public victim feed to check whether a domain or "
                "organization appears on ransomware extortion leak portals."
            ),
            category="security",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=10.0,
            max_requests=2,
            limitations=[
                "Covers ransomware extortion group announcements indexed by Ransomware.live.",
                "Keyword matches on short company names require domain/website corroboration.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()

        query = _clean_query_domain_or_name(target)
        if len(query) < 3:
            return []

        url = f"https://api.ransomware.live/v2/searchvictims/{quote(query)}"
        await validate_safe_url_async(url)

        try:
            async with create_safe_client(
                timeout=8.0,
                headers={"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
            ) as client:
                resp = await client.get(url)
        except Exception as exc:
            return [
                {
                    "id": f"ransomware-unav-{inv_id[:8]}",
                    "investigation_id": inv_id,
                    "module_id": self.metadata.id,
                    "source_id": self.metadata.id,
                    "source_name": "Ransomware.live",
                    "source_url": url,
                    "target_type": str(ctx.get("target_type") or TargetType.web.value),
                    "matched_identifier": query,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.unavailable.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "finding_type": "unavailable",
                    "title": "Ransomware.live temporarily unavailable",
                    "evidence": f"Upstream network timeout/error ({type(exc).__name__}).",
                    "observed_at": observed_at,
                    "confidence": Confidence.none.value,
                    "data": {"error": type(exc).__name__},
                }
            ]

        if resp.status_code == 404:
            return []
        if resp.status_code == 429:
            return [
                {
                    "id": f"ransomware-rl-{inv_id[:8]}",
                    "investigation_id": inv_id,
                    "module_id": self.metadata.id,
                    "source_id": self.metadata.id,
                    "source_name": "Ransomware.live",
                    "source_url": url,
                    "target_type": str(ctx.get("target_type") or TargetType.web.value),
                    "matched_identifier": query,
                    "status": FindingStatus.unknown.value,
                    "source_status": SourceStatus.rate_limited.value,
                    "verification_status": VerificationStatus.unverified.value,
                    "finding_type": "rate_limited",
                    "title": "Ransomware.live rate-limited (HTTP 429)",
                    "evidence": "Ransomware.live API returned HTTP 429.",
                    "observed_at": observed_at,
                    "confidence": Confidence.none.value,
                    "data": {"http_status": 429},
                }
            ]
        if resp.status_code != 200:
            return []

        data = resp.json()
        victims = data if isinstance(data, list) else []
        findings: list[dict[str, Any]] = []

        for idx, item in enumerate(victims[:10]):
            if not isinstance(item, dict):
                continue
            victim_name = str(item.get("victim") or item.get("post_title") or query)
            group = str(item.get("group") or item.get("group_name") or "unknown")
            discovered = str(item.get("discovered") or item.get("published") or "")
            website = str(item.get("website") or "")
            claim_url = str(
                item.get("post_url") or item.get("claim_url") or "https://www.ransomware.live"
            )
            country = str(item.get("country") or "")
            ev = (
                f"Ransomware.live indexed victim '{victim_name}' claimed by group '{group}' "
                f"(discovered={discovered or 'unknown'}, website={website or 'n/a'})."
            )
            findings.append(
                {
                    "id": f"ransomware-{group}-{idx}-{inv_id[:6]}",
                    "investigation_id": inv_id,
                    "module_id": self.metadata.id,
                    "source_id": self.metadata.id,
                    "source_name": "Ransomware.live",
                    "source_url": claim_url
                    if claim_url.startswith("http")
                    else "https://www.ransomware.live",
                    "public_evidence_url": "https://www.ransomware.live",
                    "target_type": str(ctx.get("target_type") or TargetType.web.value),
                    "matched_identifier": victim_name,
                    "status": FindingStatus.found.value,
                    "source_status": SourceStatus.succeeded.value,
                    "verification_status": (
                        VerificationStatus.verified.value
                        if query.lower() in website.lower() or query.lower() == victim_name.lower()
                        else VerificationStatus.candidate.value
                    ),
                    "finding_type": "ransomware_victim_leak",
                    "title": f"Ransomware Exposure ({group}): {victim_name}",
                    "evidence": ev,
                    "observed_at": observed_at,
                    "confidence": Confidence.high.value
                    if query.lower() in website.lower()
                    else Confidence.medium.value,
                    "evidence_hash": compute_evidence_hash(url, 200, ev),
                    "data": {
                        "victim": victim_name,
                        "group": group,
                        "discovered_at": discovered or None,
                        "created_at": discovered or None,
                        "website": website or None,
                        "country": country or None,
                        "claim_url": claim_url or None,
                    },
                }
            )
        return findings


class PublicPasteLeakSearchModule(OSINTModule):
    """Searches public paste dumps (PSBDMP), GitLab public projects, and CodePen."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="security.paste_leak_search",
            name="Public Pastes & Snippet Search",
            version="1.0.0",
            supported_targets=[TargetType.email, TargetType.web, TargetType.username],
            source_name="PSBDMP / GitLab / CodePen",
            source_url="https://psbdmp.ws",
            description=(
                "Searches public paste dumps (PSBDMP), public GitLab repositories/snippets, "
                "and CodePen public pens for leaked emails, domains, or configuration mentions."
            ),
            category="security",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=12.0,
            max_requests=3,
            limitations=[
                "Searches only publicly indexed dumps and repositories; private pastes and secret gists cannot be queried.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        target_type = str(ctx.get("target_type") or TargetType.email.value)

        query = _clean_query_domain_or_name(target)
        if len(query) < 3:
            return []

        psb_url = f"https://psbdmp.ws/api/v3/search/{quote(query)}"
        gl_url = f"https://gitlab.com/api/v4/projects?search={quote(query)}&per_page=6"
        cp_url = f"https://codepen.io/search/pens?q={quote(query)}"

        for u in (psb_url, gl_url, cp_url):
            await validate_safe_url_async(u)

        findings: list[dict[str, Any]] = []

        async with create_safe_client(
            timeout=8.0,
            headers={"User-Agent": "OpenTrace-OSINT/1.0"},
        ) as client:
            psb_resp, gl_resp, cp_resp = await asyncio.gather(
                client.get(psb_url),
                client.get(gl_url),
                client.get(cp_url),
                return_exceptions=True,
            )

        # 1. PSBDMP public Pastebin dump archive
        if not isinstance(psb_resp, BaseException) and psb_resp.status_code == 200:
            try:
                psb_json = psb_resp.json()
                dumps = psb_json if isinstance(psb_json, list) else psb_json.get("data", [])
                if isinstance(dumps, list):
                    for dump in dumps[:8]:
                        if not isinstance(dump, dict):
                            continue
                        pid = str(dump.get("id") or "")
                        if not pid:
                            continue
                        dump_url = f"https://psbdmp.ws/{pid}"
                        dump_time = str(dump.get("time") or "")
                        tags = str(dump.get("tags") or "")
                        ev = f"PSBDMP paste dump {pid} matches '{query}' (time={dump_time}, tags={tags or 'none'})."
                        findings.append(
                            {
                                "id": f"psbdmp-{pid}",
                                "investigation_id": inv_id,
                                "module_id": self.metadata.id,
                                "source_id": "security.paste_leak_search.psbdmp",
                                "source_name": "PSBDMP Pastes",
                                "source_url": dump_url,
                                "public_evidence_url": dump_url,
                                "target_type": target_type,
                                "matched_identifier": query,
                                "status": FindingStatus.found.value,
                                "source_status": SourceStatus.succeeded.value,
                                "verification_status": VerificationStatus.candidate.value,
                                "finding_type": "public_paste_exposure",
                                "title": f"Public Paste Mention ({pid}): {query}",
                                "evidence": ev,
                                "observed_at": observed_at,
                                "confidence": Confidence.medium.value,
                                "evidence_hash": compute_evidence_hash(dump_url, 200, ev),
                                "data": {
                                    "paste_id": pid,
                                    "tags": tags,
                                    "created_at": dump_time or None,
                                    "length": dump.get("length"),
                                },
                            }
                        )
            except Exception:
                pass

        # 2. GitLab Public Projects/Repos matching query
        if not isinstance(gl_resp, BaseException) and gl_resp.status_code == 200:
            try:
                projects = gl_resp.json()
                if isinstance(projects, list):
                    for proj in projects[:5]:
                        if not isinstance(proj, dict):
                            continue
                        web_url = str(proj.get("web_url") or "")
                        pname = str(proj.get("path_with_namespace") or proj.get("name") or "")
                        if not web_url:
                            continue
                        ev = (
                            f"GitLab public repository '{pname}' matched '{query}' "
                            f"(created={proj.get('created_at')}, last_activity={proj.get('last_activity_at')})."
                        )
                        findings.append(
                            {
                                "id": f"gitlab-pub-{proj.get('id', pname)}",
                                "investigation_id": inv_id,
                                "module_id": self.metadata.id,
                                "source_id": "security.paste_leak_search.gitlab",
                                "source_name": "GitLab Public Code",
                                "source_url": web_url,
                                "public_evidence_url": web_url,
                                "target_type": target_type,
                                "matched_identifier": query,
                                "status": FindingStatus.found.value,
                                "source_status": SourceStatus.succeeded.value,
                                "verification_status": VerificationStatus.candidate.value,
                                "finding_type": "public_code_mention",
                                "title": f"GitLab Public Repo Mention: {pname}",
                                "evidence": ev,
                                "observed_at": observed_at,
                                "confidence": Confidence.low.value,
                                "evidence_hash": compute_evidence_hash(web_url, 200, ev),
                                "data": {
                                    "repo": pname,
                                    "description": (proj.get("description") or "")[:200],
                                    "created_at": proj.get("created_at"),
                                    "updated_at": proj.get("last_activity_at"),
                                },
                            }
                        )
            except Exception:
                pass

        # 3. CodePen Public Search HTML extraction
        if not isinstance(cp_resp, BaseException) and cp_resp.status_code == 200:
            body = cp_resp.text[:131_072]
            seen_pens: set[str] = set()
            for pen_url in _CODEPEN_ITEM_RE.findall(body):
                clean_u = html.unescape(pen_url)
                if clean_u in seen_pens:
                    continue
                seen_pens.add(clean_u)
                ev = f"CodePen public search returned pen {clean_u} for '{query}'."
                findings.append(
                    {
                        "id": f"codepen-{len(seen_pens)}-{inv_id[:6]}",
                        "investigation_id": inv_id,
                        "module_id": self.metadata.id,
                        "source_id": "security.paste_leak_search.codepen",
                        "source_name": "CodePen Public Pens",
                        "source_url": clean_u,
                        "public_evidence_url": clean_u,
                        "target_type": target_type,
                        "matched_identifier": query,
                        "status": FindingStatus.found.value,
                        "source_status": SourceStatus.succeeded.value,
                        "verification_status": VerificationStatus.candidate.value,
                        "finding_type": "public_code_mention",
                        "title": f"CodePen Public Pen Match ({len(seen_pens)})",
                        "evidence": ev,
                        "observed_at": observed_at,
                        "confidence": Confidence.low.value,
                        "evidence_hash": compute_evidence_hash(clean_u, 200, ev),
                        "data": {"pen_url": clean_u, "query": query},
                    }
                )
                if len(seen_pens) >= 5:
                    break

        return findings
