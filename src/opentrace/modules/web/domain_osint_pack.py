"""Domain OSINT Pack: Disclosure Files, Certificate SAN Cluster, RDAP Transfer Timeline, and Verified Identity Tags."""

from __future__ import annotations

import asyncio
import json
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

_REL_ME_RE = re.compile(
    r"""<(?:a|link)\b[^>]*\brel=["'][^"']*\bme\b[^"']*["'][^>]*\bhref=["'](https?://[^"'<>\s]+)["']""",
    re.IGNORECASE,
)
_REL_ME_REV_RE = re.compile(
    r"""<(?:a|link)\b[^>]*\bhref=["'](https?://[^"'<>\s]+)["'][^>]*\brel=["'][^"']*\bme\b[^"']*["']""",
    re.IGNORECASE,
)
_JSONLD_RE = re.compile(
    r"""<script[^>]+type=["']application/ld\+json["'][^>]*>(.*?)</script>""",
    re.IGNORECASE | re.DOTALL,
)
_MAILTO_RE = re.compile(r"""href=["']mailto:([^"'?\s]+)["']""", re.IGNORECASE)
_TEL_RE = re.compile(r"""href=["']tel:([^"'?\s]+)["']""", re.IGNORECASE)


def _normalize_domain(target: str) -> str:
    raw = target.strip()
    if not raw:
        return ""
    if raw.startswith(("http://", "https://")):
        return (urlparse(raw).hostname or "").lower()
    return raw.split("/")[0].strip().lower()


def _apex_domain(host: str) -> str:
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-2] in ("co", "com", "org", "net", "gov", "edu", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class WebDisclosureFilesModule(OSINTModule):
    """Analyzes /humans.txt, /ads.txt, /app-ads.txt, and /.well-known/security.txt on a domain."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.disclosure_files_analyzer",
            name="Standard Disclosure Files Analyzer",
            version="1.0.0",
            supported_targets=[TargetType.web],
            source_name="humans.txt / ads.txt / security.txt",
            source_url="https://securitytxt.org",
            description=(
                "Fetches standard web disclosure files (/humans.txt, /ads.txt, /app-ads.txt, "
                "/.well-known/security.txt) to extract developer names, ad publisher IDs, "
                "security contacts, and PGP key references."
            ),
            category="domain",
            access_type="public_web",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=12.0,
            max_requests=4,
            limitations=[],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        domain = _normalize_domain(target)
        if not domain:
            return []

        paths = {
            "humans_txt": f"https://{domain}/humans.txt",
            "ads_txt": f"https://{domain}/ads.txt",
            "app_ads_txt": f"https://{domain}/app-ads.txt",
            "security_txt": f"https://{domain}/.well-known/security.txt",
        }
        for u in paths.values():
            await validate_safe_url_async(u)

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(6.0, connect=3.5),
            "follow_redirects": True,
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0"},
        }
        if ctx.get("disclosure_transport") is not None:
            client_kwargs["transport"] = ctx["disclosure_transport"]

        files_found: list[str] = []
        humans_authors: list[str] = []
        ad_publishers: list[dict[str, str]] = []
        security_contacts: list[str] = []
        pgp_urls: list[str] = []

        async with create_safe_client(**client_kwargs) as client:
            res_list = await asyncio.gather(
                *[client.get(u) for u in paths.values()],
                return_exceptions=True,
            )
            for key, resp in zip(paths.keys(), res_list, strict=False):
                if isinstance(resp, BaseException) or resp.status_code != 200:
                    continue
                ct = (resp.headers.get("content-type") or "").lower()
                body = resp.text[:65536]
                if "<html" in body[:512].lower() or "text/html" in ct:
                    continue
                files_found.append(key)

                if key == "humans_txt":
                    for line in body.splitlines():
                        m = re.match(
                            r"^\s*(?:Developer|Author|Team|Contact|Twitter|GitHub|Founder|Designer)\s*:\s*(.+)$",
                            line,
                            re.IGNORECASE,
                        )
                        if m:
                            val = m.group(1).strip()
                            if val and val not in humans_authors:
                                humans_authors.append(val)

                elif key in ("ads_txt", "app_ads_txt"):
                    for line in body.splitlines():
                        clean_line = line.split("#", 1)[0].strip()
                        parts = [p.strip() for p in clean_line.split(",")]
                        if len(parts) >= 3 and "." in parts[0]:
                            entry = {
                                "file": key,
                                "exchange": parts[0].lower(),
                                "publisher_id": parts[1],
                                "relationship": parts[2].upper(),
                            }
                            if entry not in ad_publishers and len(ad_publishers) < 30:
                                ad_publishers.append(entry)

                elif key == "security_txt":
                    for line in body.splitlines():
                        m_c = re.match(r"^\s*Contact\s*:\s*(.+)$", line, re.IGNORECASE)
                        if m_c:
                            val = m_c.group(1).strip()
                            if val and val not in security_contacts:
                                security_contacts.append(val)
                        m_e = re.match(r"^\s*Encryption\s*:\s*(.+)$", line, re.IGNORECASE)
                        if m_e:
                            val = m_e.group(1).strip()
                            if val and val not in pgp_urls:
                                pgp_urls.append(val)

        found_any = bool(files_found)
        ev = (
            f"Disclosure files for {domain}: found [{', '.join(files_found) or 'none'}]; "
            f"{len(humans_authors)} humans.txt entries, {len(ad_publishers)} ad publisher IDs, "
            f"{len(security_contacts)} security contacts, {len(pgp_urls)} PGP links."
        )

        return [
            {
                "id": f"web-disclosure-{domain}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Standard Disclosure Files",
                "source_url": paths["security_txt"]
                if "security_txt" in files_found
                else paths["humans_txt"],
                "public_evidence_url": paths["security_txt"],
                "target_type": TargetType.web.value,
                "matched_identifier": domain,
                "status": FindingStatus.found.value if found_any else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if found_any
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "domain_disclosure_files",
                "title": f"Disclosure Files ({len(files_found)} files · {domain})",
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if found_any else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(paths["security_txt"], 200, ev),
                "data": {
                    "domain": domain,
                    "files_found": files_found,
                    "humans_authors": humans_authors[:20],
                    "ad_publishers": ad_publishers,
                    "security_contacts": security_contacts[:10],
                    "pgp_urls": pgp_urls[:10],
                },
            }
        ]


class WebCertSanClusterModule(OSINTModule):
    """Clusters Subject Alternative Names (SANs) from TLS certificates to find co-hosted external domains."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.cert_san_cluster",
            name="Certificate SAN Cluster Graph",
            version="1.0.0",
            supported_targets=[TargetType.web],
            source_name="Certificate Transparency (crt.sh SANs)",
            source_url="https://crt.sh",
            description=(
                "Extracts Subject Alternative Names (SANs) across TLS certificates issued for the "
                "domain to uncover shared-certificate external domains and related infrastructure."
            ),
            category="domain",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=14.0,
            max_requests=2,
            limitations=[],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        domain = _normalize_domain(target)
        if not domain:
            return []

        apex = _apex_domain(domain)
        url = f"https://crt.sh/?q={quote(domain)}&output=json"
        await validate_safe_url_async(url)

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(10.0, connect=4.0),
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
        }
        if ctx.get("cert_san_transport") is not None:
            client_kwargs["transport"] = ctx["cert_san_transport"]

        same_apex: set[str] = set()
        external_domains: set[str] = set()
        issuers: set[str] = set()

        try:
            async with create_safe_client(**client_kwargs) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                rows = resp.json()
                if isinstance(rows, list):
                    for row in rows[:60]:
                        if not isinstance(row, dict):
                            continue
                        iss = str(row.get("issuer_name") or "").strip()
                        if iss:
                            issuers.add(iss[:120])
                        name_val = str(row.get("name_value") or "")
                        for line in name_val.splitlines():
                            h = line.strip().lower().lstrip("*.")
                            if not h or "." not in h or " " in h:
                                continue
                            if _apex_domain(h) == apex:
                                same_apex.add(h)
                            else:
                                external_domains.add(_apex_domain(h))
        except Exception:
            pass

        ext_list = sorted(external_domains)[:25]
        sub_list = sorted(same_apex)[:30]
        found_any = bool(ext_list or sub_list)
        ev = (
            f"Certificate SAN cluster for {domain}: {len(sub_list)} same-apex host(s), "
            f"{len(ext_list)} co-hosted external domain(s) sharing TLS certificates."
        )

        return [
            {
                "id": f"web-cert-san-{domain}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Certificate SAN Cluster",
                "source_url": url,
                "public_evidence_url": url,
                "target_type": TargetType.web.value,
                "matched_identifier": domain,
                "status": FindingStatus.found.value if found_any else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if found_any
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "cert_san_cluster",
                "title": f"TLS SAN Cluster ({len(ext_list)} external domains, {len(sub_list)} hosts)",
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if ext_list else Confidence.medium.value,
                "evidence_hash": compute_evidence_hash(url, 200, ev),
                "data": {
                    "domain": domain,
                    "apex_domain": apex,
                    "same_apex_hosts": sub_list,
                    "co_hosted_external_domains": ext_list,
                    "issuers": sorted(issuers)[:10],
                },
            }
        ]


class WebRdapTransferTimelineModule(OSINTModule):
    """Builds a domain registration, registrar, nameserver, and transfer timeline from RDAP."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.rdap_transfer_timeline",
            name="RDAP Ownership & NS Transfer Timeline",
            version="1.0.0",
            supported_targets=[TargetType.web],
            source_name="RDAP Registry Events",
            source_url="https://rdap.org",
            description=(
                "Queries RDAP registry records to extract registration, last-changed, transfer, "
                "and expiration events alongside current Registrar and Nameservers."
            ),
            category="domain",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=10.0,
            max_requests=2,
            limitations=[],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        domain = _normalize_domain(target)
        if not domain:
            return []

        apex = _apex_domain(domain)
        url = f"https://rdap.org/domain/{quote(apex)}"
        await validate_safe_url_async(url)

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(8.0, connect=4.0),
            "follow_redirects": True,
            "headers": {
                "User-Agent": "OpenTrace-OSINT/1.0",
                "Accept": "application/rdap+json, application/json",
            },
        }
        if ctx.get("rdap_timeline_transport") is not None:
            client_kwargs["transport"] = ctx["rdap_timeline_transport"]

        events: list[dict[str, str]] = []
        nameservers: list[str] = []
        statuses: list[str] = []
        registrar: str | None = None

        try:
            async with create_safe_client(**client_kwargs) as client:
                resp = await client.get(url)
            if resp.status_code == 200:
                rd = resp.json()
                if isinstance(rd, dict):
                    statuses = [str(s) for s in (rd.get("status") or [])]
                    for ns in rd.get("nameservers") or []:
                        if isinstance(ns, dict) and ns.get("ldhName"):
                            nameservers.append(str(ns["ldhName"]).lower())
                    for ev_row in rd.get("events") or []:
                        if isinstance(ev_row, dict) and ev_row.get("eventAction"):
                            events.append(
                                {
                                    "action": str(ev_row["eventAction"]),
                                    "date": str(ev_row.get("eventDate") or ""),
                                }
                            )
                    for ent in rd.get("entities") or []:
                        if not isinstance(ent, dict):
                            continue
                        roles = [str(r).lower() for r in (ent.get("roles") or [])]
                        if "registrar" in roles:
                            vcard = ent.get("vcardArray")
                            if (
                                isinstance(vcard, list)
                                and len(vcard) > 1
                                and isinstance(vcard[1], list)
                            ):
                                for field in vcard[1]:
                                    if (
                                        isinstance(field, list)
                                        and len(field) >= 4
                                        and field[0] == "fn"
                                    ):
                                        registrar = str(field[3])
                                        break
                            registrar = registrar or str(ent.get("handle") or "")
        except Exception:
            pass

        events.sort(key=lambda e: e["date"])
        has_transfer_event = any("transfer" in e["action"].lower() for e in events)
        found_any = bool(events or nameservers or registrar)
        ev = (
            f"RDAP timeline for {apex}: registrar={registrar or 'unknown'}, "
            f"NS={len(nameservers)}, {len(events)} lifecycle event(s), "
            f"transfer_recorded={has_transfer_event}."
        )

        return [
            {
                "id": f"web-rdap-timeline-{apex}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "RDAP Transfer Timeline",
                "source_url": url,
                "public_evidence_url": url,
                "target_type": TargetType.web.value,
                "matched_identifier": apex,
                "status": FindingStatus.found.value if found_any else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if found_any
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "domain_rdap_timeline",
                "title": f"RDAP Ownership & NS Timeline ({registrar or apex})",
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if found_any else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(url, 200, ev),
                "data": {
                    "domain": apex,
                    "registrar": registrar,
                    "nameservers": sorted(set(nameservers)),
                    "statuses": statuses,
                    "events": events,
                    "transfer_recorded": has_transfer_event,
                },
            }
        ]


class WebVerifiedIdentityTagsModule(OSINTModule):
    """Extracts rel='me', JSON-LD sameAs, mailto: emails, and tel: phone contacts from a domain's HTML."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.verified_identity_tags",
            name="Verified Identity Tags (rel=me & JSON-LD)",
            version="1.0.0",
            supported_targets=[TargetType.web],
            source_name="HTML rel=me / JSON-LD sameAs / Contacts",
            source_url="https://schema.org",
            description=(
                "Parses the target domain homepage for rel='me' verified social proofs, "
                "Schema.org JSON-LD sameAs/email/telephone fields, and mailto:/tel: links."
            ),
            category="domain",
            access_type="public_web",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=10.0,
            max_requests=1,
            limitations=[],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        domain = _normalize_domain(target)
        if not domain:
            return []

        url = f"https://{domain}/"
        await validate_safe_url_async(url)

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(7.0, connect=3.5),
            "follow_redirects": True,
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0"},
        }
        if ctx.get("identity_tags_transport") is not None:
            client_kwargs["transport"] = ctx["identity_tags_transport"]

        rel_me_links: list[str] = []
        same_as_links: list[str] = []
        emails: list[str] = []
        phones: list[str] = []
        org_names: list[str] = []

        try:
            async with create_safe_client(**client_kwargs) as client:
                resp = await client.get(url)
            if resp.status_code == 200 and resp.text:
                html_text = resp.text[:327680]
                for lnk in _REL_ME_RE.findall(html_text) + _REL_ME_REV_RE.findall(html_text):
                    if lnk not in rel_me_links:
                        rel_me_links.append(lnk)

                for em in _MAILTO_RE.findall(html_text):
                    clean_em = em.strip().lower()
                    if "@" in clean_em and clean_em not in emails:
                        emails.append(clean_em)

                for ph in _TEL_RE.findall(html_text):
                    clean_ph = ph.strip()
                    if len(re.sub(r"[^\d]", "", clean_ph)) >= 7 and clean_ph not in phones:
                        phones.append(clean_ph)

                for raw_json in _JSONLD_RE.findall(html_text):
                    try:
                        parsed = json.loads(raw_json.strip())
                    except Exception:
                        continue
                    nodes = parsed if isinstance(parsed, list) else [parsed]
                    for node in nodes:
                        if not isinstance(node, dict):
                            continue
                        if (
                            isinstance(node.get("name"), str)
                            and node["name"].strip() not in org_names
                        ):
                            org_names.append(node["name"].strip())
                        sa = node.get("sameAs")
                        if (
                            isinstance(sa, str)
                            and sa.startswith("http")
                            and sa not in same_as_links
                        ):
                            same_as_links.append(sa)
                        elif isinstance(sa, list):
                            for item in sa:
                                if (
                                    isinstance(item, str)
                                    and item.startswith("http")
                                    and item not in same_as_links
                                ):
                                    same_as_links.append(item)
                        if isinstance(node.get("email"), str):
                            em = node["email"].replace("mailto:", "").strip().lower()
                            if "@" in em and em not in emails:
                                emails.append(em)
                        if isinstance(node.get("telephone"), str):
                            ph = node["telephone"].strip()
                            if len(re.sub(r"[^\d]", "", ph)) >= 7 and ph not in phones:
                                phones.append(ph)
        except Exception:
            pass

        found_any = bool(rel_me_links or same_as_links or emails or phones)
        ev = (
            f"Verified identity tags on {domain}: {len(rel_me_links)} rel=me link(s), "
            f"{len(same_as_links)} JSON-LD sameAs link(s), {len(emails)} email(s), {len(phones)} phone(s)."
        )

        return [
            {
                "id": f"web-identity-tags-{domain}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Verified Identity Tags",
                "source_url": url,
                "public_evidence_url": url,
                "target_type": TargetType.web.value,
                "matched_identifier": domain,
                "status": FindingStatus.found.value if found_any else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if found_any
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "domain_verified_identity_tags",
                "title": f"Verified Identity Tags ({len(rel_me_links) + len(same_as_links)} links, {len(emails)} emails)",
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if found_any else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(url, 200, ev),
                "data": {
                    "domain": domain,
                    "organization_names": org_names[:5],
                    "rel_me_links": rel_me_links[:20],
                    "same_as_links": same_as_links[:20],
                    "emails": emails[:15],
                    "phones": phones[:15],
                },
            }
        ]
