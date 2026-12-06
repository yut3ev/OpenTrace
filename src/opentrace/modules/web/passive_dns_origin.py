"""Passive DNS History, SPF/MX Evolution, and Cloudflare/CDN Origin-IP Discovery."""

from __future__ import annotations

import asyncio
import ipaddress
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

# Official published Cloudflare IPv4 ranges + common CDN edge CIDRs
_CLOUDFLARE_IPV4_CIDRS = (
    ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"),
    ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"),
    ipaddress.ip_network("141.101.64.0/18"),
    ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("190.93.240.0/20"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("197.234.240.0/22"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("104.16.0.0/13"),
    ipaddress.ip_network("104.24.0.0/14"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("131.0.72.0/22"),
)

_SPF_PROVIDER_HINTS: tuple[tuple[str, str], ...] = (
    ("_spf.google.com", "Google Workspace"),
    ("spf.protection.outlook.com", "Microsoft 365"),
    ("sendgrid.net", "SendGrid"),
    ("mailgun.org", "Mailgun"),
    ("amazonses.com", "Amazon SES"),
    ("servers.mcsv.net", "Mailchimp"),
    ("spf.mandrillapp.com", "Mandrill"),
    ("zoho.com", "Zoho Mail"),
    ("protonmail.ch", "Proton Mail"),
    ("postmarkapp.com", "Postmark"),
)

_SPF_IP4_RE = re.compile(r"\bip4:(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?")


def is_cloudflare_or_cdn_ip(ip_str: str) -> bool:
    """Return True if an IPv4 address belongs to known Cloudflare CDN edge ranges."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if addr.version != 4:
        return False
    return any(addr in net for net in _CLOUDFLARE_IPV4_CIDRS)


def extract_spf_providers_and_ips(txt_records: list[str]) -> tuple[list[str], list[str]]:
    """Parse mail providers and explicit IPv4 addresses authorized inside TXT/SPF records."""
    providers: list[str] = []
    seen_p: set[str] = set()
    spf_ips: list[str] = []
    seen_ips: set[str] = set()

    for rec in txt_records:
        low = rec.lower()
        if "v=spf1" not in low and "google" not in low and "outlook" not in low:
            continue
        for marker, label in _SPF_PROVIDER_HINTS:
            if marker in low and label not in seen_p:
                seen_p.add(label)
                providers.append(label)
        for m in _SPF_IP4_RE.finditer(rec):
            ip_val = m.group(1)
            if ip_val not in seen_ips and not is_cloudflare_or_cdn_ip(ip_val):
                seen_ips.add(ip_val)
                spf_ips.append(ip_val)
    return providers, spf_ips


def _ms_to_iso(ts_ms: Any) -> str | None:
    if isinstance(ts_ms, (int, float)) and ts_ms > 0:
        sec = ts_ms / 1000.0 if ts_ms > 10_000_000_000 else float(ts_ms)
        return datetime.fromtimestamp(sec, tz=UTC).isoformat()
    if isinstance(ts_ms, str) and ts_ms.strip():
        return ts_ms.strip()
    return None


class PassiveDnsOriginModule(OSINTModule):
    """Investigates Passive DNS history, SPF/MX changes, and pre-Cloudflare origin IP candidates."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="web.passive_dns_origin",
            name="Passive DNS & Origin-IP History",
            version="1.0.0",
            supported_targets=[TargetType.web],
            source_name="Mnemonic PassiveDNS / BYOK Threat Intel",
            source_url="https://api.mnemonic.no",
            description=(
                "Queries Mnemonic PassiveDNS, DNS TXT/MX/SPF records, and optional BYOK "
                "VirusTotal / SecurityTrails / Censys historical resolutions to uncover "
                "historical infrastructure and non-CDN origin IP candidates behind Cloudflare."
            ),
            category="web",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=14.0,
            max_requests=5,
            limitations=[
                "Historical non-CDN IPs may represent prior hosting before migration and are marked as candidate origin hypotheses unless corroborated.",
                "VirusTotal, SecurityTrails, and Censys enrichment activates automatically when API keys are saved in the BYOK Vault.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()

        raw = target.strip().lower()
        domain = (
            urlsplit(raw).hostname if raw.startswith(("http://", "https://")) else raw.split("/")[0]
        ) or raw
        domain = domain.split(":")[0].removeprefix("www.")
        if "." not in domain or len(domain) < 4:
            return []

        mnemonic_url = f"https://api.mnemonic.no/pdns/v3/{quote(domain)}?limit=40"
        doh_a_url = f"https://dns.google/resolve?name={quote(domain)}&type=A"
        doh_mx_url = f"https://dns.google/resolve?name={quote(domain)}&type=MX"
        doh_txt_url = f"https://dns.google/resolve?name={quote(domain)}&type=TXT"

        vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
        st_key = os.environ.get("SECURITYTRAILS_API_KEY", "").strip()
        censys_token = os.environ.get("CENSYS_API_TOKEN", "").strip()

        urls_to_check = [mnemonic_url, doh_a_url, doh_mx_url, doh_txt_url]
        if vt_key:
            urls_to_check.append(
                f"https://www.virustotal.com/api/v3/domains/{quote(domain)}/resolutions?limit=20"
            )
        if st_key:
            urls_to_check.append(f"https://api.securitytrails.com/v1/history/{quote(domain)}/dns/a")
        if censys_token:
            urls_to_check.append(
                f"https://search.censys.io/api/v2/hosts/search?q={quote(domain)}&per_page=10"
            )

        for u in urls_to_check:
            await validate_safe_url_async(u)

        current_ips: list[str] = []
        historical_a_records: list[dict[str, Any]] = []
        txt_records: list[str] = []
        mx_records: list[str] = []
        sources_queried: list[str] = ["Mnemonic PassiveDNS", "Google DoH"]

        async with create_safe_client(
            timeout=9.0,
            headers={"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
        ) as client:
            coros = [
                client.get(mnemonic_url),
                client.get(doh_a_url),
                client.get(doh_mx_url),
                client.get(doh_txt_url),
            ]
            if vt_key:
                coros.append(
                    client.get(
                        f"https://www.virustotal.com/api/v3/domains/{quote(domain)}/resolutions?limit=20",
                        headers={"x-apikey": vt_key},
                    )
                )
            if st_key:
                coros.append(
                    client.get(
                        f"https://api.securitytrails.com/v1/history/{quote(domain)}/dns/a",
                        headers={"APIKEY": st_key},
                    )
                )
            if censys_token:
                coros.append(
                    client.get(
                        f"https://search.censys.io/api/v2/hosts/search?q={quote(domain)}&per_page=10",
                        headers={"Authorization": f"Bearer {censys_token}"},
                    )
                )

            responses = await asyncio.gather(*coros, return_exceptions=True)

        # Parse Mnemonic PassiveDNS
        mn_resp = responses[0]
        if not isinstance(mn_resp, BaseException) and mn_resp.status_code == 200:
            try:
                mn_json = mn_resp.json()
                for row in (mn_json.get("data") or [])[:40]:
                    if not isinstance(row, dict):
                        continue
                    rrtype = str(row.get("rrtype") or "").upper()
                    ans = str(row.get("answer") or "").strip()
                    if not ans:
                        continue
                    if rrtype == "A":
                        historical_a_records.append(
                            {
                                "ip": ans,
                                "first_seen": _ms_to_iso(row.get("firstSeenTimestamp")),
                                "last_seen": _ms_to_iso(row.get("lastSeenTimestamp")),
                                "source": "Mnemonic PassiveDNS",
                                "is_cdn": is_cloudflare_or_cdn_ip(ans),
                            }
                        )
                    elif rrtype == "MX" and ans not in mx_records:
                        mx_records.append(ans)
                    elif rrtype == "TXT" and ans not in txt_records:
                        txt_records.append(ans)
            except Exception:
                pass

        # Parse Google DoH current A, MX, TXT
        for idx, bucket in ((1, "A"), (2, "MX"), (3, "TXT")):
            r = responses[idx]
            if not isinstance(r, BaseException) and r.status_code == 200:
                try:
                    for ans in r.json().get("Answer") or []:
                        val = str(ans.get("data") or "").strip().strip('"')
                        if not val:
                            continue
                        if bucket == "A" and val not in current_ips:
                            current_ips.append(val)
                        elif bucket == "MX" and val not in mx_records:
                            mx_records.append(val)
                        elif bucket == "TXT" and val not in txt_records:
                            txt_records.append(val)
                except Exception:
                    pass

        # Parse optional BYOK providers (VT, SecurityTrails, Censys)
        opt_idx = 4
        if vt_key and opt_idx < len(responses):
            sources_queried.append("VirusTotal Resolutions (BYOK)")
            r_vt = responses[opt_idx]
            opt_idx += 1
            if not isinstance(r_vt, BaseException) and r_vt.status_code == 200:
                try:
                    for item in r_vt.json().get("data") or []:
                        attrs = item.get("attributes") if isinstance(item, dict) else {}
                        ip_val = str((attrs or {}).get("ip_address") or "")
                        if ip_val:
                            historical_a_records.append(
                                {
                                    "ip": ip_val,
                                    "first_seen": _ms_to_iso((attrs or {}).get("date")),
                                    "last_seen": _ms_to_iso((attrs or {}).get("date")),
                                    "source": "VirusTotal",
                                    "is_cdn": is_cloudflare_or_cdn_ip(ip_val),
                                }
                            )
                except Exception:
                    pass

        if st_key and opt_idx < len(responses):
            sources_queried.append("SecurityTrails DNS History (BYOK)")
            r_st = responses[opt_idx]
            opt_idx += 1
            if not isinstance(r_st, BaseException) and r_st.status_code == 200:
                try:
                    for rec in r_st.json().get("records") or []:
                        for val in rec.get("values") or []:
                            ip_val = str((val or {}).get("ip") or "")
                            if ip_val:
                                historical_a_records.append(
                                    {
                                        "ip": ip_val,
                                        "first_seen": rec.get("first_seen"),
                                        "last_seen": rec.get("last_seen"),
                                        "source": "SecurityTrails",
                                        "is_cdn": is_cloudflare_or_cdn_ip(ip_val),
                                    }
                                )
                except Exception:
                    pass

        if censys_token and opt_idx < len(responses):
            sources_queried.append("Censys Search (BYOK)")
            r_cen = responses[opt_idx]
            if not isinstance(r_cen, BaseException) and r_cen.status_code == 200:
                try:
                    hits = (r_cen.json().get("result") or {}).get("hits") or []
                    for h in hits[:10]:
                        ip_val = str((h or {}).get("ip") or "")
                        if ip_val:
                            historical_a_records.append(
                                {
                                    "ip": ip_val,
                                    "first_seen": (h or {}).get("last_updated_at"),
                                    "last_seen": (h or {}).get("last_updated_at"),
                                    "source": "Censys",
                                    "is_cdn": is_cloudflare_or_cdn_ip(ip_val),
                                }
                            )
                except Exception:
                    pass

        if not current_ips and not historical_a_records and not mx_records and not txt_records:
            return []

        cdn_behind_now = any(is_cloudflare_or_cdn_ip(ip) for ip in current_ips)
        spf_providers, spf_ips = extract_spf_providers_and_ips(txt_records)

        # Deduplicate origin IP candidates (non-CDN historical IPs + explicit SPF IPv4s)
        origin_candidates: list[dict[str, Any]] = []
        seen_orig: set[str] = set()
        for rec in historical_a_records:
            ip_val = rec["ip"]
            if not rec["is_cdn"] and ip_val not in seen_orig:
                try:
                    addr = ipaddress.ip_address(ip_val)
                    if addr.is_global:
                        seen_orig.add(ip_val)
                        origin_candidates.append(rec)
                except ValueError:
                    continue
        for spf_ip in spf_ips:
            if spf_ip not in seen_orig:
                seen_orig.add(spf_ip)
                origin_candidates.append(
                    {
                        "ip": spf_ip,
                        "first_seen": None,
                        "last_seen": None,
                        "source": "SPF TXT ip4 record",
                        "is_cdn": False,
                    }
                )

        orig_list_str = ", ".join(c["ip"] for c in origin_candidates[:6]) or "none observed"
        ev = (
            f"Passive DNS & origin analysis for {domain}: current_ips={current_ips[:4]} "
            f"(cloudflare_cdn={cdn_behind_now}); non-CDN origin IP candidates=[{orig_list_str}]; "
            f"mail_providers={spf_providers}; mx_records={len(mx_records)}."
        )

        return [
            {
                "id": f"pdns-origin-{domain}-{inv_id[:6]}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Passive DNS & Origin-IP History",
                "source_url": f"https://api.mnemonic.no/pdns/v3/{domain}",
                "public_evidence_url": f"https://dns.google/resolve?name={domain}&type=A",
                "target_type": TargetType.web.value,
                "matched_identifier": domain,
                "status": FindingStatus.found.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.candidate.value
                    if origin_candidates
                    else VerificationStatus.verified.value
                ),
                "finding_type": (
                    "potential_origin_ip_behind_cdn"
                    if cdn_behind_now and origin_candidates
                    else "passive_dns_history"
                ),
                "title": (
                    f"Passive DNS & Origin Candidates ({len(origin_candidates)} IPs): {domain}"
                    if origin_candidates
                    else f"Passive DNS & Mail History: {domain}"
                ),
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.medium.value
                if origin_candidates
                else Confidence.high.value,
                "evidence_hash": compute_evidence_hash(mnemonic_url, 200, ev),
                "data": {
                    "domain": domain,
                    "cdn_detected": cdn_behind_now,
                    "current_ips": current_ips,
                    "origin_ip_candidates": origin_candidates[:15],
                    "historical_a_count": len(historical_a_records),
                    "historical_a_records": historical_a_records[:25],
                    "mx_records": mx_records[:15],
                    "spf_mail_providers": spf_providers,
                    "txt_records": txt_records[:15],
                    "sources_queried": sources_queried,
                },
            }
        ]
