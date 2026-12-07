"""Email OSINT Pack: Corporate Pattern/BIMI/MTA-STS, Gravatar JSON/WKD/PGP Pivot, and Alias/Relay Detector."""

from __future__ import annotations

import asyncio
import hashlib
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import dns.resolver
import httpx

from opentrace.api.schemas.common import (
    Confidence,
    FindingStatus,
    SourceStatus,
    TargetType,
    VerificationStatus,
)
from opentrace.core.email_forensics import (
    analyze_email_alias_and_relay,
    compute_wkd_hash,
    generate_corporate_email_patterns,
)
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule


def _dns_txt_sync(name: str) -> list[str]:
    try:
        ans = dns.resolver.resolve(name, "TXT", lifetime=3.0)
        return ["".join(s.decode("utf-8", errors="ignore") for s in r.strings) for r in ans]
    except Exception:
        return []


def _dns_mx_sync(domain: str) -> list[str]:
    try:
        ans = dns.resolver.resolve(domain, "MX", lifetime=3.0)
        return sorted(str(r.exchange).rstrip(".").lower() for r in ans)
    except Exception:
        return []


def _identify_mail_provider(mx_hosts: list[str]) -> str:
    joined = " ".join(mx_hosts)
    if "google.com" in joined or "googlemail.com" in joined:
        return "Google Workspace"
    if "outlook.com" in joined or "protection.outlook.com" in joined:
        return "Microsoft 365"
    if "protonmail.ch" in joined:
        return "Proton Mail"
    if "zoho." in joined:
        return "Zoho Mail"
    if "pphosted.com" in joined:
        return "Proofpoint"
    if "mimecast.com" in joined:
        return "Mimecast"
    if "messagingengine.com" in joined:
        return "Fastmail"
    return "Custom / Self-Hosted MX" if mx_hosts else "No MX Records"


class EmailAliasRelayDetectorModule(OSINTModule):
    """Detects +subaddress tags, Gmail dot-tricks, canonical email normalization, and privacy relays."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="email.alias_relay_detector",
            name="Alias, Gmail Dot-Trick & Relay Detector",
            version="1.0.0",
            supported_targets=[TargetType.email],
            source_name="Email Canonicalization & Relay Intel",
            source_url="https://en.wikipedia.org/wiki/Email_address#Subaddressing",
            description=(
                "Decomposes +tag subaddresses and Gmail dot-tricks to recover the canonical email "
                "for graph linking, and detects privacy relays (SimpleLogin, AnonAddy, Duck.com, Firefox/Apple Relay)."
            ),
            category="email",
            access_type="local_analysis",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=5.0,
            max_requests=0,
            limitations=[],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()

        res = analyze_email_alias_and_relay(target)
        if not res.get("valid"):
            return []

        interesting = bool(
            res["differs_from_canonical"] or res["has_subaddress_tag"] or res["is_privacy_relay"]
        )
        ev = (
            f"Email alias/relay analysis for {res['input_email']}: "
            f"canonical={res['canonical_email']}, "
            f"plus_tag={res['plus_tag'] or 'none'}, "
            f"dot_trick={res['dot_trick_detected']}, "
            f"relay={res['relay_provider'] or 'none'}."
        )

        return [
            {
                "id": f"email-alias-{abs(hash(res['input_email'])) % 10**8}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Email Alias & Relay Detector",
                "source_url": f"mailto:{res['canonical_email']}",
                "public_evidence_url": f"mailto:{res['canonical_email']}",
                "target_type": TargetType.email.value,
                "matched_identifier": res["input_email"],
                "status": FindingStatus.found.value if interesting else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if interesting
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "email_alias_relay",
                "title": (
                    f"Privacy Relay Detected ({res['relay_provider']})"
                    if res["is_privacy_relay"]
                    else (
                        f"Canonical Email Resolved: {res['canonical_email']}"
                        if res["differs_from_canonical"]
                        else f"Direct Non-Alias Email ({res['input_email']})"
                    )
                ),
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if interesting else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(res["canonical_email"], 200, ev),
                "data": res,
            }
        ]


class EmailCorporatePatternModule(OSINTModule):
    """Evaluates MX provider, BIMI, MTA-STS, DMARC policy, and generates corporate email patterns."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="email.corporate_pattern_catchall",
            name="Corporate Email Pattern & Mail Posture",
            version="1.0.0",
            supported_targets=[TargetType.email],
            source_name="DNS MX / BIMI / MTA-STS / Patterns",
            source_url="https://bimigroup.org",
            description=(
                "Infers corporate email patterns (first.last@, f.last@, etc.) and inspects MX "
                "provider, BIMI, MTA-STS, and DMARC policies for the email domain."
            ),
            category="email",
            access_type="public_dns",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=10.0,
            max_requests=4,
            limitations=[
                "Does not perform intrusive SMTP RCPT probing; infers posture from public DNS MX/BIMI/MTA-STS/DMARC records.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()

        clean = target.strip().lower()
        if "@" not in clean:
            return []
        local, domain = clean.rsplit("@", 1)

        if ctx.get("dns_mock") is not None:
            mock = ctx["dns_mock"]
            mx = list(mock.get("mx", []))
            bimi = list(mock.get("bimi", []))
            mta_sts = list(mock.get("mta_sts", []))
            dmarc = list(mock.get("dmarc", []))
        else:
            mx, bimi, mta_sts, dmarc = await asyncio.gather(
                asyncio.to_thread(_dns_mx_sync, domain),
                asyncio.to_thread(_dns_txt_sync, f"default._bimi.{domain}"),
                asyncio.to_thread(_dns_txt_sync, f"_mta-sts.{domain}"),
                asyncio.to_thread(_dns_txt_sync, f"_dmarc.{domain}"),
            )

        provider = _identify_mail_provider(mx)
        patterns = generate_corporate_email_patterns(domain)
        has_bimi = any("v=bimi1" in r.lower() for r in bimi)
        has_mta_sts = any("v=stsv1" in r.lower() for r in mta_sts)
        dmarc_rec = next((r for r in dmarc if "v=dmarc1" in r.lower()), None)

        ev = (
            f"Corporate mail posture for {domain}: provider={provider}, MX={len(mx)}, "
            f"BIMI={'present' if has_bimi else 'none'}, MTA-STS={'present' if has_mta_sts else 'none'}."
        )

        return [
            {
                "id": f"email-corp-{domain}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Corporate Email Pattern & Mail Posture",
                "source_url": f"https://{domain}",
                "public_evidence_url": f"https://{domain}",
                "target_type": TargetType.email.value,
                "matched_identifier": clean,
                "status": FindingStatus.found.value if mx else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value if mx else VerificationStatus.unverified.value
                ),
                "finding_type": "email_corporate_posture",
                "title": f"Mail Posture & Patterns ({provider} · {domain})",
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if mx else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(domain, 200, ev),
                "data": {
                    "email": clean,
                    "local_part": local,
                    "domain": domain,
                    "mail_provider": provider,
                    "mx_hosts": mx[:8],
                    "has_bimi": has_bimi,
                    "bimi_records": bimi[:2],
                    "has_mta_sts": has_mta_sts,
                    "mta_sts_records": mta_sts[:2],
                    "dmarc_record": dmarc_rec,
                    "corporate_patterns": patterns,
                },
            }
        ]


class EmailGravatarWkdPgpModule(OSINTModule):
    """Pivots email MD5/SHA-256 hashes across Gravatar JSON (linked accounts), OpenPGP WKD, and keys.openpgp.org."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="email.gravatar_wkd_pgp_pivot",
            name="Gravatar JSON, WKD & PGP Key Pivot",
            version="1.0.0",
            supported_targets=[TargetType.email],
            source_name="Gravatar JSON / OpenPGP WKD / keys.openpgp.org",
            source_url="https://en.gravatar.com",
            description=(
                "Computes MD5/SHA-256/WKD hashes for an email to extract full Gravatar JSON "
                "profiles (including verified linked social accounts), OpenPGP Web Key Directory "
                "(WKD) keys, and keys.openpgp.org public keys."
            ),
            category="email",
            access_type="public_api",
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

        clean = target.strip().lower()
        if "@" not in clean:
            return []
        local, domain = clean.rsplit("@", 1)

        md5_hex = hashlib.md5(clean.encode("utf-8")).hexdigest()
        sha256_hex = hashlib.sha256(clean.encode("utf-8")).hexdigest()
        wkd_hash = compute_wkd_hash(local)

        grav_url = f"https://en.gravatar.com/{md5_hex}.json"
        wkd_url = f"https://{domain}/.well-known/openpgpkey/hu/{wkd_hash}?l={quote(local)}"
        pgp_url = f"https://keys.openpgp.org/vks/v1/by-email/{quote(clean)}"

        for u in (grav_url, wkd_url, pgp_url):
            await validate_safe_url_async(u)

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(6.0, connect=3.5),
            "follow_redirects": True,
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0"},
        }
        if ctx.get("email_pivot_transport") is not None:
            client_kwargs["transport"] = ctx["email_pivot_transport"]

        gravatar_profile: dict[str, Any] | None = None
        linked_accounts: list[dict[str, str]] = []
        wkd_found = False
        pgp_key_found = False

        async with create_safe_client(**client_kwargs) as client:
            gr_r, wkd_r, pgp_r = await asyncio.gather(
                client.get(grav_url),
                client.get(wkd_url),
                client.get(pgp_url),
                return_exceptions=True,
            )

            if not isinstance(gr_r, BaseException) and gr_r.status_code == 200:
                try:
                    gd = gr_r.json()
                    entries = gd.get("entry") if isinstance(gd, dict) else None
                    if isinstance(entries, list) and entries and isinstance(entries[0], dict):
                        ent = entries[0]
                        for acc in ent.get("accounts") or []:
                            if isinstance(acc, dict) and acc.get("url"):
                                linked_accounts.append(
                                    {
                                        "platform": str(
                                            acc.get("shortname") or acc.get("domain") or "Account"
                                        ),
                                        "username": str(acc.get("username") or ""),
                                        "url": str(acc.get("url")),
                                    }
                                )
                        gravatar_profile = {
                            "display_name": ent.get("displayName"),
                            "preferred_username": ent.get("preferredUsername"),
                            "current_location": ent.get("currentLocation"),
                            "about_me": ent.get("aboutMe"),
                            "profile_url": ent.get("profileUrl"),
                            "thumbnail_url": ent.get("thumbnailUrl"),
                        }
                except Exception:
                    pass

            if (
                not isinstance(wkd_r, BaseException)
                and wkd_r.status_code == 200
                and len(wkd_r.content) > 20
            ):
                wkd_found = True

            if (
                not isinstance(pgp_r, BaseException)
                and pgp_r.status_code == 200
                and "BEGIN PGP PUBLIC KEY BLOCK" in pgp_r.text[:200]
            ):
                pgp_key_found = True

        found_any = bool(gravatar_profile or wkd_found or pgp_key_found)
        ev = (
            f"Hash/Key pivot for {clean}: Gravatar={'found' if gravatar_profile else 'none'} "
            f"({len(linked_accounts)} linked accounts), WKD={'found' if wkd_found else 'none'}, "
            f"keys.openpgp.org={'found' if pgp_key_found else 'none'}."
        )

        return [
            {
                "id": f"email-wkd-grav-{md5_hex[:12]}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "Gravatar JSON, WKD & PGP Pivot",
                "source_url": (gravatar_profile or {}).get("profile_url") or grav_url,
                "public_evidence_url": (gravatar_profile or {}).get("profile_url") or pgp_url,
                "target_type": TargetType.email.value,
                "matched_identifier": clean,
                "display_name": (gravatar_profile or {}).get("display_name"),
                "status": FindingStatus.found.value if found_any else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if found_any
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "email_gravatar_wkd_pgp",
                "title": f"Gravatar / WKD / PGP Key Pivot ({clean})",
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if found_any else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(grav_url, 200, ev),
                "data": {
                    "email": clean,
                    "md5": md5_hex,
                    "sha256": sha256_hex,
                    "wkd_hash": wkd_hash,
                    "gravatar_profile": gravatar_profile,
                    "linked_accounts": linked_accounts,
                    "wkd_found": wkd_found,
                    "wkd_url": wkd_url if wkd_found else None,
                    "pgp_key_found": pgp_key_found,
                    "pgp_key_url": pgp_url if pgp_key_found else None,
                    "avatar_url": (gravatar_profile or {}).get("thumbnail_url"),
                    "bio": (gravatar_profile or {}).get("about_me"),
                },
            }
        ]
