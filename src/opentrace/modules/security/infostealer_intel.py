"""InfoStealer & Credential-Exposure Metadata Module (strictly redacted, no raw passwords)."""

from __future__ import annotations

import base64
import os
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
from opentrace.core.evidence import compute_evidence_hash
from opentrace.core.ssrf import create_safe_client, validate_safe_url_async
from opentrace.modules.base import ModuleMetadata, OSINTModule

_SENSITIVE_FIELD_NAMES = frozenset(
    {
        "password",
        "passwords",
        "top_passwords",
        "raw_password",
        "cleartext",
        "pass",
        "secret",
        "token",
        "cookie",
        "cookies",
        "hashed_password",
    }
)


def redact_credential_record(record: Any) -> Any:
    """Recursively redact any raw password or secret fields so plaintext credentials are never stored."""
    if isinstance(record, dict):
        cleaned: dict[str, Any] = {}
        for k, v in record.items():
            kl = str(k).lower()
            if kl in _SENSITIVE_FIELD_NAMES or "password" in kl:
                if isinstance(v, list):
                    cleaned[k] = f"***REDACTED ({len(v)} items)***"
                elif v:
                    cleaned[k] = "***REDACTED***"
                else:
                    cleaned[k] = None
            else:
                cleaned[k] = redact_credential_record(v)
        return cleaned
    if isinstance(record, list):
        return [redact_credential_record(item) for item in record]
    return record


def _infer_target_kind(target: str) -> str:
    t = target.strip()
    if "@" in t:
        return "email"
    if "." in t and " " not in t:
        return "domain"
    return "username"


class InfoStealerBreachMetadataModule(OSINTModule):
    """Checks InfoStealer & breach metadata APIs while strictly redacting raw credentials."""

    @property
    def metadata(self) -> ModuleMetadata:
        return ModuleMetadata(
            id="security.infostealer_intel",
            name="InfoStealer & Breach Metadata",
            version="1.0.0",
            supported_targets=[TargetType.email, TargetType.web, TargetType.username],
            source_name="Hudson Rock / HIBP / LeakCheck / DeHashed / IntelX",
            source_url="https://cavalier.hudsonrock.com",
            description=(
                "Queries Hudson Rock Cavalier OSINT API and optional BYOK breach feeds "
                "(HIBP, LeakCheck, DeHashed, IntelligenceX) for stealer-log and breach metadata "
                "(infection date, stealer family, affected assets). Raw passwords are strictly redacted."
            ),
            category="security",
            access_type="public_api",
            license="MIT",
            is_free=True,
            requires_api_key=False,
            timeout=15.0,
            max_requests=6,
            limitations=[
                "OpenTrace strictly redacts and never stores raw plaintext passwords or session cookies.",
                "DeHashed, LeakCheck, HIBP v3, and IntelligenceX lookups require configured BYOK keys in Settings.",
            ],
        )

    async def run(self, target: str, context: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        ctx = context or {}
        inv_id = str(ctx.get("investigation_id") or "")
        observed_at = datetime.now(UTC).isoformat()
        clean_target = target.strip()
        if not clean_target:
            return []

        kind = _infer_target_kind(clean_target)
        findings: list[dict[str, Any]] = []

        hibp_key = os.environ.get("HIBP_API_KEY", "").strip()
        leakcheck_key = os.environ.get("LEAKCHECK_API_KEY", "").strip()
        dehashed_key = os.environ.get("DEHASHED_API_KEY", "").strip()
        dehashed_email = os.environ.get("DEHASHED_EMAIL", "").strip()
        intelx_key = os.environ.get("INTELX_API_KEY", "").strip()

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(8.0, connect=4.0),
            "headers": {"User-Agent": "OpenTrace-OSINT/1.0", "Accept": "application/json"},
        }
        if ctx.get("infostealer_transport") is not None:
            client_kwargs["transport"] = ctx["infostealer_transport"]

        stealer_hits: list[dict[str, Any]] = []
        breach_hits: list[dict[str, Any]] = []
        sources_queried: list[str] = []

        async with create_safe_client(**client_kwargs) as client:
            # 1. Hudson Rock Cavalier Public OSINT Endpoint
            if kind == "email":
                hr_url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={quote(clean_target)}"
            elif kind == "domain":
                hr_url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={quote(clean_target)}"
            else:
                hr_url = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-username?username={quote(clean_target)}"

            await validate_safe_url_async(hr_url)
            sources_queried.append("Hudson Rock Cavalier")
            try:
                hr_resp = await client.get(hr_url)
                if hr_resp.status_code == 200:
                    hr_data = hr_resp.json()
                    stealers = hr_data.get("stealers") if isinstance(hr_data, dict) else None
                    if isinstance(stealers, list):
                        for item in stealers[:15]:
                            if not isinstance(item, dict):
                                continue
                            stealer_hits.append(
                                redact_credential_record(
                                    {
                                        "source": "Hudson Rock Cavalier",
                                        "stealer_family": item.get("stealer_family")
                                        or item.get("malware_path")
                                        or "InfoStealer",
                                        "date_compromised": item.get("date_compromised"),
                                        "operating_system": item.get("operating_system"),
                                        "antiviruses": item.get("antiviruses") or [],
                                        "total_corporate_services": item.get(
                                            "total_corporate_services"
                                        ),
                                        "total_user_services": item.get("total_user_services"),
                                        "top_logins": item.get("top_logins") or [],
                                        "top_passwords": item.get("top_passwords") or [],
                                    }
                                )
                            )
                    elif isinstance(hr_data, dict) and hr_data.get("totalStealers"):
                        stealer_hits.append(
                            {
                                "source": "Hudson Rock Cavalier",
                                "stealer_family": "Domain InfoStealer Aggregate",
                                "total_stealers": hr_data.get("totalStealers"),
                                "employees": hr_data.get("employees"),
                                "users": hr_data.get("users"),
                                "third_parties": hr_data.get("third_parties"),
                            }
                        )
            except Exception:
                pass

            # 2. HIBP Breaches v3 (BYOK, email only)
            if hibp_key and kind == "email":
                hibp_url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(clean_target)}?truncateResponse=false"
                await validate_safe_url_async(hibp_url)
                sources_queried.append("HIBP v3")
                try:
                    resp = await client.get(
                        hibp_url,
                        headers={"hibp-api-key": hibp_key, "User-Agent": "OpenTrace-OSINT/1.0"},
                    )
                    if resp.status_code == 200:
                        rows = resp.json()
                        if isinstance(rows, list):
                            for row in rows[:20]:
                                if isinstance(row, dict):
                                    breach_hits.append(
                                        {
                                            "source": "HIBP v3",
                                            "breach_name": row.get("Name") or row.get("Title"),
                                            "breach_date": row.get("BreachDate"),
                                            "domain": row.get("Domain"),
                                            "data_classes": row.get("DataClasses") or [],
                                            "is_verified": row.get("IsVerified"),
                                        }
                                    )
                except Exception:
                    pass

            # 3. LeakCheck v2 (BYOK)
            if leakcheck_key:
                lc_url = f"https://leakcheck.io/api/v2/query/{quote(clean_target)}"
                await validate_safe_url_async(lc_url)
                sources_queried.append("LeakCheck")
                try:
                    resp = await client.get(lc_url, headers={"X-API-Key": leakcheck_key})
                    if resp.status_code == 200:
                        lcd = resp.json()
                        entries = lcd.get("result") if isinstance(lcd, dict) else None
                        if isinstance(entries, list):
                            for entry in entries[:20]:
                                if not isinstance(entry, dict):
                                    continue
                                src_obj = entry.get("source")
                                src_name = (
                                    src_obj.get("name")
                                    if isinstance(src_obj, dict)
                                    else str(src_obj or "LeakCheck")
                                )
                                breach_hits.append(
                                    redact_credential_record(
                                        {
                                            "source": "LeakCheck",
                                            "breach_name": src_name,
                                            "breach_date": (
                                                src_obj.get("breach_date")
                                                if isinstance(src_obj, dict)
                                                else None
                                            ),
                                            "fields": entry.get("fields") or [],
                                            "password": entry.get("password"),
                                        }
                                    )
                                )
                except Exception:
                    pass

            # 4. DeHashed (BYOK)
            if dehashed_key and dehashed_email:
                dh_url = f"https://api.dehashed.com/search?query={quote(clean_target)}&size=15"
                await validate_safe_url_async(dh_url)
                sources_queried.append("DeHashed")
                auth_b64 = base64.b64encode(f"{dehashed_email}:{dehashed_key}".encode()).decode(
                    "ascii"
                )
                try:
                    resp = await client.get(
                        dh_url,
                        headers={
                            "Authorization": f"Basic {auth_b64}",
                            "Accept": "application/json",
                        },
                    )
                    if resp.status_code == 200:
                        dhd = resp.json()
                        entries = dhd.get("entries") if isinstance(dhd, dict) else None
                        if isinstance(entries, list):
                            for entry in entries[:15]:
                                if isinstance(entry, dict):
                                    breach_hits.append(
                                        redact_credential_record(
                                            {
                                                "source": "DeHashed",
                                                "breach_name": entry.get("database_name"),
                                                "username": entry.get("username"),
                                                "email": entry.get("email"),
                                                "password": entry.get("password"),
                                                "hashed_password_present": bool(
                                                    entry.get("hashed_password")
                                                ),
                                            }
                                        )
                                    )
                except Exception:
                    pass

            # 5. IntelligenceX (BYOK)
            if intelx_key:
                ix_url = "https://2.intelx.io/intelligent/search"
                await validate_safe_url_async(ix_url)
                sources_queried.append("IntelligenceX")
                try:
                    resp = await client.post(
                        ix_url,
                        headers={"x-key": intelx_key},
                        json={"term": clean_target, "maxresults": 10, "media": 0, "timeout": 5},
                    )
                    if resp.status_code == 200:
                        ixd = resp.json()
                        if isinstance(ixd, dict) and ixd.get("id"):
                            breach_hits.append(
                                {
                                    "source": "IntelligenceX",
                                    "search_id": ixd.get("id"),
                                    "status": ixd.get("status"),
                                    "note": "Metadata search initiated (raw dump download disabled)",
                                }
                            )
                except Exception:
                    pass

        total_hits = len(stealer_hits) + len(breach_hits)
        ev = (
            f"InfoStealer & Breach metadata for {clean_target}: "
            f"{len(stealer_hits)} stealer-log record(s), {len(breach_hits)} breach metadata record(s) "
            f"across [{', '.join(sources_queried)}] (raw passwords strictly redacted)."
        )

        findings.append(
            {
                "id": f"infostealer-{kind}-{abs(hash(clean_target)) % 10**8}",
                "investigation_id": inv_id,
                "module_id": self.metadata.id,
                "source_id": self.metadata.id,
                "source_name": "InfoStealer & Breach Metadata",
                "source_url": hr_url,
                "public_evidence_url": hr_url,
                "target_type": (TargetType.web.value if kind == "domain" else kind),
                "matched_identifier": clean_target,
                "status": FindingStatus.found.value if total_hits > 0 else FindingStatus.info.value,
                "source_status": SourceStatus.succeeded.value,
                "verification_status": (
                    VerificationStatus.verified.value
                    if total_hits > 0
                    else VerificationStatus.unverified.value
                ),
                "finding_type": "infostealer_breach_metadata",
                "title": (
                    f"InfoStealer / Breach Exposure Detected ({total_hits} records)"
                    if total_hits > 0
                    else f"No Public InfoStealer Hits ({clean_target})"
                ),
                "evidence": ev,
                "observed_at": observed_at,
                "confidence": Confidence.high.value if total_hits > 0 else Confidence.low.value,
                "evidence_hash": compute_evidence_hash(hr_url, 200, ev),
                "data": {
                    "target": clean_target,
                    "target_kind": kind,
                    "raw_passwords_redacted": True,
                    "sources_queried": sources_queried,
                    "stealer_count": len(stealer_hits),
                    "breach_count": len(breach_hits),
                    "stealer_records": stealer_hits,
                    "breach_records": breach_hits,
                },
            }
        )
        return findings
