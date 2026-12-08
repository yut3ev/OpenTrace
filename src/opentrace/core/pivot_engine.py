"""Multi-Hop Recursive Auto-Pivot Engine (Depth 1-3) for Cross-Entity OSINT Expansion."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from opentrace.api.schemas.common import TargetType
from opentrace.core.correlation import extract_entities
from opentrace.modules.base import OSINTModule
from opentrace.modules.registry import ModuleRegistry

_FREE_EMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "ymail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "proton.me",
        "protonmail.com",
        "tutanota.com",
        "tuta.io",
        "aol.com",
        "mail.com",
        "gmx.com",
        "gmx.de",
        "yandex.com",
        "yandex.ru",
        "mail.ru",
        "qq.com",
        "163.com",
        "duck.com",
        "mozmail.com",
        "simplelogin.co",
        "simplelogin.com",
        "privaterelay.appleid.com",
        "users.noreply.github.com",
    }
)

_GENERIC_SOCIAL_HOSTS = frozenset(
    {
        "github.com",
        "gitlab.com",
        "bitbucket.org",
        "t.me",
        "telegram.me",
        "wa.me",
        "twitter.com",
        "x.com",
        "linkedin.com",
        "instagram.com",
        "facebook.com",
        "fb.com",
        "reddit.com",
        "youtube.com",
        "youtu.be",
        "tiktok.com",
        "bsky.app",
        "mastodon.social",
        "keybase.io",
        "gravatar.com",
        "en.gravatar.com",
        "linktr.ee",
        "about.me",
        "bento.me",
        "bio.link",
        "medium.com",
        "dev.to",
        "stackoverflow.com",
        "stackexchange.com",
        "wikipedia.org",
        "wikidata.org",
        "google.com",
        "bing.com",
        "duckduckgo.com",
        "web.archive.org",
        "crt.sh",
        "rdap.org",
        "example.com",
        "example.org",
        "example.net",
        "localhost",
    }
)

_HIGH_SIGNAL_PIVOT_MODULES: dict[TargetType, tuple[str, ...]] = {
    TargetType.email: (
        "email.alias_relay_detector",
        "email.gravatar_wkd_pgp_pivot",
        "email.corporate_pattern_catchall",
        "email.registration_engine",
        "security.infostealer_intel",
        "email.hibp",
        "email.xposedornot",
        "email.github_commits",
        "email.pgp_keyserver",
    ),
    TargetType.web: (
        "web.verified_identity_tags",
        "web.disclosure_files_analyzer",
        "web.cert_san_cluster",
        "web.rdap_transfer_timeline",
        "web.document_metadata_crawler",
        "web.passive_dns_origin",
        "web.infra_deep_fingerprint",
        "security.cloud_secret_scanner",
        "security.infostealer_intel",
        "security.ransomware_leaks",
    ),
    TargetType.phone: (
        "phone.numbering",
        "phone.messaging_caller_id",
        "phone.exposure_timeline",
        "phone.hlr_porting_intel",
        "phone.multiformat_dork_pivot",
        "phone.public_payment_hints",
    ),
    TargetType.username: (
        "username.immutable_id_pivot",
        "username.link_in_bio_extractor",
        "username.social_graph",
        "username.forum_archive_pivot",
        "username.github",
        "username.gitlab",
        "username.reddit",
        "username.telegram",
        "security.infostealer_intel",
    ),
    TargetType.name: (
        "security.opensanctions",
        "person.wikipedia",
        "person.openalex",
        "person.opencorporates_officer",
    ),
}

_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$")
_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


@dataclass(slots=True)
class PivotCandidate:
    """A ranked cross-entity pivot lead discovered from a prior hop."""

    target_type: TargetType
    value: str
    source_hop: int
    discovered_via_module: str
    discovered_via_finding_id: str
    parent_value: str
    priority: int
    reason: str


def _is_valid_pivot_domain(host: str) -> bool:
    h = host.strip().lower().lstrip("*.")
    if h.startswith("www."):
        h = h[4:]
    if not h or not _DOMAIN_RE.match(h):
        return False
    if h in _GENERIC_SOCIAL_HOSTS or h in _FREE_EMAIL_DOMAINS:
        return False
    for gen in _GENERIC_SOCIAL_HOSTS:
        if h.endswith(f".{gen}"):
            return False
    return True


def _is_valid_pivot_email(addr: str) -> bool:
    em = addr.strip().lower()
    if not _EMAIL_RE.match(em):
        return False
    local, dom = em.rsplit("@", 1)
    if any(tok in local for tok in ("noreply", "no-reply", "donotreply")):
        return False
    if dom in ("example.com", "example.org", "example.net", "users.noreply.github.com"):
        return False
    return True


def _is_valid_pivot_username(u: str) -> bool:
    val = u.strip().lstrip("@").lower()
    if len(val) < 3 or len(val) > 36:
        return False
    if any(c in val for c in ("@", ".", "/", "\\", " ", ":")):
        return False
    if "_domain_" in val or "-vrsn" in val or val.startswith("_"):
        return False
    return bool(re.match(r"^[a-z0-9_-]+$", val))


def _normalize_pivot_phone(raw: str) -> str | None:
    digits = re.sub(r"[^\d]", "", raw.strip())
    if 8 <= len(digits) <= 15:
        return f"+{digits}"
    return None


def extract_pivot_candidates(
    findings: list[dict[str, Any]],
    searched_targets: set[tuple[str, str]],
    *,
    source_hop: int,
    max_candidates: int = 8,
) -> list[PivotCandidate]:
    """Extract and rank cross-entity pivot candidates (email, domain, phone, username) from findings."""
    candidates: list[PivotCandidate] = []
    local_seen: set[tuple[str, str]] = set()

    def _add(
        t_type: TargetType,
        val: str,
        mod_id: str,
        fid: str,
        parent: str,
        priority: int,
        reason: str,
    ) -> None:
        norm = val if t_type == TargetType.phone else val.lower()
        key = (t_type.value, norm)
        if key in searched_targets or key in local_seen:
            return
        local_seen.add(key)
        candidates.append(
            PivotCandidate(
                target_type=t_type,
                value=norm,
                source_hop=source_hop,
                discovered_via_module=mod_id,
                discovered_via_finding_id=fid,
                parent_value=parent,
                priority=priority,
                reason=reason,
            )
        )

    for f in findings:
        if f.get("status") not in ("found", "info"):
            continue
        data = f.get("data")
        if not isinstance(data, dict):
            continue
        mid = str(f.get("module_id") or f.get("source_id") or "unknown")
        fid = str(f.get("id") or "")
        parent = str(
            f.get("matched_identifier") or data.get("username") or data.get("domain") or ""
        )

        # 1. Emails -> Priority 100 (+ corporate domain extraction -> Priority 88)
        raw_emails: list[Any] = [
            data.get("email"),
            data.get("public_email"),
            data.get("proton_email"),
            data.get("canonical_email"),
        ]
        for list_key in (
            "commit_emails",
            "emails_found",
            "discovered_emails",
            "linked_emails",
            "emails",
        ):
            vals = data.get(list_key)
            if isinstance(vals, list):
                raw_emails.extend(vals)
        for item in raw_emails:
            em = item.get("email") if isinstance(item, dict) else item
            if isinstance(em, str) and _is_valid_pivot_email(em):
                em_clean = em.strip().lower()
                _add(
                    TargetType.email,
                    em_clean,
                    mid,
                    fid,
                    parent,
                    100,
                    f"Discovered email via {mid}",
                )
                dom = em_clean.rsplit("@", 1)[-1]
                if dom not in _FREE_EMAIL_DOMAINS and _is_valid_pivot_domain(dom):
                    _add(
                        TargetType.web,
                        dom,
                        mid,
                        fid,
                        em_clean,
                        88,
                        f"Corporate email domain extracted from {em_clean}",
                    )

        # 2. Phones -> Priority 95
        raw_phones: list[Any] = [data.get("phone"), data.get("e164")]
        for list_key in ("discovered_phones", "phones"):
            vals = data.get(list_key)
            if isinstance(vals, list):
                raw_phones.extend(vals)
        for item in raw_phones:
            if isinstance(item, str):
                norm_ph = _normalize_pivot_phone(item)
                if norm_ph:
                    _add(
                        TargetType.phone,
                        norm_ph,
                        mid,
                        fid,
                        parent,
                        95,
                        f"Discovered phone via {mid}",
                    )

        # 3. Personal / Co-hosted Domains -> Priority 90
        raw_urls: list[Any] = [data.get("website"), data.get("blog")]
        for list_key in ("bio_links", "outbound_links", "rel_me_links", "same_as_links"):
            vals = data.get(list_key)
            if isinstance(vals, list):
                raw_urls.extend(vals)
        for u in raw_urls:
            if isinstance(u, str) and u.strip():
                url_s = u.strip()
                host = (
                    urlparse(url_s).hostname
                    if url_s.startswith(("http://", "https://"))
                    else url_s.split("/")[0]
                ) or ""
                if host.startswith("www."):
                    host = host[4:]
                if _is_valid_pivot_domain(host):
                    _add(
                        TargetType.web,
                        host.lower(),
                        mid,
                        fid,
                        parent,
                        90,
                        f"Linked website/domain via {mid}",
                    )

        for ext_dom in data.get("co_hosted_external_domains") or []:
            if isinstance(ext_dom, str) and _is_valid_pivot_domain(ext_dom):
                _add(
                    TargetType.web,
                    ext_dom.strip().lower(),
                    mid,
                    fid,
                    parent,
                    85,
                    f"Shared TLS certificate SAN via {mid}",
                )

        # 4. Discovered Alt-Handles / Messaging Usernames -> Priority 80
        raw_handles: list[Any] = [
            data.get("telegram_username"),
            (data.get("gravatar_profile") or {}).get("preferred_username")
            if isinstance(data.get("gravatar_profile"), dict)
            else None,
        ]
        for list_key in ("discovered_handles", "linked_usernames"):
            vals = data.get(list_key)
            if isinstance(vals, list):
                raw_handles.extend(vals)
        for h in raw_handles:
            if isinstance(h, str) and _is_valid_pivot_username(h):
                _add(
                    TargetType.username,
                    h.strip().lstrip("@").lower(),
                    mid,
                    fid,
                    parent,
                    80,
                    f"Linked account handle via {mid}",
                )

    # 5. Also harvest correlation-extracted entities as fallback leads
    for ent in extract_entities([f for f in findings if f.get("status") in ("found", "info")]):
        if ent.type == "email" and _is_valid_pivot_email(ent.value):
            _add(
                TargetType.email,
                ent.value,
                "correlation",
                ent.id,
                "",
                92,
                "Correlated email entity",
            )
        elif ent.type == "phone":
            norm_ph = _normalize_pivot_phone(ent.value)
            if norm_ph:
                _add(
                    TargetType.phone,
                    norm_ph,
                    "correlation",
                    ent.id,
                    "",
                    90,
                    "Correlated phone entity",
                )
        elif ent.type in ("domain", "web") and _is_valid_pivot_domain(ent.value):
            _add(
                TargetType.web, ent.value, "correlation", ent.id, "", 84, "Correlated domain entity"
            )
        elif ent.type == "username" and _is_valid_pivot_username(ent.value):
            _add(
                TargetType.username,
                ent.value,
                "correlation",
                ent.id,
                "",
                72,
                "Correlated username entity",
            )

    candidates.sort(key=lambda c: c.priority, reverse=True)
    return candidates[: max(1, max_candidates)]


def select_high_signal_pivot_modules(
    registry: ModuleRegistry,
    target_type: TargetType,
    *,
    allowed_module_ids: list[str] | None = None,
) -> list[OSINTModule]:
    """Select curated high-signal OSINT modules for a pivot hop so multi-hop scans stay fast and deep."""
    preferred_ids = _HIGH_SIGNAL_PIVOT_MODULES.get(target_type, ())
    selected: list[OSINTModule] = []
    for mid in preferred_ids:
        mod = registry.get(mid)
        if mod is not None and registry.is_enabled(mid):
            selected.append(mod)

    # Fallback for custom/minimal registries (e.g. unit test registries)
    if not selected:
        selected = registry.list_for_target(target_type)[:8]

    if allowed_module_ids:
        allowed_set = set(allowed_module_ids)
        filtered = [m for m in selected if m.metadata.id in allowed_set]
        if filtered:
            return filtered
    return selected


def build_pivot_trace_summary(
    hops: list[dict[str, Any]],
    *,
    max_depth: int,
    budget_per_hop: int,
) -> dict[str, Any]:
    """Build a structured multi-hop pivot trace summary for the unified dossier."""
    total_pivots = len(hops)
    max_hop_reached = max((int(h.get("hop", 0)) for h in hops), default=0)
    total_pivot_findings = sum(int(h.get("findings_discovered", 0)) for h in hops)
    by_type: dict[str, int] = {}
    for h in hops:
        tt = str(h.get("target_type") or "unknown")
        by_type[tt] = by_type.get(tt, 0) + 1

    return {
        "enabled": total_pivots > 0 or max_depth > 0,
        "max_depth_configured": max_depth,
        "max_hop_reached": max_hop_reached,
        "budget_per_hop": budget_per_hop,
        "total_pivoted_entities": total_pivots,
        "total_pivot_findings": total_pivot_findings,
        "pivots_by_type": by_type,
        "hops": hops,
    }
