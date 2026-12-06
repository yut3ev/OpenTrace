"""Vendored Maigret dataset loader, overlap deduplicator, category classifier, and profile extractor."""

from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from opentrace.modules.usernames.sherlock_catalog import (
    SHERLOCK_CATEGORIES,
    classify_sherlock_site,
)

SUPPORTED_MAIGRET_CHECK_TYPES = frozenset({"status_code", "message", "response_url"})
NSFW_TAGS = frozenset({"porn", "nsfw", "adult", "erotic", "fetish", "xxx"})

# Map upstream Maigret tags -> OpenTrace's 11 standardized categories
_TAG_TO_CATEGORY: dict[str, str] = {
    "coding": "Developer Platforms",
    "tech": "Developer Platforms",
    "hacking": "Developer Platforms",
    "security": "Developer Platforms",
    "software": "Developer Platforms",
    "ai": "Developer Platforms",
    "git": "Developer Platforms",
    "gaming": "Gaming",
    "games": "Gaming",
    "chess": "Gaming",
    "anime": "Gaming",
    "manga": "Creative & Portfolio",
    "art": "Creative & Portfolio",
    "design": "Creative & Portfolio",
    "photo": "Creative & Portfolio",
    "3d": "Creative & Portfolio",
    "portfolio": "Creative & Portfolio",
    "music": "Music & Media",
    "video": "Music & Media",
    "movies": "Music & Media",
    "cinema": "Music & Media",
    "podcasts": "Music & Media",
    "streaming": "Music & Media",
    "blog": "Blogging & Publishing",
    "writing": "Blogging & Publishing",
    "books": "Blogging & Publishing",
    "news": "Blogging & Publishing",
    "reading": "Blogging & Publishing",
    "career": "Professional Networks",
    "business": "Professional Networks",
    "freelance": "Professional Networks",
    "finance": "Professional Networks",
    "crypto": "Professional Networks",
    "science": "Education & Research",
    "education": "Education & Research",
    "wiki": "Education & Research",
    "maps": "Education & Research",
    "shopping": "E-commerce & Marketplaces",
    "classified": "E-commerce & Marketplaces",
    "market": "E-commerce & Marketplaces",
    "forum": "Forums & Communities",
    "qna": "Forums & Communities",
    "discussions": "Forums & Communities",
    "reviews": "Forums & Communities",
    "comments": "Forums & Communities",
    "social": "Social Networks",
    "dating": "Social Networks",
    "messaging": "Social Networks",
    "sport": "Social Networks",
    "fitness": "Social Networks",
    "travel": "Social Networks",
}

_ISO_COUNTRY_TAGS = frozenset(
    {
        "ae",
        "am",
        "ar",
        "at",
        "au",
        "az",
        "bd",
        "be",
        "bg",
        "br",
        "by",
        "ca",
        "ch",
        "cl",
        "cn",
        "co",
        "cz",
        "de",
        "dk",
        "dz",
        "ee",
        "eg",
        "es",
        "fi",
        "fr",
        "gb",
        "ge",
        "gr",
        "hk",
        "hr",
        "hu",
        "id",
        "ie",
        "il",
        "in",
        "ir",
        "is",
        "it",
        "jp",
        "ke",
        "kg",
        "kr",
        "kz",
        "lt",
        "lv",
        "ma",
        "md",
        "mx",
        "my",
        "ng",
        "nl",
        "no",
        "nz",
        "pe",
        "ph",
        "pk",
        "pl",
        "pt",
        "ro",
        "rs",
        "ru",
        "sa",
        "se",
        "sg",
        "si",
        "sk",
        "th",
        "tn",
        "tr",
        "tw",
        "ua",
        "uk",
        "us",
        "uz",
        "vn",
        "za",
    }
)

_SOURCES_DIR = Path(__file__).resolve().parents[4] / "sources"
_DEFAULT_DATASET_PATH = _SOURCES_DIR / "maigret_dataset.json"
_DEFAULT_META_PATH = _SOURCES_DIR / "maigret_meta.json"
_SHERLOCK_DATASET_PATH = _SOURCES_DIR / "sherlock_dataset.json"
_WMN_DATASET_PATH = _SOURCES_DIR / "whatsmyname_dataset.json"

# Regex helpers for profile metadata extraction
_HTML_LANG_RE = re.compile(
    r"<html[^>]*\blang=[\"']([a-zA-Z]{2,8}(?:[-_][a-zA-Z0-9]{2,8})?)[\"']", re.IGNORECASE
)
_META_TAG_RE = re.compile(r"<meta\s+([^>]+)>", re.IGNORECASE)
_ATTR_RE = re.compile(r'([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')')
_JSON_LD_RE = re.compile(
    r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>',
    re.IGNORECASE | re.DOTALL,
)
_USER_ID_JSON_RE = re.compile(
    r'"(?:user_?id|userId|account_?id|accountId|author_?id|profile_?id|owner_id|id)"\s*:\s*(?:"([A-Za-z0-9_.-]{2,48})"|(\d{2,20}))',
    re.IGNORECASE,
)
_USER_ID_ATTR_RE = re.compile(
    r'\bdata-(?:user|account|author|profile)-id=["\']([A-Za-z0-9_.-]{2,48})["\']',
    re.IGNORECASE,
)
_COUNTRY_JSON_RE = re.compile(
    r'"(?:country|country_code|countryCode|country_name|addressCountry)"\s*:\s*"([A-Za-z][A-Za-z\s.-]{1,40})"',
    re.IGNORECASE,
)
_LANG_JSON_RE = re.compile(
    r'"(?:lang|language|locale|inferred_language)"\s*:\s*"([a-zA-Z]{2,8}(?:[-_][a-zA-Z0-9]{2,8})?)"',
    re.IGNORECASE,
)
_ANCHOR_LINK_RE = re.compile(
    r'<a\s+([^>]*href=["\'](https?://[^"\'\s<>]+)["\'][^>]*)>',
    re.IGNORECASE,
)
_PLAIN_URL_RE = re.compile(r"https?://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s\"'<>)]*)?")

_NOISE_LINK_HOSTS = frozenset(
    {
        "schema.org",
        "www.w3.org",
        "w3.org",
        "xmlns.com",
        "purl.org",
        "ogp.me",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "ajax.googleapis.com",
        "cdnjs.cloudflare.com",
        "cdn.jsdelivr.net",
        "unpkg.com",
        "creativecommons.org",
        "opensource.org",
        "gravatar.com",
        "www.googletagmanager.com",
        "google-analytics.com",
        "facebook.com",
        "privacy.microsoft.com",
        "policies.google.com",
    }
)


def _slugify_site_name(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    return slug or "site"


def _norm_host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().removeprefix("www.")
    except Exception:
        return ""


def _load_existing_overlap_sets() -> tuple[set[str], set[str], set[str], set[str]]:
    sh_names: set[str] = set()
    sh_hosts: set[str] = set()
    wmn_names: set[str] = set()
    wmn_hosts: set[str] = set()

    if _SHERLOCK_DATASET_PATH.exists():
        try:
            raw_sh = json.loads(_SHERLOCK_DATASET_PATH.read_text(encoding="utf-8"))
            if isinstance(raw_sh, dict):
                for name, entry in raw_sh.items():
                    if not name.startswith("$") and isinstance(entry, dict):
                        sh_names.add(name.strip().lower())
                        h = _norm_host(str(entry.get("urlMain") or entry.get("url") or ""))
                        if h:
                            sh_hosts.add(h)
        except Exception:
            pass

    if _WMN_DATASET_PATH.exists():
        try:
            raw_wmn = json.loads(_WMN_DATASET_PATH.read_text(encoding="utf-8"))
            sites_list = raw_wmn.get("sites", []) if isinstance(raw_wmn, dict) else []
            for entry in sites_list:
                if isinstance(entry, dict) and entry.get("name"):
                    wmn_names.add(str(entry["name"]).strip().lower())
                    h = _norm_host(str(entry.get("uri_check") or ""))
                    if h:
                        wmn_hosts.add(h)
        except Exception:
            pass

    return sh_names, sh_hosts, wmn_names, wmn_hosts


def classify_maigret_site(
    site_name: str,
    url_main: str,
    tags: tuple[str, ...],
) -> tuple[str, str, bool]:
    """Classify a Maigret site using upstream tags first, then domain/keyword heuristics."""
    for tag in tags:
        mapped = _TAG_TO_CATEGORY.get(tag.lower())
        if mapped:
            return mapped, "maigret_upstream_tags", False
    cat, _, inferred = classify_sherlock_site(site_name, url_main)
    return cat, "opentrace_domain_keyword_classifier", inferred


def _resolve_template(template: str, url_main: str, url_subpath: str) -> str:
    clean_main = url_main.rstrip("/")
    clean_sub = f"/{url_subpath.strip('/')}" if url_subpath and url_subpath.strip("/") else ""
    out = template.replace("{urlMain}", clean_main).replace("{urlSubpath}", clean_sub)
    return out


def extract_maigret_profile_metadata(
    body_text: str,
    final_url: str,
    *,
    site_name: str,
    url_main: str,
    response_headers: dict[str, str] | None = None,
    is_json: bool = False,
) -> dict[str, Any]:
    """Extract real user_id, language, country, bio_links, display_name, bio, avatar from profile response.

    Never fabricates or guesses private metadata; returns only values explicitly present
    in HTML meta tags, JSON-LD Person objects, structured API JSON, or bio/rel="me" anchors.
    """
    extracted: dict[str, Any] = {}
    if not body_text:
        return extracted

    site_host = _norm_host(final_url or url_main)
    bio_links: list[str] = []
    seen_links: set[str] = set()

    def _add_link(raw_url: str | None) -> None:
        if not raw_url or not isinstance(raw_url, str):
            return
        cand = html.unescape(raw_url.strip()).rstrip(".,;)")
        if not cand.startswith(("http://", "https://")):
            return
        host = _norm_host(cand)
        if not host or host == site_host or host in _NOISE_LINK_HOSTS:
            return
        low = cand.lower()
        if low.endswith((".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff2")):
            return
        if low not in seen_links and len(bio_links) < 12:
            seen_links.add(low)
            bio_links.append(cand)

    # 1. Try JSON parsing if response looks like JSON
    trimmed = body_text.lstrip()
    if is_json or (trimmed.startswith("{") and trimmed.endswith("}")):
        try:
            payload = json.loads(trimmed[:250_000])
            if isinstance(payload, dict):
                # Dig one level into common wrappers (`data`, `user`, `profile`)
                containers = [payload]
                for key in ("data", "user", "profile", "account"):
                    if isinstance(payload.get(key), dict):
                        containers.append(payload[key])
                for obj in containers:
                    if "user_id" not in extracted:
                        for uid_k in ("id", "user_id", "userId", "account_id", "uid"):
                            val = obj.get(uid_k)
                            if val is not None and str(val).strip():
                                extracted["user_id"] = str(val).strip()[:64]
                                break
                    if "language" not in extracted:
                        for lk in ("language", "lang", "locale"):
                            lv = obj.get(lk)
                            if isinstance(lv, str) and 2 <= len(lv.strip()) <= 12:
                                extracted["language"] = lv.strip()
                                break
                    if "country" not in extracted:
                        for ck in ("country", "country_code", "countryCode"):
                            cv = obj.get(ck)
                            if isinstance(cv, str) and 2 <= len(cv.strip()) <= 48:
                                extracted["country"] = cv.strip()
                                break
                    if "location" not in extracted and isinstance(obj.get("location"), str):
                        loc = obj["location"].strip()
                        if 2 <= len(loc) <= 100:
                            extracted["location"] = loc
                    if "display_name" not in extracted:
                        for nk in ("name", "display_name", "displayName", "full_name", "fullName"):
                            nv = obj.get(nk)
                            if isinstance(nv, str) and 1 <= len(nv.strip()) <= 120:
                                extracted["display_name"] = nv.strip()
                                break
                    if "bio" not in extracted:
                        for bk in ("bio", "about", "aboutMe", "description", "summary"):
                            bv = obj.get(bk)
                            if isinstance(bv, str) and len(bv.strip()) >= 3:
                                extracted["bio"] = bv.strip()[:400]
                                for u in _PLAIN_URL_RE.findall(bv):
                                    _add_link(u)
                                break
                    if "avatar_url" not in extracted:
                        for ak in ("avatar_url", "avatarUrl", "avatar", "profile_image", "image"):
                            av = obj.get(ak)
                            if isinstance(av, str) and av.startswith("http"):
                                extracted["avatar_url"] = av.strip()
                                break
                    for lk_key in ("website", "blog", "url", "homepage", "website_url"):
                        lv = obj.get(lk_key)
                        if isinstance(lv, str):
                            _add_link(lv)
                        elif isinstance(lv, list):
                            for item in lv:
                                if isinstance(item, str):
                                    _add_link(item)
                if bio_links:
                    extracted["bio_links"] = bio_links
                return extracted
        except Exception:
            pass

    # 2. HTML inspection (first 256KB)
    snippet = body_text[:262_144]

    # Language from <html lang="..."> or HTTP Content-Language header
    m_lang = _HTML_LANG_RE.search(snippet[:4096])
    if m_lang:
        extracted["language"] = m_lang.group(1)
    elif response_headers:
        cl = response_headers.get("content-language") or response_headers.get("Content-Language")
        if cl:
            extracted["language"] = cl.split(",")[0].strip()[:12]

    # Collect meta tags (og:title, og:description, og:image, og:locale, description, geo.country, etc.)
    for m_meta in _META_TAG_RE.finditer(snippet[:65536]):
        attrs: dict[str, str] = {}
        for k, v1, v2 in _ATTR_RE.findall(m_meta.group(1)):
            attrs[k.lower()] = html.unescape(v1 or v2).strip()
        key = (attrs.get("property") or attrs.get("name") or attrs.get("http-equiv") or "").lower()
        content = attrs.get("content") or ""
        if not key or not content:
            continue
        if key in ("og:locale",) and "language" not in extracted:
            extracted["language"] = content[:12]
        elif key == "content-language" and "language" not in extracted:
            extracted["language"] = content.split(",")[0].strip()[:12]
        elif key in ("geo.country", "og:country-name", "country") and "country" not in extracted:
            extracted["country"] = content[:48]
        elif key in ("og:image", "twitter:image") and content.startswith(
            ("http://", "https://", "/")
        ):
            if "avatar_url" not in extracted:
                extracted["avatar_url"] = urljoin(final_url, content)
        elif key in ("og:title", "profile:username") and "display_name" not in extracted:
            if len(content) <= 120 and site_name.lower() not in content.lower():
                extracted["display_name"] = content
        elif key in ("og:description", "description") and "bio" not in extracted:
            if len(content) >= 12:
                extracted["bio"] = content[:400]
                for u in _PLAIN_URL_RE.findall(content):
                    _add_link(u)

    # JSON-LD Person structured data
    for m_ld in _JSON_LD_RE.finditer(snippet):
        raw_ld = m_ld.group(1).strip()
        if not raw_ld or len(raw_ld) > 65536:
            continue
        try:
            ld = json.loads(raw_ld)
            objs = ld if isinstance(ld, list) else [ld]
            for obj in objs:
                if not isinstance(obj, dict):
                    continue
                if str(obj.get("@type") or "").lower() in ("person", "profilepage"):
                    target = (
                        obj.get("mainEntity") if isinstance(obj.get("mainEntity"), dict) else obj
                    )
                    if not isinstance(target, dict):
                        continue
                    if (
                        isinstance(target.get("identifier"), (str, int))
                        and "user_id" not in extracted
                    ):
                        extracted["user_id"] = str(target["identifier"])[:64]
                    if isinstance(target.get("name"), str) and "display_name" not in extracted:
                        extracted["display_name"] = target["name"].strip()[:120]
                    if isinstance(target.get("description"), str) and "bio" not in extracted:
                        extracted["bio"] = target["description"].strip()[:400]
                    addr = target.get("address") or target.get("homeLocation")
                    if isinstance(addr, dict):
                        ac = addr.get("addressCountry")
                        if isinstance(ac, str) and ac.strip() and "country" not in extracted:
                            extracted["country"] = ac.strip()[:48]
                    same_as = target.get("sameAs")
                    if isinstance(same_as, str):
                        _add_link(same_as)
                    elif isinstance(same_as, list):
                        for item in same_as:
                            if isinstance(item, str):
                                _add_link(item)
                    if isinstance(target.get("url"), str):
                        _add_link(target["url"])
        except Exception:
            continue

    # Explicit user ID & country / language patterns in embedded HTML attributes or inline JSON state
    if "user_id" not in extracted:
        m_attr_uid = _USER_ID_ATTR_RE.search(snippet)
        if m_attr_uid:
            extracted["user_id"] = m_attr_uid.group(1)
        else:
            m_json_uid = _USER_ID_JSON_RE.search(snippet)
            if m_json_uid:
                extracted["user_id"] = m_json_uid.group(1) or m_json_uid.group(2)

    if "language" not in extracted:
        m_jlang = _LANG_JSON_RE.search(snippet)
        if m_jlang:
            extracted["language"] = m_jlang.group(1)

    if "country" not in extracted:
        m_jcountry = _COUNTRY_JSON_RE.search(snippet)
        if m_jcountry:
            extracted["country"] = m_jcountry.group(1).strip()

    # Outbound links inside rel="me" / bio / profile-link anchors
    for m_a in _ANCHOR_LINK_RE.finditer(snippet):
        attrs_raw, href = m_a.group(1).lower(), m_a.group(2)
        if (
            'rel="me"' in attrs_raw
            or "rel='me'" in attrs_raw
            or "nofollow" in attrs_raw
            or "bio" in attrs_raw
            or "website" in attrs_raw
            or "user-link" in attrs_raw
            or "profile" in attrs_raw
        ):
            _add_link(href)

    if bio_links:
        extracted["bio_links"] = bio_links

    return extracted


@dataclass(frozen=True, slots=True)
class MaigretCatalogSite:
    """Validated Maigret site definition resolved with engine defaults & overlap tracking."""

    source_id: str
    site_name: str
    category: str
    category_source: str
    category_inferred: bool
    homepage: str
    profile_url_template: str
    probe_url_template: str | None
    enabled_upstream: bool
    is_engine_based: bool
    engine_name: str | None
    alexa_rank: int
    nsfw: bool
    site_country: str | None
    tags: tuple[str, ...]
    overlaps_sherlock: bool
    overlaps_whatsmyname: bool
    overlap_engines: tuple[str, ...]
    upstream_version: str
    validation_status: str
    validation_errors: tuple[str, ...]
    check_type: str
    absence_strs: tuple[str, ...]
    presense_strs: tuple[str, ...]
    error_url: str | None
    errors_map: dict[str, str]
    ignore_403: bool
    regex_check: str | None
    request_head_only: bool
    request_method: str
    request_payload: Any
    headers: dict[str, str]
    username_claimed: str | None
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)

    @property
    def is_valid(self) -> bool:
        return self.validation_status == "valid"

    @property
    def has_overlap(self) -> bool:
        return self.overlaps_sherlock or self.overlaps_whatsmyname

    def to_registry_dict(
        self,
        *,
        last_health_check_at: str | None = None,
        last_execution_status: str | None = None,
    ) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "site_name": self.site_name,
            "category": self.category,
            "category_source": self.category_source,
            "category_inferred": self.category_inferred,
            "homepage": self.homepage,
            "profile_url_template": self.profile_url_template,
            "probe_url_template": self.probe_url_template,
            "enabled": self.enabled_upstream and not self.nsfw and self.is_valid,
            "nsfw": self.nsfw,
            "is_engine_based": self.is_engine_based,
            "engine_name": self.engine_name,
            "alexa_rank": self.alexa_rank if self.alexa_rank < 99_999_999 else None,
            "site_country": self.site_country,
            "tags": list(self.tags),
            "overlaps_sherlock": self.overlaps_sherlock,
            "overlaps_whatsmyname": self.overlaps_whatsmyname,
            "overlap_engines": list(self.overlap_engines),
            "upstream_version": self.upstream_version,
            "validation_status": self.validation_status,
            "validation_errors": list(self.validation_errors),
            "check_type": self.check_type,
            "last_health_check_time": last_health_check_at,
            "last_execution_status": last_execution_status,
        }


@dataclass(frozen=True, slots=True)
class MaigretDatasetCatalog:
    """In-memory catalog of the vendored Maigret dataset with overlap & ranking support."""

    upstream_repo: str
    upstream_commit_sha: str
    upstream_commit_date: str
    dataset_version: str
    imported_at: str
    license: str
    license_notice: str
    sha256: str
    sites: tuple[MaigretCatalogSite, ...]
    sites_by_id: dict[str, MaigretCatalogSite]
    sites_by_name: dict[str, MaigretCatalogSite]

    @property
    def total_imported(self) -> int:
        return len(self.sites)

    @property
    def valid_count(self) -> int:
        return sum(1 for s in self.sites if s.is_valid and s.enabled_upstream)

    @property
    def direct_unique_default_count(self) -> int:
        return sum(
            1
            for s in self.sites
            if s.is_valid
            and s.enabled_upstream
            and not s.nsfw
            and not s.is_engine_based
            and not s.has_overlap
        )

    @property
    def all_unique_default_count(self) -> int:
        return sum(
            1
            for s in self.sites
            if s.is_valid and s.enabled_upstream and not s.nsfw and not s.has_overlap
        )

    @property
    def overlap_sherlock_count(self) -> int:
        return sum(1 for s in self.sites if s.overlaps_sherlock)

    @property
    def overlap_whatsmyname_count(self) -> int:
        return sum(1 for s in self.sites if s.overlaps_whatsmyname)

    @property
    def nsfw_count(self) -> int:
        return sum(1 for s in self.sites if s.nsfw)

    def category_counts(
        self,
        *,
        include_nsfw: bool = False,
        exclude_overlaps: bool = True,
        include_engines_sites: bool = False,
    ) -> dict[str, int]:
        counts: dict[str, int] = {c: 0 for c in SHERLOCK_CATEGORIES}
        for s in self.select_eligible_sites(
            include_nsfw=include_nsfw,
            exclude_overlaps=exclude_overlaps,
            include_engines_sites=include_engines_sites,
        ):
            counts[s.category] = counts.get(s.category, 0) + 1
        return {k: v for k, v in counts.items() if v > 0}

    def select_eligible_sites(
        self,
        *,
        include_nsfw: bool = False,
        exclude_overlaps: bool = True,
        include_engines_sites: bool = False,
        categories: list[str] | set[str] | None = None,
        tags: list[str] | set[str] | None = None,
        excluded_sites: list[str] | set[str] | None = None,
        included_sites: list[str] | set[str] | None = None,
        max_sites: int | None = None,
    ) -> list[MaigretCatalogSite]:
        norm_cats = (
            {c.strip().lower() for c in categories if c and c.strip()} if categories else None
        )
        norm_tags = {t.strip().lower() for t in tags if t and t.strip()} if tags else None
        norm_excluded = (
            {s.strip().lower() for s in excluded_sites if s and s.strip()}
            if excluded_sites
            else set()
        )
        norm_included = (
            {s.strip().lower() for s in included_sites if s and s.strip()}
            if included_sites
            else None
        )

        selected: list[MaigretCatalogSite] = []
        for s in self.sites:
            if not s.is_valid or not s.enabled_upstream:
                continue
            if not include_nsfw and s.nsfw:
                continue
            # Explicit included_sites overrides overlap/engine defaults if analyst asks by name
            site_keys = {s.site_name.lower(), s.source_id.lower()}
            if norm_included:
                if not (site_keys & norm_included):
                    continue
            else:
                if exclude_overlaps and s.has_overlap:
                    continue
                if not include_engines_sites and s.is_engine_based:
                    continue
            if norm_cats and s.category.lower() not in norm_cats:
                continue
            if norm_tags and not ({t.lower() for t in s.tags} & norm_tags):
                continue
            if norm_excluded and (site_keys & norm_excluded):
                continue
            selected.append(s)

        # Already sorted by alexa_rank ascending, then site_name
        if max_sites is not None and max_sites > 0:
            return selected[:max_sites]
        return selected


def _resolve_site_entry(
    site_name: str,
    raw_entry: dict[str, Any],
    *,
    engines: dict[str, Any],
    seen_ids: set[str],
    sh_names: set[str],
    sh_hosts: set[str],
    wmn_names: set[str],
    wmn_hosts: set[str],
    upstream_version: str,
) -> MaigretCatalogSite:
    errors: list[str] = []
    base_slug = _slugify_site_name(site_name)
    source_id = f"maigret.site.{base_slug}"
    suffix = 2
    while source_id in seen_ids:
        source_id = f"maigret.site.{base_slug}_{suffix}"
        suffix += 1
    seen_ids.add(source_id)

    raw_eng_name = raw_entry.get("engine")
    engine_name_str: str | None = (
        raw_eng_name.strip() if isinstance(raw_eng_name, str) and raw_eng_name.strip() else None
    )
    is_engine_based = engine_name_str is not None
    merged: dict[str, Any] = {}
    if engine_name_str is not None:
        eng_entry = engines.get(engine_name_str)
        if isinstance(eng_entry, dict):
            eng_site = eng_entry.get("site")
            if isinstance(eng_site, dict):
                merged.update(eng_site)
    merged.update(raw_entry)

    url_main = str(merged.get("urlMain") or "").strip()
    url_subpath = str(merged.get("urlSubpath") or "").strip()
    raw_url = str(merged.get("url") or "").strip()
    raw_probe = str(merged.get("urlProbe") or "").strip()

    profile_url = _resolve_template(raw_url, url_main, url_subpath) if raw_url else ""
    probe_url = _resolve_template(raw_probe, url_main, url_subpath) if raw_probe else None

    if not url_main.startswith("http"):
        errors.append("missing or invalid urlMain")
    if not profile_url.startswith("http"):
        errors.append("missing or invalid url")

    check_type = str(merged.get("checkType") or "").strip()
    if check_type not in SUPPORTED_MAIGRET_CHECK_TYPES:
        # Engine redirect sites without explicit checkType default safely to status_code if present
        if is_engine_based and not check_type:
            check_type = "status_code"
        else:
            errors.append(f"unsupported checkType: {check_type!r}")

    absence_raw = merged.get("absenceStrs") or []
    absence_strs = tuple(str(x) for x in absence_raw if isinstance(x, str) and x)
    presense_raw = merged.get("presenseStrs") or []
    presense_strs = tuple(str(x) for x in presense_raw if isinstance(x, str) and x)
    if check_type == "message" and not absence_strs and not presense_strs:
        errors.append("checkType='message' missing absenceStrs/presenseStrs")

    raw_err_url = merged.get("errorUrl")
    error_url = (
        _resolve_template(str(raw_err_url), url_main, url_subpath)
        if isinstance(raw_err_url, str) and raw_err_url
        else None
    )
    if check_type == "response_url" and not error_url:
        # In Maigret some response_url entries redirect back to urlMain when absent
        error_url = url_main or None

    errors_map: dict[str, str] = {}
    if isinstance(merged.get("errors"), dict):
        for ek, ev in merged["errors"].items():
            if isinstance(ek, str) and isinstance(ev, str):
                errors_map[ek] = ev

    tags_list = tuple(
        str(t).strip() for t in (merged.get("tags") or []) if isinstance(t, str) and t.strip()
    )
    lower_tags = {t.lower() for t in tags_list}
    nsfw = bool(lower_tags & NSFW_TAGS)
    country_tags = [t.upper() for t in tags_list if t.lower() in _ISO_COUNTRY_TAGS]
    site_country = country_tags[0] if country_tags else None

    category, category_source, category_inferred = classify_maigret_site(
        site_name, url_main, tags_list
    )

    regex_raw = merged.get("regexCheck")
    regex_str = str(regex_raw) if isinstance(regex_raw, str) and regex_raw else None
    compiled_regex: re.Pattern[str] | None = None
    if regex_str:
        try:
            compiled_regex = re.compile(regex_str)
        except re.error:
            compiled_regex = None

    request_head_only = bool(merged.get("requestHeadOnly", False))
    method = str(merged.get("requestMethod") or ("HEAD" if request_head_only else "GET")).upper()
    if method not in {"GET", "HEAD", "POST"}:
        method = "GET"

    headers: dict[str, str] = {}
    if isinstance(merged.get("headers"), dict):
        for hk, hv in merged["headers"].items():
            if isinstance(hk, str) and isinstance(hv, (str, int, float)):
                headers[hk] = str(hv)

    rank_val = merged.get("alexaRank")
    alexa_rank = int(rank_val) if isinstance(rank_val, int) and rank_val > 0 else 99_999_999

    host = _norm_host(url_main or profile_url)
    lname = site_name.strip().lower()
    in_sh = lname in sh_names or (bool(host) and host in sh_hosts)
    in_wmn = lname in wmn_names or (bool(host) and host in wmn_hosts)
    overlaps: list[str] = []
    if in_sh:
        overlaps.append("sherlock")
    if in_wmn:
        overlaps.append("whatsmyname")

    return MaigretCatalogSite(
        source_id=source_id,
        site_name=site_name,
        category=category,
        category_source=category_source,
        category_inferred=category_inferred,
        homepage=url_main,
        profile_url_template=profile_url,
        probe_url_template=probe_url,
        enabled_upstream=not bool(merged.get("disabled", False)),
        is_engine_based=is_engine_based,
        engine_name=engine_name_str,
        alexa_rank=alexa_rank,
        nsfw=nsfw,
        site_country=site_country,
        tags=tags_list,
        overlaps_sherlock=in_sh,
        overlaps_whatsmyname=in_wmn,
        overlap_engines=tuple(overlaps),
        upstream_version=upstream_version,
        validation_status="valid" if not errors else "invalid",
        validation_errors=tuple(errors),
        check_type=check_type,
        absence_strs=absence_strs,
        presense_strs=presense_strs,
        error_url=error_url,
        errors_map=errors_map,
        ignore_403=bool(merged.get("ignore403", False)),
        regex_check=regex_str,
        request_head_only=request_head_only,
        request_method=method,
        request_payload=merged.get("requestPayload"),
        headers=headers,
        username_claimed=(
            str(merged["usernameClaimed"])
            if isinstance(merged.get("usernameClaimed"), str)
            else None
        ),
        compiled_regex=compiled_regex,
    )


def load_maigret_catalog(
    dataset_path: Path | None = None,
    meta_path: Path | None = None,
) -> MaigretDatasetCatalog:
    """Load, resolve, validate, and deduplicate the vendored Maigret dataset."""
    ds_path = dataset_path or _DEFAULT_DATASET_PATH
    mt_path = meta_path or _DEFAULT_META_PATH

    raw_json = json.loads(ds_path.read_text(encoding="utf-8"))
    if not isinstance(raw_json, dict) or not isinstance(raw_json.get("sites"), dict):
        raise ValueError(f"Maigret dataset at {ds_path} missing top-level 'sites' object")

    meta: dict[str, Any] = {}
    if mt_path.exists():
        loaded_meta = json.loads(mt_path.read_text(encoding="utf-8"))
        if isinstance(loaded_meta, dict):
            meta = loaded_meta

    upstream_version = str(meta.get("dataset_version") or "unknown")
    raw_engines = raw_json.get("engines")
    engines: dict[str, Any] = raw_engines if isinstance(raw_engines, dict) else {}
    sh_names, sh_hosts, wmn_names, wmn_hosts = _load_existing_overlap_sets()

    seen_ids: set[str] = set()
    sites: list[MaigretCatalogSite] = []
    for name, raw_entry in raw_json["sites"].items():
        if not isinstance(raw_entry, dict):
            continue
        sites.append(
            _resolve_site_entry(
                name,
                raw_entry,
                engines=engines,
                seen_ids=seen_ids,
                sh_names=sh_names,
                sh_hosts=sh_hosts,
                wmn_names=wmn_names,
                wmn_hosts=wmn_hosts,
                upstream_version=upstream_version,
            )
        )

    # Sort primarily by global popularity (`alexa_rank`) so high-value sites run first, then name
    sites.sort(key=lambda s: (s.alexa_rank, s.site_name.lower()))
    by_id = {s.source_id: s for s in sites}
    by_name = {s.site_name.lower(): s for s in sites}

    return MaigretDatasetCatalog(
        upstream_repo=str(meta.get("upstream_repo") or "https://github.com/soxoj/maigret"),
        upstream_commit_sha=str(meta.get("upstream_commit_sha") or "unknown"),
        upstream_commit_date=str(meta.get("upstream_commit_date") or ""),
        dataset_version=upstream_version,
        imported_at=str(meta.get("imported_at") or ""),
        license=str(meta.get("license") or "MIT"),
        license_notice=str(meta.get("license_notice") or "Copyright (c) 2020-2026 Soxoj"),
        sha256=str(meta.get("sha256") or ""),
        sites=tuple(sites),
        sites_by_id=by_id,
        sites_by_name=by_name,
    )


@lru_cache(maxsize=1)
def get_maigret_catalog() -> MaigretDatasetCatalog:
    """Return cached vendored Maigret dataset catalog."""
    return load_maigret_catalog()
