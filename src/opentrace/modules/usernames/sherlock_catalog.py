"""Vendored Sherlock dataset loader, site validator, and 11-category classifier."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SHERLOCK_CATEGORIES: tuple[str, ...] = (
    "Social Networks",
    "Developer Platforms",
    "Forums & Communities",
    "Gaming",
    "Creative & Portfolio",
    "Music & Media",
    "Blogging & Publishing",
    "Professional Networks",
    "Education & Research",
    "E-commerce & Marketplaces",
    "Other Public Platforms",
)

SUPPORTED_ERROR_TYPES = frozenset({"status_code", "message", "response_url"})
SUPPORTED_HTTP_METHODS = frozenset({"GET", "HEAD", "POST"})

_SOURCES_DIR = Path(__file__).resolve().parents[4] / "sources"
_DEFAULT_DATASET_PATH = _SOURCES_DIR / "sherlock_dataset.json"
_DEFAULT_META_PATH = _SOURCES_DIR / "sherlock_meta.json"

# Exact host/keyword classification rules mapped strictly to OpenTrace's 11 categories.
# Because upstream Sherlock `data.json` does not publish site categories, every site
# classified by this map carries `category_source="opentrace_domain_keyword_classifier"`
# and `category_inferred=True`.
_CATEGORY_RULES: list[tuple[str, tuple[str, ...]]] = [
    (
        "Developer Platforms",
        (
            "github",
            "gitlab",
            "bitbucket",
            "gitea",
            "codeberg",
            "sourceforge",
            "launchpad",
            "hackerrank",
            "leetcode",
            "codewars",
            "codechef",
            "codeforces",
            "topcoder",
            "atcoder",
            "kaggle",
            "replit",
            "codepen",
            "jsfiddle",
            "codesandbox",
            "glitch",
            "npm",
            "pypi",
            "rubygems",
            "crates.io",
            "packagist",
            "docker",
            "huggingface",
            "anaconda",
            "holopin",
            "giters",
            "gitmagazine",
            "coderwall",
            "stackoverflow",
            "stackexchange",
            "dev.to",
            "hashnode",
            "hackaday",
            "hackthebox",
            "tryhackme",
            "bugcrowd",
            "hackerone",
            "keybase",
            "sourcehut",
            "sr.ht",
            "aur.archlinux",
            "archlinux",
            "cpan",
            "gnu",
            "kde",
            "gnome",
            "mozilla",
            "w3.org",
            "exercism",
            "codecademy",
            "freecodecamp",
            "scratch.mit",
            "programmers",
            "devcommunity",
            "devrant",
            "dzone",
            "lobste.rs",
            "news.ycombinator",
            "ycombinator",
            "opensource",
        ),
    ),
    (
        "Gaming",
        (
            "steam",
            "steamcommunity",
            "xbox",
            "playstation",
            "psn",
            "nintendo",
            "twitch",
            "kick.com",
            "roblox",
            "minecraft",
            "namemc",
            "chess.com",
            "lichess",
            "speedrun",
            "osu.ppy",
            "faceit",
            "op.gg",
            "tracker.gg",
            "riot",
            "fortnite",
            "epicgames",
            "itch.io",
            "gamejolt",
            "kongregate",
            "newgrounds",
            "backloggd",
            "howlongtobeat",
            "boardgamegeek",
            "nexusmods",
            "modrinth",
            "curseforge",
            "spigotmc",
            "planetminecraft",
            "wow",
            "warframe",
            "runescape",
            "vrchat",
            "poke",
            "ani",
            "retroachievements",
            "gog.com",
            "humblebundle",
            "esl",
            "challonge",
            "monkeytype",
            "tetr.io",
            "nitrotype",
            "geoguessr",
        ),
    ),
    (
        "Music & Media",
        (
            "spotify",
            "soundcloud",
            "bandcamp",
            "last.fm",
            "mixcloud",
            "audiomack",
            "reverbnation",
            "genius",
            "discogs",
            "rateyourmusic",
            "musicbrainz",
            "musescore",
            "freesound",
            "jamendo",
            "youtube",
            "vimeo",
            "dailymotion",
            "rumble",
            "odysee",
            "bitchute",
            "tiktok",
            "letterboxd",
            "imdb",
            "trakt",
            "tmdb",
            "myanimelist",
            "anilist",
            "kitsu",
            "tvtime",
            "podcast",
            "tunein",
            "podbean",
            "listennotes",
            "audioboom",
            "deezer",
            "tidal",
            "7digital",
            "crunchyroll",
            "plex",
            "peertube",
            "dtube",
            "vlive",
        ),
    ),
    (
        "Creative & Portfolio",
        (
            "behance",
            "dribbble",
            "deviantart",
            "artstation",
            "flickr",
            "500px",
            "unsplash",
            "pexels",
            "pixabay",
            "pinterest",
            "figma",
            "sketchfab",
            "thingiverse",
            "printables",
            "cults3d",
            "myminifactory",
            "shapeways",
            "grab CAD",
            "grabcad",
            "cgtrader",
            "turbosquid",
            "polycount",
            "canva",
            "adobe",
            "coroflot",
            "carbonmade",
            "crevado",
            "format",
            "pixiv",
            "furaffinity",
            "weasyl",
            "inkbunny",
            "toyhou.se",
            "cara.app",
            "lottiefiles",
            "shadertoy",
            "cgsociety",
            "polywork",
            "vsco",
            "lomography",
            "eyeem",
            "youpic",
            "smugmug",
            "exposure",
            "threadless",
            "society6",
            "redbubble",
            "teepublic",
            "spoonflower",
        ),
    ),
    (
        "Blogging & Publishing",
        (
            "medium",
            "substack",
            "wordpress",
            "blogger",
            "blogspot",
            "tumblr",
            "livejournal",
            "ghost",
            "telegraph",
            "telegra.ph",
            "write.as",
            "bearblog",
            "micro.blog",
            "wattpad",
            "archiveofourown",
            "fanfiction",
            "fictionpress",
            "scribd",
            "issuu",
            "slideshare",
            "speakerdeck",
            "goodreads",
            "storygraph",
            "librarything",
            "royalroad",
            "inkitt",
            "smashwords",
            "lulu",
            "read.cv",
            "about.me",
            "carrd",
            "linktree",
            "linktr.ee",
            "bio.link",
            "beacons.ai",
            "bento.me",
            "habr",
            "vc.ru",
            "dtf.ru",
            "pikabu",
            "zhihu",
            "qiita",
            "zenn.dev",
            "note.com",
            "hatena",
            "tistory",
            "velog",
            "mirror.xyz",
        ),
    ),
    (
        "Professional Networks",
        (
            "linkedin",
            "xing",
            "angel.co",
            "wellfound",
            "crunchbase",
            "f6s",
            "producthunt",
            "indiehackers",
            "freelancer",
            "upwork",
            "fiverr",
            "toptal",
            "guru",
            "peopleperhour",
            "contra",
            "99designs",
            "clutch",
            "glassdoor",
            "indeed",
            "ziprecruiter",
            "themuse",
            "hunt",
            "bountysource",
            "opencollective",
            "patreon",
            "ko-fi",
            "buymeacoffee",
            "liberapay",
            "kickstarter",
            "indiegogo",
            "gofundme",
        ),
    ),
    (
        "Education & Research",
        (
            "orcid",
            "researchgate",
            "academia.edu",
            "scholar",
            "arxiv",
            "zenodo",
            "figshare",
            "osf.io",
            "coursera",
            "edx",
            "udemy",
            "udacity",
            "khanacademy",
            "duolingo",
            "memrise",
            "quizlet",
            "anki",
            "brilliant",
            "edmodo",
            "wikipedia",
            "wikimedia",
            "wikibooks",
            "wikiversity",
            "wikidata",
            "wikisource",
            "wiktionary",
            "wikiquote",
            "wikivoyage",
            "wikinews",
            "fandom",
            "wikia",
            "inaturalist",
            "ebird",
            "zooniverse",
            "crossref",
            "pubmed",
            "scopus",
        ),
    ),
    (
        "E-commerce & Marketplaces",
        (
            "ebay",
            "etsy",
            "amazon",
            "aliexpress",
            "poshmark",
            "depop",
            "mercari",
            "grailed",
            "stockx",
            "vinted",
            "gumroad",
            "shopify",
            "bigcartel",
            "teespring",
            "spring",
            "bonanza",
            "reverb",
            "discogs",
            "bricklink",
            "olx",
            "allegro",
            "avito",
            "carousell",
            "mercadolibre",
            "rakuten",
            "payhip",
            "lemonsqueezy",
            "kofi",
        ),
    ),
    (
        "Forums & Communities",
        (
            "reddit",
            "quora",
            "discourse",
            "disqus",
            "4chan",
            "9gag",
            "imgur",
            "flickr",
            "metafilter",
            "somethingawful",
            "resetera",
            "neogaf",
            "xda",
            "xda-developers",
            "linustechtips",
            "overclock",
            "tomshardware",
            "anandtech",
            "hardforum",
            "avforums",
            "head-fi",
            "gearspace",
            "kvr",
            "airliners",
            "flyertalk",
            "tripadvisor",
            "yelp",
            "foursquare",
            "untappd",
            "vivino",
            "ratebeer",
            "beeradvocate",
            "allrecipes",
            "instructables",
            "ifixit",
            "slashdot",
            "fark",
            "lemm.ee",
            "lemmy",
            "kbin",
            "diskusjon",
            "kvinneguiden",
            "flashback",
            "sweclockers",
            "hardwarezone",
            "boards.ie",
            "whirlpool",
            "wykop",
            "jbzd",
            "4pda",
            "ixbt",
            "clubhouse",
            "forum",
            "community",
            "board",
            "boards",
        ),
    ),
    (
        "Social Networks",
        (
            "twitter",
            "x.com",
            "instagram",
            "facebook",
            "threads",
            "bluesky",
            "bsky",
            "mastodon",
            "fediverse",
            "misskey",
            "pixelfed",
            "snapchat",
            "telegram",
            "t.me",
            "discord",
            "signal",
            "vk.com",
            "vk",
            "ok.ru",
            "odnoklassniki",
            "weibo",
            "wechat",
            "line",
            "kakao",
            "truthsocial",
            "gab.com",
            "parler",
            "gettr",
            "minds.com",
            "mewe",
            "diaspora",
            "friendica",
            "ello",
            "hive",
            "cohost",
            "spacehey",
            "myspace",
            "ask.fm",
            "tellonym",
            "curiouscat",
            "retrospring",
            "sarahah",
            "ngl.link",
            "strava",
            "komoot",
            "alltrails",
            "mapmyrun",
            "runkeeper",
            "garmin",
            "fitbit",
            "geocaching",
            "swarmapp",
            "tinder",
            "okcupid",
            "badoo",
            "couchsurfing",
            "fetlife",
            "onlyfans",
            "fansly",
            "chaturbate",
            "pornhub",
            "xhamster",
            "xvideos",
        ),
    ),
]


def _slugify_site_name(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    return slug or "site"


def classify_sherlock_site(site_name: str, url_main: str) -> tuple[str, str, bool]:
    """Classify an upstream Sherlock site into one of the 11 OpenTrace categories.

    Returns ``(category, category_source, category_inferred)``.
    """
    host = (urlparse(url_main).hostname or "").lower()
    haystack = f"{site_name.lower()} {host} {url_main.lower()}"
    for category, tokens in _CATEGORY_RULES:
        if any(token in haystack for token in tokens):
            return category, "opentrace_domain_keyword_classifier", True
    return "Other Public Platforms", "opentrace_domain_keyword_classifier", True


def _payload_has_placeholder(payload: Any) -> bool:
    if isinstance(payload, str):
        return "{}" in payload
    if isinstance(payload, dict):
        return any(_payload_has_placeholder(v) for v in payload.values())
    if isinstance(payload, list):
        return any(_payload_has_placeholder(v) for v in payload)
    return False


@dataclass(frozen=True, slots=True)
class SherlockSiteDefinition:
    """Validated site definition loaded from the pinned Sherlock upstream dataset."""

    source_id: str
    site_name: str
    category: str
    category_source: str
    category_inferred: bool
    homepage: str
    profile_url_template: str
    probe_url_template: str | None
    enabled_by_default: bool
    nsfw: bool
    upstream_version: str
    validation_status: str
    validation_errors: tuple[str, ...]
    error_type: str
    error_messages: tuple[str, ...]
    error_url: str | None
    error_codes: frozenset[int]
    regex_check: str | None
    request_method: str
    request_payload: Any
    headers: dict[str, str]
    username_claimed: str | None
    last_health_check_at: str | None = None
    last_execution_status: str | None = None
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)

    @property
    def is_valid(self) -> bool:
        return self.validation_status == "valid"

    def to_registry_dict(
        self,
        *,
        last_health_check_at: str | None = None,
        last_execution_status: str | None = None,
        enabled_override: bool | None = None,
    ) -> dict[str, Any]:
        """Serialize site metadata with honest accounting and category provenance."""
        return {
            "source_id": self.source_id,
            "site_name": self.site_name,
            "category": self.category,
            "category_source": self.category_source,
            "category_inferred": self.category_inferred,
            "homepage": self.homepage,
            "profile_url_template": self.profile_url_template,
            "probe_url_template": self.probe_url_template,
            "enabled": self.enabled_by_default if enabled_override is None else enabled_override,
            "nsfw": self.nsfw,
            "upstream_version": self.upstream_version,
            "validation_status": self.validation_status,
            "validation_errors": list(self.validation_errors),
            "error_type": self.error_type,
            "request_method": self.request_method,
            "last_health_check_time": last_health_check_at or self.last_health_check_at,
            "last_execution_status": last_execution_status or self.last_execution_status,
        }


@dataclass(frozen=True, slots=True)
class SherlockDatasetCatalog:
    """In-memory catalog of the pinned upstream Sherlock dataset."""

    upstream_repo: str
    upstream_commit_sha: str
    upstream_commit_date: str
    dataset_version: str
    imported_at: str
    license: str
    license_notice: str
    sha256: str
    sites: tuple[SherlockSiteDefinition, ...]
    sites_by_id: dict[str, SherlockSiteDefinition]
    sites_by_name: dict[str, SherlockSiteDefinition]

    @property
    def total_imported(self) -> int:
        return len(self.sites)

    @property
    def valid_count(self) -> int:
        return sum(1 for site in self.sites if site.is_valid)

    @property
    def enabled_default_count(self) -> int:
        return sum(1 for site in self.sites if site.is_valid and site.enabled_by_default)

    @property
    def nsfw_count(self) -> int:
        return sum(1 for site in self.sites if site.nsfw)

    def category_counts(self, *, include_nsfw: bool = False) -> dict[str, int]:
        counts: dict[str, int] = {cat: 0 for cat in SHERLOCK_CATEGORIES}
        for site in self.sites:
            if not site.is_valid:
                continue
            if not include_nsfw and site.nsfw:
                continue
            counts[site.category] = counts.get(site.category, 0) + 1
        return {k: v for k, v in counts.items() if v > 0}

    def select_eligible_sites(
        self,
        *,
        include_nsfw: bool = False,
        categories: list[str] | set[str] | None = None,
        excluded_sites: list[str] | set[str] | None = None,
        included_sites: list[str] | set[str] | None = None,
    ) -> list[SherlockSiteDefinition]:
        """Filter eligible valid sites based on user/investigation preferences."""
        norm_categories = (
            {c.strip().lower() for c in categories if c and c.strip()} if categories else None
        )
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

        selected: list[SherlockSiteDefinition] = []
        for site in self.sites:
            if not site.is_valid:
                continue
            if not include_nsfw and site.nsfw:
                continue
            if norm_categories and site.category.lower() not in norm_categories:
                continue
            site_keys = {site.site_name.lower(), site.source_id.lower()}
            if norm_excluded and (site_keys & norm_excluded):
                continue
            if norm_included and not (site_keys & norm_included):
                continue
            selected.append(site)
        return selected


def _validate_and_build_site(
    site_name: str,
    raw_entry: dict[str, Any],
    *,
    seen_ids: set[str],
    upstream_version: str,
) -> SherlockSiteDefinition:
    errors: list[str] = []
    base_slug = _slugify_site_name(site_name)
    source_id = f"sherlock.site.{base_slug}"
    suffix = 2
    while source_id in seen_ids:
        source_id = f"sherlock.site.{base_slug}_{suffix}"
        suffix += 1
    seen_ids.add(source_id)

    url = raw_entry.get("url")
    url_main = raw_entry.get("urlMain")
    url_probe = raw_entry.get("urlProbe")
    payload = raw_entry.get("request_payload")
    error_type = str(raw_entry.get("errorType") or "").strip()

    if not isinstance(url, str) or not url.startswith("http"):
        errors.append("missing or invalid 'url'")
        url = ""
    if not isinstance(url_main, str) or not url_main.startswith("http"):
        errors.append("missing or invalid 'urlMain'")
        url_main = url
    if url and (
        "{}" not in url
        and not (isinstance(url_probe, str) and "{}" in url_probe)
        and not _payload_has_placeholder(payload)
    ):
        errors.append("neither url, urlProbe, nor request_payload contains '{}' placeholder")

    if error_type not in SUPPORTED_ERROR_TYPES:
        errors.append(f"unsupported errorType: {error_type!r}")

    raw_error_msg = raw_entry.get("errorMsg")
    error_messages: list[str] = []
    if isinstance(raw_error_msg, str):
        if raw_error_msg:
            error_messages = [raw_error_msg]
    elif isinstance(raw_error_msg, list):
        error_messages = [str(m) for m in raw_error_msg if isinstance(m, str) and m]
    if error_type == "message" and not error_messages:
        errors.append("errorType='message' missing errorMsg")

    raw_error_url = raw_entry.get("errorUrl")
    error_url = str(raw_error_url) if isinstance(raw_error_url, str) and raw_error_url else None
    if error_type == "response_url" and not error_url:
        errors.append("errorType='response_url' missing errorUrl")

    raw_error_code = raw_entry.get("errorCode")
    error_codes: set[int] = set()
    if isinstance(raw_error_code, int):
        error_codes.add(raw_error_code)
    elif isinstance(raw_error_code, list):
        for code in raw_error_code:
            if isinstance(code, int):
                error_codes.add(code)

    method = str(raw_entry.get("request_method") or "GET").upper()
    if method not in SUPPORTED_HTTP_METHODS:
        errors.append(f"unsupported request_method: {method!r}")

    regex_check = raw_entry.get("regexCheck")
    regex_str = str(regex_check) if isinstance(regex_check, str) and regex_check else None
    compiled_regex: re.Pattern[str] | None = None
    if regex_str:
        try:
            compiled_regex = re.compile(regex_str)
        except re.error as exc:
            errors.append(f"invalid regexCheck {regex_str!r}: {exc}")

    raw_headers = raw_entry.get("headers")
    headers: dict[str, str] = {}
    if isinstance(raw_headers, dict):
        for k, v in raw_headers.items():
            if isinstance(k, str) and isinstance(v, (str, int, float)):
                headers[k] = str(v)

    nsfw = bool(raw_entry.get("isNSFW", False))
    category, category_source, category_inferred = classify_sherlock_site(site_name, url_main)
    claimed = raw_entry.get("username_claimed")
    username_claimed = str(claimed) if isinstance(claimed, str) and claimed else None
    probe_template = str(url_probe) if isinstance(url_probe, str) and url_probe else None

    return SherlockSiteDefinition(
        source_id=source_id,
        site_name=site_name,
        category=category,
        category_source=category_source,
        category_inferred=category_inferred,
        homepage=url_main,
        profile_url_template=url,
        probe_url_template=probe_template,
        enabled_by_default=not nsfw and not errors,
        nsfw=nsfw,
        upstream_version=upstream_version,
        validation_status="valid" if not errors else "invalid",
        validation_errors=tuple(errors),
        error_type=error_type,
        error_messages=tuple(error_messages),
        error_url=error_url,
        error_codes=frozenset(error_codes),
        regex_check=regex_str,
        request_method=method,
        request_payload=payload,
        headers=headers,
        username_claimed=username_claimed,
        compiled_regex=compiled_regex,
    )


def load_sherlock_catalog(
    dataset_path: Path | None = None,
    meta_path: Path | None = None,
) -> SherlockDatasetCatalog:
    """Load and validate the vendored Sherlock site catalog from disk."""
    ds_path = dataset_path or _DEFAULT_DATASET_PATH
    mt_path = meta_path or _DEFAULT_META_PATH

    raw_dataset = json.loads(ds_path.read_text(encoding="utf-8"))
    if not isinstance(raw_dataset, dict):
        raise ValueError(f"Sherlock dataset at {ds_path} is not a JSON object")

    meta: dict[str, Any] = {}
    if mt_path.exists():
        loaded_meta = json.loads(mt_path.read_text(encoding="utf-8"))
        if isinstance(loaded_meta, dict):
            meta = loaded_meta

    upstream_version = str(meta.get("dataset_version") or "unknown")
    seen_ids: set[str] = set()
    sites: list[SherlockSiteDefinition] = []

    for site_name, raw_entry in raw_dataset.items():
        if site_name.startswith("$") or not isinstance(raw_entry, dict):
            continue
        sites.append(
            _validate_and_build_site(
                site_name,
                raw_entry,
                seen_ids=seen_ids,
                upstream_version=upstream_version,
            )
        )

    sites.sort(key=lambda item: item.site_name.lower())
    by_id = {site.source_id: site for site in sites}
    by_name = {site.site_name.lower(): site for site in sites}

    return SherlockDatasetCatalog(
        upstream_repo=str(
            meta.get("upstream_repo") or "https://github.com/sherlock-project/sherlock"
        ),
        upstream_commit_sha=str(meta.get("upstream_commit_sha") or "unknown"),
        upstream_commit_date=str(meta.get("upstream_commit_date") or ""),
        dataset_version=upstream_version,
        imported_at=str(meta.get("imported_at") or ""),
        license=str(meta.get("license") or "MIT"),
        license_notice=str(meta.get("license_notice") or "Copyright (c) 2019 Sherlock Project"),
        sha256=str(meta.get("sha256") or ""),
        sites=tuple(sites),
        sites_by_id=by_id,
        sites_by_name=by_name,
    )


@lru_cache(maxsize=1)
def get_sherlock_catalog() -> SherlockDatasetCatalog:
    """Return the cached default vendored Sherlock dataset catalog."""
    return load_sherlock_catalog()
