"""Unified data models, search modes, and repository evaluation matrix for Telegram Intelligence."""

from __future__ import annotations

import enum
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field


class TelegramSearchMode(enum.StrEnum):
    user_profile = "user_profile"
    public_channel = "public_channel"
    channel_posts = "channel_posts"
    link_discovery = "link_discovery"
    authorized_analysis = "authorized_analysis"


class TelegramIdentifierKind(enum.StrEnum):
    username = "username"
    numeric_id = "numeric_id"
    channel_url = "channel_url"
    unknown = "unknown"


class TelegramVisibility(enum.StrEnum):
    public = "public"
    authorized = "authorized"
    unavailable = "unavailable"


class TelegramObservation(BaseModel):
    """Evidence-backed observation following OpenTrace unified provenance rules."""

    observation_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:10])
    entity_id: str
    source_id: str
    telegram_identifier: str
    observation_type: str
    value: str
    source_url: str
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    published_at: datetime | None = None
    visibility: TelegramVisibility = TelegramVisibility.public
    collection_method: str = "public_web_preview"
    confidence: str = "medium"
    verification_status: str = "observed"
    evidence_reference: str = ""
    is_inferred: bool = False


class TelegramUserProfile(BaseModel):
    entity_id: str
    telegram_id: str | None = None
    username: str | None = None
    display_name: str | None = None
    bio: str | None = None
    avatar_url: str | None = None
    profile_url: str
    is_bot: bool = False
    is_channel: bool = False
    exposed_links: list[str] = Field(default_factory=list)
    published_channels: list[str] = Field(default_factory=list)
    visibility: TelegramVisibility = TelegramVisibility.public
    resolution_note: str | None = None
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class TelegramPost(BaseModel):
    post_id: str
    channel_username: str
    post_url: str
    text: str = ""
    published_at: datetime | None = None
    views: int | None = None
    reactions: dict[str, int] = Field(default_factory=dict)
    links: list[str] = Field(default_factory=list)
    hashtags: list[str] = Field(default_factory=list)
    media_refs: list[str] = Field(default_factory=list)
    forwarded_from: str | None = None
    visibility: TelegramVisibility = TelegramVisibility.public
    evidence_hash: str = ""


class TelegramChannelInfo(BaseModel):
    entity_id: str
    username: str
    title: str | None = None
    description: str | None = None
    channel_url: str
    preview_url: str
    subscribers_count: int | None = None
    preview_available: bool = True
    visibility: TelegramVisibility = TelegramVisibility.public
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class TelegramGiftEdge(BaseModel):
    edge_id: str = Field(default_factory=lambda: f"gift-{uuid.uuid4().hex[:8]}")
    source_id: str
    target_id: str
    relation_type: str
    gift_label: str | None = None
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    confidence: str = "low"
    verification_status: str = "candidate"
    provenance_url: str = ""


class TelegramAnalyticsSummary(BaseModel):
    total_posts: int = 0
    unique_posts: int = 0
    duplicate_posts_removed: int = 0
    top_hashtags: list[dict[str, Any]] = Field(default_factory=list)
    top_domains: list[dict[str, Any]] = Field(default_factory=list)
    posting_frequency_per_day: dict[str, int] = Field(default_factory=dict)
    cross_referenced_channels: list[str] = Field(default_factory=list)
    extracted_urls: list[str] = Field(default_factory=list)
    mentioned_usernames: list[str] = Field(default_factory=list)
    telegram_channel_urls: list[str] = Field(default_factory=list)


class TelegramSearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=200)
    mode: TelegramSearchMode = TelegramSearchMode.public_channel
    max_posts: int = Field(default=25, ge=1, le=200)
    authorized_scope_approved: bool = False
    allowed_chat_ids: list[str] = Field(default_factory=list)
    authorization_reason: str | None = None
    include_gift_network: bool = True


class TelegramIntelligenceReport(BaseModel):
    investigation_id: str
    query: str
    normalized_identifier: str
    identifier_kind: TelegramIdentifierKind
    mode: TelegramSearchMode
    status: str = "completed"
    partial_results: bool = False
    warnings: list[str] = Field(default_factory=list)
    resolution_explanation: str | None = None
    source_statuses: dict[str, str] = Field(default_factory=dict)
    user_profile: TelegramUserProfile | None = None
    channels: list[TelegramChannelInfo] = Field(default_factory=list)
    posts: list[TelegramPost] = Field(default_factory=list)
    observations: list[TelegramObservation] = Field(default_factory=list)
    analytics: TelegramAnalyticsSummary = Field(default_factory=TelegramAnalyticsSummary)
    gift_edges: list[TelegramGiftEdge] = Field(default_factory=list)
    external_pivots: list[dict[str, str]] = Field(default_factory=list)
    audit_events: list[dict[str, Any]] = Field(default_factory=list)
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


TELEGRAM_EVALUATION_MATRIX: list[dict[str, Any]] = [
    {
        "name": "silvertgosint",
        "repository": "https://github.com/silverxcyber/silvertgosint",
        "license": "Open Source (GitHub)",
        "integration_status": "fully_integrated",
        "supported_operations": ["user_profile", "link_discovery"],
        "supported_input_types": ["username", "profile_url"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Native public profile parser",
        "public_capabilities": [
            "Public t.me/<username> profile metadata extraction",
            "Display name and bio extraction",
            "Avatar image URL resolution",
            "Exposed bio URLs and channel handles",
        ],
        "excluded_capabilities": ["Unauthenticated private phone/ID resolution"],
        "limitations": ["Personal accounts without public username do not resolve on t.me"],
    },
    {
        "name": "Telerecon",
        "repository": "https://github.com/sockysec/Telerecon",
        "license": "Open Source (GitHub)",
        "integration_status": "fully_integrated",
        "supported_operations": ["user_profile", "public_channel", "authorized_analysis"],
        "supported_input_types": ["username", "channel_url", "numeric_id"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Native channel discovery & ID validation",
        "public_capabilities": [
            "Public channel/username lookup",
            "Numeric ID format validation & scope enforcement",
            "Audit event logging for operator investigations",
        ],
        "excluded_capabilities": ["Private group scraping without explicit scope"],
        "limitations": ["Numeric ID cannot be resolved publicly without username or bot scope"],
    },
    {
        "name": "TeleGraphite",
        "repository": "https://github.com/hamodywe/telegram-scraper-TeleGraphite",
        "license": "Open Source (GitHub)",
        "integration_status": "fully_integrated",
        "supported_operations": ["public_channel", "channel_posts", "link_discovery"],
        "supported_input_types": ["channel_username", "channel_url"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Native t.me/s public channel & post extractor",
        "public_capabilities": [
            "Public channel title, description, subscriber count",
            "Message text, timestamp, public view count",
            "Post pagination using ?before= cursor up to max_posts",
            "Forwarded message metadata attribution",
        ],
        "excluded_capabilities": ["Member enumeration / unauthorized scraping"],
        "limitations": ["Channels with disabled public preview require authorization"],
    },
    {
        "name": "tme-s",
        "repository": "https://github.com/axmaier/tme-s",
        "license": "MIT",
        "integration_status": "fully_integrated",
        "supported_operations": ["public_channel", "channel_posts"],
        "supported_input_types": ["channel_username", "channel_url"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Native t.me/s preview HTML parser",
        "public_capabilities": [
            "HTML message block parsing",
            "Reaction emoji and counter extraction",
            "Media image reference URLs",
            "Deleted post filtering and empty preview handling",
        ],
        "excluded_capabilities": ["None (fully public preview compatible)"],
        "limitations": ["Preview text limited to publicly posted web messages"],
    },
    {
        "name": "Telephasma",
        "repository": "https://github.com/vxshellew/Telephasma",
        "license": "Open Source (GitHub)",
        "integration_status": "fully_integrated",
        "supported_operations": ["link_discovery", "authorized_analysis"],
        "supported_input_types": ["username", "channel_url"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Native Gift Network & link graph analyzer",
        "public_capabilities": [
            "Evidence-backed channel cross-reference graph",
            "Published channel links from bios",
            "User mention relationship mapping",
            "Gift event metadata attribution when observed",
        ],
        "excluded_capabilities": ["Recursive user enumeration"],
        "limitations": ["Only captures publicly observable relationship edges"],
    },
    {
        "name": "tgspyder",
        "repository": "https://github.com/Darksight-Analytics/tgspyder",
        "license": "Open Source (GitHub)",
        "integration_status": "fully_integrated",
        "supported_operations": ["channel_posts", "authorized_analysis"],
        "supported_input_types": ["channel_username", "channel_url"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Native channel analytics & deduplication engine",
        "public_capabilities": [
            "Posting frequency timeline aggregation (per-day activity)",
            "Hashtag frequency ranking",
            "External domain link aggregation",
            "Duplicate post detection via normalized SHA-256 hash",
        ],
        "excluded_capabilities": ["Behavioral profiling of private individuals"],
        "limitations": ["Analytics bounded to collected post sample"],
    },
    {
        "name": "tosint",
        "repository": "https://github.com/drego85/tosint",
        "license": "Open Source (GitHub)",
        "integration_status": "requires_api_key",
        "supported_operations": ["authorized_analysis"],
        "supported_input_types": ["username", "numeric_id"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "Authorized Bot API / MTProto provider",
        "public_capabilities": [
            "Official getChat metadata when TELEGRAM_BOT_TOKEN is supplied",
            "Explicit operator chat scope check",
            "Credential redaction guard for tokens/sessions",
        ],
        "excluded_capabilities": ["Personal session file bundling"],
        "limitations": ["Requires operator to configure TELEGRAM_BOT_TOKEN environment variable"],
    },
    {
        "name": "Fragment",
        "repository": "https://fragment.com/numbers",
        "license": "Public Web Service",
        "integration_status": "fully_integrated",
        "supported_operations": ["user_profile", "public_channel"],
        "supported_input_types": ["username"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Native Fragment TON username & auction status parser",
        "public_capabilities": [
            "Blockchain-authenticated Telegram username status (Taken / Available / On auction / Sold)",
            "TON bid and valuation extraction when listed on Fragment",
        ],
        "excluded_capabilities": ["Anonymous number trading"],
        "limitations": ["Applies to Telegram usernames and collectible numbers on Fragment"],
    },
    {
        "name": "Lyzem",
        "repository": "https://lyzem.com/",
        "license": "Public Search Engine",
        "integration_status": "fully_integrated",
        "supported_operations": ["public_channel", "link_discovery"],
        "supported_input_types": ["username", "channel_username"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Native Lyzem public Telegram index parser",
        "public_capabilities": [
            "Search public channels, groups, bots, and stickers matching query",
            "Discovers related t.me handles beyond direct profile lookup",
        ],
        "excluded_capabilities": ["Private group indexing"],
        "limitations": ["Indexed coverage depends on Lyzem public crawl"],
    },
    {
        "name": "TGStat",
        "repository": "https://tgstat.com/",
        "license": "Public Analytics Platform",
        "integration_status": "pivot_link",
        "supported_operations": ["public_channel", "channel_posts"],
        "supported_input_types": ["channel_username"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Direct OSINT pivot link (Cloudflare-protected web UI)",
        "public_capabilities": ["Channel/group growth stats, ER, citations, and audience overlap"],
        "excluded_capabilities": ["Automated headless scraping"],
        "limitations": ["Opened via direct operator pivot link in browser"],
    },
    {
        "name": "Telemetr.io (Telegram Analytics)",
        "repository": "https://telemetr.io/",
        "license": "Public Analytics Platform",
        "integration_status": "pivot_link",
        "supported_operations": ["public_channel"],
        "supported_input_types": ["channel_username"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Direct OSINT pivot link (Cloudflare-protected web UI)",
        "public_capabilities": ["Deep historical channel analytics and subscriber timelines"],
        "excluded_capabilities": ["Automated headless scraping"],
        "limitations": ["Opened via direct operator pivot link in browser"],
    },
    {
        "name": "TelegramDB",
        "repository": "https://telegramdb.org/",
        "license": "Public Index",
        "integration_status": "pivot_link",
        "supported_operations": ["public_channel", "link_discovery"],
        "supported_input_types": ["username", "channel_username"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Direct OSINT pivot link (Cloudflare-protected web UI)",
        "public_capabilities": ["Database of Telegram groups and channels with member counts"],
        "excluded_capabilities": ["Automated headless scraping"],
        "limitations": ["Opened via direct operator pivot link in browser"],
    },
    {
        "name": "Buzz.im (Telegram Search Engine)",
        "repository": "https://search.buzz.im/",
        "license": "Public Search Engine",
        "integration_status": "pivot_link",
        "supported_operations": ["channel_posts"],
        "supported_input_types": ["username", "channel_username"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Direct OSINT pivot link",
        "public_capabilities": ["Full-text search across public Telegram messages"],
        "excluded_capabilities": [],
        "limitations": ["External web search UI"],
    },
    {
        "name": "Telegram Directory",
        "repository": "https://tdirectory.me/",
        "license": "Public Directory",
        "integration_status": "pivot_link",
        "supported_operations": ["public_channel"],
        "supported_input_types": ["username", "channel_username"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Direct OSINT pivot link",
        "public_capabilities": ["Browse and search channels, groups, and bots by category"],
        "excluded_capabilities": [],
        "limitations": ["External web directory"],
    },
    {
        "name": "Combot",
        "repository": "https://combot.org/top/telegram/groups",
        "license": "Public Analytics Platform",
        "integration_status": "pivot_link",
        "supported_operations": ["public_channel"],
        "supported_input_types": ["channel_username"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Direct OSINT pivot link",
        "public_capabilities": ["Community management and top Telegram group rankings"],
        "excluded_capabilities": [],
        "limitations": ["External web directory"],
    },
    {
        "name": "Telegcrack",
        "repository": "https://telegcrack.com/",
        "license": "Public Search Engine",
        "integration_status": "pivot_link",
        "supported_operations": ["link_discovery"],
        "supported_input_types": ["username"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Direct OSINT pivot link",
        "public_capabilities": ["Search engine for telegra.ph blog content"],
        "excluded_capabilities": [],
        "limitations": ["External web search UI"],
    },
    {
        "name": "Telegramtrac",
        "repository": "https://telegramtrac.streamlit.app/",
        "license": "Public Web App",
        "integration_status": "pivot_link",
        "supported_operations": ["authorized_analysis"],
        "supported_input_types": ["username", "channel_username"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "Direct OSINT pivot link",
        "public_capabilities": ["Browser-based Telegram API data collection interface"],
        "excluded_capabilities": [],
        "limitations": ["Requires operator Telegram API credentials in external UI"],
    },
    {
        "name": "XTEA",
        "repository": "https://xtea.io/ts_en.html#gsc.tab=0",
        "license": "Public Search Engine",
        "integration_status": "pivot_link",
        "supported_operations": ["public_channel", "link_discovery"],
        "supported_input_types": ["username", "channel_username"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Direct OSINT pivot link",
        "public_capabilities": ["Multilingual search for Telegram channels, bots, and groups"],
        "excluded_capabilities": [],
        "limitations": ["External web search UI"],
    },
    {
        "name": "TG Collector",
        "repository": "https://www.tgcollector.com/",
        "license": "Public Web Tool",
        "integration_status": "pivot_link",
        "supported_operations": ["channel_posts"],
        "supported_input_types": ["channel_username"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "Direct OSINT pivot link",
        "public_capabilities": ["Browser-based GUI for bulk Telegram message collection"],
        "excluded_capabilities": [],
        "limitations": ["External web application"],
    },
    {
        "name": "Sang Mata Bot",
        "repository": "https://t.me/SangMata_beta_bot",
        "license": "Telegram Bot",
        "integration_status": "telegram_bot",
        "supported_operations": ["user_profile"],
        "supported_input_types": ["username", "numeric_id"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Interactive Telegram Bot pivot",
        "public_capabilities": ["Track Telegram username and display name changes over time"],
        "excluded_capabilities": [],
        "limitations": ["Requires interacting with @SangMata_beta_bot in Telegram"],
    },
    {
        "name": "Creation Date Bot",
        "repository": "https://t.me/creationdatebot",
        "license": "Telegram Bot",
        "integration_status": "telegram_bot",
        "supported_operations": ["user_profile"],
        "supported_input_types": ["numeric_id"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Interactive Telegram Bot pivot",
        "public_capabilities": ["Estimate approximate Telegram account creation dates from ID"],
        "excluded_capabilities": [],
        "limitations": ["Requires interacting with @creationdatebot in Telegram"],
    },
    {
        "name": "UserInfoBot",
        "repository": "https://t.me/userinfobot",
        "license": "Telegram Bot",
        "integration_status": "telegram_bot",
        "supported_operations": ["user_profile"],
        "supported_input_types": ["username", "numeric_id"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Interactive Telegram Bot pivot",
        "public_capabilities": ["Extract numeric user ID and info from forwarded messages"],
        "excluded_capabilities": [],
        "limitations": ["Requires forwarding a message to @userinfobot in Telegram"],
    },
    {
        "name": "Telegram Group Joiner",
        "repository": "https://bellingcat.github.io/telegram-group-joiner/",
        "license": "Open Source (Bellingcat)",
        "integration_status": "reference_tool",
        "supported_operations": ["public_channel"],
        "supported_input_types": ["channel_url"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "External operator tool",
        "public_capabilities": ["Batch-join multiple Telegram groups for investigations"],
        "excluded_capabilities": [],
        "limitations": ["Operator-run browser/client tool"],
    },
    {
        "name": "Telepathy",
        "repository": "https://github.com/jordanwildon/Telepathy",
        "license": "Open Source (GitHub)",
        "integration_status": "reference_tool",
        "supported_operations": ["public_channel", "channel_posts"],
        "supported_input_types": ["channel_username"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "External MTProto CLI tool",
        "public_capabilities": ["Forensic group/channel scraper for messages, users, and media"],
        "excluded_capabilities": [],
        "limitations": ["Requires local Telethon MTProto session"],
    },
    {
        "name": "Telegram Geogramint",
        "repository": "https://github.com/Alb-310/Geogramint",
        "license": "Open Source (GitHub)",
        "integration_status": "reference_tool",
        "supported_operations": ["user_profile"],
        "supported_input_types": ["gps_coordinates"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "External MTProto CLI tool",
        "public_capabilities": ["Find Telegram users near a GPS location using People Nearby"],
        "excluded_capabilities": [],
        "limitations": ["Requires local Telegram API session"],
    },
    {
        "name": "Telegram Tracker",
        "repository": "https://github.com/tsale/Telegram-Tracker",
        "license": "Open Source (GitHub)",
        "integration_status": "reference_tool",
        "supported_operations": ["user_profile"],
        "supported_input_types": ["username"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "External MTProto CLI tool",
        "public_capabilities": ["Track Telegram user online/offline status over time"],
        "excluded_capabilities": [],
        "limitations": ["Requires local Telegram API session"],
    },
    {
        "name": "TeleScraper",
        "repository": "https://github.com/pielco11/telescraper",
        "license": "Open Source (GitHub)",
        "integration_status": "reference_tool",
        "supported_operations": ["channel_posts"],
        "supported_input_types": ["channel_username"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "External MTProto CLI tool",
        "public_capabilities": ["Scrape Telegram channels and export messages to JSON"],
        "excluded_capabilities": [],
        "limitations": ["Requires local Telegram API session"],
    },
    {
        "name": "SoSINT",
        "repository": "https://github.com/theahmadov/soSINT",
        "license": "Open Source (GitHub)",
        "integration_status": "reference_tool",
        "supported_operations": ["user_profile"],
        "supported_input_types": ["phone", "username"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "External MTProto CLI tool",
        "public_capabilities": ["Phone-to-account lookup and username history reconnaissance"],
        "excluded_capabilities": [],
        "limitations": ["Requires local Telegram API session"],
    },
    {
        "name": "Bellingcat Phone Checker",
        "repository": "https://github.com/bellingcat/telegram-phone-number-checker",
        "license": "Open Source (GitHub)",
        "integration_status": "reference_tool",
        "supported_operations": ["user_profile"],
        "supported_input_types": ["phone"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "External MTProto CLI tool",
        "public_capabilities": ["Validate phone numbers linked to Telegram accounts"],
        "excluded_capabilities": [],
        "limitations": ["Requires local Telegram API session"],
    },
    {
        "name": "Telegram Scraper",
        "repository": "https://github.com/unnohwn/telegram-scraper",
        "license": "Open Source (GitHub)",
        "integration_status": "reference_tool",
        "supported_operations": ["channel_posts"],
        "supported_input_types": ["channel_username"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "External MTProto CLI tool",
        "public_capabilities": ["Python script for message and media extraction from channels"],
        "excluded_capabilities": [],
        "limitations": ["Requires local Telegram API session"],
    },
    {
        "name": "TeleTracker",
        "repository": "https://github.com/tsale/TeleTracker",
        "license": "Open Source (GitHub)",
        "integration_status": "reference_tool",
        "supported_operations": ["channel_posts"],
        "supported_input_types": ["channel_username"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "External MTProto CLI tool",
        "public_capabilities": ["Python scripts for Telegram channel investigation and monitoring"],
        "excluded_capabilities": [],
        "limitations": ["Requires local Telegram API session"],
    },
    {
        "name": "TGeocoder",
        "repository": "https://github.com/MJCruickshank/TGeocoder",
        "license": "Open Source (GitHub)",
        "integration_status": "reference_tool",
        "supported_operations": ["channel_posts"],
        "supported_input_types": ["channel_username"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "External MTProto CLI tool",
        "public_capabilities": ["Automated parsing and geocoding of Telegram news channels"],
        "excluded_capabilities": [],
        "limitations": ["Requires local Telegram API session"],
    },
    {
        "name": "Telegram Nearby Map",
        "repository": "https://github.com/tejado/telegram-nearby-map",
        "license": "Open Source (GitHub)",
        "integration_status": "reference_tool",
        "supported_operations": ["user_profile"],
        "supported_input_types": ["gps_coordinates"],
        "auth_required": True,
        "health_state": "operational",
        "integration_mode": "External MTProto CLI tool",
        "public_capabilities": ["Discover nearby Telegram users on a map via People Nearby"],
        "excluded_capabilities": [],
        "limitations": ["Requires local Telegram API session"],
    },
    {
        "name": "The-Osint-Toolbox Telegram-OSINT",
        "repository": "https://github.com/The-Osint-Toolbox/Telegram-OSINT",
        "license": "Open Source (GitHub)",
        "integration_status": "reference_tool",
        "supported_operations": ["user_profile", "public_channel"],
        "supported_input_types": ["username", "channel_username"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "OSINT tradecraft & reference collection",
        "public_capabilities": ["Tools, techniques, and tradecraft for Telegram investigations"],
        "excluded_capabilities": [],
        "limitations": ["Reference library"],
    },
    {
        "name": "Awesome-Telegram-OSINT",
        "repository": "https://github.com/ItIsMeCall911/Awesome-Telegram-OSINT",
        "license": "Open Source (GitHub)",
        "integration_status": "reference_tool",
        "supported_operations": ["user_profile", "public_channel"],
        "supported_input_types": ["username", "channel_username"],
        "auth_required": False,
        "health_state": "operational",
        "integration_mode": "Curated OSINT library",
        "public_capabilities": ["Curated list of Telegram OSINT tools, bots, and resources"],
        "excluded_capabilities": [],
        "limitations": ["Reference library"],
    },
]
