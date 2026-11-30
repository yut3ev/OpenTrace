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
    audit_events: list[dict[str, Any]] = Field(default_factory=list)
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


TELEGRAM_EVALUATION_MATRIX: list[dict[str, Any]] = [
    {
        "repository": "silverxcyber/silvertgosint",
        "license": "Open Source (GitHub)",
        "integration_mode": "Native public profile parser",
        "public_capabilities": ["Public t.me/<username> profile metadata extraction"],
        "excluded_capabilities": ["Unauthenticated private phone/ID resolution"],
        "auth_required": False,
    },
    {
        "repository": "sockysec/Telerecon",
        "license": "Open Source (GitHub)",
        "integration_mode": "Native channel discovery & ID validation",
        "public_capabilities": ["Public channel/username lookup", "Numeric ID format validation"],
        "excluded_capabilities": ["Private group scraping without explicit scope"],
        "auth_required": False,
    },
    {
        "repository": "hamodywe/telegram-scraper-TeleGraphite",
        "license": "Open Source (GitHub)",
        "integration_mode": "Native t.me/s public channel & post extractor",
        "public_capabilities": ["Public channel title, subscribers, posts, timestamps, views"],
        "excluded_capabilities": ["Member enumeration / unauthorized scraping"],
        "auth_required": False,
    },
    {
        "repository": "drego85/tosint",
        "license": "Open Source (GitHub)",
        "integration_mode": "Optional Bot API / Authorized MTProto provider",
        "public_capabilities": ["Bot API getChat public channel lookup when token configured"],
        "excluded_capabilities": ["Personal session file bundling"],
        "auth_required": True,
    },
    {
        "repository": "vxshellew/Telephasma",
        "license": "Open Source (GitHub)",
        "integration_mode": "Native Gift Network graph analyzer",
        "public_capabilities": ["Legitimately visible gift metadata and channel link graph"],
        "excluded_capabilities": ["Recursive user enumeration"],
        "auth_required": False,
    },
    {
        "repository": "Darksight-Analytics/tgspyder",
        "license": "Open Source (GitHub)",
        "integration_mode": "Native channel analytics engine",
        "public_capabilities": ["Posting frequency, hashtags, domains, duplicate post detection"],
        "excluded_capabilities": ["Behavioral profiling of private individuals"],
        "auth_required": False,
    },
    {
        "repository": "axmaier/tme-s",
        "license": "MIT",
        "integration_mode": "Native t.me/s preview HTML parser",
        "public_capabilities": [
            "t.me/s preview parsing, reactions, media refs, deleted/disabled handling"
        ],
        "excluded_capabilities": ["None (fully public preview compatible)"],
        "auth_required": False,
    },
]
