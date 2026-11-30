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
]
