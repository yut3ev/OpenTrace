"""Investigation request and response schemas."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, model_validator

from opentrace.api.schemas.common import Confidence, InvestigationStatus, TargetType
from opentrace.api.schemas.finding import FindingSchema
from opentrace.api.schemas.profile import UnifiedIntelligenceProfile


class InvestigationRequest(BaseModel):
    """Request to start an investigation."""

    username: str | None = Field(default=None, max_length=100)
    email: str | None = Field(default=None, max_length=254)
    phone: str | None = Field(default=None, max_length=40)
    name: str | None = Field(default=None, max_length=120)
    web: str | None = Field(default=None, max_length=200)
    ip: str | None = Field(default=None, max_length=100)
    query: str | None = Field(default=None, max_length=200, description="Unified search query")
    target_type: TargetType | None = Field(
        default=None, description="Target type when query is specified"
    )
    modules: list[str] | None = Field(
        default=None, description="Specific module or source IDs to run"
    )
    max_runtime_seconds: float | None = Field(
        default=None, ge=1, le=1800, description="Maximum runtime in seconds"
    )
    enable_pivot: bool = Field(
        default=False,
        description="Enable automatic recursive pivoting across discovered entities",
    )
    include_cli_tools: bool = Field(
        default=False,
        description="Run installed allowlisted local CLI tools (holehe, maigret, etc.) and merge hits",
    )
    max_pivot_depth: int = Field(
        default=1,
        ge=0,
        le=3,
        description="Maximum recursive exploration depth (0-3)",
    )
    max_pivot_budget: int = Field(
        default=5,
        ge=1,
        le=20,
        description="Maximum number of discovered entities to pivot per layer",
    )
    profile: str | None = Field(
        default="standard",
        description="Investigation profile: quick, standard, deep, selected, custom",
    )
    country: str | None = Field(
        default=None, max_length=100, description="Optional geographical country context"
    )
    city: str | None = Field(
        default=None, max_length=100, description="Optional geographical city context"
    )
    organization: str | None = Field(
        default=None, max_length=150, description="Optional professional organization context"
    )
    profession: str | None = Field(
        default=None, max_length=100, description="Optional profession or role context"
    )
    case_name: str | None = Field(
        default=None, max_length=160, description="Optional analyst case label"
    )
    tags: list[str] = Field(default_factory=list, description="Optional investigation tags")
    concurrency: int | None = Field(
        default=None, ge=1, le=64, description="Optional per-investigation worker concurrency"
    )
    sherlock_enabled: bool = Field(
        default=True,
        description="Enable the unified Sherlock dataset engine for username investigations",
    )
    sherlock_categories: list[str] | None = Field(
        default=None,
        description="Optional list of Sherlock categories to include when scanning",
    )
    sherlock_excluded_sites: list[str] = Field(
        default_factory=list,
        description="Sherlock site names or source_ids to exclude from this investigation",
    )
    sherlock_include_nsfw: bool = Field(
        default=False,
        description="Include NSFW Sherlock site definitions (excluded by default)",
    )
    maigret_enabled: bool = Field(
        default=True,
        description="Enable the unified Maigret full site database engine for username investigations",
    )
    maigret_categories: list[str] | None = Field(
        default=None,
        description="Optional list of Maigret categories to include when scanning",
    )
    maigret_excluded_sites: list[str] = Field(
        default_factory=list,
        description="Maigret site names or source_ids to exclude from this investigation",
    )
    maigret_include_nsfw: bool = Field(
        default=False,
        description="Include NSFW Maigret site definitions (excluded by default)",
    )
    maigret_include_engines: bool = Field(
        default=False,
        description="Include forum/CMS engine-based Maigret sites beyond curated direct sites",
    )
    maigret_dedup_overlaps: bool = Field(
        default=True,
        description="Exclude Maigret sites already covered by Sherlock or WhatsMyName",
    )
    maigret_max_sites: int | None = Field(
        default=None,
        ge=0,
        le=20000,
        description="Optional site limit ordered by popularity (0 = all eligible sites)",
    )
    email_registration_enabled: bool = Field(
        default=True,
        description="Enable native 100+ service email registration check engine",
    )
    enable_username_permutations: bool = Field(
        default=False,
        description="Generate smart username variants and probe high-signal platforms",
    )

    @model_validator(mode="after")
    def at_least_one_target(self) -> InvestigationRequest:
        """Ensure at least one target type is provided, auto-detecting unified query if given."""
        if self.query and not any(
            [self.username, self.email, self.phone, self.name, self.web, self.ip]
        ):
            q = self.query.strip()
            t_type = self.target_type
            if t_type is None:
                if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", q):
                    t_type = TargetType.email
                else:
                    is_ip = False
                    try:
                        ipaddress.ip_address(q.strip("[]"))
                        is_ip = True
                    except ValueError:
                        is_ip = False
                    digits = re.sub(r"\D", "", q)
                    if is_ip:
                        t_type = TargetType.ip
                    elif re.match(r"^\+?[\d\s().-]{7,22}$", q) and 7 <= len(digits) <= 15:
                        t_type = TargetType.phone
                    elif (
                        q.startswith(("http://", "https://"))
                        or re.match(r"^[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\.[a-zA-Z]{2,}(?:/.*)?$", q)
                        or re.match(r"^[a-zA-Z0-9-]+\.[a-zA-Z]{2,10}$", q)
                    ):
                        t_type = TargetType.web
                    elif " " in q or any(ord(ch) > 127 for ch in q):
                        t_type = TargetType.name
                    else:
                        t_type = TargetType.username
            if t_type == TargetType.username:
                self.username = q
            elif t_type == TargetType.email:
                self.email = self.query
            elif t_type == TargetType.phone:
                self.phone = self.query
            elif t_type == TargetType.name:
                self.name = self.query
            elif t_type == TargetType.web:
                self.web = self.query
            elif t_type == TargetType.ip:
                self.ip = self.query

        if not any([self.username, self.email, self.phone, self.name, self.web, self.ip]):
            raise ValueError(
                "At least one target (username, email, phone, name, web, ip, or query) is required"
            )
        return self


class EntitySchema(BaseModel):
    """A typed entity extracted from findings."""

    id: str
    type: str
    value: str
    display_label: str


class EdgeSchema(BaseModel):
    """An evidence-backed relationship between entities."""

    source_entity_id: str
    dest_entity_id: str
    relation: str
    basis: str
    confidence: Confidence
    evidence_ids: list[str] = Field(default_factory=list)
    label: str = Field(default="candidate", description="candidate or confirmed")


class SourceMetrics(BaseModel):
    """Granular accounting of source attempts during an investigation."""

    registered: int = 0
    eligible: int = 0
    attempted: int = 0
    succeeded: int = 0
    no_match: int = 0
    rate_limited: int = 0
    blocked: int = 0
    unavailable: int = 0
    error: int = 0
    skipped: int = 0


class SourceExecutionRecord(BaseModel):
    """Per-source execution record capturing honest lifecycle and timing."""

    source_id: str
    source_name: str
    target: str
    execution_id: str
    lifecycle_status: str
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_ms: float | None = None
    http_status: int | None = None
    retry_count: int = 0
    result_count: int = 0
    error_category: str | None = None
    error_message: str | None = None
    response_metadata: dict[str, Any] = Field(default_factory=dict)
    evidence_references: list[str] = Field(default_factory=list)


class SummarySchema(BaseModel):
    """Summary statistics for an investigation."""

    total: int = 0
    by_status: dict[str, int] = Field(default_factory=dict)
    duration_seconds: float | None = None
    module_statuses: dict[str, str] = Field(default_factory=dict)
    metrics: SourceMetrics = Field(default_factory=SourceMetrics)


class InvestigationResponse(BaseModel):
    """Full investigation response."""

    id: str
    user_id: str | None = None
    status: InvestigationStatus
    created_at: datetime
    completed_at: datetime | None = None
    request: dict[str, Any] = Field(default_factory=dict)
    findings: list[FindingSchema] = Field(default_factory=list)
    entities: list[EntitySchema] = Field(default_factory=list)
    edges: list[EdgeSchema] = Field(default_factory=list)
    profiles: list[dict[str, Any]] = Field(default_factory=list)
    profile_relationships: list[dict[str, Any]] = Field(default_factory=list)
    summary: SummarySchema = Field(default_factory=SummarySchema)
    source_executions: list[SourceExecutionRecord] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    cancellation_reason: str | None = None
    unified_profile: UnifiedIntelligenceProfile | None = None
    sherlock_execution: dict[str, Any] | None = Field(
        default=None,
        description="Granular Sherlock single-engine accounting and per-site execution summary",
    )
    maigret_execution: dict[str, Any] | None = Field(
        default=None,
        description="Granular Maigret single-engine accounting, overlap dedup, and extracted profile metadata summary",
    )
    email_registration_execution: dict[str, Any] | None = Field(
        default=None,
        description="Granular native email registration engine breakdown across checked services",
    )

    model_config = {"from_attributes": True}
