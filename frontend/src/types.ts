export type TargetType = "username" | "email" | "phone" | "name" | "web" | "ip";
export type FindingStatus = "found" | "not_found" | "unknown" | "info" | "error";
export type SourceStatus =
  | "registered"
  | "queued"
  | "running"
  | "succeeded"
  | "no_match"
  | "rate_limited"
  | "blocked"
  | "unavailable"
  | "error"
  | "skipped";

export interface InvestigationRequest {
  username?: string;
  email?: string;
  phone?: string;
  name?: string;
  web?: string;
  ip?: string;
  query?: string;
  target_type?: TargetType;
  modules?: string[];
  max_runtime_seconds?: number;
  enable_pivot?: boolean;
  include_cli_tools?: boolean;
  max_pivot_depth?: number;
  max_pivot_budget?: number;
  profile?: "quick" | "standard" | "deep" | "selected" | "custom";
  country?: string;
  city?: string;
  organization?: string;
  profession?: string;
  case_name?: string;
  tags?: string[];
  concurrency?: number;
  sherlock_enabled?: boolean;
  sherlock_categories?: string[];
  sherlock_excluded_sites?: string[];
  sherlock_include_nsfw?: boolean;
  maigret_enabled?: boolean;
  maigret_categories?: string[];
  maigret_excluded_sites?: string[];
  maigret_include_nsfw?: boolean;
  maigret_include_engines?: boolean;
  maigret_dedup_overlaps?: boolean;
  maigret_max_sites?: number;
  email_registration_enabled?: boolean;
  enable_username_permutations?: boolean;
}

export interface Finding {
  id: string;
  module_id: string;
  source_id?: string;
  target_type: TargetType;
  search_type?: string;
  matched_identifier?: string;
  status: FindingStatus;
  source_status?: SourceStatus;
  verification_status?: "verified" | "unverified" | "ambiguous" | "candidate";
  title: string;
  evidence: string;
  source_name: string;
  source_url?: string;
  profile_url?: string;
  public_evidence_url?: string;
  observed_at: string;
  confidence: "none" | "low" | "medium" | "high";
  confidence_reasons?: string[];
  limitations?: string[];
  data: Record<string, unknown>;
}

export interface SourceMetrics {
  registered: number;
  eligible: number;
  attempted: number;
  succeeded: number;
  no_match: number;
  rate_limited: number;
  blocked: number;
  unavailable: number;
  error: number;
  skipped: number;
}

export interface EntityNode {
  id: string;
  type: string;
  value: string;
  display_label: string;
}

export interface EntityEdge {
  source_entity_id: string;
  dest_entity_id: string;
  relation: string;
  basis: string;
  confidence: string;
  evidence_ids: string[];
  label: string;
  provenance_source?: string;
  timestamp?: string;
  is_verified?: boolean;
}

export interface SourceExecutionRecord {
  source_id: string;
  source_name: string;
  target: string;
  execution_id: string;
  lifecycle_status: string;
  started_at?: string | null;
  completed_at?: string | null;
  duration_ms?: number | null;
  http_status?: number | null;
  retry_count: number;
  result_count: number;
  error_category?: string | null;
  error_message?: string | null;
  response_metadata?: Record<string, unknown>;
  evidence_references?: string[];
}

export interface Investigation {
  id: string;
  status: "queued" | "running" | "completed" | "partial" | "failed" | "cancelled";
  created_at: string;
  completed_at?: string;
  request: InvestigationRequest;
  findings: Finding[];
  entities?: EntityNode[];
  edges?: EntityEdge[];
  summary: {
    total: number;
    by_status: Record<string, number>;
    duration_seconds?: number;
    module_statuses?: Record<string, string>;
    metrics?: SourceMetrics;
  };
  source_executions?: SourceExecutionRecord[];
  warnings: string[];
  cancellation_reason?: string;
  unified_profile?: UnifiedIntelligenceProfile | null;
  sherlock_execution?: SherlockExecutionReport | null;
  maigret_execution?: MaigretExecutionReport | null;
  email_registration_execution?: EmailRegistrationExecutionReport | null;
}

export interface EmailRegistrationServiceResult {
  service_id: string;
  service_name: string;
  domain: string;
  category: string;
  check_kind: string;
  status: string;
  http_status?: number | null;
  probe_url: string;
  reason: string;
  confidence: string;
  timestamp: string;
  duration_ms: number;
}

export interface EmailRegistrationExecutionReport {
  engine_id: string;
  email: string;
  total_catalog_services: number;
  eligible_services: number;
  attempted: number;
  registered: number;
  unregistered: number;
  rate_limited: number;
  captcha_blocked: number;
  unavailable: number;
  error: number;
  skipped: number;
  duration_ms: number;
  service_results: EmailRegistrationServiceResult[];
}

export interface MaigretMeta {
  engine_id: string;
  upstream_repo: string;
  upstream_commit_sha: string;
  upstream_commit_date: string;
  dataset_version: string;
  imported_at: string;
  license: string;
  license_notice: string;
  sha256: string;
  total_imported: number;
  valid_enabled: number;
  direct_unique_default: number;
  all_unique_default: number;
  eligible_with_filters: number;
  overlap_sherlock: number;
  overlap_whatsmyname: number;
  nsfw_sites: number;
  categories_order: string[];
  category_counts: Record<string, number>;
}

export interface MaigretSiteResult {
  source_id: string;
  site_name: string;
  category: string;
  category_source: string;
  category_inferred: boolean;
  nsfw: boolean;
  is_engine_based: boolean;
  status: string;
  profile_url: string;
  probe_url: string;
  http_status?: number | null;
  validation_rule: string;
  evidence_summary: string;
  confidence: string;
  verification_status: string;
  url_verification_status?: string;
  extracted_metadata?: {
    user_id?: string;
    language?: string;
    country?: string;
    location?: string;
    bio_links?: string[];
    display_name?: string;
    bio?: string;
    avatar_url?: string;
  };
  timestamp: string;
  duration_ms: number;
}

export interface MaigretExecutionReport {
  engine_id: string;
  username: string;
  upstream_commit_sha: string;
  dataset_version: string;
  dataset_sha256: string;
  total_imported: number;
  enabled_sites: number;
  eligible_for_investigation: number;
  excluded_overlaps: number;
  attempted: number;
  remaining: number;
  successful: number;
  found: number;
  not_found: number;
  inconclusive: number;
  rate_limited: number;
  blocked: number;
  timeout: number;
  unavailable: number;
  error: number;
  skipped: number;
  profiles_with_extracted_metadata: number;
  resumed_from_checkpoint?: number;
  cancelled?: boolean;
  duration_ms: number;
  dedup_overlaps: boolean;
  include_engines: boolean;
  include_nsfw: boolean;
  site_results: MaigretSiteResult[];
}

export interface SherlockMeta {
  engine_id: string;
  upstream_repo: string;
  upstream_commit_sha: string;
  upstream_commit_date: string;
  dataset_version: string;
  imported_at: string;
  license: string;
  license_notice: string;
  sha256: string;
  total_imported: number;
  valid_sites: number;
  enabled_default: number;
  nsfw_sites: number;
  categories_order: string[];
  category_counts: Record<string, number>;
  category_source: string;
  category_inferred: boolean;
}

export interface SherlockSiteResult {
  source_id: string;
  site_name: string;
  category: string;
  category_source: string;
  category_inferred: boolean;
  nsfw: boolean;
  status: string;
  profile_url: string;
  probe_url: string;
  http_status?: number | null;
  validation_rule: string;
  evidence_summary: string;
  confidence: string;
  verification_status: string;
  url_verification_status?: string;
  timestamp: string;
  duration_ms: number;
}

export interface SherlockExecutionReport {
  engine_id: string;
  username: string;
  upstream_commit_sha: string;
  dataset_version: string;
  dataset_sha256: string;
  total_imported: number;
  enabled_sites: number;
  eligible_for_investigation: number;
  attempted: number;
  remaining: number;
  successful: number;
  found: number;
  not_found: number;
  inconclusive: number;
  rate_limited: number;
  blocked: number;
  timeout: number;
  unavailable: number;
  error: number;
  skipped: number;
  resumed_from_checkpoint?: number;
  cancelled?: boolean;
  duration_ms: number;
  categories_filter?: string[];
  include_nsfw: boolean;
  site_results: SherlockSiteResult[];
}

export interface ModuleInfo {
  id: string;
  name: string;
  version: string;
  supported_targets: TargetType[];
  enabled: boolean;
  implementation_status: "implemented" | "planned" | "disabled" | string;
  source: string;
  limitations: string[];
  category?: string;
  access_type?: string;
  requires_api_key?: boolean;
  is_configured?: boolean;
}

export interface ManifestSource {
  id: string;
  name: string;
  category: string;
  target_type: string;
  access_type: string;
  source_url: string;
  status: string;
  capabilities: string[];
  description: string;
  limitations: string[];
  api_url?: string;
  is_active: boolean;
  enabled?: boolean;
  requires_api_key?: boolean;
  is_configured?: boolean;
  health_state?: "active" | "degraded" | "disabled" | "missing_credentials" | "planned" | "unavailable" | string;
  canonical_domain?: string;
  provider?: string;
  execution_engine?: string;
}

export interface PlatformStats {
  total_investigations: number;
  total_findings: number;
  total_manifest_sources: number;
  total_active_modules: number;
  sources_by_status: Record<string, number>;
  sources_by_category: Record<string, number>;
  sources_by_target: Record<string, number>;
  adapters_by_target?: Record<string, number>;
  adapters_by_status?: Record<string, number>;
  adapters_by_category?: Record<string, number>;
  requires_api_key_count?: number;
  category_coverage?: Record<string, Record<string, number>>;
  investigations_by_status?: Record<string, number>;
  findings_by_status?: Record<string, number>;
  findings_by_category?: Record<string, number>;
  avg_confidence_pct?: number;
  active_sources_count?: number;
  degraded_sources_count?: number;
  disabled_sources_count?: number;
  missing_credentials_count?: number;
  daily_investigations_90d?: Array<{ date: string; count: number }>;
  top_sources_hit_rate?: Array<{ source_name: string; attempts: number; hits: number; hit_rate_pct: number }>;
  recent_activity?: Array<{ id: string; action: string; actor: string; object: string; created_at: string }>;
  supported_target_types?: string[];
  storage_mode?: string;
  environment?: string;
}

export interface AuditEntry {
  id: string;
  created_at: string;
  actor: string;
  action: string;
  object: string;
  ip_address?: string | null;
  hash: string;
  prev_hash: string;
}

export interface PersonalToken {
  id: string;
  name: string;
  preview: string;
  token?: string;
  scopes: string[];
  created_at: string;
  last_used_at?: string | null;
  expires_at?: string | null;
}

export interface DryRunResponse {
  eligible_sources: number;
  module_ids: string[];
  estimated_seconds: number;
  warnings: string[];
}

export interface User {
  id: string;
  email: string;
  name: string;
  role: string;
  is_active: boolean;
  preferences: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  user: User;
}

export interface ProfileAttribute {
  field_name: string;
  value: any;
  source_platform: string;
  source_url?: string;
  collection_timestamp: string;
  source_timestamp?: string;
  extraction_method: string;
  confidence_score: number;
  verification_status: string;
  visibility_classification: string;
  evidence_reference?: string;
}

export interface AccountMetadata {
  platform: string;
  account_id?: string;
  username?: string;
  display_name?: string;
  profile_url?: string;
  avatar_url?: string;
  bio?: string;
  location?: string;
  website?: string;
  account_type: string;
  followers_count?: number;
  following_count?: number;
  public_repos_count?: number;
  language?: string;
  country?: string;
  bio_links?: string[];
  created_at?: string;
  updated_at?: string;
  first_observed_at: string;
  verification_state?: string;
  developer_activity?: {
    activity_heatmap?: {
      heatmapData?: Array<{ hour: number; count: number; exactTimes?: number[]; averageMinute?: number }>;
      totalCommits?: number;
      peakActivity?: { hour: number; count: number };
      averagePerHour?: number;
    };
    total_commits_processed?: number;
    emails_found?: number;
    filtered_emails_count?: number;
    estimated_timezone?: {
      estimated_offset_hours?: number;
      peak_commit_hour_utc?: number;
      summary?: string;
    };
    execution_time_ms?: number;
    provider?: string;
  };
  public_emails?: Array<{
    email: string;
    committer?: string;
    commit_url?: string;
    classification: string;
    provider: string;
    verification_status: string;
    is_verified_owner: boolean;
    is_noreply?: boolean;
    discovered_at?: string;
  }>;
  cryptographic_keys?: Array<{
    id?: number | string;
    key_type?: string;
    fingerprint_sha256?: string;
    key_preview?: string;
    created_at?: string;
    last_used?: string;
  }>;
  repository_intel?: {
    total_commits_processed?: number;
    emails_found?: number;
    discovered_usernames?: string[];
    provider?: string;
  };
}

// Milestone 2: Unified Profile Schema Types
export type EntityType =
  | "person"
  | "username"
  | "email"
  | "phone"
  | "domain"
  | "organization"
  | "website"
  | "social_account";

export type VerificationState =
  | "verified"
  | "observed"
  | "inferred"
  | "conflicting"
  | "unavailable"
  | "not_exposed"
  | "restricted"
  | "failed";

export type VisibilityClass = "public" | "authorized" | "internal" | "unknown";

export type ExtractionMethodType =
  | "api_public"
  | "html_metadata"
  | "declared"
  | "inferred"
  | "dns_lookup"
  | "whois"
  | "manual";

export type AdapterCapabilityType =
  | "account_discovery"
  | "profile_extraction"
  | "public_metadata"
  | "public_activity"
  | "profile_media"
  | "account_creation_date";

export interface AttributeObservation {
  observation_id: string;
  field_name: string;
  value: string;
  source_id: string;
  source_platform: string;
  source_url?: string;
  collected_at: string;
  source_updated_at?: string;
  extraction_method: ExtractionMethodType;
  confidence: "none" | "low" | "medium" | "high";
  verification_status: VerificationState;
  visibility: VisibilityClass;
  evidence_id?: string;
  evidence_hash?: string;
}

export interface IntelligenceSourceEntry {
  source_id: string;
  source_platform: string;
  source_url?: string;
  collection_method: string;
  collected_at?: string;
  http_status?: number;
  adapter_id?: string;
  adapter_version: string;
  artifact_hash?: string;
}

export interface ProfileRelationship {
  relationship_id: string;
  source_profile_id: string;
  target_profile_id: string;
  relation_type: string;
  confidence: string;
  evidence_ids: string[];
  created_at?: string;
  relationship_method: string;
  verification_status: VerificationState;
  basis: string;
}

export interface UnifiedProfile {
  profile_id: string;
  entity_type: EntityType;
  platform?: string;
  platform_account_id?: string;
  username?: string;
  display_name?: string;
  profile_url?: string;
  avatar_url?: string;
  biography?: string;
  location?: string;
  website?: string;
  social_links: string[];
  professional_info: Record<string, unknown>;
  statistics: Record<string, unknown>;
  metadata: Record<string, unknown>;
  first_observed_at?: string;
  last_observed_at?: string;
  platform_created_at?: string;
  collected_at?: string;
  source_refs: string[];
  observations: AttributeObservation[];
  sources: IntelligenceSourceEntry[];
  capabilities_declared: AdapterCapabilityType[];
  platform_data: Record<string, unknown>;
}

// Telegram Intelligence Module Types
export type TelegramSearchMode =
  | "user_profile"
  | "public_channel"
  | "channel_posts"
  | "link_discovery"
  | "authorized_analysis";

export interface TelegramSearchRequest {
  query: string;
  mode: TelegramSearchMode;
  max_posts?: number;
  authorized_scope_approved?: boolean;
  allowed_chat_ids?: string[];
  authorization_reason?: string;
  include_gift_network?: boolean;
}

export interface TelegramObservation {
  observation_id: string;
  entity_id: string;
  source_id: string;
  telegram_identifier: string;
  observation_type: string;
  value: string;
  source_url: string;
  collected_at: string;
  published_at?: string;
  visibility: "public" | "authorized" | "unavailable";
  collection_method: string;
  confidence: string;
  verification_status: string;
  evidence_reference: string;
}

export interface TelegramIntelligenceReport {
  investigation_id: string;
  query: string;
  normalized_identifier: string;
  identifier_kind: string;
  mode: TelegramSearchMode;
  status: string;
  partial_results: boolean;
  warnings: string[];
  resolution_explanation?: string;
  source_statuses: Record<string, string>;
  user_profile?: {
    entity_id: string;
    telegram_id?: string;
    username?: string;
    display_name?: string;
    bio?: string;
    avatar_url?: string;
    profile_url: string;
    is_bot?: boolean;
    is_channel?: boolean;
    exposed_links: string[];
    published_channels: string[];
    visibility: string;
  };
  channels: Array<{
    entity_id: string;
    username: string;
    title?: string;
    description?: string;
    channel_url: string;
    preview_url: string;
    subscribers_count?: number;
    preview_available: boolean;
    visibility: string;
  }>;
  posts: Array<{
    post_id: string;
    channel_username: string;
    post_url: string;
    text: string;
    published_at?: string;
    views?: number;
    reactions: Record<string, number>;
    links: string[];
    hashtags: string[];
    media_refs: string[];
    forwarded_from?: string;
    visibility: string;
    evidence_hash: string;
  }>;
  observations: TelegramObservation[];
  analytics: {
    total_posts: number;
    unique_posts: number;
    duplicate_posts_removed: number;
    top_hashtags: Array<{ tag: string; count: number }>;
    top_domains: Array<{ domain: string; count: number }>;
    posting_frequency_per_day: Record<string, number>;
    cross_referenced_channels: string[];
    extracted_urls: string[];
    mentioned_usernames?: string[];
    telegram_channel_urls?: string[];
  };
  gift_edges: Array<{
    edge_id: string;
    source_id: string;
    target_id: string;
    relation_type: string;
    gift_label?: string;
    confidence: string;
    verification_status: string;
    provenance_url: string;
  }>;
  external_pivots?: Array<{
    name: string;
    kind: string;
    url: string;
  }>;
  collected_at: string;
}

export interface TelegramRepositoryEvaluation {
  name: string;
  repository: string;
  license: string;
  integration_status: string;
  supported_operations: string[];
  supported_input_types: string[];
  auth_required: boolean;
  health_state: string;
  integration_mode: string;
  public_capabilities: string[];
  excluded_capabilities: string[];
  limitations: string[];
}

export interface TelegramSelfTestResult {
  status: string;
  total_latency_ms: number;
  tested_at: string;
  engines: Record<
    string,
    {
      name: string;
      status: string;
      latency_ms?: number;
      test_url?: string;
      auth_configured?: boolean;
    }
  >;
}

export interface PublicActivityEvent {
  event_id: string;
  platform: string;
  event_type: string;
  timestamp: string;
  timestamp_kind: string;
  description: string;
  source_url?: string;
  evidence_hash?: string;
}

export interface ProfileMediaItem {
  media_id: string;
  platform: string;
  media_type: string;
  url: string;
  content_hash?: string;
  observed_at: string;
}

export interface UnifiedIntelligenceProfile {
  target_query: string;
  target_type: TargetType;
  primary_display_name?: string;
  canonical_avatar_url?: string;
  biographies: ProfileAttribute[];
  locations: ProfileAttribute[];
  websites_and_social: ProfileAttribute[];
  languages?: ProfileAttribute[];
  countries?: ProfileAttribute[];
  external_user_ids?: ProfileAttribute[];
  professional_affiliations: ProfileAttribute[];
  account_statistics: Record<string, any>;
  accounts: AccountMetadata[];
  timeline: PublicActivityEvent[];
  media: ProfileMediaItem[];
  geo_points?: Array<{
    latitude: number;
    longitude: number;
    label: string;
    country: string;
    city: string;
    source_platform: string;
    kind: string;
    confidence: number;
  }>;
  cross_platform_correlations: Record<string, any>[];
  behavioral_analytics?: {
    has_sufficient_data: boolean;
    total_events: number;
    raw_timestamp_events: number;
    peak_hour_utc?: number | null;
    hour_histogram_utc: number[];
    matrix_7x24: Array<{ day: string; hours: number[] }>;
    timezone_estimation?: {
      inferred_utc_offset_hours: number;
      utc_offset_label: string;
      sleep_trough_utc: string;
      active_window_utc: string;
      sample_events: number;
      sleep_window_ratio: number;
      confidence: string;
      is_inferred: boolean;
    } | null;
    platform_breakdown: Array<{ platform: string; events: number; hourly: number[] }>;
    cross_platform_temporal_correlations: Array<{
      platform_a: string;
      platform_b: string;
      cosine_similarity: number;
      interpretation: string;
    }>;
  } | null;
  stylometry_analysis?: {
    platforms_analyzed: number;
    fingerprints: Array<{
      platform: string;
      char_count: number;
      word_count: number;
      emoji_count: number;
      emoji_ratio: number;
      avg_word_length: number;
      vocabulary_richness_ttr: number;
      scripts: string[];
      top_tokens: string[];
    }>;
    pairwise_comparisons: Array<{
      platform_a: string;
      platform_b: string;
      composite_similarity: number;
      char_3gram_cosine: number;
      token_jaccard: number;
      shared_tokens: string[];
      verdict: string;
    }>;
  } | null;
  visual_osint?: {
    avatar_count: number;
    serpapi_configured?: boolean;
    avatars: Array<{
      platform: string;
      url: string;
      reverse_search_links: Record<string, string>;
    }>;
  } | null;
  handle_age_analysis?: {
    accounts_with_creation_date: number;
    earliest_platform: string | null;
    earliest_created_at: string | null;
    latest_platform: string | null;
    latest_created_at: string | null;
    adoption_span_years: number;
    timeline: Array<{
      platform: string;
      username?: string;
      created_at: string;
      year: number;
      profile_url?: string;
    }>;
    squatting_alerts: Array<{
      platform: string;
      username?: string;
      created_at: string;
      gap_years_from_earliest: number;
      risk: string;
      reason: string;
    }>;
  } | null;
  person_clusters?: {
    total_records_clustered: number;
    distinct_person_clusters: number;
    clusters: Array<{
      cluster_id: string;
      label: string;
      member_count: number;
      platforms: string[];
      locations: string[];
      organizations: string[];
      top_topics: string[];
    }>;
  } | null;
  pivot_trace?: {
    enabled: boolean;
    max_depth_configured: number;
    max_hop_reached: number;
    budget_per_hop: number;
    total_pivoted_entities: number;
    total_pivot_findings: number;
    pivots_by_type: Record<string, number>;
    hops: Array<{
      hop: number;
      target_type: string;
      target_value: string;
      from_value: string;
      via_module: string;
      reason: string;
      modules_executed: number;
      findings_discovered: number;
    }>;
  } | null;
  executive_synthesis?: {
    target_query: string;
    target_type: string;
    total_findings: number;
    actionable_signals: number;
    noise_suppressed: number;
    signal_to_noise_pct: number;
    counts: Record<string, number>;
    risk_alerts: Array<{
      severity: string;
      source: string;
      title: string;
      detail: string;
    }>;
    top_highlights: Array<{
      finding_id?: string;
      score: number;
      tier: string;
      title: string;
      source_name: string;
      url?: string | null;
      summary: string;
      pivot_depth: number;
    }>;
    identity_anchors: {
      emails: string[];
      phones: string[];
      domains: string[];
      immutable_ids: string[];
    };
  } | null;
  opsec_assessment?: {
    target_query: string;
    target_type: string;
    exposure_score: number;
    opsec_grade: string;
    risk_level: string;
    exposures_detected: number;
    category_scores: Record<string, number>;
    remediation_plan: Array<{
      step: number;
      priority: string;
      category: string;
      impact_points: number;
      title: string;
      evidence_summary: string;
      action_steps: string[];
    }>;
  } | null;
  missing_or_restricted_fields: string[];
}

export type BreachSearchType = "email" | "username" | "name" | "phone" | "ip" | "domain";

export type ProviderAvailability =
  | "operational"
  | "missing_api_key"
  | "invalid_api_key"
  | "rate_limited"
  | "unavailable"
  | "unsupported"
  | "disabled"
  | "configuration_error"
  | "configured"
  | "unsupported_search_type"
  | "temporarily_unavailable";

export type SearchExecutionState =
  | "idle"
  | "validating"
  | "running"
  | "partial"
  | "completed_found"
  | "completed_no_exposure"
  | "completed_no_compatible"
  | "completed_all_failed"
  | "completed_rate_limited"
  | "cancelled";

export type BreachVerificationStatus =
  | "confirmed_source_match"
  | "reported_exposure"
  | "unverified_claim"
  | "no_match"
  | "provider_unavailable"
  | "search_type_unsupported";

export interface BreachProvider {
  provider_id: string;
  name: string;
  supported_search_types: BreachSearchType[];
  requires_api_key: boolean;
  env_key_name?: string | null;
  free_tier_available: boolean;
  pricing_note: string;
  availability: ProviderAvailability;
  enabled: boolean;
  limitations: string[];
}

export interface BreachSourceReference {
  provider_id: string;
  provider_name: string;
  reference_url?: string | null;
  retrieved_at: string;
}

export interface BreachIncident {
  incident_id: string;
  breach_name: string;
  affected_organization?: string | null;
  affected_domain?: string | null;
  incident_date?: string | null;
  indexed_date?: string | null;
  exposed_data_categories: string[];
  reported_record_count?: number | null;
  risk_classification?: string | null;
  verification_status: BreachVerificationStatus;
  confidence: string;
  source_references: BreachSourceReference[];
}

export interface ExposureFinding {
  finding_id: string;
  provider_id: string;
  provider_name: string;
  breach_name: string;
  affected_domain?: string | null;
  incident_date?: string | null;
  indexed_date?: string | null;
  exposed_data_categories: string[];
  reported_record_count?: number | null;
  verification_status: BreachVerificationStatus;
  risk_classification?: string | null;
  confidence: string;
  provider_response_status: string;
  source_reference?: string | null;
  visibility: string;
  ip_observation_kind?: string | null;
  is_identity_confirmed: boolean;
  retrieved_at: string;
}

export interface BreachSearchProviderRun {
  provider_id: string;
  provider_name: string;
  status: string;
  availability: ProviderAvailability;
  reason: string;
  findings_count: number;
  duration_ms: number;
}

export interface BreachSearchRequest {
  query: string;
  search_type: BreachSearchType;
  domain_authorized?: boolean;
  authorization_purpose?: string;
  providers?: string[];
}

export interface BreachSearch {
  search_id: string;
  user_id?: string | null;
  masked_query: string;
  query_hmac: string;
  search_type: BreachSearchType;
  normalized_query: string;
  ip_version?: number | null;
  authorization_scope: string;
  authorization_purpose?: string | null;
  status: string;
  execution_state?: SearchExecutionState;
  providers_queried: number;
  successful_providers: number;
  failed_providers: number;
  provider_runs: BreachSearchProviderRun[];
  incidents: BreachIncident[];
  findings: ExposureFinding[];
  warnings: string[];
  created_at: string;
}

export interface PasswordKAnonResponse {
  exposed: boolean;
  prefix_sent: string;
  count: number;
  algorithm?: string;
  char?: string;
  status_code?: number;
}

export interface GoSearchDetails {
  provider_id: string;
  provider_name: string;
  enabled: boolean;
  installed: boolean;
  executable_path?: string | null;
  pinned_version: string;
  version_info?: {
    reported_version?: string | null;
    pinned_version: string;
    verified: boolean;
  } | null;
  go_toolchain: {
    installed: boolean;
    version?: string | null;
    meets_minimum: boolean;
  };
  no_false_positives: boolean;
  timeout_seconds: number;
  max_results: number;
  coverage: {
    total_upstream_definitions: number;
    deterministic_checks: number;
    uncertain_definitions: number;
    breach_modules_enabled: boolean;
  };
  last_run: {
    status: string;
    websites_configured: number;
    websites_checked: number;
    confirmed_profiles: number;
    uncertain_matches: number;
    failed_checks: number;
    duration_ms: number;
    executed_at?: string | null;
    error_details?: string | null;
  };
}

export interface DirectSearchSource {
  id: string;
  source_name: string;
  category: string;
  official_url: string;
  what_it_adds: string;
  integration_mode: string;
  login_requirement: string;
  priority: string;
  decision: string;
  verification_state: string;
  safety_and_implementation_notes: string;
  supported_input_types: string[];
  query_template?: string | null;
  is_direct_search: boolean;
  is_rejected: boolean;
}

export interface DirectSearchLink {
  id: string;
  title: string;
  category: string;
  direct_url: string;
  official_url: string;
  login_requirement: string;
  priority: string;
  integration_mode: string;
  is_manual: boolean;
  notice: string;
}

export interface DirectSearchSummary {
  total_curated_sources: number;
  p0_sources: number;
  p1_sources: number;
  p2_direct_search: number;
  rejected_sources: number;
  active_direct_search_links: number;
  categories: string[];
}

export interface AuditCheckItem {
  name: string;
  status: "passed" | "warning" | "failed";
  details: string;
}

export interface AuditModuleResult {
  id: string;
  title: string;
  status: "not_tested" | "healthy" | "warning" | "failed";
  description: string;
  checks_count: number;
  passed_count: number;
  items: AuditCheckItem[];
}

export interface SystemVerificationResponse {
  timestamp: string;
  execution_time_ms: number;
  verified_features: number;
  detected_issues: number;
  tests_passed: number;
  total_tests: number;
  integrations_checked: number;
  modules: AuditModuleResult[];
}

