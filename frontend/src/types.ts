export type TargetType = "username" | "email" | "phone" | "name" | "web";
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
  query?: string;
  target_type?: TargetType;
  modules?: string[];
  max_runtime_seconds?: number;
  enable_pivot?: boolean;
  max_pivot_depth?: number;
  max_pivot_budget?: number;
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
  warnings: string[];
  cancellation_reason?: string;
  unified_profile?: UnifiedIntelligenceProfile | null;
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
}

export interface PlatformStats {
  total_investigations: number;
  total_findings: number;
  total_manifest_sources: number;
  total_active_modules: number;
  sources_by_status: Record<string, number>;
  sources_by_category: Record<string, number>;
  sources_by_target: Record<string, number>;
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
  created_at?: string;
  updated_at?: string;
  first_observed_at: string;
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
  missing_or_restricted_fields: string[];
}
