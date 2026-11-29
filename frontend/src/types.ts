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

export interface Investigation {
  id: string;
  status: "queued" | "running" | "completed" | "partial" | "failed" | "cancelled";
  created_at: string;
  completed_at?: string;
  request: InvestigationRequest;
  findings: Finding[];
  summary: {
    total: number;
    by_status: Record<string, number>;
    duration_seconds?: number;
    module_statuses?: Record<string, string>;
    metrics?: SourceMetrics;
  };
  warnings: string[];
  cancellation_reason?: string;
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
