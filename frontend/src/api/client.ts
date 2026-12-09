import type {
  AuditEntry,
  BreachProvider,
  BreachSearch,
  BreachSearchRequest,
  DirectSearchLink,
  DirectSearchSource,
  DirectSearchSummary,
  DryRunResponse,
  SystemVerificationResponse,
  GoSearchDetails,
  Investigation,
  InvestigationRequest,
  MaigretExecutionReport,
  MaigretMeta,
  ManifestSource,
  ModuleInfo,
  PasswordKAnonResponse,
  PersonalToken,
  PlatformStats,
  SherlockExecutionReport,
  SherlockMeta,
  TelegramIntelligenceReport,
  TelegramSearchRequest,
  TelegramSelfTestResult,
  TokenResponse,
  User,
} from "../types";

export const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/+$/, "");
export const API_PREFIX = `${API_BASE}/api/v1`;

const TOKEN_KEY = "opentrace_auth_token";

export const authStorage = {
  getToken: (): string | null =>
    sessionStorage.getItem(TOKEN_KEY) || localStorage.getItem(TOKEN_KEY),
  setToken: (token: string | null, persist = true) => {
    sessionStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(TOKEN_KEY);
    if (token) {
      if (persist) localStorage.setItem(TOKEN_KEY, token);
      else sessionStorage.setItem(TOKEN_KEY, token);
    }
  },
};


async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = authStorage.getToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init?.headers as Record<string, string> ?? {}),
  };
  if (token && !headers["Authorization"]) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const response = await fetch(`${API_PREFIX}${path}`, {
    ...init,
    headers,
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body?.error?.message ?? body?.detail ?? `Request failed (${response.status})`);
  }
  return response.json() as Promise<T>;
}

export const api = {
  // Modules and Sources
  modules: () => request<ModuleInfo[]>("/modules"),
  sources: (params?: { status?: string; category?: string; target_type?: string }) => {
    const query = new URLSearchParams();
    if (params?.status) query.set("status", params.status);
    if (params?.category) query.set("category", params.category);
    if (params?.target_type) query.set("target_type", params.target_type);
    const qs = query.toString();
    return request<ManifestSource[]>(`/sources${qs ? `?${qs}` : ""}`);
  },
  sourcesHealthSummary: () =>
    request<{
      total_active_sources: number;
      healthy_count: number;
      free_count: number;
      requires_key_count: number;
      sources: Array<Record<string, unknown>>;
    }>("/sources/health/summary"),
  sourceHealth: (sourceId: string) =>
    request<Record<string, unknown>>(`/sources/${encodeURIComponent(sourceId)}/health`),
  sherlock: {
    meta: (includeNsfw = false) =>
      request<SherlockMeta>(`/sherlock/meta?include_nsfw=${includeNsfw}`),
    sites: (params?: { category?: string; include_nsfw?: boolean; search?: string; limit?: number }) => {
      const q = new URLSearchParams();
      if (params?.category) q.set("category", params.category);
      if (params?.include_nsfw) q.set("include_nsfw", "true");
      if (params?.search) q.set("search", params.search);
      if (params?.limit) q.set("limit", String(params.limit));
      const qs = q.toString();
      return request<Record<string, unknown>>(`/sherlock/sites${qs ? `?${qs}` : ""}`);
    },
    report: (investigationId: string) =>
      request<SherlockExecutionReport>(`/sherlock/report/${encodeURIComponent(investigationId)}`),
  },
  maigret: {
    meta: (params?: { includeNsfw?: boolean; excludeOverlaps?: boolean; includeEngines?: boolean }) => {
      const q = new URLSearchParams();
      if (params?.includeNsfw) q.set("include_nsfw", "true");
      if (params?.excludeOverlaps === false) q.set("exclude_overlaps", "false");
      if (params?.includeEngines) q.set("include_engines", "true");
      const qs = q.toString();
      return request<MaigretMeta>(`/maigret/meta${qs ? `?${qs}` : ""}`);
    },
    sites: (params?: {
      category?: string;
      include_nsfw?: boolean;
      exclude_overlaps?: boolean;
      include_engines?: boolean;
      search?: string;
      limit?: number;
    }) => {
      const q = new URLSearchParams();
      if (params?.category) q.set("category", params.category);
      if (params?.include_nsfw) q.set("include_nsfw", "true");
      if (params?.exclude_overlaps === false) q.set("exclude_overlaps", "false");
      if (params?.include_engines) q.set("include_engines", "true");
      if (params?.search) q.set("search", params.search);
      if (params?.limit) q.set("limit", String(params.limit));
      const qs = q.toString();
      return request<Record<string, unknown>>(`/maigret/sites${qs ? `?${qs}` : ""}`);
    },
    report: (investigationId: string) =>
      request<MaigretExecutionReport>(`/maigret/report/${encodeURIComponent(investigationId)}`),
  },
  stats: () => request<PlatformStats>("/stats"),

  // Investigations
  list: () => request<Investigation[]>("/investigations?limit=50"),
  get: (id: string) => request<Investigation>(`/investigations/${encodeURIComponent(id)}`),
  create: (payload: InvestigationRequest) =>
    request<Investigation>("/investigations", { method: "POST", body: JSON.stringify(payload) }),
  createStream: (payload: InvestigationRequest) =>
    request<Investigation>("/investigations/stream", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  dryRun: (payload: InvestigationRequest) =>
    request<DryRunResponse>("/investigations/dry-run", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  retry: (id: string) =>
    request<Investigation>(`/investigations/${encodeURIComponent(id)}/retry`, { method: "POST" }),
  cancel: (id: string) =>
    request<{ investigation_id: string; cancelled: boolean }>(
      `/investigations/${encodeURIComponent(id)}/cancel`,
      {
        method: "POST",
      }
    ),
  delete: (id: string) =>
    request<{ deleted: boolean }>(`/investigations/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  getGraphEdits: (id: string) =>
    request<{
      customNodes: Array<{ id: string; label: string; kind: string; notes: string; color: string }>;
      customLinks: Array<{ id: string; sourceId: string; targetId: string; relation: string }>;
      overrides: Record<string, { label?: string; notes?: string; color?: string }>;
    }>(`/investigations/${encodeURIComponent(id)}/graph`),
  saveGraphEdits: (
    id: string,
    payload: {
      customNodes: Array<{ id: string; label: string; kind: string; notes: string; color: string }>;
      customLinks: Array<{ id: string; sourceId: string; targetId: string; relation: string }>;
      overrides: Record<string, { label?: string; notes?: string; color?: string }>;
    }
  ) =>
    request(`/investigations/${encodeURIComponent(id)}/graph`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  pivotNode: (id: string, value: string, target_type?: string) =>
    request<{ added_count: number; target_type: string; investigation: Investigation }>(
      `/investigations/${encodeURIComponent(id)}/pivot`,
      {
        method: "POST",
        body: JSON.stringify({ value, target_type }),
      }
    ),
  exportInvestigation: async (
    id: string,
    format:
      | "json"
      | "csv"
      | "html"
      | "pdf"
      | "evidence_zip"
      | "graphml"
      | "graph_json"
      | "warc"
      | "custody"
      | "stix"
      | "misp",
    tlp: "WHITE" | "GREEN" | "AMBER" | "RED" = "AMBER"
  ): Promise<void> => {
    const token = authStorage.getToken();
    const headers: Record<string, string> = {};
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }
    const response = await fetch(
      `${API_PREFIX}/investigations/${encodeURIComponent(id)}/export?format=${format}&tlp=${tlp}`,
      { headers }
    );
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      throw new Error(body?.error?.message ?? body?.detail ?? `Export failed (${response.status})`);
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    const ext =
      format === "graph_json"
        ? "graph.json"
        : format === "evidence_zip"
          ? `evidence-TLP-${tlp}.zip`
          : format === "pdf"
            ? `TLP-${tlp}.pdf`
            : format;
    a.download = `opentrace-${id}.${ext}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.URL.revokeObjectURL(url);
  },

  // User Authentication & Account
  auth: {
    register: (payload: { email: string; password: string; name: string }) =>
      request<TokenResponse>("/auth/register", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    login: (payload: { email: string; password: string }) =>
      request<TokenResponse>("/auth/login", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    logout: () =>
      request<{ logged_out: boolean }>("/auth/logout", {
        method: "POST",
      }),
    me: () => request<User>("/auth/me"),
    updateProfile: (payload: { name?: string; preferences?: Record<string, unknown> }) =>
      request<User>("/auth/me", {
        method: "PATCH",
        body: JSON.stringify(payload),
      }),
    changePassword: (payload: { current_password: string; new_password: string }) =>
      request<{ message: string }>("/auth/change-password", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    deleteAccount: () =>
      request<{ deleted: boolean }>("/auth/me", {
        method: "DELETE",
      }),
    forgotPassword: (email: string) =>
      request<{ message: string; reset_token?: string }>("/auth/forgot-password", {
        method: "POST",
        body: JSON.stringify({ email }),
      }),
    resetPassword: (payload: { token: string; new_password: string }) =>
      request<{ message: string }>("/auth/reset-password", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
  },
  telegram: {
    investigate: (payload: TelegramSearchRequest) =>
      request<TelegramIntelligenceReport>("/telegram/investigate", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    sources: () =>
      request<{ module_id: string; repositories: Array<Record<string, unknown>> }>(
        "/telegram/sources"
      ),
    selfTest: () =>
      request<TelegramSelfTestResult>("/telegram/self-test", {
        method: "POST",
      }),
  },
  breach: {
    providers: () => request<BreachProvider[]>("/breach/providers"),
    search: (payload: BreachSearchRequest) =>
      request<BreachSearch>("/breach/search", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    listSearches: (limit = 20) => request<BreachSearch[]>(`/breach/searches?limit=${limit}`),
    getSearch: (searchId: string) => request<BreachSearch>(`/breach/searches/${searchId}`),
    exportUrl: (searchId: string, fmt: "json" | "csv" | "html") =>
      `${API_PREFIX}/breach/searches/${searchId}/export?fmt=${fmt}`,
    checkPassword: (candidate: string) =>
      request<PasswordKAnonResponse>("/breach/password-check", {
        method: "POST",
        body: JSON.stringify({ query_text: candidate, password: candidate }),
      }),
  },
  toggleSource: (sourceId: string, enabled: boolean) =>
    request<{ id: string; enabled: boolean }>(`/sources/${encodeURIComponent(sourceId)}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),
  gosearchDetails: () => request<GoSearchDetails>("/sources/gosearch"),
  toggleGosearch: (enabled: boolean) =>
    request<GoSearchDetails>("/sources/gosearch", {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),
  audit: {
    list: (params?: { action_prefix?: string; search?: string; limit?: number }) => {
      const q = new URLSearchParams();
      if (params?.action_prefix) q.set("action_prefix", params.action_prefix);
      if (params?.search) q.set("search", params.search);
      if (params?.limit) q.set("limit", String(params.limit));
      const qs = q.toString();
      return request<{ total: number; entries: AuditEntry[] }>(`/audit${qs ? `?${qs}` : ""}`);
    },
    verify: () =>
      request<{ verified: boolean; entries_checked: number; head_hash: string }>("/audit/verify", {
        method: "POST",
      }),
  },
  tokens: {
    list: () => request<PersonalToken[]>("/tokens"),
    create: (payload: { name: string; scopes: string[]; expires_days: number | null }) =>
      request<PersonalToken>("/tokens", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    revoke: (id: string) =>
      request<{ revoked: boolean }>(`/tokens/${encodeURIComponent(id)}`, {
        method: "DELETE",
      }),
  },
  directSearch: {
    sources: (params?: { target_type?: string; category?: string; priority?: string; search?: string }) => {
      const query = new URLSearchParams();
      if (params?.target_type) query.set("target_type", params.target_type);
      if (params?.category) query.set("category", params.category);
      if (params?.priority) query.set("priority", params.priority);
      if (params?.search) query.set("search", params.search);
      const qs = query.toString();
      return request<DirectSearchSource[]>(`/sources/direct-search${qs ? `?${qs}` : ""}`);
    },
    links: (target: string, targetType: string, limit: number = 20) =>
      request<DirectSearchLink[]>(
        `/sources/direct-search/links?target=${encodeURIComponent(target)}&target_type=${encodeURIComponent(targetType)}&limit=${limit}`
      ),
    summary: () => request<DirectSearchSummary>("/sources/direct-search/summary"),
  },
  systemHealth: {
    getVerification: () => request<SystemVerificationResponse>("/health/system-verification"),
    runVerification: () =>
      request<SystemVerificationResponse>("/health/system-verification/run", {
        method: "POST",
      }),
  },
  vault: {
    list: () =>
      request<{
        credentials: Array<{
          name: string;
          label: string;
          scope: string;
          configured: boolean;
          source: string;
          masked: string;
        }>;
      }>("/credentials"),
    set: (key_name: string, value: string) =>
      request<{ name: string; configured: boolean; masked: string }>("/credentials", {
        method: "PUT",
        body: JSON.stringify({ key_name, value }),
      }),
    remove: (key_name: string) =>
      request<{ name: string; deleted: boolean }>(`/credentials/${encodeURIComponent(key_name)}`, {
        method: "DELETE",
      }),
  },
  cliTools: {
    list: () =>
      request<{
        tools: Array<{
          id: string;
          label: string;
          target_type: string;
          installed: boolean;
          binary_path: string;
        }>;
      }>("/cli-tools"),
    run: (tool: string, target: string) =>
      request<{
        tool: string;
        target: string;
        status: string;
        lines: string[];
        message?: string;
        stderr?: string;
      }>("/cli-tools/run", {
        method: "POST",
        body: JSON.stringify({ tool, target }),
      }),
  },
  geoint: {
    overpass: (latitude: number, longitude: number, radius: number = 300) =>
      request<{
        status: string;
        pois: Array<{ name: string; kind: string; latitude?: number; longitude?: number }>;
      }>(
        `/geoint/overpass?latitude=${encodeURIComponent(latitude)}&longitude=${encodeURIComponent(longitude)}&radius=${radius}`
      ),
    suncalc: (latitude: number, longitude: number, iso_time?: string) =>
      request<{
        timestamp_utc: string;
        elevation_deg: number;
        azimuth_deg: number;
        shadow_azimuth_deg: number;
        shadow_to_height_ratio: number | null;
        daylight: boolean;
      }>(
        `/geoint/suncalc?latitude=${encodeURIComponent(latitude)}&longitude=${encodeURIComponent(longitude)}${iso_time ? `&iso_time=${encodeURIComponent(iso_time)}` : ""}`
      ),
    uploadExif: async (file: File) => {
      const form = new FormData();
      form.append("file", file);
      const token = authStorage.getToken();
      const res = await fetch(`${API_PREFIX}/geoint/exif`, {
        method: "POST",
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
        body: form,
      });
      if (!res.ok) throw new Error(`EXIF upload failed (${res.status})`);
      return (await res.json()) as {
        filename: string;
        telemetry: Record<string, unknown>;
        ela?: {
          available: boolean;
          mean_diff?: number;
          max_diff?: number;
          high_diff_ratio?: number;
          indicator?: string;
          preview_data_url?: string;
        };
      };
    },
    chronolocationSolve: (payload: {
      latitude: number;
      longitude: number;
      date: string;
      observed_shadow_azimuth?: number;
      azimuth_tolerance_deg?: number;
      observed_shadow_ratio?: number;
      weather_filter?: string;
      include_osm?: boolean;
    }) =>
      request<{
        date: string;
        latitude: number;
        longitude: number;
        solar_summary: {
          sunrise_utc: string | null;
          sunset_utc: string | null;
          solar_noon_utc: string | null;
          max_elevation_deg: number | null;
          daylight_hours: number;
        };
        candidate_count: number;
        candidates: Array<{
          timestamp_utc: string;
          elevation_deg: number;
          azimuth_deg: number;
          shadow_azimuth_deg: number;
          shadow_compass: string;
          shadow_to_height_ratio: number | null;
          solar_match_score: number;
          weather?: {
            condition: string;
            category: string;
            temperature_c: number | null;
            cloudcover_pct: number | null;
            precipitation_mm: number | null;
          } | null;
        }>;
        historical_weather: {
          status: string;
          hourly: Array<{
            hour_utc: number;
            time_utc: string;
            condition: string;
            temperature_c: number | null;
            cloudcover_pct: number | null;
          }>;
        };
        terrain_context?: {
          elevation_m: number | null;
          address: string | null;
          nearby_buildings_sampled: number;
          landmarks: Array<{ name: string; kind: string }>;
        } | null;
      }>("/geoint/chronolocation/solve", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    mediaForensics: async (file: File) => {
      const form = new FormData();
      form.append("file", file);
      const token = authStorage.getToken();
      const res = await fetch(`${API_PREFIX}/geoint/media-forensics`, {
        method: "POST",
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
        body: form,
      });
      if (!res.ok) throw new Error(`Media forensics failed (${res.status})`);
      return (await res.json()) as {
        filename: string;
        authenticity_verdict: string;
        risk_flags: string[];
        telemetry: Record<string, unknown>;
        ela?: {
          mean_diff?: number;
          max_diff?: number;
          indicator?: string;
          preview_data_url?: string;
        };
        visual_hashes?: { dhash?: string; ahash?: string };
        jpeg_quantization?: {
          likely_origin: string;
          estimated_jpeg_quality?: number | null;
          editors_detected?: string[];
          ai_markers_detected?: string[];
        };
        copy_move?: {
          clone_suspected: boolean;
          matched_block_pairs: number;
          tamper_risk: string;
        };
        exif_chronolocation_check?: {
          consistent: boolean;
          mean_luminance_0_255: number;
          anomalies: string[];
        };
      };
    },
  },
  analytics: {
    permutations: (username: string, max_variants = 18) =>
      request<{
        base_username: string;
        count: number;
        variants: Array<{ username: string; strategy: string; base: string }>;
      }>("/analytics/username-permutations", {
        method: "POST",
        body: JSON.stringify({ username, max_variants }),
      }),
    stylometry: (text_a: string, text_b: string, label_a = "Account A", label_b = "Account B") =>
      request<{
        sufficient_text: boolean;
        composite_similarity: number;
        char_3gram_cosine: number;
        token_jaccard: number;
        punctuation_similarity: number;
        shared_tokens: string[];
        verdict: string;
      }>("/analytics/stylometry", {
        method: "POST",
        body: JSON.stringify({ text_a, text_b, label_a, label_b }),
      }),
    visualCluster: (avatars: Array<{ platform: string; url: string }>, max_distance = 10) =>
      request<{
        analyzed_count: number;
        cluster_count: number;
        cross_platform_matches: number;
        clusters: Array<{
          cluster_id: string;
          representative_dhash: string;
          representative_url?: string;
          platforms: string[];
          member_count: number;
          reverse_search_links: Record<string, string>;
          members: Array<{
            platform: string;
            url: string;
            dhash: string;
            ahash: string;
            similarity: number;
            distance_to_rep: number;
          }>;
        }>;
        errors: Array<{ url: string; error: string }>;
      }>("/analytics/visual-cluster", {
        method: "POST",
        body: JSON.stringify({ avatars, max_distance }),
      }),
    reverseImageSearch: (image_url: string, run_serpapi = false) =>
      request<{
        image_url: string;
        reverse_search_links: Record<string, string>;
        detected_subject?: string | null;
        exact_matches_count?: number;
        similar_matches_count?: number;
        visual_matches?: Array<{
          title: string;
          url: string;
          domain?: string;
          thumbnail?: string | null;
          image_url?: string | null;
          width?: number | null;
          height?: number | null;
          date_published?: string | null;
          source: string;
          match_type: "exact" | "similar";
        }>;
        serpapi?: {
          configured: boolean;
          visual_matches: Array<{
            title?: string;
            source?: string;
            link?: string;
            thumbnail?: string;
          }>;
        } | null;
      }>("/analytics/reverse-image-search", {
        method: "POST",
        body: JSON.stringify({ image_url, run_serpapi }),
      }),
    reverseImageUpload: async (file: File, enablePublicRelay = true) => {
      const form = new FormData();
      form.append("file", file);
      const res = await fetch(
        `${API_PREFIX}/analytics/reverse-image-upload?enable_public_relay=${enablePublicRelay ? "true" : "false"}`,
        {
          method: "POST",
          body: form,
          credentials: "include",
        }
      );
      if (!res.ok) throw new Error(`Image upload analysis failed (${res.status})`);
      return res.json() as Promise<{
        filename: string;
        size_bytes: number;
        provenance?: {
          platform?: string;
          photo_id?: string;
          direct_url?: string;
          captured_date?: string;
          detail?: string;
        };
        ephemeral_public_url?: string | null;
        detected_subject?: string | null;
        exact_matches_count?: number;
        similar_matches_count?: number;
        hashes: {
          sha256: string;
          sha1: string;
          md5: string;
          dhash?: string | null;
        };
        metadata: Record<string, unknown>;
        ela_heatmap?: {
          data_url: string;
          mean_diff: number;
          max_diff: number;
          verdict: string;
          note: string;
        } | null;
        visual_matches?: Array<{
          title: string;
          url: string;
          domain?: string;
          thumbnail?: string | null;
          image_url?: string | null;
          width?: number | null;
          height?: number | null;
          date_published?: string | null;
          source: string;
          match_type: "exact" | "similar";
        }>;
        wikimedia_matches: Array<{
          title: string;
          url: string;
          image_url: string;
          timestamp: string;
        }>;
        web_matches?: Array<{
          title: string;
          url: string;
          source: string;
        }>;
        serpapi?: {
          configured?: boolean;
          reason?: string;
          visual_matches?: Array<{
            title?: string;
            source?: string;
            link?: string;
            thumbnail?: string;
          }>;
        } | null;
        upload_engines: Record<string, string>;
      }>;
    },
    orgRecon: (query: string) =>
      request<{
        query: string;
        domain: string;
        org_slug: string;
        github: {
          found: boolean;
          org: {
            login?: string;
            name?: string;
            description?: string;
            avatar_url?: string;
            blog?: string;
            location?: string;
            email?: string;
            public_repos?: number;
            followers?: number;
            created_at?: string;
            html_url?: string;
          } | null;
          repos: Array<{
            name: string;
            description?: string;
            language?: string;
            stars?: number;
            url: string;
          }>;
          members: Array<{
            login: string;
            avatar_url?: string;
            url: string;
          }>;
        };
        subdomains: Array<{ host: string; ip: string }>;
        dns: {
          a: string[];
          mx: string[];
          ns: string[];
          txt: string[];
          spf?: string | null;
          dmarc?: string | null;
        };
        http_surface: {
          reachable: boolean;
          status_code?: number | null;
          server?: string | null;
          cdn_or_platform?: string | null;
          tech_stack: string[];
          security_headers: Record<string, boolean>;
          security_grade: string;
          security_txt?: string | null;
        };
        rdap: {
          registrar?: string | null;
          created?: string | null;
          expires?: string | null;
          status: string[];
        };
        extended?: {
          risk_score: number;
          findings: Array<{ severity: string; title: string; detail: string }>;
          live_hosts: Array<{
            host: string;
            url: string;
            scheme: string;
            status: number;
            title?: string | null;
            server?: string | null;
            powered_by?: string | null;
            size: number;
          }>;
          tls: {
            valid: boolean;
            protocol?: string | null;
            cipher?: string | null;
            subject?: string | null;
            issuer?: string | null;
            not_before?: string | null;
            not_after?: string | null;
            sans?: string[];
            error?: string | null;
          };
          wayback: {
            total_urls: number;
            interesting: Record<string, { count: number; samples: string[] }>;
            sample: string[];
          };
          robots: {
            robots_found: boolean;
            disallowed: string[];
            sitemaps: string[];
          };
          deep_http: {
            https_redirect?: boolean | null;
            extra_headers: Record<string, boolean>;
            cookies: Array<{
              name: string;
              secure: boolean;
              httponly: boolean;
              samesite: boolean;
            }>;
            cors?: {
              allow_origin?: string;
              allow_credentials?: string;
              reflects_origin?: boolean;
            } | null;
            version_disclosure: string[];
            tech: string[];
            title?: string | null;
          };
          ip_intel: {
            country?: string;
            city?: string;
            isp?: string;
            org?: string;
            as?: string;
            hosting?: boolean;
          };
          ct_subdomain_count: number;
        };
      }>("/analytics/org-recon", {
        method: "POST",
        body: JSON.stringify({ query }),
      }),
    archiveSnapshot: (payload: {
      url: string;
      source_name?: string;
      investigation_id?: string;
    }) =>
      request<{
        snapshot_id: string;
        url: string;
        final_url: string;
        source_name: string;
        http_status: number;
        size_bytes: number;
        captured_at: string;
        content_sha256: string;
        custody_sha256: string;
        download_url: string;
      }>("/analytics/snapshot-archive", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    documentMetadata: async (file: File) => {
      const form = new FormData();
      form.append("file", file);
      const res = await fetch(`${API_PREFIX}/analytics/document-metadata`, {
        method: "POST",
        body: form,
        credentials: "include",
      });
      if (!res.ok) throw new Error(`Document metadata extraction failed (${res.status})`);
      return res.json() as Promise<{
        filename: string;
        document_type: string;
        size_bytes: number;
        hashes: { sha256: string; sha1: string; md5: string };
        metadata: Record<string, unknown>;
        extracted_emails: string[];
        extracted_urls: string[];
      }>;
    },
    nameVariants: (name: string, max_variants = 20) =>
      request<{
        input_name: string;
        latin_transliteration: string;
        soundex: string[];
        metaphone: string[];
        variants: string[];
      }>("/analytics/name-variants", {
        method: "POST",
        body: JSON.stringify({ name, max_variants }),
      }),
    emailHeaders: (raw_headers: string) =>
      request<{
        from_address: string | null;
        from_domain: string | null;
        return_path: string | null;
        originating_ip: string | null;
        hop_count: number;
        hops: Array<{ hop: number; from_host: string | null; by_host: string | null; ips: string[]; timestamp_raw: string }>;
        authentication_results: Record<string, string>;
        spoofing_signals: string[];
        alignment_risk: string;
      }>("/analytics/email-headers", {
        method: "POST",
        body: JSON.stringify({ raw_headers }),
      }),
    immutableIdResolve: (platform: string, user_id: string, previous_handle?: string) =>
      request<{
        status: string;
        platform: string;
        immutable_id: string;
        current_handle: string | null;
        previous_handle?: string | null;
        handle_changed?: boolean | null;
        display_name?: string | null;
        profile_url?: string | null;
        note?: string;
      }>("/analytics/immutable-id-resolve", {
        method: "POST",
        body: JSON.stringify({ platform, user_id, previous_handle }),
      }),
    socialAnalyze: (payload: {
      platform: "facebook" | "instagram" | "telegram";
      handle_or_url: string;
      input_type?: "auto" | "username" | "email" | "phone" | "name" | "url";
      followers?: number;
      following?: number;
      posts?: number;
      avg_likes?: number;
      account_age_days?: number;
      bio_override?: string;
    }) =>
      request<{
        platform: string;
        handle: string;
        input_type?: string;
        identity_context?: Record<string, unknown>;
        profile_url: string;
        access_status: string;
        note?: string | null;
        entity_kind: string;
        verified: boolean;
        display_name: string | null;
        bio: string;
        avatar_url: string | null;
        avatar_reverse_search: Record<string, string>;
        metrics: {
          followers_or_subscribers: number | null;
          following: number | null;
          posts: number | null;
          avg_likes: number | null;
          account_age_days: number | null;
        };
        authenticity: {
          authenticity_score: number | null;
          risk_score: number | null;
          verdict: string;
          engagement_rate_pct: number | null;
          red_flags: string[];
          positive_signals: string[];
        };
        relationships: {
          mentioned_handles: string[];
          forwarded_channels: string[];
          outbound_links: string[];
        };
        recent_public_posts: string[];
        discovered_profiles?: Array<{
          platform: string;
          handle: string;
          title: string;
          snippet: string;
          url: string;
          source: string;
        }>;
        sources_checked?: Array<{
          source: string;
          status: string;
          detail: string;
        }>;
        archive_intel?: {
          first_archived?: string;
          last_archived?: string;
          snapshot_count?: number;
          estimated_min_age_days?: number | null;
          archive_url?: string;
        };
        pivot_links?: Record<string, string>;
      }>("/analytics/social-analyze", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
  },
  customSources: {
    list: () =>
      request<{
        count: number;
        sources: Array<{
          id: string;
          name: string;
          description: string;
          target_type: string;
          category: string;
          url_template: string;
          method: "GET" | "POST";
          match_mode: "status_200" | "json_key" | "regex" | "text_contains";
          match_expression: string;
          absent_text: string;
          extract_fields: Record<string, string>;
          enabled: boolean;
        }>;
      }>("/custom-sources"),
    save: (spec: {
      id: string;
      name: string;
      description?: string;
      target_type: string;
      category?: string;
      url_template: string;
      method?: "GET" | "POST";
      match_mode: "status_200" | "json_key" | "regex" | "text_contains";
      match_expression?: string;
      absent_text?: string;
      extract_fields?: Record<string, string>;
      enabled?: boolean;
    }) =>
      request<{ status: string; registered_in_engine: boolean; source: Record<string, unknown> }>(
        "/custom-sources",
        {
          method: "POST",
          body: JSON.stringify(spec),
        },
      ),
    remove: (sourceId: string) =>
      request<{ status: string; source_id: string }>(
        `/custom-sources/${encodeURIComponent(sourceId)}`,
        { method: "DELETE" },
      ),
    test: (
      spec: {
        id: string;
        name: string;
        target_type: string;
        url_template: string;
        method?: "GET" | "POST";
        match_mode: "status_200" | "json_key" | "regex" | "text_contains";
        match_expression?: string;
        absent_text?: string;
        extract_fields?: Record<string, string>;
      },
      sample_target: string,
    ) =>
      request<{
        source_id: string;
        sample_target: string;
        url_tested: string;
        matched: boolean;
        elapsed_ms: number;
        findings: Array<Record<string, unknown>>;
      }>("/custom-sources/test", {
        method: "POST",
        body: JSON.stringify({ spec, sample_target }),
      }),
  },
  transforms: {
    catalog: () =>
      request<{
        catalog: Record<
          string,
          Array<{
            module_id: string;
            name: string;
            category: string;
            description: string;
          }>
        >;
      }>("/transforms/catalog"),
    run: (entity_type: string, value: string, module_id: string) =>
      request<{
        module_id: string;
        module_name: string;
        source_entity: { type: string; value: string };
        elapsed_ms: number;
        findings_count: number;
        discovered_nodes: Array<{
          type: string;
          value: string;
          label: string;
          relation: string;
        }>;
        findings: Array<Record<string, unknown>>;
      }>("/transforms/run", {
        method: "POST",
        body: JSON.stringify({ entity_type, value, module_id }),
      }),
  },
  cti: {
    threatDirectory: (kind: "all" | "ransomware" | "breach" = "all", q = "", limit = 200) => {
      const params = new URLSearchParams({ kind, limit: String(limit) });
      if (q.trim()) params.set("q", q.trim());
      return request<{
        summary: {
          catalog_name: string;
          total_sources: number;
          ransomware_groups: {
            count: number;
            leaks_indexed: number;
            records_parsed: number;
            countries: number;
            latest_leak: string;
          };
          breach_channels: {
            count: number;
            datasets_indexed: number;
            records_parsed: number;
            countries: number;
            latest_dataset: string;
          };
          infostealer_logs: {
            infected_machines: number;
            credentials_redacted: number;
            telegram_sessions: number;
            wallets: number;
            families: Array<{
              family: string;
              focus: string;
            }>;
          };
          transparency_note: string;
        };
        total_matched: number;
        matched_count: number;
        returned: number;
        sources: Array<{
          name: string;
          slug: string;
          kind: "ransomware" | "breach";
          leaks_indexed: number;
          records_parsed: number;
          first_seen: string;
          last_seen: string;
          reference_url: string;
        }>;
      }>(`/cti/threat-directory?${params.toString()}`);
    },
  },
  fullOsint: {
    status: () =>
      request<{
        unlocked: boolean;
        revoked?: boolean;
        offline?: boolean;
        error?: string;
        key_label?: string;
        expires_at?: string | null;
        limits?: {
          max_results: number;
          rate_limit_per_min: number;
          daily_limit: number;
          requests_today: number;
          remaining_today: number | null;
        } | null;
        databases: Array<{
          slug: string;
          display_name: string;
          description: string;
          record_count: number;
          file_count: number;
          fields: string[];
          api_enabled: boolean;
          default_limit: number;
          updated_at: string | null;
        }>;
      }>("/full-osint/status"),
    activate: (activation_token: string) =>
      request<{
        unlocked: boolean;
        key_label: string;
        expires_at: string | null;
        limits: {
          max_results: number;
          rate_limit_per_min: number;
          daily_limit: number;
          requests_today: number;
          remaining_today: number | null;
        };
        databases: Array<{
          slug: string;
          display_name: string;
          description: string;
          record_count: number;
          file_count: number;
          fields: string[];
          api_enabled: boolean;
          default_limit: number;
          updated_at: string | null;
        }>;
      }>("/full-osint/activate", {
        method: "POST",
        body: JSON.stringify({ activation_token }),
      }),
    deactivate: () =>
      request<{ unlocked: boolean; status: string }>("/full-osint/deactivate", {
        method: "DELETE",
      }),
    search: (payload: {
      query: string;
      databases?: string[] | null;
      field?: string | null;
      exact?: boolean;
      limit?: number;
      offset?: number;
      after_id?: number | null;
    }) =>
      request<{
        query: string;
        field: string | null;
        exact: boolean;
        databases_searched: number;
        total_matches: number;
        quota: {
          requests_today: number;
          daily_limit: number;
          max_results: number;
          remaining_today: number | null;
        };
        results: Array<{
          database: string;
          display_name: string;
          total: number;
          count: number;
          has_more?: boolean;
          next_cursor?: number | null;
          timed_out?: boolean;
          error?: string;
          limit: number;
          offset: number;
          fields: string[];
          results: Array<{
            id: number;
            source: string;
            record: Record<string, string>;
          }>;
        }>;
      }>("/full-osint/search", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
  },
};
