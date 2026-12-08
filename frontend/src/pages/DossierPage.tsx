import React, { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import { ForceGraphCanvas } from "../components/ForceGraphCanvas";
import { PivotCanvasWhiteboard } from "../components/PivotCanvasWhiteboard";
import { GeoMapCanvas, type GeoPointData } from "../components/GeoMapCanvas";
import { Icon } from "../components/Icons";
import { SourceFavicon } from "../components/SourceFavicon";
import type {
  DirectSearchLink,
  EmailRegistrationExecutionReport,
  Finding,
  Investigation,
  MaigretExecutionReport,
  ModuleInfo,
  SherlockExecutionReport,
  TargetType,
} from "../types";
import {
  CATEGORY_COLOR_MAP,
  formatUtcTimestamp,
  getPageButtons,
  mapToReferenceCategory,
  normalizeFindingStatus,
} from "../utils/reference";

type DossierTab = "profile" | "timeline" | "media" | "graph" | "geo" | "raw";

export interface DossierPageProps {
  investigation: Investigation | null;
  modules: ModuleInfo[];
  onSelectFinding: (f: Finding) => void;
  onNavigate: (route: string) => void;
  onToast: (msg: string) => void;
}

export function DossierPage({
  investigation,
  modules,
  onSelectFinding,
  onNavigate,
  onToast,
}: DossierPageProps) {
  const [tab, setTab] = useState<DossierTab>("profile");
  const [rawFilter, setRawFilter] = useState<
    "all" | "found" | "unknown" | "not_found" | "error"
  >("all");
  const [rawPage, setRawPage] = useState(1);
  const [execFilter, setExecFilter] = useState<string>("all");
  const [execPage, setExecPage] = useState(1);
  const [sherlockExpanded, setSherlockExpanded] = useState(false);
  const [sherlockStatusFilter, setSherlockStatusFilter] = useState<string>("all");
  const [sherlockSiteSearch, setSherlockSiteSearch] = useState("");
  const [sherlockPage, setSherlockPage] = useState(1);
  const [maigretExpanded, setMaigretExpanded] = useState(false);
  const [maigretStatusFilter, setMaigretStatusFilter] = useState<string>("all");
  const [maigretSiteSearch, setMaigretSiteSearch] = useState("");
  const [maigretPage, setMaigretPage] = useState(1);
  const [emailRegExpanded, setEmailRegExpanded] = useState(false);
  const [tlpLevel, setTlpLevel] = useState<"WHITE" | "GREEN" | "AMBER" | "RED">("AMBER");
  const [styTextA, setStyTextA] = useState("");
  const [styTextB, setStyTextB] = useState("");
  const [styCompareResult, setStyCompareResult] = useState<{
    composite_similarity: number;
    char_3gram_cosine: number;
    token_jaccard: number;
    shared_tokens: string[];
    verdict: string;
  } | null>(null);
  const [visualClusterBusy, setVisualClusterBusy] = useState(false);
  const [nameVarInput, setNameVarInput] = useState("");
  const [nameVarRes, setNameVarRes] = useState<{
    latin_transliteration: string;
    soundex: string[];
    metaphone: string[];
    variants: string[];
  } | null>(null);
  const [rawEmailHeaders, setRawEmailHeaders] = useState("");
  const [showWorkbenches, setShowWorkbenches] = useState(false);
  const [overviewSubTab, setOverviewSubTab] = useState<"verified" | "candidates" | "analysis">("verified");
  const [verifiedSearch, setVerifiedSearch] = useState("");
  const [verifiedCategory, setVerifiedCategory] = useState("All");
  const [verifiedView, setVerifiedView] = useState<"cards" | "table">("cards");
  const [verifiedPage, setVerifiedPage] = useState(1);
  const [candidateSearch, setCandidateSearch] = useState("");
  const [candidatePage, setCandidatePage] = useState(1);
  const [socPlat, setSocPlat] = useState<"facebook" | "instagram" | "telegram">("telegram");
  const [socHandle, setSocHandle] = useState("");
  const [socFollowers, setSocFollowers] = useState("");
  const [socFollowing, setSocFollowing] = useState("");
  const [socPosts, setSocPosts] = useState("");
  const [socAvgLikes, setSocAvgLikes] = useState("");
  const [socBusy, setSocBusy] = useState(false);
  const [socRes, setSocRes] = useState<{
    platform: string;
    handle: string;
    access_status: string;
    entity_kind: string;
    verified: boolean;
    display_name: string | null;
    bio: string;
    avatar_reverse_search: Record<string, string>;
    metrics: { followers_or_subscribers: number | null; following: number | null; posts: number | null };
    authenticity: {
      authenticity_score: number | null;
      verdict: string;
      engagement_rate_pct: number | null;
      red_flags: string[];
      positive_signals: string[];
    };
    relationships: { mentioned_handles: string[]; forwarded_channels: string[]; outbound_links: string[] };
    recent_public_posts: string[];
  } | null>(null);
  const [graphMode, setGraphMode] = useState<"force" | "whiteboard">("whiteboard");
  const [immPlatform, setImmPlatform] = useState("github");
  const [immUserId, setImmUserId] = useState("");
  const [immPrevHandle, setImmPrevHandle] = useState("");
  const [immBusy, setImmBusy] = useState(false);
  const [immRes, setImmRes] = useState<{
    status: string;
    platform: string;
    immutable_id: string;
    current_handle: string | null;
    handle_changed?: boolean | null;
    profile_url?: string | null;
    note?: string;
  } | null>(null);
  const [emailHeaderRes, setEmailHeaderRes] = useState<{
    from_address: string | null;
    return_path: string | null;
    originating_ip: string | null;
    hop_count: number;
    authentication_results: Record<string, string>;
    spoofing_signals: string[];
    alignment_risk: string;
  } | null>(null);
  const [visualClusters, setVisualClusters] = useState<{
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
    }>;
  } | null>(null);
  const [directLinks, setDirectLinks] = useState<DirectSearchLink[]>([]);

  const targetDisplay = useMemo(() => {
    if (!investigation) return "";
    const req = investigation.request || {};
    return (
      req.username ||
      req.email ||
      req.phone ||
      req.name ||
      req.web ||
      req.ip ||
      req.query ||
      investigation.id
    );
  }, [investigation]);

  const targetType: TargetType = useMemo(() => {
    if (!investigation) return "username";
    return investigation.request.target_type || "username";
  }, [investigation]);

  useEffect(() => {
    if (!investigation || !targetDisplay) {
      setDirectLinks([]);
      return;
    }
    let cancelled = false;
    api.directSearch
      .links(targetDisplay, targetType, 16)
      .then((res) => {
        if (!cancelled) setDirectLinks(res || []);
      })
      .catch(() => {
        if (!cancelled) setDirectLinks([]);
      });
    return () => {
      cancelled = true;
    };
  }, [investigation, targetDisplay, targetType]);

  const moduleCategoryMap = useMemo(() => {
    const map = new Map<string, string>();
    modules.forEach((m) => {
      map.set(m.id, mapToReferenceCategory(m.category, m.supported_targets[0]));
    });
    return map;
  }, [modules]);

  const handleExport = async (
    format:
      | "json"
      | "csv"
      | "html"
      | "pdf"
      | "evidence_zip"
      | "graphml"
      | "graph_json"
  ) => {
    if (!investigation) return;
    try {
      await api.exportInvestigation(investigation.id, format, tlpLevel);
      onToast(`Exported ${format.toUpperCase()} (TLP:${tlpLevel})`);
    } catch (err) {
      onToast((err as Error).message || "Export failed");
    }
  };

  const [liveInv, setLiveInv] = useState<Investigation | null>(null);
  const [geoLat, setGeoLat] = useState("30.0444");
  const [geoLon, setGeoLon] = useState("31.2357");
  const [overpassPois, setOverpassPois] = useState<
    Array<{ name: string; kind: string; latitude?: number; longitude?: number }>
  >([]);
  const [sunInfo, setSunInfo] = useState<{
    elevation_deg: number;
    azimuth_deg: number;
    shadow_azimuth_deg: number;
    shadow_to_height_ratio: number | null;
    daylight: boolean;
  } | null>(null);
  const [elaResult, setElaResult] = useState<{
    filename: string;
    verdict?: string;
    risk_flags?: string[];
    indicator?: string;
    mean_diff?: number;
    max_diff?: number;
    preview_data_url?: string;
    dhash?: string;
    jpeg_origin?: string;
    jpeg_quality?: number | null;
    copy_move_risk?: string;
    copy_move_pairs?: number;
    chrono_consistent?: boolean;
    gps?: { latitude?: number; longitude?: number } | null;
  } | null>(null);
  const [chronoDate, setChronoDate] = useState("2025-06-21");
  const [chronoShadowAz, setChronoShadowAz] = useState("115");
  const [chronoShadowRatio, setChronoShadowRatio] = useState("");
  const [chronoWeatherFilter, setChronoWeatherFilter] = useState("");
  const [chronoBusy, setChronoBusy] = useState(false);
  const [chronoResult, setChronoResult] = useState<{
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
      shadow_azimuth_deg: number;
      shadow_compass: string;
      shadow_to_height_ratio: number | null;
      solar_match_score: number;
      weather?: {
        condition: string;
        temperature_c: number | null;
        cloudcover_pct: number | null;
      } | null;
    }>;
    terrain_context?: {
      elevation_m: number | null;
      address: string | null;
      nearby_buildings_sampled: number;
    } | null;
  } | null>(null);
  useEffect(() => {
    setLiveInv(null);
  }, [investigation?.id]);
  if (!investigation) {
    return (
      <section className="view on" id="v-dossier">
        <div className="pan">
          <div className="empty">
            <div className="ib">
              <Icon name="file" />
            </div>
            <h3>No investigation selected</h3>
            <p>
              Launch a scan in the Investigation Console or choose an existing
              investigation to inspect its dossier.
            </p>
            <button
              type="button"
              className="btn pri"
              onClick={() => onNavigate("app/console")}
            >
              Open Investigation Console
            </button>
          </div>
        </div>
      </section>
    );
  }

  const findings = investigation.findings || [];
  const foundFindings = findings.filter(
    (f) => normalizeFindingStatus(f).bucket === "found"
  );
  const reviewCount = findings.filter(
    (f) => normalizeFindingStatus(f).bucket === "unknown"
  ).length;
  const highConfCount = foundFindings.filter(
    (f) => f.confidence === "high"
  ).length;

  const metrics = investigation.summary?.metrics;
  const sourcesChecked = metrics?.attempted ?? findings.length;
  const eligibleSources = metrics?.eligible ?? findings.length;

  const verifiedFindings = foundFindings.filter(
    (f) => f.verification_status === "verified"
  );
  const candidateFindings = foundFindings.filter(
    (f) => f.verification_status !== "verified"
  );

  const timelineEvents = (() => {
    const events: Array<{
      ts: string;
      year: string;
      title: string;
      desc: string;
      source: string;
      kind: string;
    }> = [];

    (investigation.unified_profile?.timeline || []).forEach((ev) => {
      const ts = ev.timestamp || investigation.created_at;
      events.push({
        ts,
        year: ts.slice(0, 4),
        title: ev.event_type || ev.description,
        desc: ev.description,
        source: ev.platform || "OpenTrace",
        kind:
          ev.timestamp_kind === "source_timestamp"
            ? "source_event_at"
            : "collected_at",
      });
    });

    if (events.length === 0) {
      foundFindings.forEach((f) => {
        const rawCreated = f.data?.created_at;
        if (typeof rawCreated === "string" && rawCreated) {
          events.push({
            ts: rawCreated,
            year: rawCreated.slice(0, 4),
            title: `${f.source_name} account created`,
            desc: `Publicly exposed registration date on ${f.source_name}`,
            source: f.source_name,
            kind: "source_event_at",
          });
        }
        const ts = f.observed_at || investigation.created_at;
        events.push({
          ts,
          year: ts.slice(0, 4),
          title: `${f.source_name} account observed`,
          desc: f.title || f.evidence,
          source: f.source_name,
          kind: "collected_at",
        });
      });
    }

    events.push({
      ts: investigation.created_at,
      year: investigation.created_at.slice(0, 4),
      title: "Investigation executed",
      desc: `Bounded scan: ${sourcesChecked} sources checked (${eligibleSources} eligible)`,
      source: "OpenTrace",
      kind: "collected_at",
    });

    return events.sort((a, b) => b.ts.localeCompare(a.ts));
  })();

  const avatars = (() => {
    const items: Array<{ label: string; url: string; source: string }> = [];
    const seenUrls = new Set<string>();
    const addMedia = (label: string, url: string, source: string) => {
      const canon = url.trim().replace(/\/+$/, "").toLowerCase();
      if (!canon || seenUrls.has(canon)) return;
      seenUrls.add(canon);
      items.push({ label, url, source });
    };
    (investigation.unified_profile?.media || []).forEach((m, idx) => {
      if (m.url) {
        addMedia(
          `${m.platform || "Profile"} ${m.media_type || "media"} ${idx + 1}`,
          m.url,
          m.platform || "Unified Profile"
        );
      }
    });
    foundFindings.forEach((f) => {
      const avatar = f.data?.avatar_url;
      if (typeof avatar === "string" && avatar.startsWith("http")) {
        addMedia(`${f.source_name} avatar`, avatar, f.source_name);
      }
    });
    return items;
  })();

  const geoPoints: GeoPointData[] = (() => {
    const pts: GeoPointData[] = [];
    findings.forEach((f) => {
      const lat = f.data?.latitude ?? f.data?.lat;
      const lon = f.data?.longitude ?? f.data?.lon ?? f.data?.lng;
      if (typeof lat === "number" && typeof lon === "number") {
        pts.push({
          latitude: lat,
          longitude: lon,
          label: f.source_name,
          country: String(f.data?.country || "Unknown"),
          city: String(f.data?.city || ""),
          source_platform: f.source_name,
          kind: "finding",
          confidence: f.confidence === "high" ? 0.9 : 0.6,
        });
      }
    });
    return pts;
  })();

  const rawRows = findings.filter(
    (f) => rawFilter === "all" || normalizeFindingStatus(f).bucket === rawFilter
  );
  const sherlockExecution: SherlockExecutionReport | null =
    investigation.sherlock_execution ??
    ((investigation.source_executions?.find(
      (se) => se.source_id === "username.sherlock_engine"
    )?.response_metadata?.sherlock_execution as SherlockExecutionReport | undefined) ??
      null);
  const sherlockSiteResults = (sherlockExecution?.site_results || []).filter((site) => {
    if (sherlockStatusFilter !== "all") {
      if (sherlockStatusFilter === "issues") {
        if (
          !["blocked", "rate_limited", "timeout", "unavailable", "error"].includes(
            site.status
          )
        ) {
          return false;
        }
      } else if (site.status !== sherlockStatusFilter) {
        return false;
      }
    }
    const q = sherlockSiteSearch.trim().toLowerCase();
    if (
      q &&
      !site.site_name.toLowerCase().includes(q) &&
      !site.category.toLowerCase().includes(q) &&
      !site.source_id.toLowerCase().includes(q)
    ) {
      return false;
    }
    return true;
  });
  const sherlockPageSize = 15;
  const sherlockTotalPages = Math.max(
    1,
    Math.ceil(sherlockSiteResults.length / sherlockPageSize)
  );
  const safeSherlockPage = Math.min(sherlockPage, sherlockTotalPages);
  const visibleSherlockSites = sherlockSiteResults.slice(
    (safeSherlockPage - 1) * sherlockPageSize,
    safeSherlockPage * sherlockPageSize
  );
  const maigretExecution: MaigretExecutionReport | null =
    investigation.maigret_execution ??
    ((investigation.source_executions?.find(
      (se) => se.source_id === "username.maigret_engine"
    )?.response_metadata?.maigret_execution as MaigretExecutionReport | undefined) ??
      null);
  const maigretSiteResults = (maigretExecution?.site_results || []).filter((site) => {
    if (maigretStatusFilter !== "all") {
      if (maigretStatusFilter === "issues") {
        if (
          !["blocked", "rate_limited", "timeout", "unavailable", "error"].includes(
            site.status
          )
        ) {
          return false;
        }
      } else if (site.status !== maigretStatusFilter) {
        return false;
      }
    }
    const q = maigretSiteSearch.trim().toLowerCase();
    if (
      q &&
      !site.site_name.toLowerCase().includes(q) &&
      !site.category.toLowerCase().includes(q) &&
      !site.source_id.toLowerCase().includes(q)
    ) {
      return false;
    }
    return true;
  });
  const maigretPageSize = 15;
  const maigretTotalPages = Math.max(
    1,
    Math.ceil(maigretSiteResults.length / maigretPageSize)
  );
  const safeMaigretPage = Math.min(maigretPage, maigretTotalPages);
  const visibleMaigretSites = maigretSiteResults.slice(
    (safeMaigretPage - 1) * maigretPageSize,
    safeMaigretPage * maigretPageSize
  );
  const emailRegExecution: EmailRegistrationExecutionReport | null =
    investigation.email_registration_execution ??
    ((investigation.source_executions?.find(
      (se) => se.source_id === "email.registration_engine"
    )?.response_metadata?.email_registration_execution as
      | EmailRegistrationExecutionReport
      | undefined) ??
      null);
  const rawPageSize = 12;
  const rawTotalPages = Math.max(1, Math.ceil(rawRows.length / rawPageSize));
  const safeRawPage = Math.min(rawPage, rawTotalPages);
  const visibleRawRows = rawRows.slice(
    (safeRawPage - 1) * rawPageSize,
    safeRawPage * rawPageSize
  );

  const tabs: Array<{ id: DossierTab; label: string; count: number | null }> = [
    { id: "profile", label: "Profile & Accounts", count: foundFindings.length },
    { id: "timeline", label: "Activity Timeline", count: timelineEvents.length },
    { id: "media", label: "Public Media", count: avatars.length },
    { id: "graph", label: "Link Analysis Graph", count: null },
    { id: "geo", label: "Geospatial GEOINT", count: geoPoints.length },
    { id: "raw", label: "Raw Evidence & Sources", count: findings.length },
  ];

  return (
    <section className="view on" id="v-dossier">
      <div className="ph2">
        <div>
          <span className="lbl" style={{ color: "var(--ac)" }}>
            DOSSIER
          </span>
          <h1 style={{ marginTop: 8 }}>{targetDisplay}</h1>
          <p className="m" style={{ fontSize: 12.5 }}>
            ID {investigation.id} · {sourcesChecked} sources checked (
            {eligibleSources} eligible) · {findings.length} findings ·{" "}
            {investigation.status}
          </p>
        </div>
        <div className="row">
          <button
            type="button"
            className="btn sm"
            onClick={() => void handleExport("json")}
          >
            <Icon name="download" /> JSON
          </button>
          <button
            type="button"
            className="btn sm"
            onClick={() => void handleExport("csv")}
          >
            <Icon name="download" /> CSV
          </button>
          <button
            type="button"
            className="btn sm"
            onClick={() => void handleExport("graphml")}
          >
            <Icon name="download" /> GraphML
          </button>
          <button
            type="button"
            className="btn sm pri"
            onClick={() => void handleExport("html")}
          >
            <Icon name="file" /> HTML Report
          </button>
          <select
            className="inp"
            style={{ width: 112, padding: "5px 8px", fontSize: 12 }}
            value={tlpLevel}
            onChange={(e) =>
              setTlpLevel(e.target.value as "WHITE" | "GREEN" | "AMBER" | "RED")
            }
            aria-label="TLP classification marking"
          >
            <option value="WHITE">TLP:WHITE</option>
            <option value="GREEN">TLP:GREEN</option>
            <option value="AMBER">TLP:AMBER</option>
            <option value="RED">TLP:RED</option>
          </select>
          <button
            type="button"
            className="btn sm"
            onClick={() => void handleExport("pdf")}
          >
            <Icon name="download" /> PDF
          </button>
          <button
            type="button"
            className="btn sm"
            onClick={() => void handleExport("evidence_zip")}
          >
            <Icon name="download" /> Evidence ZIP
          </button>
        </div>
      </div>

      <div className="tabs">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            className={tab === t.id ? "on" : ""}
            onClick={() => setTab(t.id)}
          >
            {t.label}
            {t.count !== null && <span className="n">{t.count}</span>}
          </button>
        ))}
      </div>

      {tab === "profile" && (
        <div>
          {investigation.unified_profile?.executive_synthesis && (
            <div className="pan" style={{ marginBottom: 22 }}>
              <div className="ph">
                <h3>Executive Intelligence Brief</h3>
                <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                  <span className="tag ok">
                    {investigation.unified_profile.executive_synthesis.actionable_signals} High Signal
                  </span>
                  <span className="tag">
                    {investigation.unified_profile.executive_synthesis.noise_suppressed} Noise Suppressed
                  </span>
                  <span className="tag ac">
                    SNR {investigation.unified_profile.executive_synthesis.signal_to_noise_pct}%
                  </span>
                </div>
              </div>
              <div className="pb" style={{ display: "grid", gap: 14 }}>
                {investigation.unified_profile.executive_synthesis.risk_alerts.length > 0 && (
                  <div style={{ display: "grid", gap: 6 }}>
                    <span className="lbl">Priority Risk &amp; Exposure Alerts</span>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                      {investigation.unified_profile.executive_synthesis.risk_alerts.map(
                        (al, idx) => (
                          <span key={`${al.source}-${idx}`} className="tag warn" title={al.detail}>
                            {al.title} ({al.source})
                          </span>
                        ),
                      )}
                    </div>
                  </div>
                )}

                {(investigation.unified_profile.executive_synthesis.identity_anchors.emails.length >
                  0 ||
                  investigation.unified_profile.executive_synthesis.identity_anchors.phones.length >
                    0 ||
                  investigation.unified_profile.executive_synthesis.identity_anchors.domains
                    .length > 0 ||
                  investigation.unified_profile.executive_synthesis.identity_anchors.immutable_ids
                    .length > 0) && (
                  <div style={{ display: "grid", gap: 6 }}>
                    <span className="lbl">Verified Golden Identity Anchors</span>
                    <div style={{ display: "flex", gap: 8, flexWrap: "wrap", fontSize: 12 }}>
                      {investigation.unified_profile.executive_synthesis.identity_anchors.emails.map(
                        (em) => (
                          <span key={`ae-${em}`} className="tag ok">
                            Email: {em}
                          </span>
                        ),
                      )}
                      {investigation.unified_profile.executive_synthesis.identity_anchors.phones.map(
                        (ph) => (
                          <span key={`ap-${ph}`} className="tag ok">
                            Phone: {ph}
                          </span>
                        ),
                      )}
                      {investigation.unified_profile.executive_synthesis.identity_anchors.domains.map(
                        (dm) => (
                          <span key={`ad-${dm}`} className="tag">
                            Domain: {dm}
                          </span>
                        ),
                      )}
                      {investigation.unified_profile.executive_synthesis.identity_anchors.immutable_ids.map(
                        (idv) => (
                          <span key={`ai-${idv}`} className="tag ac">
                            ID: {idv}
                          </span>
                        ),
                      )}
                    </div>
                  </div>
                )}

                {investigation.unified_profile.executive_synthesis.top_highlights.length > 0 && (
                  <div className="tw">
                    <table>
                      <thead>
                        <tr>
                          <th>Signal</th>
                          <th>Source</th>
                          <th>Golden Highlight</th>
                          <th>Hop</th>
                          <th>Evidence</th>
                        </tr>
                      </thead>
                      <tbody>
                        {investigation.unified_profile.executive_synthesis.top_highlights.map(
                          (hl, idx) => (
                            <tr key={`${hl.finding_id || hl.title}-${idx}`}>
                              <td>
                                <span
                                  className={`tag ${hl.tier === "critical" ? "warn" : hl.tier === "high" ? "ok" : ""}`}
                                >
                                  {hl.tier.toUpperCase()} · {hl.score}
                                </span>
                              </td>
                              <td>
                                <b>{hl.source_name}</b>
                              </td>
                              <td style={{ fontSize: 12.5 }}>{hl.title}</td>
                              <td>
                                <span className="tag">
                                  {hl.pivot_depth > 0 ? `Hop ${hl.pivot_depth}` : "Root"}
                                </span>
                              </td>
                              <td style={{ fontSize: 12 }}>
                                {hl.url && hl.url.startsWith("http") ? (
                                  <a href={hl.url} target="_blank" rel="noreferrer">
                                    Open Source
                                  </a>
                                ) : (
                                  <span className="mut">{hl.summary.slice(0, 70)}</span>
                                )}
                              </td>
                            </tr>
                          ),
                        )}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {(investigation.unified_profile?.opsec_assessment?.exposures_detected ?? 0) > 0 && (
            <div className="pan" style={{ marginBottom: 22 }}>
              <div className="ph">
                <h3>Defensive OPSEC &amp; Exposure Remediation Plan</h3>
                <div className="row" style={{ gap: 8 }}>
                  <span
                    className={`tag ${
                      ["D", "F"].includes(
                        investigation.unified_profile?.opsec_assessment?.opsec_grade || "",
                      )
                        ? "warn"
                        : "ok"
                    }`}
                  >
                    OPSEC Grade: {investigation.unified_profile?.opsec_assessment?.opsec_grade}
                  </span>
                  <span className="tag">
                    Exposure: {investigation.unified_profile?.opsec_assessment?.exposure_score}/100
                  </span>
                </div>
              </div>
              <div className="pb" style={{ display: "grid", gap: 10 }}>
                {(investigation.unified_profile?.opsec_assessment?.remediation_plan || []).map(
                  (item) => (
                    <div
                      key={`opsec-${item.step}`}
                      className="card"
                      style={{ padding: 12, display: "grid", gap: 6, fontSize: 12.5 }}
                    >
                      <div className="row" style={{ justifyContent: "space-between", gap: 8 }}>
                        <b>
                          #{item.step}. {item.title}
                        </b>
                        <div className="row" style={{ gap: 6 }}>
                          <span
                            className={`tag ${item.priority === "P0" || item.priority === "P1" ? "warn" : ""}`}
                          >
                            {item.priority}
                          </span>
                          <span className="tag">{item.category}</span>
                        </div>
                      </div>
                      <div className="mut">{item.evidence_summary}</div>
                      <ul style={{ margin: "2px 0 0 18px", padding: 0, display: "grid", gap: 3 }}>
                        {item.action_steps.map((act, idx) => (
                          <li key={idx}>{act}</li>
                        ))}
                      </ul>
                    </div>
                  ),
                )}
              </div>
            </div>
          )}

          <div className="pan" style={{ marginBottom: 22 }}>
            <div className="sum sum4" style={{ border: 0 }}>
              <div>
                <span className="lbl">Accounts found</span>
                <b style={{ color: "var(--ok)" }}>{foundFindings.length}</b>
              </div>
              <div>
                <span className="lbl">Sources checked</span>
                <b>{sourcesChecked}</b>
              </div>
              <div>
                <span className="lbl">Needs review</span>
                <b style={{ color: "var(--warn)" }}>{reviewCount}</b>
              </div>
              <div>
                <span className="lbl">High confidence</span>
                <b>{highConfCount}</b>
              </div>
            </div>
          </div>

          {investigation.unified_profile &&
            (investigation.unified_profile.biographies.length > 0 ||
              investigation.unified_profile.locations.length > 0 ||
              investigation.unified_profile.websites_and_social.length > 0 ||
              (investigation.unified_profile.languages || []).length > 0 ||
              (investigation.unified_profile.countries || []).length > 0 ||
              (investigation.unified_profile.external_user_ids || []).length > 0 ||
              investigation.unified_profile.accounts.some(
                (a) => (a.public_emails || []).length > 0
              )) && (
              <div className="pan" style={{ marginBottom: 22 }}>
                <div className="ph">
                  <h3>Public Profile Metadata &amp; Contact References</h3>
                  <span className="tag ac">Evidence-Backed</span>
                </div>
                <div className="pb">
                  <dl className="kv">
                    {investigation.unified_profile.primary_display_name && (
                      <>
                        <dt>Primary display name</dt>
                        <dd>
                          {investigation.unified_profile.primary_display_name}
                        </dd>
                      </>
                    )}
                    {investigation.unified_profile.biographies.length > 0 && (
                      <>
                        <dt>Biographies</dt>
                        <dd>
                          {investigation.unified_profile.biographies
                            .map((b) => `${b.value} (${b.source_platform})`)
                            .join(" · ")}
                        </dd>
                      </>
                    )}
                    {investigation.unified_profile.locations.length > 0 && (
                      <>
                        <dt>Declared locations</dt>
                        <dd>
                          {investigation.unified_profile.locations
                            .map((l) => `${l.value} (${l.source_platform})`)
                            .join(" · ")}
                        </dd>
                      </>
                    )}
                    {investigation.unified_profile.websites_and_social.length >
                      0 && (
                      <>
                        <dt>Websites &amp; links</dt>
                        <dd className="m" style={{ fontSize: 12 }}>
                          {investigation.unified_profile.websites_and_social
                            .map((w) => w.value)
                            .join(" · ")}
                        </dd>
                      </>
                    )}
                    {(investigation.unified_profile.external_user_ids || [])
                      .length > 0 && (
                      <>
                        <dt>External User IDs</dt>
                        <dd className="m" style={{ fontSize: 12 }}>
                          {(investigation.unified_profile.external_user_ids || [])
                            .map((u) => `${u.value} (${u.source_platform})`)
                            .join(" · ")}
                        </dd>
                      </>
                    )}
                    {(investigation.unified_profile.languages || []).length >
                      0 && (
                      <>
                        <dt>Observed languages</dt>
                        <dd className="m" style={{ fontSize: 12 }}>
                          {(investigation.unified_profile.languages || [])
                            .map((l) => `${l.value} (${l.source_platform})`)
                            .join(" · ")}
                        </dd>
                      </>
                    )}
                    {(investigation.unified_profile.countries || []).length >
                      0 && (
                      <>
                        <dt>Observed countries</dt>
                        <dd className="m" style={{ fontSize: 12 }}>
                          {(investigation.unified_profile.countries || [])
                            .map((c) => `${c.value} (${c.source_platform})`)
                            .join(" · ")}
                        </dd>
                      </>
                    )}
                    {investigation.unified_profile.accounts.some(
                      (a) => (a.public_emails || []).length > 0
                    ) && (
                      <>
                        <dt>Public contact refs</dt>
                        <dd className="m" style={{ fontSize: 12 }}>
                          {investigation.unified_profile.accounts
                            .flatMap((a) => a.public_emails || [])
                            .map((e) => e.email)
                            .filter(Boolean)
                            .slice(0, 6)
                            .join(" · ")}
                        </dd>
                      </>
                    )}
                  </dl>
                </div>
              </div>
            )}

          {/* Organized Dossier Section Switcher — prevents endless vertical scrolling */}
          <div
            className="row"
            style={{
              gap: 8,
              marginBottom: 16,
              flexWrap: "wrap",
              alignItems: "center",
              justifyContent: "space-between",
            }}
          >
            <div className="seg" style={{ width: "auto" }}>
              <button
                type="button"
                className={overviewSubTab === "verified" ? "on" : ""}
                onClick={() => setOverviewSubTab("verified")}
              >
                Verified Profiles ({verifiedFindings.length})
              </button>
              <button
                type="button"
                className={overviewSubTab === "candidates" ? "on" : ""}
                onClick={() => setOverviewSubTab("candidates")}
              >
                Candidates ({candidateFindings.length})
              </button>
              <button
                type="button"
                className={overviewSubTab === "analysis" ? "on" : ""}
                onClick={() => setOverviewSubTab("analysis")}
              >
                Deep Analysis &amp; Pivots
              </button>
            </div>
          </div>

          {overviewSubTab === "verified" && (() => {
            const catCounts = new Map<string, number>();
            const enrichedVerified = verifiedFindings.map((f) => {
              const cat =
                moduleCategoryMap.get(f.module_id) ||
                mapToReferenceCategory(
                  typeof f.data?.category === "string" ? f.data.category : undefined,
                  f.target_type
                );
              catCounts.set(cat, (catCounts.get(cat) || 0) + 1);
              return { f, cat };
            });
            const q = verifiedSearch.trim().toLowerCase();
            const filteredVerified = enrichedVerified.filter(({ f, cat }) => {
              if (verifiedCategory !== "All" && cat !== verifiedCategory) return false;
              if (!q) return true;
              const hay = `${f.source_name} ${f.matched_identifier || ""} ${f.title || ""} ${f.evidence || ""} ${String(f.data?.display_name || "")}`.toLowerCase();
              return hay.includes(q);
            });
            const vPageSize = 12;
            const vTotalPages = Math.max(1, Math.ceil(filteredVerified.length / vPageSize));
            const vSafePage = Math.min(verifiedPage, vTotalPages);
            const vSlice = filteredVerified.slice((vSafePage - 1) * vPageSize, vSafePage * vPageSize);

            return (
              <div className="pan">
                <div className="ph" style={{ flexWrap: "wrap", gap: 10 }}>
                  <div className="row" style={{ gap: 10 }}>
                    <h3>Verified Profiles</h3>
                    <span className="tag ok">{filteredVerified.length} verified</span>
                  </div>
                  <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                    <input
                      className="in"
                      style={{ width: 220, height: 32, fontSize: 12.5 }}
                      placeholder="Filter platform, handle, bio..."
                      value={verifiedSearch}
                      onChange={(e) => {
                        setVerifiedSearch(e.target.value);
                        setVerifiedPage(1);
                      }}
                    />
                    <div className="seg" style={{ width: "auto" }}>
                      <button
                        type="button"
                        className={verifiedView === "cards" ? "on" : ""}
                        onClick={() => setVerifiedView("cards")}
                      >
                        Cards
                      </button>
                      <button
                        type="button"
                        className={verifiedView === "table" ? "on" : ""}
                        onClick={() => setVerifiedView("table")}
                      >
                        Table
                      </button>
                    </div>
                  </div>
                </div>

                {/* Category Filter Pills */}
                {catCounts.size > 1 && (
                  <div
                    className="row"
                    style={{
                      gap: 6,
                      flexWrap: "wrap",
                      padding: "10px 18px",
                      borderBottom: "1px solid var(--line)",
                    }}
                  >
                    <button
                      type="button"
                      className={`chip ${verifiedCategory === "All" ? "on" : ""}`}
                      onClick={() => {
                        setVerifiedCategory("All");
                        setVerifiedPage(1);
                      }}
                    >
                      All ({verifiedFindings.length})
                    </button>
                    {Array.from(catCounts.entries())
                      .sort((a, b) => b[1] - a[1])
                      .map(([catName, cnt]) => (
                        <button
                          key={catName}
                          type="button"
                          className={`chip ${verifiedCategory === catName ? "on" : ""}`}
                          onClick={() => {
                            setVerifiedCategory(catName);
                            setVerifiedPage(1);
                          }}
                        >
                          {catName} ({cnt})
                        </button>
                      ))}
                  </div>
                )}

                {vSlice.length === 0 ? (
                  <div className="mut" style={{ textAlign: "center", padding: 28 }}>
                    No verified profile hits match this filter.
                  </div>
                ) : verifiedView === "cards" ? (
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(auto-fill, minmax(310px, 1fr))",
                      gap: 12,
                      padding: 16,
                    }}
                  >
                    {vSlice.map(({ f, cat }) => {
                      const d = (f.data && typeof f.data === "object" ? f.data : {}) as Record<string, unknown>;
                      const url =
                        (typeof d.profile_url === "string" && !d.profile_url.includes("api.github.com")
                          ? d.profile_url
                          : f.profile_url || f.public_evidence_url || f.source_url) || "";
                      const disp =
                        typeof d.display_name === "string" && d.display_name.trim() && d.display_name !== "undefined"
                          ? d.display_name.trim()
                          : "";
                      const bio =
                        typeof d.bio === "string" && d.bio.trim() ? d.bio.trim() : "";
                      const avatar =
                        typeof d.avatar_url === "string" && d.avatar_url.startsWith("http")
                          ? d.avatar_url
                          : null;
                      return (
                        <div
                          key={f.id}
                          onClick={() => onSelectFinding(f)}
                          style={{
                            background: "var(--pan2)",
                            border: "1px solid var(--line)",
                            borderRadius: 10,
                            padding: 14,
                            cursor: "pointer",
                            display: "grid",
                            gap: 8,
                            transition: "border-color 0.15s",
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
                            {avatar ? (
                              <img
                                src={avatar}
                                alt=""
                                onError={(e) => {
                                  (e.currentTarget as HTMLImageElement).style.display = "none";
                                }}
                                style={{
                                  width: 38,
                                  height: 38,
                                  borderRadius: "50%",
                                  objectFit: "cover",
                                  border: "1px solid var(--line2)",
                                  flexShrink: 0,
                                }}
                              />
                            ) : (
                              <SourceFavicon
                                url={url}
                                fallbackUrl={f.source_url}
                                name={f.source_name}
                                color={CATEGORY_COLOR_MAP[cat] || "#2dd4bf"}
                                size={28}
                              />
                            )}
                            <div style={{ minWidth: 0, flex: 1 }}>
                              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                                <b
                                  style={{
                                    fontSize: 13.5,
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap",
                                  }}
                                >
                                  {f.source_name}
                                </b>
                                <span className="st st-found" style={{ fontSize: 10 }}>
                                  {f.confidence}
                                </span>
                              </div>
                              <div
                                className="m mut"
                                style={{
                                  fontSize: 11.5,
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {disp ? `${disp} · ` : ""}
                                {f.matched_identifier || targetDisplay}
                              </div>
                            </div>
                          </div>

                          {bio && (
                            <div
                              className="mut"
                              style={{
                                fontSize: 12,
                                lineHeight: 1.45,
                                display: "-webkit-box",
                                WebkitLineClamp: 2,
                                WebkitBoxOrient: "vertical",
                                overflow: "hidden",
                              }}
                            >
                              {bio}
                            </div>
                          )}

                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: 8,
                              paddingTop: 6,
                              borderTop: "1px solid var(--line)",
                              fontSize: 11.5,
                            }}
                          >
                            <span className="mut">
                              <span
                                className="cdot"
                                style={{
                                  background: CATEGORY_COLOR_MAP[cat] || "#60a5fa",
                                  marginRight: 5,
                                }}
                              />
                              {cat}
                            </span>
                            {url.startsWith("http") && (
                              <a
                                href={url}
                                target="_blank"
                                rel="noreferrer"
                                onClick={(e) => e.stopPropagation()}
                                className="m"
                                style={{ fontSize: 11 }}
                              >
                                Open ↗
                              </a>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div className="tw">
                    <table>
                      <thead>
                        <tr>
                          <th>Platform</th>
                          <th>Handle &amp; Details</th>
                          <th>Category</th>
                          <th>Profile URL</th>
                          <th>Confidence</th>
                          <th />
                        </tr>
                      </thead>
                      <tbody>
                        {vSlice.map(({ f, cat }) => {
                          const url =
                            f.profile_url ||
                            f.public_evidence_url ||
                            f.source_url ||
                            "—";
                          const disp =
                            typeof f.data?.display_name === "string" && f.data.display_name !== "undefined"
                              ? f.data.display_name
                              : "";
                          return (
                            <tr
                              key={f.id}
                              className="click"
                              onClick={() => onSelectFinding(f)}
                            >
                              <td>
                                <SourceFavicon
                                  url={f.profile_url || f.public_evidence_url}
                                  fallbackUrl={f.source_url}
                                  name={f.source_name}
                                  color={CATEGORY_COLOR_MAP[cat] || "#2dd4bf"}
                                  size={22}
                                  showDomain
                                />
                              </td>
                              <td>
                                <code>
                                  {f.matched_identifier || targetDisplay}
                                </code>
                                {disp && <small style={{ marginLeft: 6 }}>{disp}</small>}
                              </td>
                              <td>
                                <span
                                  className="cdot"
                                  style={{
                                    background:
                                      CATEGORY_COLOR_MAP[cat] || "#60a5fa",
                                  }}
                                />
                                {cat}
                              </td>
                              <td
                                className="m mut"
                                style={{
                                  fontSize: 12,
                                  maxWidth: 260,
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {url.startsWith("http") ? (
                                  <a
                                    href={url}
                                    target="_blank"
                                    rel="noreferrer"
                                    onClick={(e) => e.stopPropagation()}
                                  >
                                    {url.replace(/^https?:\/\//, "")}
                                  </a>
                                ) : (
                                  url
                                )}
                              </td>
                              <td>
                                <span className="st st-found">{f.confidence}</span>
                              </td>
                              <td>
                                <Icon name="chev" className="ic dim" />
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}

                {filteredVerified.length > vPageSize && (
                  <div className="pg">
                    <span>
                      Showing {(vSafePage - 1) * vPageSize + 1}–
                      {Math.min(vSafePage * vPageSize, filteredVerified.length)} of{" "}
                      {filteredVerified.length} verified profiles
                    </span>
                    <div className="b">
                      <button
                        type="button"
                        disabled={vSafePage <= 1}
                        onClick={() => setVerifiedPage((p) => Math.max(1, p - 1))}
                      >
                        Prev
                      </button>
                      <button type="button" className="on">
                        {vSafePage} / {vTotalPages}
                      </button>
                      <button
                        type="button"
                        disabled={vSafePage >= vTotalPages}
                        onClick={() => setVerifiedPage((p) => Math.min(vTotalPages, p + 1))}
                      >
                        Next
                      </button>
                    </div>
                  </div>
                )}
              </div>
            );
          })()}

          {overviewSubTab === "candidates" && (() => {
            const cq = candidateSearch.trim().toLowerCase();
            const filteredCands = candidateFindings.filter((f) => {
              if (!cq) return true;
              const hay = `${f.source_name} ${f.matched_identifier || ""} ${f.title || ""} ${f.evidence || ""}`.toLowerCase();
              return hay.includes(cq);
            });
            const cPageSize = 12;
            const cTotalPages = Math.max(1, Math.ceil(filteredCands.length / cPageSize));
            const cSafePage = Math.min(candidatePage, cTotalPages);
            const cSlice = filteredCands.slice((cSafePage - 1) * cPageSize, cSafePage * cPageSize);

            return (
              <div className="pan">
                <div className="ph" style={{ flexWrap: "wrap", gap: 10 }}>
                  <div className="row" style={{ gap: 10 }}>
                    <h3>Candidate &amp; Unverified Profiles</h3>
                    <span className="tag warn">{filteredCands.length} candidates</span>
                  </div>
                  <input
                    className="in"
                    style={{ width: 220, height: 32, fontSize: 12.5 }}
                    placeholder="Filter candidates..."
                    value={candidateSearch}
                    onChange={(e) => {
                      setCandidateSearch(e.target.value);
                      setCandidatePage(1);
                    }}
                  />
                </div>
                <div className="tw">
                  <table>
                    <thead>
                      <tr>
                        <th>Platform</th>
                        <th>Handle</th>
                        <th>Category</th>
                        <th>Profile URL</th>
                        <th>Confidence</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {cSlice.length === 0 ? (
                        <tr>
                          <td colSpan={6} className="mut" style={{ textAlign: "center", padding: 24 }}>
                            No candidate profiles match this filter.
                          </td>
                        </tr>
                      ) : (
                        cSlice.map((f) => {
                          const cat =
                            moduleCategoryMap.get(f.module_id) ||
                            mapToReferenceCategory(
                              typeof f.data?.category === "string"
                                ? f.data.category
                                : undefined,
                              f.target_type
                            );
                          const url =
                            f.profile_url ||
                            f.public_evidence_url ||
                            f.source_url ||
                            "—";
                          return (
                            <tr
                              key={f.id}
                              className="click"
                              onClick={() => onSelectFinding(f)}
                            >
                              <td>
                                <SourceFavicon
                                  url={f.profile_url || f.public_evidence_url}
                                  fallbackUrl={f.source_url}
                                  name={f.source_name}
                                  color={CATEGORY_COLOR_MAP[cat] || "#2dd4bf"}
                                  size={22}
                                  showDomain
                                />
                              </td>
                              <td>
                                <code>{f.matched_identifier || targetDisplay}</code>
                              </td>
                              <td>
                                <span
                                  className="cdot"
                                  style={{
                                    background: CATEGORY_COLOR_MAP[cat] || "#60a5fa",
                                  }}
                                />
                                {cat}
                              </td>
                              <td
                                className="m mut"
                                style={{
                                  fontSize: 12,
                                  maxWidth: 260,
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {url.replace(/^https?:\/\//, "")}
                              </td>
                              <td>
                                <span className="st st-unknown">{f.confidence}</span>
                              </td>
                              <td>
                                <Icon name="chev" className="ic dim" />
                              </td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>
                {filteredCands.length > cPageSize && (
                  <div className="pg">
                    <span>
                      Showing {(cSafePage - 1) * cPageSize + 1}–
                      {Math.min(cSafePage * cPageSize, filteredCands.length)} of{" "}
                      {filteredCands.length} candidates
                    </span>
                    <div className="b">
                      <button
                        type="button"
                        disabled={cSafePage <= 1}
                        onClick={() => setCandidatePage((p) => Math.max(1, p - 1))}
                      >
                        Prev
                      </button>
                      <button type="button" className="on">
                        {cSafePage} / {cTotalPages}
                      </button>
                      <button
                        type="button"
                        disabled={cSafePage >= cTotalPages}
                        onClick={() => setCandidatePage((p) => Math.min(cTotalPages, p + 1))}
                      >
                        Next
                      </button>
                    </div>
                  </div>
                )}
              </div>
            );
          })()}

          {overviewSubTab === "analysis" && (
            <>

          {findings.some((f) => f.module_id === "phone.messaging_caller_id") && (
            <div className="pan" style={{ marginTop: 22 }}>
              <div className="ph">
                <h3>Messaging Apps &amp; Caller ID Bridge</h3>
                <span className="tag ac">Phone Intelligence</span>
              </div>
              <div className="pb" style={{ display: "grid", gap: 10 }}>
                {findings
                  .filter((f) => f.module_id === "phone.messaging_caller_id")
                  .map((f) => {
                    const apps = (f.data?.messaging_apps || {}) as Record<
                      string,
                      { status?: string; url?: string; display_name?: string; username?: string }
                    >;
                    return (
                      <div key={f.id} style={{ display: "grid", gap: 8 }}>
                        <div className="m" style={{ fontSize: 12 }}>
                          {f.evidence}
                        </div>
                        <div className="chips">
                          {Object.entries(apps).map(([appName, info]) => (
                            <a
                              key={appName}
                              href={info.url || "#"}
                              target="_blank"
                              rel="noreferrer"
                              className="chip on"
                            >
                              {appName}: {info.status}
                              {info.username ? ` (@${info.username})` : ""}
                            </a>
                          ))}
                        </div>
                      </div>
                    );
                  })}
              </div>
            </div>
          )}

          <div className="pan" style={{ marginTop: 22 }}>
            <div className="ph">
              <h3>Linguistic Stylometry &amp; Writing Style Correlation</h3>
              <span className="tag">
                {investigation.unified_profile?.stylometry_analysis?.platforms_analyzed ?? 0}{" "}
                bio corpora analyzed
              </span>
            </div>
            <div className="pb" style={{ display: "grid", gap: 14 }}>
              {(investigation.unified_profile?.stylometry_analysis?.pairwise_comparisons || [])
                .length > 0 && (
                <div className="tw">
                  <table>
                    <thead>
                      <tr>
                        <th>Account Pair</th>
                        <th>Similarity</th>
                        <th>3-Gram</th>
                        <th>Shared Vocabulary</th>
                        <th>Assessment</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(
                        investigation.unified_profile?.stylometry_analysis
                          ?.pairwise_comparisons || []
                      ).map((cmp, idx) => (
                        <tr key={idx}>
                          <td>
                            <b>{cmp.platform_a}</b> ↔ <b>{cmp.platform_b}</b>
                          </td>
                          <td className="m">{Math.round(cmp.composite_similarity * 100)}%</td>
                          <td className="m">{Math.round(cmp.char_3gram_cosine * 100)}%</td>
                          <td className="m mut" style={{ fontSize: 11 }}>
                            {cmp.shared_tokens.join(", ") || "—"}
                          </td>
                          <td>
                            <span className="tag">{cmp.verdict}</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <div style={{ display: "grid", gap: 8 }}>
                <span className="lbl">Interactive Stylometry Comparator (Any Two Bios / Posts)</span>
                <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
                  <input
                    className="inp"
                    style={{ flex: "1 1 220px" }}
                    value={styTextA}
                    onChange={(e) => setStyTextA(e.target.value)}
                    placeholder="Account A bio or post text..."
                  />
                  <input
                    className="inp"
                    style={{ flex: "1 1 220px" }}
                    value={styTextB}
                    onChange={(e) => setStyTextB(e.target.value)}
                    placeholder="Account B bio or post text..."
                  />
                  <button
                    type="button"
                    className="btn sm pri"
                    onClick={() => {
                      if (!styTextA.trim() || !styTextB.trim()) return;
                      api.analytics
                        .stylometry(styTextA, styTextB)
                        .then((r) => setStyCompareResult(r))
                        .catch((err) => onToast((err as Error).message));
                    }}
                  >
                    Compare Style
                  </button>
                </div>
                {styCompareResult && (
                  <div className="m" style={{ fontSize: 12 }}>
                    Score: <b>{Math.round(styCompareResult.composite_similarity * 100)}%</b> ·{" "}
                    {styCompareResult.verdict} (3-gram:{" "}
                    {Math.round(styCompareResult.char_3gram_cosine * 100)}%, token overlap:{" "}
                    {Math.round(styCompareResult.token_jaccard * 100)}%
                    {styCompareResult.shared_tokens.length > 0
                      ? `, shared: ${styCompareResult.shared_tokens.join(", ")}`
                      : ""}
                    )
                  </div>
                )}
              </div>
            </div>
          </div>

          {(investigation.unified_profile?.visual_osint?.avatar_count ?? 0) > 0 && (
            <div className="pan" style={{ marginTop: 22 }}>
              <div className="ph">
                <h3>Visual OSINT &amp; Avatar pHash Clustering</h3>
                <div className="row" style={{ gap: 8 }}>
                  <span className="tag">
                    {investigation.unified_profile?.visual_osint?.avatar_count ?? 0} avatars
                  </span>
                  <button
                    className="btn"
                    type="button"
                    disabled={visualClusterBusy}
                    onClick={() => {
                      const avatars =
                        investigation.unified_profile?.visual_osint?.avatars || [];
                      if (!avatars.length) return;
                      setVisualClusterBusy(true);
                      api.analytics
                        .visualCluster(
                          avatars.map((a) => ({ platform: a.platform, url: a.url })),
                        )
                        .then((res) => setVisualClusters(res))
                        .catch((err) => onToast((err as Error).message))
                        .finally(() => setVisualClusterBusy(false));
                    }}
                  >
                    {visualClusterBusy ? "Clustering..." : "Cluster Avatars (dHash)"}
                  </button>
                </div>
              </div>
              <div className="pb" style={{ display: "grid", gap: 12 }}>
                {visualClusters && (
                  <div className="m" style={{ fontSize: 12 }}>
                    Analyzed <b>{visualClusters.analyzed_count}</b> avatars into{" "}
                    <b>{visualClusters.cluster_count}</b> visual cluster(s) (
                    <b>{visualClusters.cross_platform_matches}</b> cross-platform pHash match(es))
                    <div style={{ display: "grid", gap: 6, marginTop: 8 }}>
                      {visualClusters.clusters.map((cl) => (
                        <div key={cl.cluster_id} style={{ fontSize: 12 }}>
                          <span className="tag">{cl.member_count}x</span>{" "}
                          <b>{cl.platforms.join(", ")}</b> · dHash{" "}
                          <code>{cl.representative_dhash}</code>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
                  {(investigation.unified_profile?.visual_osint?.avatars || [])
                    .slice(0, 8)
                    .map((av) => (
                      <div
                        key={av.url}
                        className="card"
                        style={{
                          padding: 10,
                          minWidth: 200,
                          display: "grid",
                          gap: 6,
                          fontSize: 12,
                        }}
                      >
                        <b>{av.platform}</b>
                        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                          <a
                            href={av.reverse_search_links.yandex_images}
                            target="_blank"
                            rel="noreferrer"
                          >
                            Yandex
                          </a>
                          <a
                            href={av.reverse_search_links.google_lens}
                            target="_blank"
                            rel="noreferrer"
                          >
                            Google Lens
                          </a>
                          <a
                            href={av.reverse_search_links.bing_visual}
                            target="_blank"
                            rel="noreferrer"
                          >
                            Bing
                          </a>
                          <a
                            href={av.reverse_search_links.tineye}
                            target="_blank"
                            rel="noreferrer"
                          >
                            TinEye
                          </a>
                        </div>
                      </div>
                    ))}
                </div>
              </div>
            </div>
          )}

          {(investigation.unified_profile?.pivot_trace?.total_pivoted_entities ?? 0) > 0 && (
            <div className="pan" style={{ marginTop: 22 }}>
              <div className="ph">
                <h3>Multi-Hop Recursive Pivot Chain</h3>
                <span className="tag ok">
                  Depth {investigation.unified_profile?.pivot_trace?.max_hop_reached ?? 0} ·{" "}
                  {investigation.unified_profile?.pivot_trace?.total_pivoted_entities ?? 0} pivoted entities ·{" "}
                  {investigation.unified_profile?.pivot_trace?.total_pivot_findings ?? 0} findings
                </span>
              </div>
              <div className="tw">
                <table>
                  <thead>
                    <tr>
                      <th>Hop</th>
                      <th>Source</th>
                      <th>Pivoted Target</th>
                      <th>Type</th>
                      <th>Reason / Discovery Module</th>
                      <th>Findings</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(investigation.unified_profile?.pivot_trace?.hops || []).map((h, idx) => (
                      <tr key={`${h.hop}-${h.target_type}-${h.target_value}-${idx}`}>
                        <td>
                          <span className="tag">Hop {h.hop}</span>
                        </td>
                        <td className="m">{h.from_value || "Root"}</td>
                        <td className="m">
                          <b>{h.target_value}</b>
                        </td>
                        <td>
                          <span className="tag">{h.target_type}</span>
                        </td>
                        <td style={{ fontSize: 12 }}>{h.reason}</td>
                        <td>
                          <span className="st st-found">{h.findings_discovered}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {(investigation.unified_profile?.handle_age_analysis?.accounts_with_creation_date ?? 0) >
            0 && (
            <div className="pan" style={{ marginTop: 22 }}>
              <div className="ph">
                <h3>Handle Age Timeline &amp; Squatting Detector</h3>
                <span className="tag">
                  Span: {investigation.unified_profile?.handle_age_analysis?.adoption_span_years ?? 0} yrs
                </span>
              </div>
              <div className="pb" style={{ display: "grid", gap: 10, fontSize: 12.5 }}>
                <div>
                  Earliest:{" "}
                  <b>{investigation.unified_profile?.handle_age_analysis?.earliest_platform}</b> (
                  {investigation.unified_profile?.handle_age_analysis?.earliest_created_at?.slice(0, 10)}) ·
                  Latest:{" "}
                  <b>{investigation.unified_profile?.handle_age_analysis?.latest_platform}</b> (
                  {investigation.unified_profile?.handle_age_analysis?.latest_created_at?.slice(0, 10)})
                </div>
                {(investigation.unified_profile?.handle_age_analysis?.squatting_alerts || []).map(
                  (al, idx) => (
                    <div key={`${al.platform}-${idx}`} className="tag warn">
                      {al.platform}: {al.reason}
                    </div>
                  ),
                )}
              </div>
            </div>
          )}

          {(investigation.unified_profile?.person_clusters?.distinct_person_clusters ?? 0) > 1 && (
            <div className="pan" style={{ marginTop: 22 }}>
              <div className="ph">
                <h3>Name Disambiguation &amp; Candidate Person Clusters</h3>
                <span className="tag">
                  {investigation.unified_profile?.person_clusters?.distinct_person_clusters} distinct candidates
                </span>
              </div>
              <div className="pb" style={{ display: "grid", gap: 8, fontSize: 12.5 }}>
                {(investigation.unified_profile?.person_clusters?.clusters || []).map((cl) => (
                  <div key={cl.cluster_id} className="card" style={{ padding: 10 }}>
                    <b>{cl.label}</b> ({cl.member_count} signals · {cl.platforms.join(", ")})
                    {cl.locations.length > 0 && ` · Locations: ${cl.locations.join(", ")}`}
                    {cl.organizations.length > 0 && ` · Orgs: ${cl.organizations.join(", ")}`}
                  </div>
                ))}
              </div>
            </div>
          )}
            </>
          )}

          <div className="pan" style={{ marginTop: 22 }}>
            <div className="ph">
              <h3>Analyst Workbenches &amp; Interactive Pivot Tools</h3>
              <button
                type="button"
                className="btn sm"
                onClick={() => setShowWorkbenches((v) => !v)}
              >
                {showWorkbenches ? "Hide Workbenches" : "Open Workbenches (Social Intel · Name · Email Headers · Immutable ID)"}
              </button>
            </div>
          </div>

          {showWorkbenches && (
          <>
          <div className="g2" style={{ marginTop: 14 }}>
            <div className="pan">
              <div className="ph">
                <h3>Name Transliteration &amp; Phonetic Matcher</h3>
                <span className="tag">Soundex / Metaphone</span>
              </div>
              <div className="pb" style={{ display: "grid", gap: 8 }}>
                <div className="row" style={{ gap: 8 }}>
                  <input
                    className="in"
                    style={{ flex: 1 }}
                    placeholder="e.g. محمد يوسف or Mohamed Youssef"
                    value={nameVarInput}
                    onChange={(e) => setNameVarInput(e.target.value)}
                  />
                  <button
                    type="button"
                    className="btn sm pri"
                    onClick={() => {
                      if (!nameVarInput.trim()) return;
                      api.analytics
                        .nameVariants(nameVarInput)
                        .then((r) => setNameVarRes(r))
                        .catch((err) => onToast((err as Error).message));
                    }}
                  >
                    Generate
                  </button>
                </div>
                {nameVarRes && (
                  <div className="m" style={{ fontSize: 12, display: "grid", gap: 4 }}>
                    <div>
                      Latin: <b>{nameVarRes.latin_transliteration}</b> · Soundex:{" "}
                      <code>{nameVarRes.soundex.join(" ")}</code> · Metaphone:{" "}
                      <code>{nameVarRes.metaphone.join(" ")}</code>
                    </div>
                    <div>Variants: {nameVarRes.variants.slice(0, 8).join(" · ")}</div>
                  </div>
                )}
              </div>
            </div>

            <div className="pan">
              <div className="ph">
                <h3>Email Header &amp; .eml Forensics</h3>
                <span className="tag">SPF / DKIM / Hops</span>
              </div>
              <div className="pb" style={{ display: "grid", gap: 8 }}>
                <textarea
                  className="in"
                  rows={3}
                  placeholder="Paste raw RFC 5322 email headers (Received, From, Return-Path, Authentication-Results)..."
                  value={rawEmailHeaders}
                  onChange={(e) => setRawEmailHeaders(e.target.value)}
                />
                <button
                  type="button"
                  className="btn sm pri"
                  onClick={() => {
                    if (!rawEmailHeaders.trim()) return;
                    api.analytics
                      .emailHeaders(rawEmailHeaders)
                      .then((r) => setEmailHeaderRes(r))
                      .catch((err) => onToast((err as Error).message));
                  }}
                >
                  Analyze Headers
                </button>
                {emailHeaderRes && (
                  <div className="m" style={{ fontSize: 12, display: "grid", gap: 4 }}>
                    <div>
                      Risk: <b>{emailHeaderRes.alignment_risk.toUpperCase()}</b> · Hops:{" "}
                      <b>{emailHeaderRes.hop_count}</b> · Originating IP:{" "}
                      <code>{emailHeaderRes.originating_ip || "—"}</code>
                    </div>
                    {emailHeaderRes.spoofing_signals.length > 0 && (
                      <div className="tag warn">{emailHeaderRes.spoofing_signals.join(" | ")}</div>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>

          <div className="pan" style={{ marginTop: 22 }}>
            <div className="ph">
              <h3>Immutable User-ID Pivot (Track Renamed Accounts)</h3>
              <span className="tag">GitHub · GitLab · Reddit · Bluesky DID · Mastodon · Steam · Telegram</span>
            </div>
            <div className="pb" style={{ display: "grid", gap: 10 }}>
              <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                <select
                  className="in"
                  style={{ width: 150 }}
                  value={immPlatform}
                  onChange={(e) => setImmPlatform(e.target.value)}
                >
                  <option value="github">GitHub ID</option>
                  <option value="gitlab">GitLab ID</option>
                  <option value="reddit">Reddit t2_ID</option>
                  <option value="bluesky">Bluesky DID</option>
                  <option value="mastodon">Mastodon ID</option>
                  <option value="steam">SteamID64</option>
                  <option value="telegram">Telegram ID</option>
                </select>
                <input
                  className="in"
                  style={{ flex: 1, minWidth: 180 }}
                  placeholder="Permanent ID (e.g. 583231, did:plc:..., 76561198...)"
                  value={immUserId}
                  onChange={(e) => setImmUserId(e.target.value)}
                />
                <input
                  className="in"
                  style={{ width: 180 }}
                  placeholder="Previous handle (optional)"
                  value={immPrevHandle}
                  onChange={(e) => setImmPrevHandle(e.target.value)}
                />
                <button
                  type="button"
                  className="btn sm pri"
                  disabled={immBusy}
                  onClick={() => {
                    if (!immUserId.trim()) return;
                    setImmBusy(true);
                    api.analytics
                      .immutableIdResolve(immPlatform, immUserId, immPrevHandle.trim() || undefined)
                      .then((r) => setImmRes(r))
                      .catch((err) => onToast((err as Error).message))
                      .finally(() => setImmBusy(false));
                  }}
                >
                  {immBusy ? "Resolving..." : "Resolve Current Handle"}
                </button>
              </div>
              {immRes && (
                <div className="m" style={{ fontSize: 12 }}>
                  Status: <b>{immRes.status}</b>
                  {immRes.current_handle && (
                    <>
                      {" "}· Current Handle: <b>@{immRes.current_handle}</b>
                    </>
                  )}
                  {immRes.handle_changed && (
                    <span className="tag warn" style={{ marginLeft: 8 }}>
                      Handle Renamed!
                    </span>
                  )}
                  {immRes.profile_url && (
                    <>
                      {" "}·{" "}
                      <a href={immRes.profile_url} target="_blank" rel="noreferrer">
                        Open Profile
                      </a>
                    </>
                  )}
                  {immRes.note && ` · ${immRes.note}`}
                </div>
              )}
            </div>
          </div>

          <div className="pan" style={{ marginTop: 14 }}>
            <div className="ph">
              <h3>Social Profile Deep Intel (Facebook · Instagram · Telegram)</h3>
              <span className="tag">Authenticity · Fake Followers · Channel Relationships</span>
            </div>
            <div className="pb" style={{ display: "grid", gap: 10 }}>
              <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                {(["facebook", "instagram", "telegram"] as const).map((pl) => (
                  <button
                    key={pl}
                    type="button"
                    className={`btn sm ${socPlat === pl ? "pri" : ""}`}
                    onClick={() => setSocPlat(pl)}
                  >
                    {pl.charAt(0).toUpperCase() + pl.slice(1)}
                  </button>
                ))}
                <input
                  className="in"
                  style={{ flex: 1, minWidth: 200 }}
                  placeholder={`@${socPlat} handle or profile URL...`}
                  value={socHandle}
                  onChange={(e) => setSocHandle(e.target.value)}
                />
                <button
                  type="button"
                  className="btn sm pri"
                  disabled={socBusy}
                  onClick={() => {
                    if (!socHandle.trim()) return;
                    setSocBusy(true);
                    api.analytics
                      .socialAnalyze({
                        platform: socPlat,
                        handle_or_url: socHandle,
                        followers: socFollowers ? Number(socFollowers) : undefined,
                        following: socFollowing ? Number(socFollowing) : undefined,
                        posts: socPosts ? Number(socPosts) : undefined,
                        avg_likes: socAvgLikes ? Number(socAvgLikes) : undefined,
                      })
                      .then((r) => setSocRes(r))
                      .catch((err) => onToast((err as Error).message))
                      .finally(() => setSocBusy(false));
                  }}
                >
                  {socBusy ? "Analyzing..." : `Analyze ${socPlat}`}
                </button>
              </div>
              <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                <input
                  className="in"
                  style={{ width: 130 }}
                  placeholder="Followers (opt)"
                  value={socFollowers}
                  onChange={(e) => setSocFollowers(e.target.value)}
                />
                <input
                  className="in"
                  style={{ width: 130 }}
                  placeholder="Following (opt)"
                  value={socFollowing}
                  onChange={(e) => setSocFollowing(e.target.value)}
                />
                <input
                  className="in"
                  style={{ width: 120 }}
                  placeholder="Posts (opt)"
                  value={socPosts}
                  onChange={(e) => setSocPosts(e.target.value)}
                />
                <input
                  className="in"
                  style={{ width: 135 }}
                  placeholder="Avg Likes (opt)"
                  value={socAvgLikes}
                  onChange={(e) => setSocAvgLikes(e.target.value)}
                />
              </div>
              {socRes && (
                <div className="card" style={{ padding: 12, display: "grid", gap: 8, fontSize: 12.5 }}>
                  <div className="row" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
                    <div>
                      <b>{socRes.display_name || `@${socRes.handle}`}</b>{" "}
                      <span className="tag">{socRes.entity_kind}</span>{" "}
                      <span className="tag">{socRes.access_status}</span>
                    </div>
                    <span
                      className={`tag ${
                        socRes.authenticity.verdict === "likely_authentic" ? "ok" : "warn"
                      }`}
                    >
                      Authenticity:{" "}
                      {socRes.authenticity.authenticity_score !== null
                        ? `${socRes.authenticity.authenticity_score}/100 (${socRes.authenticity.verdict})`
                        : "Insufficient public data"}
                    </span>
                  </div>
                  {socRes.bio && <div className="mut">{socRes.bio}</div>}
                  <div className="mut" style={{ fontSize: 12 }}>
                    Followers/Subs: <b>{socRes.metrics.followers_or_subscribers ?? "—"}</b> · Following:{" "}
                    <b>{socRes.metrics.following ?? "—"}</b> · Posts: <b>{socRes.metrics.posts ?? "—"}</b>
                    {socRes.authenticity.engagement_rate_pct !== null &&
                      ` · Engagement: ${socRes.authenticity.engagement_rate_pct}%`}
                  </div>
                  {socRes.authenticity.red_flags.length > 0 && (
                    <div style={{ display: "grid", gap: 4 }}>
                      {socRes.authenticity.red_flags.map((rf, idx) => (
                        <span key={idx} className="tag warn">
                          {rf}
                        </span>
                      ))}
                    </div>
                  )}
                  {socRes.relationships.mentioned_handles.length > 0 && (
                    <div style={{ fontSize: 12 }}>
                      Mentioned Handles: <b>{socRes.relationships.mentioned_handles.map((h) => `@${h}`).join(", ")}</b>
                    </div>
                  )}
                  {Object.keys(socRes.avatar_reverse_search || {}).length > 0 && (
                    <div className="row" style={{ gap: 10, fontSize: 12 }}>
                      <span>Verify Photo:</span>
                      <a href={socRes.avatar_reverse_search.google_lens} target="_blank" rel="noreferrer">
                        Google Lens
                      </a>
                      <a href={socRes.avatar_reverse_search.yandex_images} target="_blank" rel="noreferrer">
                        Yandex
                      </a>
                      <a href={socRes.avatar_reverse_search.tineye} target="_blank" rel="noreferrer">
                        TinEye
                      </a>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
          </>
          )}
        </div>
      )}

      {tab === "timeline" && (
        <div style={{ display: "grid", gap: 22 }}>
          {investigation.unified_profile?.behavioral_analytics && (
            <div className="pan">
              <div className="ph">
                <div>
                  <h3>Behavioral 24×7 Activity Heatmap &amp; Timezone Inference</h3>
                  <span className="mut" style={{ fontSize: 12 }}>
                    {investigation.unified_profile.behavioral_analytics.has_sufficient_data
                      ? `${investigation.unified_profile.behavioral_analytics.total_events} real timestamped events analyzed`
                      : "Insufficient public timestamp events (< 4) for circadian timezone estimation"}
                  </span>
                </div>
                {investigation.unified_profile.behavioral_analytics.timezone_estimation && (
                  <span className="tag ac">
                    {
                      investigation.unified_profile.behavioral_analytics
                        .timezone_estimation.utc_offset_label
                    }{" "}
                    (inferred ·{" "}
                    {
                      investigation.unified_profile.behavioral_analytics
                        .timezone_estimation.confidence
                    }
                    )
                  </span>
                )}
              </div>
              {investigation.unified_profile.behavioral_analytics.has_sufficient_data && (
                <div className="pb" style={{ display: "grid", gap: 14 }}>
                  {investigation.unified_profile.behavioral_analytics.timezone_estimation && (
                    <div className="sum" style={{ border: 0 }}>
                      <div>
                        <span className="lbl">Estimated Timezone</span>
                        <b>
                          {
                            investigation.unified_profile.behavioral_analytics
                              .timezone_estimation.utc_offset_label
                          }
                        </b>
                      </div>
                      <div>
                        <span className="lbl">Sleep Trough (UTC)</span>
                        <b>
                          {
                            investigation.unified_profile.behavioral_analytics
                              .timezone_estimation.sleep_trough_utc
                          }
                        </b>
                      </div>
                      <div>
                        <span className="lbl">Active Window (UTC)</span>
                        <b>
                          {
                            investigation.unified_profile.behavioral_analytics
                              .timezone_estimation.active_window_utc
                          }
                        </b>
                      </div>
                      <div>
                        <span className="lbl">Peak Activity Hour</span>
                        <b>
                          {investigation.unified_profile.behavioral_analytics
                            .peak_hour_utc ?? "—"}
                          :00 UTC
                        </b>
                      </div>
                    </div>
                  )}
                  <div style={{ overflowX: "auto" }}>
                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "44px repeat(24, minmax(18px, 1fr))",
                        gap: 3,
                        fontSize: 10,
                        alignItems: "center",
                      }}
                    >
                      <span className="mut">UTC</span>
                      {Array.from({ length: 24 }, (_, h) => (
                        <span
                          key={h}
                          className="m mut"
                          style={{ textAlign: "center", fontSize: 9 }}
                        >
                          {h.toString().padStart(2, "0")}
                        </span>
                      ))}
                      {investigation.unified_profile.behavioral_analytics.matrix_7x24.map(
                        (row) => {
                          const maxCell = Math.max(
                            1,
                            ...investigation.unified_profile!.behavioral_analytics!.matrix_7x24.flatMap(
                              (r) => r.hours
                            )
                          );
                          return (
                            <React.Fragment key={row.day}>
                              <span className="m mut" style={{ fontSize: 11 }}>
                                {row.day}
                              </span>
                              {row.hours.map((cnt, hIdx) => {
                                const alpha =
                                  cnt === 0 ? 0.06 : 0.22 + 0.78 * (cnt / maxCell);
                                return (
                                  <div
                                    key={hIdx}
                                    title={`${row.day} ${hIdx.toString().padStart(2, "0")}:00 UTC — ${cnt} events`}
                                    style={{
                                      height: 16,
                                      borderRadius: 3,
                                      background:
                                        cnt === 0
                                          ? "rgba(255,255,255,0.05)"
                                          : `rgba(56, 189, 248, ${alpha.toFixed(2)})`,
                                      border: "1px solid rgba(255,255,255,0.06)",
                                    }}
                                  />
                                );
                              })}
                            </React.Fragment>
                          );
                        }
                      )}
                    </div>
                  </div>
                  {investigation.unified_profile.behavioral_analytics
                    .cross_platform_temporal_correlations.length > 0 && (
                    <div>
                      <span className="lbl" style={{ display: "block", marginBottom: 6 }}>
                        Cross-Platform Schedule Similarity
                      </span>
                      <div className="chips">
                        {investigation.unified_profile.behavioral_analytics.cross_platform_temporal_correlations.map(
                          (cp, idx) => (
                            <span key={idx} className="tag">
                              {cp.platform_a} ↔ {cp.platform_b}:{" "}
                              {Math.round(cp.cosine_similarity * 100)}% ({cp.interpretation})
                            </span>
                          )
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {(() => {
            const realTimeline = timelineEvents.filter(
              (ev) =>
                ev.title !== "first_observed" &&
                !ev.desc.startsWith("Profile discovered on ")
            );
            return (
              <div className="pan">
                <div className="ph">
                  <h3>Public Activity &amp; Relationship Timeline</h3>
                  <div className="row" style={{ gap: 8 }}>
                    <span className="tag ok">{realTimeline.length} verified events</span>
                    <span className="tag ac">UTC Chronological</span>
                  </div>
                </div>
                <div className="pb">
                  {realTimeline.length === 0 ? (
                    <div className="mut" style={{ textAlign: "center", padding: 24 }}>
                      No verified historical timestamps (account creation, profile updates, commits, or breaches) were returned by public sources for this target.
                    </div>
                  ) : (
                    <div className="tl2">
                      {realTimeline.map((ev, idx) => {
                        const showYear =
                          idx === 0 || realTimeline[idx - 1].year !== ev.year;
                        return (
                          <React.Fragment key={`${ev.ts}-${idx}`}>
                            {showYear && <div className="y">{ev.year}</div>}
                            <div className="e">
                              <time>{formatUtcTimestamp(ev.ts)}</time>
                              <div>
                                <b>{ev.title}</b>
                                <div className="mut" style={{ fontSize: 13 }}>
                                  {ev.desc}
                                </div>
                              </div>
                              <span className="tag">
                                {ev.source} · {ev.kind}
                              </span>
                            </div>
                          </React.Fragment>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            );
          })()}
        </div>
      )}

      {tab === "media" && (
        <div>
          {avatars.length === 0 ? (
            <div className="pan">
              <div className="empty">
                <div className="ib">
                  <Icon name="image" />
                </div>
                <h3>No public media archived</h3>
                <p>
                  No public avatar URLs or media artifacts were returned by the
                  checked sources for this target.
                </p>
              </div>
            </div>
          ) : (
            <div className="media">
              {avatars.map((m, idx) => (
                <div key={`${m.url}-${idx}`} className="mi">
                  <img
                    src={m.url}
                    alt={m.label}
                    style={{
                      width: "100%",
                      aspectRatio: "1",
                      objectFit: "cover",
                      borderRadius: "var(--r2)",
                      marginBottom: 12,
                    }}
                  />
                  <b>{m.label}</b>
                  <small>{m.source}</small>
                  <div className="row" style={{ gap: 4, marginTop: 8, flexWrap: "wrap" }}>
                    <a
                      className="tag"
                      href={`https://lens.google.com/uploadbyurl?url=${encodeURIComponent(m.url)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      Google Lens
                    </a>
                    <a
                      className="tag"
                      href={`https://yandex.com/images/search?rpt=imageview&url=${encodeURIComponent(m.url)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      Yandex
                    </a>
                    <a
                      className="tag"
                      href={`https://tineye.com/search?url=${encodeURIComponent(m.url)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      TinEye
                    </a>
                    <a
                      className="tag"
                      href={`https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:${encodeURIComponent(m.url)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      Bing
                    </a>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === "graph" && (
        <div style={{ display: "grid", gap: 14 }}>
          <div className="row" style={{ gap: 8 }}>
            <button
              type="button"
              className={`btn sm ${graphMode === "whiteboard" ? "pri" : ""}`}
              onClick={() => setGraphMode("whiteboard")}
            >
              Interactive Pivot-Canvas Whiteboard (Transforms)
            </button>
            <button
              type="button"
              className={`btn sm ${graphMode === "force" ? "pri" : ""}`}
              onClick={() => setGraphMode("force")}
            >
              Auto Force Graph
            </button>
          </div>
          {graphMode === "whiteboard" ? (
            <PivotCanvasWhiteboard
              investigation={liveInv && liveInv.id === investigation.id ? liveInv : investigation}
              onToast={onToast}
              onInvestigationUpdated={(next) => setLiveInv(next)}
            />
          ) : (
            <ForceGraphCanvas
              investigation={liveInv && liveInv.id === investigation.id ? liveInv : investigation}
              onSelectFinding={onSelectFinding}
              onExport={(fmt) => void handleExport(fmt)}
              onToast={onToast}
              onInvestigationUpdated={(next) => setLiveInv(next)}
            />
          )}
        </div>
      )}

      {tab === "geo" && (
        <div style={{ display: "grid", gap: 22 }}>
          <div className="pan">
            <div className="ph">
              <h3>Geospatial GEOINT</h3>
              <span className="tag">
                {geoPoints.length} coordinates extracted
              </span>
            </div>
            <div className="pb">
              <GeoMapCanvas points={geoPoints} />
            </div>
          </div>

          <div className="g2">
            <div className="pan">
              <div className="ph">
                <h3>OSM Overpass &amp; SunCalc</h3>
                <span className="tag">GEOINT Enrichment</span>
              </div>
              <div className="pb" style={{ display: "grid", gap: 10 }}>
                <div className="row" style={{ gap: 8 }}>
                  <input
                    className="in"
                    style={{ flex: 1 }}
                    placeholder="Latitude"
                    value={geoLat}
                    onChange={(e) => setGeoLat(e.target.value)}
                  />
                  <input
                    className="in"
                    style={{ flex: 1 }}
                    placeholder="Longitude"
                    value={geoLon}
                    onChange={(e) => setGeoLon(e.target.value)}
                  />
                </div>
                <div className="row" style={{ gap: 8 }}>
                  <button
                    type="button"
                    className="btn sm pri"
                    onClick={async () => {
                      const lat = Number(geoLat);
                      const lon = Number(geoLon);
                      if (!Number.isFinite(lat) || !Number.isFinite(lon)) return;
                      try {
                        const res = await api.geoint.overpass(lat, lon, 300);
                        setOverpassPois(res.pois || []);
                        onToast(`Found ${res.pois?.length || 0} nearby OSM landmarks`);
                      } catch (err) {
                        onToast(err instanceof Error ? err.message : "Overpass failed");
                      }
                    }}
                  >
                    Query OSM Overpass (300m)
                  </button>
                  <button
                    type="button"
                    className="btn sm"
                    onClick={async () => {
                      const lat = Number(geoLat);
                      const lon = Number(geoLon);
                      if (!Number.isFinite(lat) || !Number.isFinite(lon)) return;
                      try {
                        const res = await api.geoint.suncalc(lat, lon);
                        setSunInfo(res);
                      } catch (err) {
                        onToast(err instanceof Error ? err.message : "SunCalc failed");
                      }
                    }}
                  >
                    Compute SunCalc
                  </button>
                </div>
                {sunInfo && (
                  <div className="mut" style={{ fontSize: 12.5 }}>
                    Sun Elevation: <b>{sunInfo.elevation_deg}°</b> · Azimuth:{" "}
                    <b>{sunInfo.azimuth_deg}°</b> · Shadow Azimuth:{" "}
                    <b>{sunInfo.shadow_azimuth_deg}°</b>
                    {sunInfo.shadow_to_height_ratio !== null &&
                      ` · Shadow/Height: ${sunInfo.shadow_to_height_ratio}x`}
                  </div>
                )}
                {overpassPois.length > 0 && (
                  <div style={{ display: "grid", gap: 4, maxHeight: 160, overflow: "auto" }}>
                    {overpassPois.map((p, i) => (
                      <div key={`${p.name}-${i}`} className="row" style={{ justifyContent: "space-between", fontSize: 12.5 }}>
                        <span>{p.name}</span>
                        <span className="tag">{p.kind}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className="pan">
              <div className="ph">
                <h3>Advanced Media Forensics Lab</h3>
                <span className="tag">ELA · JPEG Quant · Copy-Move · Solar Check</span>
              </div>
              <div className="pb" style={{ display: "grid", gap: 10 }}>
                <input
                  type="file"
                  accept="image/*"
                  className="in"
                  onChange={async (e) => {
                    const file = e.target.files?.[0];
                    if (!file) return;
                    try {
                      const res = await api.geoint.mediaForensics(file);
                      const tel = res.telemetry as { latitude?: number; longitude?: number };
                      if (typeof tel?.latitude === "number" && typeof tel?.longitude === "number") {
                        setGeoLat(String(tel.latitude));
                        setGeoLon(String(tel.longitude));
                      }
                      setElaResult({
                        filename: res.filename,
                        verdict: res.authenticity_verdict,
                        risk_flags: res.risk_flags || [],
                        indicator: res.ela?.indicator,
                        mean_diff: res.ela?.mean_diff,
                        max_diff: res.ela?.max_diff,
                        preview_data_url: res.ela?.preview_data_url,
                        dhash: res.visual_hashes?.dhash,
                        jpeg_origin: res.jpeg_quantization?.likely_origin,
                        jpeg_quality: res.jpeg_quantization?.estimated_jpeg_quality,
                        copy_move_risk: res.copy_move?.tamper_risk,
                        copy_move_pairs: res.copy_move?.matched_block_pairs,
                        chrono_consistent: res.exif_chronolocation_check?.consistent,
                        gps:
                          typeof tel?.latitude === "number"
                            ? { latitude: tel.latitude, longitude: tel.longitude }
                            : null,
                      });
                      onToast(`Forensics complete: ${res.filename}`);
                    } catch (err) {
                      onToast(err instanceof Error ? err.message : "Image analysis failed");
                    }
                  }}
                />
                {elaResult && (
                  <div style={{ display: "grid", gap: 8 }}>
                    <div className="row" style={{ justifyContent: "space-between", fontSize: 12.5 }}>
                      <span>{elaResult.filename}</span>
                      <span
                        className={`tag ${elaResult.verdict === "high_tamper_risk" ? "warn" : "ok"}`}
                      >
                        {elaResult.verdict || elaResult.indicator || "analyzed"}
                      </span>
                    </div>
                    <div className="mut" style={{ fontSize: 12 }}>
                      JPEG Origin: <b>{elaResult.jpeg_origin || "—"}</b>
                      {elaResult.jpeg_quality ? ` (Q~${elaResult.jpeg_quality})` : ""} · Copy-Move:{" "}
                      <b>{elaResult.copy_move_risk || "low"}</b> ({elaResult.copy_move_pairs ?? 0}{" "}
                      pairs) · EXIF/Solar:{" "}
                      <b>{elaResult.chrono_consistent === false ? "CONTRADICTION" : "Consistent"}</b>
                    </div>
                    <div className="mut" style={{ fontSize: 12 }}>
                      ELA Mean: {elaResult.mean_diff ?? "—"} · Max: {elaResult.max_diff ?? "—"}
                      {elaResult.dhash ? ` · dHash: ${elaResult.dhash}` : ""}
                      {elaResult.gps ? ` · GPS: ${elaResult.gps.latitude}, ${elaResult.gps.longitude}` : ""}
                    </div>
                    {(elaResult.risk_flags || []).length > 0 && (
                      <div className="tag warn">{(elaResult.risk_flags || []).join(" | ")}</div>
                    )}
                    {elaResult.preview_data_url && (
                      <img
                        src={elaResult.preview_data_url}
                        alt="ELA heatmap"
                        style={{ maxWidth: "100%", maxHeight: 180, objectFit: "contain", borderRadius: 8, border: "1px solid var(--line)" }}
                      />
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>

          <div className="pan">
            <div className="ph">
              <h3>Chronolocation &amp; Historical Weather Solver</h3>
              <span className="tag">SunCalc + Open-Meteo + OSM Terrain</span>
            </div>
            <div className="pb" style={{ display: "grid", gap: 12 }}>
              <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                <input
                  type="date"
                  className="in"
                  style={{ width: 150 }}
                  value={chronoDate}
                  onChange={(e) => setChronoDate(e.target.value)}
                />
                <input
                  className="in"
                  style={{ width: 165 }}
                  placeholder="Shadow Azimuth (°)"
                  value={chronoShadowAz}
                  onChange={(e) => setChronoShadowAz(e.target.value)}
                />
                <input
                  className="in"
                  style={{ width: 165 }}
                  placeholder="Shadow Ratio (e.g. 1.2)"
                  value={chronoShadowRatio}
                  onChange={(e) => setChronoShadowRatio(e.target.value)}
                />
                <select
                  className="in"
                  style={{ width: 155 }}
                  value={chronoWeatherFilter}
                  onChange={(e) => setChronoWeatherFilter(e.target.value)}
                >
                  <option value="">Any Weather</option>
                  <option value="clear">Clear Sky</option>
                  <option value="cloudy">Cloudy</option>
                  <option value="rain">Rain</option>
                  <option value="fog">Fog</option>
                  <option value="snow">Snow</option>
                </select>
                <button
                  type="button"
                  className="btn sm pri"
                  disabled={chronoBusy}
                  onClick={async () => {
                    const lat = Number(geoLat);
                    const lon = Number(geoLon);
                    if (!Number.isFinite(lat) || !Number.isFinite(lon)) return;
                    setChronoBusy(true);
                    try {
                      const azNum = chronoShadowAz.trim() ? Number(chronoShadowAz) : undefined;
                      const ratioNum = chronoShadowRatio.trim() ? Number(chronoShadowRatio) : undefined;
                      const res = await api.geoint.chronolocationSolve({
                        latitude: lat,
                        longitude: lon,
                        date: chronoDate,
                        observed_shadow_azimuth: Number.isFinite(azNum) ? azNum : undefined,
                        observed_shadow_ratio: Number.isFinite(ratioNum) ? ratioNum : undefined,
                        weather_filter: chronoWeatherFilter || undefined,
                      });
                      setChronoResult(res);
                      onToast(`Chronolocation found ${res.candidate_count} matching time window(s)`);
                    } catch (err) {
                      onToast(err instanceof Error ? err.message : "Chronolocation failed");
                    } finally {
                      setChronoBusy(false);
                    }
                  }}
                >
                  {chronoBusy ? "Solving..." : "Solve Capture Window"}
                </button>
              </div>
              {chronoResult && (
                <div style={{ display: "grid", gap: 10 }}>
                  <div className="mut" style={{ fontSize: 12.5 }}>
                    Sunrise: <b>{chronoResult.solar_summary.sunrise_utc?.slice(11, 16) || "—"} UTC</b> ·
                    Solar Noon: <b>{chronoResult.solar_summary.solar_noon_utc?.slice(11, 16) || "—"} UTC</b> ·
                    Sunset: <b>{chronoResult.solar_summary.sunset_utc?.slice(11, 16) || "—"} UTC</b> ·
                    Max Elevation: <b>{chronoResult.solar_summary.max_elevation_deg ?? "—"}°</b>
                    {chronoResult.terrain_context?.elevation_m !== null &&
                      chronoResult.terrain_context?.elevation_m !== undefined &&
                      ` · Elevation: ${chronoResult.terrain_context.elevation_m}m`}
                    {chronoResult.terrain_context?.address && ` · ${chronoResult.terrain_context.address}`}
                  </div>
                  {chronoResult.candidates.length > 0 && (
                    <div className="tw">
                      <table>
                        <thead>
                          <tr>
                            <th>Candidate UTC</th>
                            <th>Shadow Azimuth</th>
                            <th>Ratio</th>
                            <th>Solar Elevation</th>
                            <th>Historical Weather</th>
                            <th>Match Score</th>
                          </tr>
                        </thead>
                        <tbody>
                          {chronoResult.candidates.slice(0, 8).map((c) => (
                            <tr key={c.timestamp_utc}>
                              <td className="m">{c.timestamp_utc.slice(11, 16)} UTC</td>
                              <td>{c.shadow_azimuth_deg}° ({c.shadow_compass})</td>
                              <td>{c.shadow_to_height_ratio ?? "—"}x</td>
                              <td>{c.elevation_deg}°</td>
                              <td>
                                {c.weather
                                  ? `${c.weather.condition} (${c.weather.temperature_c ?? "—"}°C, ${c.weather.cloudcover_pct ?? "—"}% cloud)`
                                  : "Unavailable"}
                              </td>
                              <td>
                                <span className="st st-found">
                                  {Math.round(c.solar_match_score * 100)}%
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {tab === "raw" && (
        <div style={{ display: "grid", gap: 22 }}>
          {sherlockExecution && (
            <div className="pan">
              <div className="ph">
                <div>
                  <h3>Sherlock Single-Engine Execution</h3>
                  <span className="mut" style={{ fontSize: 12 }}>
                    Pinned upstream {sherlockExecution.dataset_version} (
                    {sherlockExecution.upstream_commit_sha.slice(0, 7)}) ·{" "}
                    {sherlockExecution.total_imported} imported ·{" "}
                    {sherlockExecution.enabled_sites} enabled ·{" "}
                    {sherlockExecution.eligible_for_investigation} eligible
                  </span>
                </div>
                <div className="row" style={{ gap: 8 }}>
                  <span className="tag ac">
                    {sherlockExecution.attempted} attempted /{" "}
                    {sherlockExecution.remaining} remaining
                  </span>
                  <button
                    type="button"
                    className="btn ghost sm"
                    onClick={() => setSherlockExpanded((v) => !v)}
                  >
                    {sherlockExpanded ? "Collapse site details" : "Inspect per-site results"}
                  </button>
                </div>
              </div>
              <div className="sum" style={{ border: 0 }}>
                <div>
                  <span className="lbl">Matches (Found)</span>
                  <b style={{ color: "var(--ok)" }}>{sherlockExecution.found}</b>
                </div>
                <div>
                  <span className="lbl">Inconclusive Candidates</span>
                  <b style={{ color: "var(--warn)" }}>{sherlockExecution.inconclusive}</b>
                </div>
                <div>
                  <span className="lbl">No Match</span>
                  <b className="mut">{sherlockExecution.not_found}</b>
                </div>
                <div>
                  <span className="lbl">Blocked / Rate-Limited</span>
                  <b style={{ color: "var(--bad)" }}>
                    {sherlockExecution.blocked + sherlockExecution.rate_limited}
                  </b>
                </div>
                <div>
                  <span className="lbl">Timeout / Error / Skipped</span>
                  <b className="mut">
                    {sherlockExecution.timeout +
                      sherlockExecution.unavailable +
                      sherlockExecution.error +
                      sherlockExecution.skipped}
                  </b>
                </div>
                <div>
                  <span className="lbl">Engine Duration</span>
                  <b>{(sherlockExecution.duration_ms / 1000).toFixed(2)}s</b>
                </div>
              </div>

              {sherlockExpanded && (
                <div style={{ borderTop: "1px solid var(--bd)", paddingTop: 14 }}>
                  <div
                    className="fb"
                    style={{
                      display: "flex",
                      flexWrap: "wrap",
                      justifyContent: "space-between",
                      gap: 10,
                    }}
                  >
                    <div className="chips">
                      {(
                        [
                          ["all", "All"],
                          ["found", "Found"],
                          ["inconclusive", "Inconclusive"],
                          ["not_found", "Not found"],
                          ["issues", "Blocked / Rate / Err"],
                          ["skipped", "Skipped"],
                        ] as const
                      ).map(([id, label]) => (
                        <button
                          key={id}
                          type="button"
                          className={`chip ${sherlockStatusFilter === id ? "on" : ""}`}
                          onClick={() => {
                            setSherlockStatusFilter(id);
                            setSherlockPage(1);
                          }}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                    <input
                      className="inp"
                      style={{ maxWidth: 240 }}
                      value={sherlockSiteSearch}
                      onChange={(e) => {
                        setSherlockSiteSearch(e.target.value);
                        setSherlockPage(1);
                      }}
                      placeholder="Filter site or category..."
                    />
                  </div>
                  <div className="tw">
                    <table>
                      <thead>
                        <tr>
                          <th>Site</th>
                          <th>Category</th>
                          <th>Status</th>
                          <th>HTTP</th>
                          <th>Rule &amp; Evidence</th>
                          <th>Duration</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visibleSherlockSites.length === 0 ? (
                          <tr>
                            <td
                              colSpan={6}
                              className="mut"
                              style={{ textAlign: "center", padding: 18 }}
                            >
                              No Sherlock site records match this filter.
                            </td>
                          </tr>
                        ) : (
                          visibleSherlockSites.map((s) => (
                            <tr key={s.source_id}>
                              <td>
                                <a
                                  href={s.profile_url}
                                  target="_blank"
                                  rel="noreferrer"
                                  style={{ color: "var(--ac)", fontWeight: 600 }}
                                >
                                  {s.site_name}
                                </a>
                                <div className="m mut" style={{ fontSize: 11 }}>
                                  {s.source_id}
                                </div>
                              </td>
                              <td>
                                <span>{s.category}</span>
                                {s.category_inferred && (
                                  <div className="m mut" style={{ fontSize: 10 }}>
                                    inferred
                                  </div>
                                )}
                              </td>
                              <td>
                                <span
                                  className={`st ${
                                    s.status === "found"
                                      ? "ok"
                                      : s.status === "inconclusive"
                                        ? "warn"
                                        : s.status === "not_found" || s.status === "skipped"
                                          ? "nm"
                                          : "bad"
                                  }`}
                                >
                                  {s.status}
                                </span>
                              </td>
                              <td className="m">{s.http_status ?? "—"}</td>
                              <td style={{ maxWidth: 360 }}>
                                <div className="m" style={{ fontSize: 11 }}>
                                  {s.validation_rule}
                                </div>
                                <div className="mut" style={{ fontSize: 11 }}>
                                  {s.evidence_summary}
                                </div>
                              </td>
                              <td className="m mut">{s.duration_ms.toFixed(0)}ms</td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                  {sherlockSiteResults.length > sherlockPageSize && (
                    <div className="pg">
                      <span>
                        Showing {(safeSherlockPage - 1) * sherlockPageSize + 1}–
                        {Math.min(
                          safeSherlockPage * sherlockPageSize,
                          sherlockSiteResults.length
                        )}{" "}
                        of {sherlockSiteResults.length} site checks
                      </span>
                      <div className="pgb">
                        <button
                          type="button"
                          disabled={safeSherlockPage <= 1}
                          onClick={() => setSherlockPage((p) => Math.max(1, p - 1))}
                        >
                          Prev
                        </button>
                        <button
                          type="button"
                          disabled={safeSherlockPage >= sherlockTotalPages}
                          onClick={() =>
                            setSherlockPage((p) => Math.min(sherlockTotalPages, p + 1))
                          }
                        >
                          Next
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {maigretExecution && (
            <div className="pan">
              <div className="ph">
                <div>
                  <h3>Maigret Full Database Execution</h3>
                  <span className="mut" style={{ fontSize: 12 }}>
                    Pinned upstream {maigretExecution.dataset_version} (
                    {maigretExecution.upstream_commit_sha.slice(0, 7)}) ·{" "}
                    {maigretExecution.total_imported.toLocaleString()} imported ·{" "}
                    {maigretExecution.excluded_overlaps} Sherlock/WMN overlaps skipped ·{" "}
                    {maigretExecution.profiles_with_extracted_metadata} enriched profiles
                  </span>
                </div>
                <div className="row" style={{ gap: 8 }}>
                  <span className="tag ac">
                    {maigretExecution.attempted} attempted /{" "}
                    {maigretExecution.remaining} remaining
                  </span>
                  <button
                    type="button"
                    className="btn ghost sm"
                    onClick={() => setMaigretExpanded((v) => !v)}
                  >
                    {maigretExpanded ? "Collapse site details" : "Inspect per-site results"}
                  </button>
                </div>
              </div>
              <div className="sum" style={{ border: 0 }}>
                <div>
                  <span className="lbl">Matches (Found)</span>
                  <b style={{ color: "var(--ok)" }}>{maigretExecution.found}</b>
                </div>
                <div>
                  <span className="lbl">Inconclusive Candidates</span>
                  <b style={{ color: "var(--warn)" }}>{maigretExecution.inconclusive}</b>
                </div>
                <div>
                  <span className="lbl">No Match</span>
                  <b className="mut">{maigretExecution.not_found}</b>
                </div>
                <div>
                  <span className="lbl">Overlaps Skipped</span>
                  <b className="mut">{maigretExecution.excluded_overlaps}</b>
                </div>
                <div>
                  <span className="lbl">Blocked / Err / Skipped</span>
                  <b style={{ color: "var(--bad)" }}>
                    {maigretExecution.blocked +
                      maigretExecution.rate_limited +
                      maigretExecution.timeout +
                      maigretExecution.error +
                      maigretExecution.skipped}
                  </b>
                </div>
                <div>
                  <span className="lbl">Engine Duration</span>
                  <b>{(maigretExecution.duration_ms / 1000).toFixed(2)}s</b>
                </div>
              </div>

              {maigretExpanded && (
                <div style={{ borderTop: "1px solid var(--bd)", paddingTop: 14 }}>
                  <div
                    className="fb"
                    style={{
                      display: "flex",
                      flexWrap: "wrap",
                      justifyContent: "space-between",
                      gap: 10,
                    }}
                  >
                    <div className="chips">
                      {(
                        [
                          ["all", "All"],
                          ["found", "Found"],
                          ["inconclusive", "Inconclusive"],
                          ["not_found", "Not found"],
                          ["issues", "Blocked / Rate / Err"],
                          ["skipped", "Skipped"],
                        ] as const
                      ).map(([id, label]) => (
                        <button
                          key={id}
                          type="button"
                          className={`chip ${maigretStatusFilter === id ? "on" : ""}`}
                          onClick={() => {
                            setMaigretStatusFilter(id);
                            setMaigretPage(1);
                          }}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                    <input
                      className="inp"
                      style={{ maxWidth: 240 }}
                      value={maigretSiteSearch}
                      onChange={(e) => {
                        setMaigretSiteSearch(e.target.value);
                        setMaigretPage(1);
                      }}
                      placeholder="Filter Maigret site or category..."
                    />
                  </div>
                  <div className="tw">
                    <table>
                      <thead>
                        <tr>
                          <th>Site</th>
                          <th>Category</th>
                          <th>Status</th>
                          <th>HTTP</th>
                          <th>Extracted Metadata &amp; Rule</th>
                          <th>Duration</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visibleMaigretSites.length === 0 ? (
                          <tr>
                            <td
                              colSpan={6}
                              className="mut"
                              style={{ textAlign: "center", padding: 18 }}
                            >
                              No Maigret site records match this filter.
                            </td>
                          </tr>
                        ) : (
                          visibleMaigretSites.map((s) => {
                            const em = s.extracted_metadata;
                            return (
                              <tr key={s.source_id}>
                                <td>
                                  <a
                                    href={s.profile_url}
                                    target="_blank"
                                    rel="noreferrer"
                                    style={{ color: "var(--ac)", fontWeight: 600 }}
                                  >
                                    {s.site_name}
                                  </a>
                                  <div className="m mut" style={{ fontSize: 11 }}>
                                    {s.source_id}
                                  </div>
                                </td>
                                <td>{s.category}</td>
                                <td>
                                  <span
                                    className={`st ${
                                      s.status === "found"
                                        ? "ok"
                                        : s.status === "inconclusive"
                                          ? "warn"
                                          : s.status === "not_found" || s.status === "skipped"
                                            ? "nm"
                                            : "bad"
                                    }`}
                                  >
                                    {s.status}
                                  </span>
                                </td>
                                <td className="m">{s.http_status ?? "—"}</td>
                                <td style={{ maxWidth: 380 }}>
                                  {em && (em.user_id || em.language || em.country || (em.bio_links && em.bio_links.length > 0)) && (
                                    <div className="m" style={{ fontSize: 11, color: "var(--ok)", marginBottom: 2 }}>
                                      {em.user_id ? `ID:${em.user_id} ` : ""}
                                      {em.language ? `Lang:${em.language} ` : ""}
                                      {em.country ? `Country:${em.country} ` : ""}
                                      {em.bio_links && em.bio_links.length > 0 ? `Links:${em.bio_links.length}` : ""}
                                    </div>
                                  )}
                                  <div className="m" style={{ fontSize: 11 }}>
                                    {s.validation_rule}
                                  </div>
                                  <div className="mut" style={{ fontSize: 11 }}>
                                    {s.evidence_summary}
                                  </div>
                                </td>
                                <td className="m mut">{s.duration_ms.toFixed(0)}ms</td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                  {maigretSiteResults.length > maigretPageSize && (
                    <div className="pg">
                      <span>
                        Showing {(safeMaigretPage - 1) * maigretPageSize + 1}–
                        {Math.min(
                          safeMaigretPage * maigretPageSize,
                          maigretSiteResults.length
                        )}{" "}
                        of {maigretSiteResults.length} site checks
                      </span>
                      <div className="pgb">
                        <button
                          type="button"
                          disabled={safeMaigretPage <= 1}
                          onClick={() => setMaigretPage((p) => Math.max(1, p - 1))}
                        >
                          Prev
                        </button>
                        <button
                          type="button"
                          disabled={safeMaigretPage >= maigretTotalPages}
                          onClick={() =>
                            setMaigretPage((p) => Math.min(maigretTotalPages, p + 1))
                          }
                        >
                          Next
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {emailRegExecution && (
            <div className="pan">
              <div className="ph">
                <div>
                  <h3>Native Email Service Registration Engine</h3>
                  <span className="mut" style={{ fontSize: 12 }}>
                    {emailRegExecution.total_catalog_services} services in catalog ·{" "}
                    {emailRegExecution.attempted} probed for {emailRegExecution.email}
                  </span>
                </div>
                <div className="row" style={{ gap: 8 }}>
                  <span className="tag ac">
                    {emailRegExecution.registered} registered
                  </span>
                  <button
                    type="button"
                    className="btn ghost sm"
                    onClick={() => setEmailRegExpanded((v) => !v)}
                  >
                    {emailRegExpanded ? "Collapse service checks" : "Inspect service breakdown"}
                  </button>
                </div>
              </div>
              <div className="sum" style={{ border: 0 }}>
                <div>
                  <span className="lbl">Registered</span>
                  <b style={{ color: "var(--ok)" }}>{emailRegExecution.registered}</b>
                </div>
                <div>
                  <span className="lbl">Unregistered</span>
                  <b className="mut">{emailRegExecution.unregistered}</b>
                </div>
                <div>
                  <span className="lbl">CAPTCHA Blocked</span>
                  <b style={{ color: "var(--warn)" }}>{emailRegExecution.captcha_blocked}</b>
                </div>
                <div>
                  <span className="lbl">Rate-Limited</span>
                  <b style={{ color: "var(--bad)" }}>{emailRegExecution.rate_limited}</b>
                </div>
                <div>
                  <span className="lbl">Unavailable / Error</span>
                  <b className="mut">
                    {emailRegExecution.unavailable + emailRegExecution.error}
                  </b>
                </div>
                <div>
                  <span className="lbl">Duration</span>
                  <b>{(emailRegExecution.duration_ms / 1000).toFixed(2)}s</b>
                </div>
              </div>
              {emailRegExpanded && (
                <div className="tw" style={{ borderTop: "1px solid var(--bd)", paddingTop: 12 }}>
                  <table>
                    <thead>
                      <tr>
                        <th>Service</th>
                        <th>Category</th>
                        <th>Status</th>
                        <th>HTTP</th>
                        <th>Details</th>
                      </tr>
                    </thead>
                    <tbody>
                      {emailRegExecution.service_results.slice(0, 60).map((s) => (
                        <tr key={s.service_id}>
                          <td>
                            <b>{s.service_name}</b>
                            <div className="m mut" style={{ fontSize: 11 }}>{s.domain}</div>
                          </td>
                          <td>{s.category}</td>
                          <td>
                            <span
                              className={`st ${
                                s.status === "registered"
                                  ? "ok"
                                  : s.status === "unregistered"
                                    ? "nm"
                                    : s.status === "captcha_blocked"
                                      ? "warn"
                                      : "bad"
                              }`}
                            >
                              {s.status}
                            </span>
                          </td>
                          <td className="m">{s.http_status ?? "—"}</td>
                          <td className="mut" style={{ fontSize: 11 }}>{s.reason}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          <div className="pan">
            <div className="ph">
              <h3>Raw Evidence &amp; Sources</h3>
              <span className="tag ac">{findings.length} artifacts</span>
            </div>
            <div className="fb">
              <div className="chips">
                {(
                  [
                    ["all", "All"],
                    ["found", "Found"],
                    ["unknown", "Needs review"],
                    ["not_found", "Not found"],
                    ["error", "Errors"],
                  ] as const
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    className={`chip ${rawFilter === id ? "on" : ""}`}
                    onClick={() => {
                      setRawFilter(id);
                      setRawPage(1);
                    }}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <div className="tw">
              <table>
                <thead>
                  <tr>
                    <th>Module</th>
                    <th>Status</th>
                    <th>Source</th>
                    <th>Confidence</th>
                    <th>Captured</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleRawRows.length === 0 ? (
                    <tr>
                      <td
                        colSpan={5}
                        className="mut"
                        style={{ textAlign: "center", padding: 24 }}
                      >
                        No artifacts match the selected filter.
                      </td>
                    </tr>
                  ) : (
                    visibleRawRows.map((f) => {
                      const st = normalizeFindingStatus(f);
                      return (
                        <tr
                          key={f.id}
                          className="click"
                          onClick={() => onSelectFinding(f)}
                        >
                          <td>
                            <code>{f.module_id}</code>
                          </td>
                          <td>
                            <span className={`st ${st.cssClass}`}>
                              {st.label}
                            </span>
                          </td>
                          <td>{f.source_name}</td>
                          <td className="m">{f.confidence}</td>
                          <td className="m mut" style={{ fontSize: 12 }}>
                            {formatUtcTimestamp(f.observed_at)}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
            {rawRows.length > rawPageSize && (
              <div className="pg">
                <span>
                  Showing {(safeRawPage - 1) * rawPageSize + 1}–
                  {Math.min(safeRawPage * rawPageSize, rawRows.length)} of{" "}
                  {rawRows.length} artifacts
                </span>
                <div className="pgb">
                  <button
                    type="button"
                    disabled={safeRawPage <= 1}
                    onClick={() => setRawPage((p) => Math.max(1, p - 1))}
                  >
                    Prev
                  </button>
                  {getPageButtons(safeRawPage, rawTotalPages).map((b, i) =>
                    b === "..." ? (
                      <span key={`re-${i}`} className="dim">
                        …
                      </span>
                    ) : (
                      <button
                        key={b}
                        type="button"
                        className={safeRawPage === b ? "on" : ""}
                        onClick={() => setRawPage(b)}
                      >
                        {b}
                      </button>
                    )
                  )}
                  <button
                    type="button"
                    disabled={safeRawPage >= rawTotalPages}
                    onClick={() =>
                      setRawPage((p) => Math.min(rawTotalPages, p + 1))
                    }
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </div>

          {metrics && (
            <div className="pan">
              <div className="ph">
                <h3>Source Execution Accounting</h3>
                <span className="tag">
                  {metrics.attempted} / {metrics.eligible} attempted
                </span>
              </div>
              <div className="sum" style={{ border: 0 }}>
                <div>
                  <span className="lbl">Registered</span>
                  <b>{metrics.registered}</b>
                </div>
                <div>
                  <span className="lbl">Eligible</span>
                  <b>{metrics.eligible}</b>
                </div>
                <div>
                  <span className="lbl">Succeeded</span>
                  <b style={{ color: "var(--ok)" }}>{metrics.succeeded}</b>
                </div>
                <div>
                  <span className="lbl">No match</span>
                  <b className="mut">{metrics.no_match}</b>
                </div>
                <div>
                  <span className="lbl">Blocked / Limit</span>
                  <b style={{ color: "var(--warn)" }}>
                    {metrics.blocked + metrics.rate_limited}
                  </b>
                </div>
                <div>
                  <span className="lbl">Errors / Skipped</span>
                  <b style={{ color: "var(--bad)" }}>
                    {metrics.error + metrics.unavailable + metrics.skipped}
                  </b>
                </div>
              </div>
              {(investigation.source_executions || []).length > 0 && (() => {
                const execs = (investigation.source_executions || []).filter(
                  (e) => execFilter === "all" || e.lifecycle_status === execFilter
                );
                const pageSize = 10;
                const totalPages = Math.max(1, Math.ceil(execs.length / pageSize));
                const safeExecPage = Math.min(execPage, totalPages);
                const rows = execs.slice(
                  (safeExecPage - 1) * pageSize,
                  safeExecPage * pageSize
                );
                const statuses = [
                  "all",
                  "succeeded_with_data",
                  "succeeded_no_match",
                  "blocked",
                  "rate_limited",
                  "timeout",
                  "error",
                  "skipped",
                ];
                return (
                  <>
                    <div className="fb">
                      <div className="chips">
                        {statuses.map((st) => (
                          <button
                            key={st}
                            type="button"
                            className={`chip ${execFilter === st ? "on" : ""}`}
                            onClick={() => {
                              setExecFilter(st);
                              setExecPage(1);
                            }}
                          >
                            {st.replace(/_/g, " ")}
                          </button>
                        ))}
                      </div>
                    </div>
                    <div className="tw">
                      <table>
                        <thead>
                          <tr>
                            <th>Source</th>
                            <th>Lifecycle</th>
                            <th>HTTP</th>
                            <th>Duration</th>
                            <th>Results</th>
                            <th>Error / Detail</th>
                          </tr>
                        </thead>
                        <tbody>
                          {rows.map((e) => (
                            <tr key={e.execution_id}>
                              <td>
                                <b>{e.source_name}</b>
                                <small>{e.source_id}</small>
                              </td>
                              <td>
                                <span
                                  className={`tag ${
                                    e.lifecycle_status === "succeeded_with_data"
                                      ? "ok"
                                      : e.lifecycle_status === "error" ||
                                          e.lifecycle_status === "timeout"
                                        ? "bad"
                                        : e.lifecycle_status === "blocked" ||
                                            e.lifecycle_status === "rate_limited"
                                          ? "warn"
                                          : ""
                                  }`}
                                >
                                  {e.lifecycle_status}
                                </span>
                              </td>
                              <td className="m">{e.http_status ?? "—"}</td>
                              <td className="m mut">
                                {e.duration_ms != null
                                  ? `${Math.round(e.duration_ms)} ms`
                                  : "—"}
                              </td>
                              <td className="m">{e.result_count}</td>
                              <td
                                className="mut"
                                style={{
                                  fontSize: 12,
                                  maxWidth: 260,
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {e.error_message || e.error_category || "—"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    {execs.length > pageSize && (
                      <div className="pg">
                        <span>
                          Showing {(safeExecPage - 1) * pageSize + 1}–
                          {Math.min(safeExecPage * pageSize, execs.length)} of{" "}
                          {execs.length} source executions
                        </span>
                        <div className="pgb">
                          <button
                            type="button"
                            disabled={safeExecPage <= 1}
                            onClick={() =>
                              setExecPage((p) => Math.max(1, p - 1))
                            }
                          >
                            Prev
                          </button>
                          {getPageButtons(safeExecPage, totalPages).map(
                            (b, i) =>
                              b === "..." ? (
                                <span key={`ee-${i}`} className="dim">
                                  …
                                </span>
                              ) : (
                                <button
                                  key={b}
                                  type="button"
                                  className={safeExecPage === b ? "on" : ""}
                                  onClick={() => setExecPage(b)}
                                >
                                  {b}
                                </button>
                              )
                          )}
                          <button
                            type="button"
                            disabled={safeExecPage >= totalPages}
                            onClick={() =>
                              setExecPage((p) => Math.min(totalPages, p + 1))
                            }
                          >
                            Next
                          </button>
                        </div>
                      </div>
                    )}
                  </>
                );
              })()}
            </div>
          )}

          {directLinks.length > 0 && (
            <div className="pan">
              <div className="ph">
                <h3>Curated Direct Search Links</h3>
                <span className="tag">{directLinks.length} links</span>
              </div>
              <div className="pb">
                <div className="chips">
                  {directLinks.map((link) => (
                    <a
                      key={link.id}
                      href={link.direct_url}
                      target="_blank"
                      rel="noreferrer"
                      className="chip"
                    >
                      {link.title}
                    </a>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
