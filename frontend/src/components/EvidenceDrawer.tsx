import { useEffect, useState } from "react";
import { api } from "../api/client";
import { useLocale } from "../i18n/LocaleContext";
import { Icon } from "./Icons";
import { SourceFavicon } from "./SourceFavicon";
import type { Finding } from "../types";
import {
  CATEGORY_COLOR_MAP,
  formatUtcTimestamp,
  mapToReferenceCategory,
  normalizeFindingStatus,
} from "../utils/reference";

export interface DrawerEvidenceItem {
  title: string;
  subtitle?: string;
  finding?: Finding;
  customHtml?: React.ReactNode;
}

interface EvidenceDrawerProps {
  item: DrawerEvidenceItem | null;
  onClose: () => void;
  onToast: (msg: string) => void;
}

// Internal / noisy keys hidden from the clean visual intelligence grid (still available in Raw JSON)
const HIDDEN_KEYS = new Set([
  "platform_definition",
  "platform_definitions",
  "originating_engine",
  "originating_engines",
  "_execution_meta",
  "dataset_version",
  "license",
  "uri_check",
  "url_main",
  "e_code",
  "e_string",
  "m_string",
  "http_status",
  "status_code",
  "avatar_url",
  "avatar",
  "profile_image",
  "profile_image_url",
  "picture",
  "photo",
  "display_name",
  "displayName",
  "fullname",
  "full_name",
  "bio",
  "description",
  "summary",
  "profile_url",
  "site_name",
  "linked_socials",
  "linked_accounts",
  "verified_proofs",
  "social_handles",
  "messaging_links",
  "aboutMe",
  "activity_summary",
  "verified",
  "followers_count",
  "is_safe_metadata_only",
  "is_inferred",
  "byok_caller_id_configured",
  "redacted",
]);

const LABEL_MAP: Record<string, string> = {
  username: "Username",
  handle: "Handle",
  account_id: "Account ID",
  name: "Name",
  full_name: "Full Name",
  location: "Location",
  country: "Country",
  city: "City",
  region: "Region",
  company: "Company / Org",
  organization: "Organization",
  job_title: "Role / Title",
  website: "Website",
  blog: "Blog / Website",
  email: "Public Email",
  created_at: "Joined",
  joined: "Joined",
  signup: "Signed Up",
  last_online: "Last Seen",
  followers: "Followers",
  following: "Following",
  public_repos: "Repositories",
  activity_score: "Activity / Score",
  honor: "Honor",
  rank: "Rank",
  reputation: "Reputation",
  edit_count: "Edits",
  completed_tests: "Tests Completed",
  anime_count: "Anime Count",
  manga_count: "Manga Count",
  carrier: "Carrier",
  line_type: "Line Type",
  e164: "E.164 Format",
  international: "International",
  national: "National",
  timezone: "Timezone",
  timezones: "Timezones",
  country_code: "Country Code",
  mcc_mnc: "MCC / MNC",
  mx_records: "MX Records",
  spf: "SPF Record",
  dmarc: "DMARC Policy",
  breach_count: "Breaches",
  breaches: "Breach Sources",
  asn: "ASN",
  isp: "ISP / Org",
  ports: "Open Ports",
  handles: "Matched Handles",
  total_hits: "Total Mentions",
  total: "Total Matches",
  qid: "Wikidata ID",
  mbid: "MusicBrainz ID",
  birthday: "Birthday",
};

function humanizeKey(key: string): string {
  if (LABEL_MAP[key]) return LABEL_MAP[key];
  return key
    .replace(/_/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function asCleanString(val: unknown): string | null {
  if (typeof val === "string") {
    const trimmed = val.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  return null;
}

function extractAvatarUrl(data: Record<string, unknown> | undefined): string | null {
  if (!data) return null;
  for (const k of ["avatar_url", "avatar", "profile_image", "profile_image_url", "picture", "photo"]) {
    const v = asCleanString(data[k]);
    if (v && (v.startsWith("http://") || v.startsWith("https://"))) return v;
  }
  return null;
}

function extractLinkedSocials(data: Record<string, unknown> | undefined): Array<{ label: string; url: string }> {
  if (!data) return [];
  const out: Array<{ label: string; url: string }> = [];
  const seen = new Set<string>();

  const pushLink = (label: string, rawUrl: string) => {
    const u = rawUrl.trim();
    if (!u || seen.has(u)) return;
    const href = u.startsWith("http://") || u.startsWith("https://") ? u : `https://${u}`;
    seen.add(u);
    out.push({ label, url: href });
  };

  const addFromArray = (arr: unknown) => {
    if (!Array.isArray(arr)) return;
    for (const entry of arr) {
      if (typeof entry === "string" && entry.trim()) {
        try {
          const host = new URL(entry.startsWith("http") ? entry : `https://${entry}`).hostname.replace(/^www\./, "");
          pushLink(host, entry);
        } catch {
          pushLink("Link", entry);
        }
      } else if (entry && typeof entry === "object") {
        const obj = entry as Record<string, unknown>;
        const u =
          asCleanString(obj.url) ||
          asCleanString(obj.service_url) ||
          asCleanString(obj.profile_url) ||
          asCleanString(obj.href) ||
          asCleanString(obj.value);
        const p =
          asCleanString(obj.platform) ||
          asCleanString(obj.service) ||
          asCleanString(obj.proof_type) ||
          asCleanString(obj.name) ||
          asCleanString(obj.shortname) ||
          asCleanString(obj.title) ||
          "Profile";
        if (u && (u.startsWith("http://") || u.startsWith("https://") || u.includes("."))) {
          pushLink(p, u);
        }
      }
    }
  };

  const ls = data.linked_socials;
  if (Array.isArray(ls)) {
    addFromArray(ls);
  } else if (ls && typeof ls === "object") {
    for (const [k, v] of Object.entries(ls as Record<string, unknown>)) {
      if (typeof v === "string" && v.trim()) pushLink(humanizeKey(k), v);
    }
  }
  addFromArray(data.linked_accounts);
  addFromArray(data.verified_proofs);
  addFromArray(data.urls);

  const ml = data.messaging_links;
  if (ml && typeof ml === "object" && !Array.isArray(ml)) {
    for (const [k, v] of Object.entries(ml as Record<string, unknown>)) {
      if (typeof v === "string" && v.startsWith("http")) {
        pushLink(humanizeKey(k), v);
      }
    }
  }
  const wb = asCleanString(data.website) || asCleanString(data.blog);
  if (wb && (wb.startsWith("http://") || wb.startsWith("https://") || wb.includes("."))) {
    pushLink("Website", wb);
  }

  const sh = data.social_handles;
  if (sh && typeof sh === "object" && !Array.isArray(sh)) {
    const prefixMap: Record<string, string> = {
      twitter: "https://x.com/",
      x: "https://x.com/",
      github: "https://github.com/",
      instagram: "https://instagram.com/",
      telegram: "https://t.me/",
      youtube: "https://youtube.com/channel/",
      linkedin: "https://linkedin.com/in/",
    };
    for (const [k, v] of Object.entries(sh as Record<string, unknown>)) {
      if (typeof v === "string" && v.trim()) {
        const clean = v.trim().replace(/^@/, "");
        const base = prefixMap[k.toLowerCase()];
        const href = v.startsWith("http") ? v : base ? `${base}${clean}` : "";
        if (href) pushLink(`${humanizeKey(k)}: @${clean}`, href);
      }
    }
  }

  return out;
}

export function EvidenceDrawer({ item, onClose, onToast }: EvidenceDrawerProps) {
  const { t } = useLocale();
  const [showRawJson, setShowRawJson] = useState(false);
  const [avatarFailed, setAvatarFailed] = useState(false);
  const [archiving, setArchiving] = useState(false);
  const [snapshotReceipt, setSnapshotReceipt] = useState<Awaited<
    ReturnType<typeof api.analytics.archiveSnapshot>
  > | null>(null);

  useEffect(() => {
    setShowRawJson(false);
    setAvatarFailed(false);
    setSnapshotReceipt(null);
  }, [item?.finding?.id, item?.title]);

  const handleArchiveSnapshot = async () => {
    if (!url || !f) return;
    setArchiving(true);
    try {
      const receipt = await api.analytics.archiveSnapshot({
        url,
        source_name: f.source_name,
      });
      setSnapshotReceipt(receipt);
      onToast(`Archived forensic snapshot (${receipt.snapshot_id})`);
    } catch (e) {
      onToast(e instanceof Error ? e.message : "Snapshot archive failed");
    } finally {
      setArchiving(false);
    }
  };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && item) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [item, onClose]);

  const f = item?.finding;
  const data = (f?.data && typeof f.data === "object" ? f.data : {}) as Record<string, unknown>;
  const st = f ? normalizeFindingStatus(f) : null;
  const cat = f ? mapToReferenceCategory(undefined, f.target_type) : "Registries & Identity";

  // Prefer human profile_url from data if present over raw API URL
  const dataProfileUrl = asCleanString(data.profile_url);
  const url = f
    ? (dataProfileUrl && !dataProfileUrl.includes("api.github.com")
        ? dataProfileUrl
        : f.profile_url || f.public_evidence_url || f.source_url || dataProfileUrl || "")
    : "";

  const httpStatus =
    f && typeof data.http_status === "number"
      ? data.http_status
      : f && typeof data.status_code === "number"
      ? data.status_code
      : f?.status === "found"
      ? 200
      : f?.status === "not_found"
      ? 404
      : f?.source_status === "blocked"
      ? 403
      : f?.source_status === "rate_limited"
      ? 429
      : null;

  const avatarUrl = extractAvatarUrl(data);
  const displayName =
    asCleanString(data.display_name) ||
    asCleanString(data.displayName) ||
    asCleanString(data.full_name) ||
    asCleanString(data.fullname) ||
    asCleanString(data.discovered_name) ||
    asCleanString(data.telegram_public_name) ||
    asCleanString(data.author_name) ||
    asCleanString(data.caller_id) ||
    asCleanString(data.name) ||
    asCleanString(data.service_name) ||
    f?.title ||
    "";
  const handle =
    asCleanString(data.username) ||
    asCleanString(data.telegram_username) ||
    asCleanString(data.handle) ||
    f?.matched_identifier ||
    "";
  const bio =
    asCleanString(data.bio) ||
    asCleanString(data.aboutMe) ||
    asCleanString(data.description) ||
    asCleanString(data.activity_summary) ||
    asCleanString(data.summary) ||
    null;
  const isVerified = data.verified === true;
  const linkedSocials = extractLinkedSocials(data);

  // Extract highlight metrics strip
  const metrics: Array<{ label: string; value: string }> = [];
  const metricDefs: Array<[string, string]> = [
    ["followers", "Followers"],
    ["following", "Following"],
    ["posts", "Posts"],
    ["public_repos", "Repos"],
    ["packages_count", "Packages"],
    ["num_models", "AI Models"],
    ["games", "Games"],
    ["rating", "Rating"],
    ["reputation", "Reputation"],
    ["honor", "Honor"],
    ["streak", "Streak"],
    ["total_xp", "Total XP"],
    ["edit_count", "Edits"],
    ["gist_count", "Gists"],
    ["activity_score", "Activity"],
    ["completed_tests", "Tests"],
    ["total_hits", "Mentions"],
    ["breach_count", "Breaches"],
    ["breaches_count", "Breaches"],
  ];
  for (const [k, label] of metricDefs) {
    const v = data[k];
    if (typeof v === "number" && !Number.isNaN(v)) {
      metrics.push({ label, value: v.toLocaleString() });
    }
  }
  const joinedStr = asCleanString(data.created_at) || asCleanString(data.joined) || asCleanString(data.signup);
  if (joinedStr) {
    metrics.push({ label: "Joined", value: joinedStr.slice(0, 10) });
  }
  const locStr = asCleanString(data.location) || asCleanString(data.country);
  if (locStr && metrics.length < 4) {
    metrics.push({ label: "Location", value: locStr });
  }

  // Build clean structured attribute rows (excluding hidden & already-shown metric keys)
  const metricKeySet = new Set(metricDefs.map(([k]) => k));
  const detailRows: Array<{ key: string; label: string; value: unknown }> = [];
  for (const [k, v] of Object.entries(data)) {
    if (HIDDEN_KEYS.has(k) || metricKeySet.has(k)) continue;
    if (v === null || v === undefined || v === "") continue;
    if (Array.isArray(v) && v.length === 0) continue;
    if (typeof v === "object" && !Array.isArray(v) && Object.keys(v as object).length === 0) continue;
    detailRows.push({ key: k, label: humanizeKey(k), value: v });
  }

  const jsonPayload = f
    ? JSON.stringify(
        {
          id: f.id,
          module_id: f.module_id,
          source: f.source_name,
          status: f.status,
          source_status: f.source_status || null,
          http_status: httpStatus,
          matched_identifier: f.matched_identifier || null,
          confidence: f.confidence,
          observed_at: f.observed_at,
          url: url || null,
          data: f.data,
        },
        null,
        2
      )
    : "";

  const summaryText = f
    ? [
        `${f.source_name} — ${displayName}`,
        handle ? `Handle/Target: ${handle}` : "",
        bio ? `Bio: ${bio}` : "",
        ...detailRows
          .filter((r) => typeof r.value === "string" || typeof r.value === "number")
          .slice(0, 8)
          .map((r) => `${r.label}: ${String(r.value)}`),
        url ? `URL: ${url}` : "",
      ]
        .filter(Boolean)
        .join("\n")
    : "";

  return (
    <div className={`dr ${item ? "on" : ""}`} id="dr" aria-hidden={!item}>
      <div className="dr-b" onClick={onClose} />
      <div className="dr-p" role="dialog" aria-modal="true" aria-labelledby="drt">
        <div className="dr-h">
          <div className="row" style={{ gap: 10, alignItems: "center", minWidth: 0 }}>
            {f && (
              <SourceFavicon
                url={url || f.profile_url || f.public_evidence_url}
                fallbackUrl={f.source_url}
                name={f.source_name}
                color={CATEGORY_COLOR_MAP[cat] || "#2dd4bf"}
                size={24}
              />
            )}
            <b id="drt" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {item?.title || "Evidence"}
            </b>
          </div>
          <button className="btn sm ghost" id="drx" onClick={onClose} aria-label="Close drawer">
            <Icon name="x" />
          </button>
        </div>

        <div className="dr-c" id="drc">
          {f && st ? (
            <>
              {/* 1. Profile Hero Card */}
              <div
                style={{
                  background: "var(--pan2)",
                  border: "1px solid var(--line2)",
                  borderRadius: 10,
                  padding: 18,
                  marginBottom: 18,
                }}
              >
                <div style={{ display: "flex", gap: 14, alignItems: "flex-start" }}>
                  {avatarUrl && !avatarFailed ? (
                    <img
                      src={avatarUrl}
                      alt={displayName}
                      onError={() => setAvatarFailed(true)}
                      style={{
                        width: 64,
                        height: 64,
                        borderRadius: "50%",
                        objectFit: "cover",
                        border: "2px solid var(--ac)",
                        flexShrink: 0,
                        background: "var(--bg)",
                      }}
                    />
                  ) : (
                    <div
                      style={{
                        width: 56,
                        height: 56,
                        borderRadius: "50%",
                        display: "grid",
                        placeItems: "center",
                        background: "var(--bg)",
                        border: "1px solid var(--line2)",
                        flexShrink: 0,
                      }}
                    >
                      <SourceFavicon
                        url={url || f.profile_url}
                        fallbackUrl={f.source_url}
                        name={f.source_name}
                        color={CATEGORY_COLOR_MAP[cat] || "#2dd4bf"}
                        size={30}
                      />
                    </div>
                  )}

                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div className="row" style={{ gap: 8, marginBottom: 6, flexWrap: "wrap" }}>
                      <span className={`st ${st.cssClass}`}>{st.label}</span>
                      <span className="tag">
                        <span
                          className="cdot"
                          style={{ background: CATEGORY_COLOR_MAP[cat] || "var(--ac)", marginRight: 6 }}
                        />
                        {cat}
                      </span>
                      {isVerified && (
                        <span
                          className="tag"
                          style={{ color: "var(--ok)", borderColor: "rgba(74,222,128,.35)" }}
                        >
                          Verified
                        </span>
                      )}
                    </div>

                    <h3
                      style={{
                        fontSize: 19,
                        lineHeight: 1.25,
                        marginBottom: 3,
                        wordBreak: "break-word",
                      }}
                    >
                      {displayName}
                    </h3>

                    {handle && handle.toLowerCase() !== displayName.toLowerCase() && (
                      <div className="m mut" style={{ fontSize: 12.5, marginBottom: 6 }}>
                        {f.target_type === "username" ? `@${handle.replace(/^@/, "")}` : handle}
                      </div>
                    )}
                  </div>
                </div>

                {(bio || f.evidence) && (
                  <p
                    style={{
                      marginTop: 12,
                      paddingTop: 12,
                      borderTop: "1px solid var(--line)",
                      color: bio ? "var(--ink)" : "var(--mut)",
                      fontSize: 13.5,
                      lineHeight: 1.55,
                      wordBreak: "break-word",
                    }}
                  >
                    {bio || f.evidence}
                  </p>
                )}

                <div className="row" style={{ gap: 8, marginTop: 14, flexWrap: "wrap" }}>
                  {url && (
                    <a
                      href={url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="btn sm pri"
                      style={{ textDecoration: "none" }}
                    >
                      {t("Open Profile ↗")}
                    </a>
                  )}
                  <button
                    className="btn sm"
                    onClick={() => {
                      void navigator.clipboard?.writeText(summaryText);
                      onToast("Profile summary copied");
                    }}
                  >
                    <Icon name="copy" /> {t("Copy Summary")}
                  </button>
                  {url && (
                    <button
                      className="btn sm ghost"
                      id="dcu"
                      onClick={() => {
                        void navigator.clipboard?.writeText(url);
                        onToast("URL copied");
                      }}
                    >
                      {t("Copy URL")}
                    </button>
                  )}
                  {url && (
                    <button
                      className="btn sm"
                      disabled={archiving}
                      onClick={() => void handleArchiveSnapshot()}
                      style={{
                        borderColor: "rgba(45,212,191,0.38)",
                        color: "#5eead4",
                      }}
                    >
                      {archiving ? t("Archiving...") : t("Archive Snapshot (SHA-256)")}
                    </button>
                  )}
                </div>

                {snapshotReceipt && (
                  <div
                    style={{
                      marginTop: 12,
                      padding: "10px 12px",
                      borderRadius: 8,
                      background: "rgba(16,185,129,0.1)",
                      border: "1px solid rgba(16,185,129,0.32)",
                      fontSize: 11.5,
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 8,
                        marginBottom: 4,
                      }}
                    >
                      <b style={{ color: "#34d399" }}>{t("Forensic Snapshot Archived")}</b>
                      <a
                        href={snapshotReceipt.download_url}
                        style={{ color: "#5eead4", fontWeight: 700, textDecoration: "none" }}
                      >
                        {t("Download Snapshot (.html) ↗")}
                      </a>
                    </div>
                    <div className="m mut" style={{ fontSize: 10.5, wordBreak: "break-all" }}>
                      SHA-256: {snapshotReceipt.content_sha256}
                    </div>
                    <div className="m mut" style={{ fontSize: 10.5, wordBreak: "break-all" }}>
                      Custody: {snapshotReceipt.custody_sha256.slice(0, 32)}… ·{" "}
                      {(snapshotReceipt.size_bytes / 1024).toFixed(1)} KB
                    </div>
                  </div>
                )}
              </div>

              {/* 2. Key Metrics Strip */}
              {metrics.length > 0 && (
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: `repeat(${Math.min(metrics.length, 3)}, minmax(0, 1fr))`,
                    gap: 8,
                    marginBottom: 18,
                  }}
                >
                  {metrics.slice(0, 6).map((m) => (
                    <div
                      key={m.label}
                      style={{
                        background: "var(--pan2)",
                        border: "1px solid var(--line)",
                        borderRadius: 8,
                        padding: "10px 12px",
                      }}
                    >
                      <div className="lbl" style={{ fontSize: 10, color: "var(--dim)", marginBottom: 4 }}>
                        {m.label}
                      </div>
                      <div
                        className="m"
                        style={{
                          fontSize: 14,
                          fontWeight: 600,
                          color: "var(--ink)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                        title={m.value}
                      >
                        {m.value}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {/* 3. Linked Accounts / External Profiles */}
              {linkedSocials.length > 0 && (
                <div style={{ marginBottom: 18 }}>
                  <span className="lbl" style={{ display: "block", marginBottom: 8 }}>
                    Linked Accounts
                  </span>
                  <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                    {linkedSocials.map((ls) => (
                      <a
                        key={ls.url}
                        href={ls.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="tag"
                        style={{
                          textDecoration: "none",
                          color: "var(--ac)",
                          borderColor: "rgba(45,212,191,.35)",
                          padding: "5px 10px",
                        }}
                      >
                        {ls.label} ↗
                      </a>
                    ))}
                  </div>
                </div>
              )}

              {/* 4. Structured Profile & Intelligence Details */}
              {detailRows.length > 0 && (
                <div style={{ marginBottom: 18 }}>
                  <span className="lbl" style={{ display: "block", marginBottom: 8 }}>
                    Extracted Profile Details
                  </span>
                  <div
                    style={{
                      background: "var(--pan2)",
                      border: "1px solid var(--line)",
                      borderRadius: 8,
                      overflow: "hidden",
                    }}
                  >
                    {detailRows.map((row, idx) => {
                      const isComplexList =
                        Array.isArray(row.value) &&
                        row.value.some((el) => el !== null && typeof el === "object");
                      return (
                      <div
                        key={row.key}
                        style={{
                          display: "grid",
                          gridTemplateColumns: isComplexList ? "minmax(0, 1fr)" : "130px minmax(0, 1fr)",
                          gap: isComplexList ? 8 : 10,
                          padding: "9px 12px",
                          borderTop: idx === 0 ? "none" : "1px solid var(--line)",
                          fontSize: 13,
                          alignItems: "start",
                        }}
                      >
                        <span className="mut" style={{ fontSize: 12, fontWeight: 500 }}>
                          {row.label}
                        </span>
                        <div style={{ wordBreak: "break-word", color: "var(--ink)" }}>
                          {typeof row.value === "boolean" ? (
                            <span
                              className="tag"
                              style={{
                                color: row.value ? "var(--ok)" : "var(--mut)",
                                borderColor: row.value ? "rgba(74,222,128,.35)" : "var(--line2)",
                              }}
                            >
                              {row.value ? "Yes" : "No"}
                            </span>
                          ) : typeof row.value === "string" &&
                            (row.value.startsWith("http://") || row.value.startsWith("https://")) ? (
                            <a
                              href={row.value}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="m"
                              style={{ fontSize: 12 }}
                            >
                              {row.value}
                            </a>
                          ) : Array.isArray(row.value) ? (
                            row.value.some((el) => el !== null && typeof el === "object") ? (
                              <div style={{ display: "grid", gap: 8 }}>
                                {row.value.map((el, i) => (
                                  <div
                                    key={i}
                                    style={{
                                      background: "var(--bg)",
                                      border: "1px solid var(--line)",
                                      borderRadius: 6,
                                      padding: "8px 10px",
                                      display: "grid",
                                      gap: 4,
                                      fontSize: 12,
                                    }}
                                  >
                                    {el && typeof el === "object" ? (
                                      Object.entries(el as Record<string, unknown>)
                                        .filter(([, sv]) => sv !== null && sv !== undefined && sv !== "")
                                        .map(([sk, sv]) => {
                                          const sVal =
                                            typeof sv === "object" ? JSON.stringify(sv) : String(sv);
                                          const isUrl =
                                            sVal.startsWith("http://") || sVal.startsWith("https://");
                                          return (
                                            <div
                                              key={sk}
                                              style={{
                                                display: "grid",
                                                gridTemplateColumns: "105px minmax(0, 1fr)",
                                                gap: 6,
                                                wordBreak: "break-word",
                                              }}
                                            >
                                              <span className="mut" style={{ fontSize: 11 }}>
                                                {humanizeKey(sk)}
                                              </span>
                                              {isUrl ? (
                                                <a
                                                  href={sVal}
                                                  target="_blank"
                                                  rel="noopener noreferrer"
                                                  className="m"
                                                  style={{ fontSize: 11.5, wordBreak: "break-all" }}
                                                >
                                                  {sVal}
                                                </a>
                                              ) : (
                                                <span className="m" style={{ fontSize: 11.5, wordBreak: "break-word" }}>
                                                  {sVal}
                                                </span>
                                              )}
                                            </div>
                                          );
                                        })
                                    ) : (
                                      <span className="m">{String(el)}</span>
                                    )}
                                  </div>
                                ))}
                              </div>
                            ) : (
                              <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                                {row.value.map((el, i) => {
                                  const sVal = String(el);
                                  const isUrl =
                                    sVal.startsWith("http://") || sVal.startsWith("https://");
                                  return isUrl ? (
                                    <a
                                      key={i}
                                      href={sVal}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="tag"
                                      style={{
                                        fontSize: 11.5,
                                        whiteSpace: "normal",
                                        wordBreak: "break-all",
                                        textDecoration: "none",
                                        color: "var(--ac)",
                                      }}
                                    >
                                      {sVal}
                                    </a>
                                  ) : (
                                    <span
                                      key={i}
                                      className="tag"
                                      style={{
                                        fontSize: 11.5,
                                        whiteSpace: "normal",
                                        wordBreak: "break-word",
                                        maxWidth: "100%",
                                      }}
                                    >
                                      {sVal}
                                    </span>
                                  );
                                })}
                              </div>
                            )
                          ) : typeof row.value === "object" ? (
                            <div style={{ display: "grid", gap: 4 }}>
                              {Object.entries(row.value as Record<string, unknown>)
                                .filter(([, sv]) => sv !== null && sv !== undefined && sv !== "")
                                .map(([sk, sv]) => {
                                  const sVal =
                                    typeof sv === "object" ? JSON.stringify(sv) : String(sv);
                                  const isUrl =
                                    sVal.startsWith("http://") || sVal.startsWith("https://");
                                  return (
                                    <div key={sk} style={{ fontSize: 12, wordBreak: "break-word" }}>
                                      <span className="mut">{humanizeKey(sk)}: </span>
                                      {isUrl ? (
                                        <a
                                          href={sVal}
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          className="m"
                                          style={{ wordBreak: "break-all" }}
                                        >
                                          {sVal}
                                        </a>
                                      ) : (
                                        <span className="m">{sVal}</span>
                                      )}
                                    </div>
                                  );
                                })}
                            </div>
                          ) : (
                            <span>{String(row.value)}</span>
                          )}
                        </div>
                      </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* 5. Compact Verification & Audit Provenance */}
              <div style={{ marginBottom: 18 }}>
                <span className="lbl" style={{ display: "block", marginBottom: 8 }}>
                  Verification Metadata
                </span>
                <dl className="kv">
                  <dt>Module</dt>
                  <dd className="m" style={{ fontSize: 12 }}>{f.module_id}</dd>
                  <dt>Confidence</dt>
                  <dd>{f.confidence}</dd>
                  <dt>HTTP</dt>
                  <dd className="m">{httpStatus ?? "—"}</dd>
                  <dt>Observed</dt>
                  <dd className="m" style={{ fontSize: 12 }}>{formatUtcTimestamp(f.observed_at)}</dd>
                </dl>
              </div>

              {f.limitations && f.limitations.length > 0 && (
                <div style={{ marginBottom: 18 }}>
                  <span className="lbl">Limitations</span>
                  <ul style={{ margin: "8px 0 0 18px", color: "var(--mut)", fontSize: 12.5 }}>
                    {f.limitations.map((lim, i) => (
                      <li key={i}>{lim}</li>
                    ))}
                  </ul>
                </div>
              )}

              {/* 6. Collapsible Raw JSON Accordion (Hidden by Default) */}
              <div
                style={{
                  borderTop: "1px solid var(--line)",
                  paddingTop: 14,
                }}
              >
                <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
                  <button
                    type="button"
                    className="btn sm ghost"
                    onClick={() => setShowRawJson((v) => !v)}
                    style={{ paddingLeft: 0 }}
                  >
                    {showRawJson ? "Hide Raw Forensic JSON ▴" : "Show Raw Forensic JSON ▾"}
                  </button>
                  <button
                    className="btn sm"
                    id="dcp"
                    onClick={() => {
                      void navigator.clipboard?.writeText(jsonPayload);
                      onToast("Evidence JSON copied");
                    }}
                  >
                    <Icon name="copy" /> Copy JSON
                  </button>
                </div>
                {showRawJson && (
                  <pre
                    className="code mt"
                    style={{
                      marginTop: 10,
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-all",
                      fontSize: 11.5,
                      maxHeight: 360,
                      overflow: "auto",
                    }}
                  >
                    {jsonPayload}
                  </pre>
                )}
              </div>
            </>
          ) : (
            item?.customHtml
          )}
        </div>
      </div>
    </div>
  );
}
