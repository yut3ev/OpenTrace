import { useState } from "react";
import { api } from "../api/client";
import { SourceFavicon } from "../components/SourceFavicon";

type SocialPlatform = "facebook" | "instagram" | "telegram";
type SocialInputType = "auto" | "username" | "email" | "phone" | "name";
type SocialAnalyzeResult = Awaited<ReturnType<typeof api.analytics.socialAnalyze>>;

const PLATFORM_CARDS: Array<{
  id: SocialPlatform;
  title: string;
  subtitle: string;
  placeholder: string;
  focus: string;
}> = [
  {
    id: "facebook",
    title: "Facebook Account",
    subtitle: "Multi-source lookup by username, email, phone, or full name + Wayback & clone checks.",
    placeholder: "@handle, email@domain.com, +2010..., Full Name, or facebook.com/...",
    focus: "Multi-Source Index · Wayback · Meta Ads · Photo Verify",
  },
  {
    id: "instagram",
    title: "Instagram Profile",
    subtitle: "Hydrate public metadata via Search Index, Wikidata & Archive even when login-walled.",
    placeholder: "@username, email@gmail.com, +9665..., Full Name, or instagram.com/...",
    focus: "Search Hydration · Fake Followers · Archive Age · Red Flags",
  },
  {
    id: "telegram",
    title: "Telegram Account & Channel",
    subtitle: "Analyze public users, channels, phone bridges, forwards, mentions & TGStat pivots.",
    placeholder: "@channel_or_user, +2010..., email, Full Name, or t.me/...",
    focus: "Channels · Phone Bridge · Forwarded Graph · Public Posts",
  },
];

const INPUT_TYPES: Array<{ id: SocialInputType; label: string; hint: string }> = [
  { id: "auto", label: "Auto-Detect", hint: "Automatically detects Username, Email, Phone, Name or URL" },
  { id: "username", label: "Username / URL", hint: "@handle or direct profile URL" },
  { id: "email", label: "Email", hint: "user@gmail.com / Yahoo / Yandex / Outlook" },
  { id: "phone", label: "Phone", hint: "+2010... / +9665... / international E.164" },
  { id: "name", label: "Full Name", hint: "Person or brand name (Arabic or English)" },
];

const PIVOT_LABELS: Record<string, string> = {
  google_platform_dork: "Google Platform Search",
  duckduckgo_platform_dork: "DuckDuckGo Exact Dork",
  yandex_platform_dork: "Yandex Exact Search",
  wayback_archive: "Wayback Archive",
  meta_ad_library: "Meta Ad Library",
  tgstat_channel: "TGStat Analytics",
  telemetr_search: "Telemetr Directory",
  telegram_phone_bridge: "Telegram Phone Bridge",
  whatsapp_phone_bridge: "WhatsApp Bridge",
};

export interface SocialIntelPageProps {
  onToast: (msg: string) => void;
}

export function SocialIntelPage({ onToast }: SocialIntelPageProps) {
  const [platform, setPlatform] = useState<SocialPlatform>("instagram");
  const [inputType, setInputType] = useState<SocialInputType>("auto");
  const [handle, setHandle] = useState("");
  const [showMetrics, setShowMetrics] = useState(false);
  const [followers, setFollowers] = useState("");
  const [following, setFollowing] = useState("");
  const [posts, setPosts] = useState("");
  const [avgLikes, setAvgLikes] = useState("");
  const [accountAgeDays, setAccountAgeDays] = useState("");
  const [bioOverride, setBioOverride] = useState("");

  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<SocialAnalyzeResult | null>(null);
  const [history, setHistory] = useState<SocialAnalyzeResult[]>([]);

  const activePlatformMeta =
    PLATFORM_CARDS.find((p) => p.id === platform) || PLATFORM_CARDS[0];

  const runAnalysis = async (
    targetPlatform: SocialPlatform = platform,
    targetHandle: string = handle,
    overrideType?: SocialInputType
  ) => {
    const clean = targetHandle.trim();
    if (!clean) {
      onToast("Enter a username, email, phone number, full name, or profile URL");
      return;
    }
    setBusy(true);
    try {
      const res = await api.analytics.socialAnalyze({
        platform: targetPlatform,
        handle_or_url: clean,
        input_type: overrideType ?? inputType,
        followers: followers.trim() ? Number(followers) : undefined,
        following: following.trim() ? Number(following) : undefined,
        posts: posts.trim() ? Number(posts) : undefined,
        avg_likes: avgLikes.trim() ? Number(avgLikes) : undefined,
        account_age_days: accountAgeDays.trim() ? Number(accountAgeDays) : undefined,
        bio_override: bioOverride.trim() || undefined,
      });
      setResult(res);
      setHistory((prev) =>
        [
          res,
          ...prev.filter(
            (item) => !(item.platform === res.platform && item.handle === res.handle)
          ),
        ].slice(0, 8)
      );
      const discoveredCount = res.discovered_profiles?.length ?? 0;
      onToast(
        res.authenticity.authenticity_score !== null
          ? `${res.platform.toUpperCase()} @${res.handle}: Authenticity ${res.authenticity.authenticity_score}/100`
          : discoveredCount > 0
            ? `${res.platform.toUpperCase()}: Found ${discoveredCount} indexed profile match(es)`
            : `${res.platform.toUpperCase()} ${res.handle}: ${res.access_status}`
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Social profile analysis failed");
    } finally {
      setBusy(false);
    }
  };

  const verdictTone = (verdict: string): string => {
    const v = verdict.toLowerCase();
    if (v.includes("authentic") && !v.includes("inauthentic")) return "ok";
    if (v.includes("fake") || v.includes("high_risk") || v.includes("clone")) return "bad";
    return "warn";
  };

  const sourceTone = (status: string): string => {
    const s = status.toLowerCase();
    if (s === "found" || s === "public_metadata_fetched" || s === "indexed_public_metadata") {
      return "ok";
    }
    if (s.includes("login") || s.includes("rate") || s === "unreachable") return "warn";
    return "";
  };

  const idCtx = (result?.identity_context || {}) as Record<string, unknown>;
  const derivedHandles = Array.isArray(idCtx.derived_handles)
    ? (idCtx.derived_handles as string[])
    : [];

  return (
    <section className="view on" id="v-social">
      <div className="ph2">
        <div>
          <span className="lbl" style={{ color: "var(--ac)" }}>
            SOCIAL PROFILE DEEP INTEL · FACEBOOK · INSTAGRAM · TELEGRAM
          </span>
          <h1 style={{ marginTop: 8 }}>Social Intel</h1>
          <p>
            Search Facebook, Instagram, and Telegram by <b>Username</b>, <b>Email</b>,{" "}
            <b>Phone Number</b>, <b>Full Name</b>, or <b>URL</b> using multi-source public
            indexes, Wikidata official IDs, Wayback Machine archives, avatar resolvers, and
            authenticity heuristics.
          </p>
        </div>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(250px, 1fr))",
          gap: 14,
          marginBottom: 18,
        }}
      >
        {PLATFORM_CARDS.map((card) => {
          const active = platform === card.id;
          return (
            <button
              key={card.id}
              type="button"
              onClick={() => setPlatform(card.id)}
              style={{
                textAlign: "left",
                border: `1px solid ${active ? "var(--ac)" : "var(--line2)"}`,
                background: active ? "var(--bg2)" : "var(--bg1)",
                borderRadius: 12,
                padding: 16,
                cursor: "pointer",
                display: "grid",
                gap: 6,
                color: "inherit",
              }}
            >
              <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
                <b style={{ fontSize: 15 }}>{card.title}</b>
                {active && <span className="tag ac">Selected</span>}
              </div>
              <p className="mut" style={{ fontSize: 12.5, margin: 0, lineHeight: 1.45 }}>
                {card.subtitle}
              </p>
              <span className="mut" style={{ fontSize: 11, color: active ? "var(--ac)" : undefined }}>
                {card.focus}
              </span>
            </button>
          );
        })}
      </div>

      <div className="pan">
        <div className="ph">
          <h3>Analyze {activePlatformMeta.title}</h3>
          <button
            type="button"
            className="btn sm ghost"
            onClick={() => setShowMetrics((s) => !s)}
          >
            {showMetrics ? "Hide optional metrics" : "+ Observed metrics (optional)"}
          </button>
        </div>
        <div className="pb" style={{ display: "grid", gap: 12 }}>
          <div className="row" style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}>
            <span className="lbl" style={{ marginRight: 4 }}>
              SEARCH BY:
            </span>
            {INPUT_TYPES.map((t) => (
              <button
                key={t.id}
                type="button"
                className={`btn sm ${inputType === t.id ? "pri" : ""}`}
                title={t.hint}
                onClick={() => setInputType(t.id)}
              >
                {t.label}
              </button>
            ))}
          </div>

          <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
            <input
              className="in"
              style={{ flex: 1, minWidth: 260 }}
              placeholder={activePlatformMeta.placeholder}
              value={handle}
              onChange={(e) => setHandle(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void runAnalysis();
              }}
            />
            <button
              type="button"
              className="btn pri"
              disabled={busy || !handle.trim()}
              onClick={() => void runAnalysis()}
            >
              {busy ? "Querying Multi-Source OSINT..." : `Analyze ${activePlatformMeta.title}`}
            </button>
          </div>

          {showMetrics && (
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))",
                gap: 10,
                paddingTop: 4,
              }}
            >
              <input
                className="in"
                type="number"
                min={0}
                placeholder="Followers / Subs"
                value={followers}
                onChange={(e) => setFollowers(e.target.value)}
              />
              <input
                className="in"
                type="number"
                min={0}
                placeholder="Following"
                value={following}
                onChange={(e) => setFollowing(e.target.value)}
              />
              <input
                className="in"
                type="number"
                min={0}
                placeholder="Posts count"
                value={posts}
                onChange={(e) => setPosts(e.target.value)}
              />
              <input
                className="in"
                type="number"
                min={0}
                placeholder="Avg likes / post"
                value={avgLikes}
                onChange={(e) => setAvgLikes(e.target.value)}
              />
              <input
                className="in"
                type="number"
                min={0}
                placeholder="Account age (days)"
                value={accountAgeDays}
                onChange={(e) => setAccountAgeDays(e.target.value)}
              />
              <input
                className="in"
                placeholder="Observed bio (optional)"
                value={bioOverride}
                onChange={(e) => setBioOverride(e.target.value)}
              />
            </div>
          )}
        </div>
      </div>

      {result && (
        <div style={{ display: "grid", gap: 18, marginTop: 18 }}>
          <div className="pan">
            <div className="ph">
              <div className="row" style={{ gap: 12, alignItems: "center", flexWrap: "wrap" }}>
                {result.avatar_url && (
                  <img
                    src={result.avatar_url}
                    alt={result.handle}
                    style={{
                      width: 48,
                      height: 48,
                      borderRadius: "50%",
                      objectFit: "cover",
                      border: "2px solid var(--ac)",
                    }}
                  />
                )}
                <div>
                  <h3 style={{ margin: 0 }}>
                    {result.display_name || result.handle}{" "}
                    <span className="mut" style={{ fontWeight: 400, fontSize: 13 }}>
                      @{result.handle}
                    </span>
                  </h3>
                  <div className="row" style={{ gap: 6, marginTop: 4, flexWrap: "wrap" }}>
                    <span className="tag ac">{result.platform.toUpperCase()}</span>
                    {result.input_type && (
                      <span className="tag">Input: {result.input_type}</span>
                    )}
                    <span className="tag">{result.entity_kind}</span>
                    <span className={`tag ${sourceTone(result.access_status)}`}>
                      {result.access_status}
                    </span>
                    {result.verified && <span className="tag ok">Verified</span>}
                    {typeof idCtx.carrier === "string" && (
                      <span className="tag ok">
                        {idCtx.carrier} ({String(idCtx.country || "")})
                      </span>
                    )}
                    {typeof idCtx.provider_label === "string" && (
                      <span className="tag ok">{idCtx.provider_label}</span>
                    )}
                    <a
                      href={result.profile_url}
                      target="_blank"
                      rel="noreferrer"
                      style={{ fontSize: 12 }}
                    >
                      Open profile ↗
                    </a>
                  </div>
                </div>
              </div>
              <div className="row" style={{ gap: 8 }}>
                {result.authenticity.authenticity_score !== null ? (
                  <>
                    <span className={`tag ${verdictTone(result.authenticity.verdict)}`}>
                      Authenticity: {result.authenticity.authenticity_score}/100 (
                      {result.authenticity.verdict})
                    </span>
                    <span className="tag">Risk: {result.authenticity.risk_score}/100</span>
                  </>
                ) : (
                  <span className="tag warn">
                    Direct HTML Restricted · Use Indexed / Pivot Intel
                  </span>
                )}
              </div>
            </div>

            <div className="pb" style={{ display: "grid", gap: 14 }}>
              {result.note && (
                <div
                  className="note warn"
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 12,
                    flexWrap: "wrap",
                    margin: 0,
                  }}
                >
                  <span>{result.note}</span>
                  <button
                    type="button"
                    className="btn sm pri"
                    onClick={() => setShowMetrics(true)}
                  >
                    + Enter Observed Metrics
                  </button>
                </div>
              )}

              {derivedHandles.length > 0 && (
                <div className="row" style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                  <span className="lbl">DERIVED CANDIDATE HANDLES:</span>
                  {derivedHandles.map((cand) => (
                    <button
                      key={cand}
                      type="button"
                      className="btn sm"
                      onClick={() => {
                        setHandle(cand);
                        setInputType("username");
                        void runAnalysis(platform, cand, "username");
                      }}
                    >
                      Probe @{cand}
                    </button>
                  ))}
                </div>
              )}

              {result.bio && (
                <div
                  style={{
                    padding: 12,
                    borderRadius: 8,
                    background: "var(--bg2)",
                    border: "1px solid var(--line2)",
                    fontSize: 13,
                  }}
                >
                  <span className="lbl" style={{ display: "block", marginBottom: 4 }}>
                    BIO / INDEXED SUMMARY
                  </span>
                  {result.bio}
                </div>
              )}

              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))",
                  gap: 10,
                }}
              >
                <div style={{ border: "1px solid var(--line2)", borderRadius: 10, padding: 12 }}>
                  <span className="lbl">Followers / Subs</span>
                  <div style={{ fontSize: 20, fontWeight: 700, marginTop: 4 }}>
                    {result.metrics.followers_or_subscribers?.toLocaleString() ?? "—"}
                  </div>
                </div>
                <div style={{ border: "1px solid var(--line2)", borderRadius: 10, padding: 12 }}>
                  <span className="lbl">Following</span>
                  <div style={{ fontSize: 20, fontWeight: 700, marginTop: 4 }}>
                    {result.metrics.following?.toLocaleString() ?? "—"}
                  </div>
                </div>
                <div style={{ border: "1px solid var(--line2)", borderRadius: 10, padding: 12 }}>
                  <span className="lbl">Posts</span>
                  <div style={{ fontSize: 20, fontWeight: 700, marginTop: 4 }}>
                    {result.metrics.posts?.toLocaleString() ?? "—"}
                  </div>
                </div>
                <div style={{ border: "1px solid var(--line2)", borderRadius: 10, padding: 12 }}>
                  <span className="lbl">Engagement Rate</span>
                  <div style={{ fontSize: 20, fontWeight: 700, marginTop: 4 }}>
                    {result.authenticity.engagement_rate_pct !== null
                      ? `${result.authenticity.engagement_rate_pct}%`
                      : "—"}
                  </div>
                </div>
                <div style={{ border: "1px solid var(--line2)", borderRadius: 10, padding: 12 }}>
                  <span className="lbl">Account Age (Est.)</span>
                  <div style={{ fontSize: 20, fontWeight: 700, marginTop: 4 }}>
                    {result.metrics.account_age_days !== null
                      ? `${result.metrics.account_age_days}d`
                      : "—"}
                  </div>
                </div>
                {result.archive_intel?.first_archived && (
                  <div style={{ border: "1px solid var(--line2)", borderRadius: 10, padding: 12 }}>
                    <span className="lbl">Wayback First Seen</span>
                    <div style={{ fontSize: 16, fontWeight: 700, marginTop: 6 }}>
                      {result.archive_intel.first_archived}
                    </div>
                    {result.archive_intel.archive_url && (
                      <a
                        href={result.archive_intel.archive_url}
                        target="_blank"
                        rel="noreferrer"
                        style={{ fontSize: 11 }}
                      >
                        {result.archive_intel.snapshot_count} snapshot(s) ↗
                      </a>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Discovered Indexed Profiles */}
          {(result.discovered_profiles?.length ?? 0) > 0 && (
            <div className="pan">
              <div className="ph">
                <h3>
                  Discovered Public Profiles ({result.discovered_profiles?.length})
                </h3>
                <span className="mut" style={{ fontSize: 12 }}>
                  Matched via DuckDuckGo Public Index &amp; Wikidata Official IDs
                </span>
              </div>
              <div className="pb" style={{ display: "grid", gap: 10 }}>
                {result.discovered_profiles?.map((prof, idx) => (
                  <div
                    key={`${prof.url}-${idx}`}
                    style={{
                      border: "1px solid var(--line2)",
                      borderRadius: 10,
                      padding: 12,
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "flex-start",
                      gap: 12,
                      flexWrap: "wrap",
                      background: "var(--bg2)",
                    }}
                  >
                    <div style={{ flex: 1, minWidth: 240 }}>
                      <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                        <SourceFavicon url={prof.url} name={prof.platform} size={20} />
                        <b>{prof.title || `@${prof.handle}`}</b>
                        <span className="tag ac">{prof.source}</span>
                        {prof.handle && <span className="mut m">@{prof.handle}</span>}
                      </div>
                      {prof.snippet && (
                        <p className="mut" style={{ fontSize: 12.5, margin: "6px 0 4px" }}>
                          {prof.snippet}
                        </p>
                      )}
                      <a
                        href={prof.url}
                        target="_blank"
                        rel="noreferrer"
                        className="m"
                        style={{ fontSize: 11.5, wordBreak: "break-all" }}
                      >
                        {prof.url} ↗
                      </a>
                    </div>
                    {prof.handle && (
                      <button
                        type="button"
                        className="btn sm pri"
                        onClick={() => {
                          setHandle(prof.handle);
                          setInputType("username");
                          void runAnalysis(platform, prof.handle, "username");
                        }}
                      >
                        Analyze @{prof.handle}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Multi-Source Telemetry & Direct OSINT Pivot Links */}
          <div className="g2">
            <div className="pan">
              <div className="ph">
                <h3>Public Sources Queried ({result.sources_checked?.length ?? 0})</h3>
              </div>
              <div className="pb" style={{ display: "grid", gap: 8 }}>
                {(result.sources_checked || []).map((sc, idx) => (
                  <div
                    key={idx}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      gap: 10,
                      padding: "8px 10px",
                      borderRadius: 8,
                      border: "1px solid var(--line2)",
                    }}
                  >
                    <div>
                      <b style={{ fontSize: 12.5 }}>{sc.source}</b>
                      <div className="mut" style={{ fontSize: 11.5 }}>
                        {sc.detail}
                      </div>
                    </div>
                    <span className={`tag ${sourceTone(sc.status)}`}>{sc.status}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="pan">
              <div className="ph">
                <h3>Direct OSINT Pivot Links</h3>
              </div>
              <div className="pb" style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                {Object.entries(result.pivot_links || {}).map(([key, url]) => (
                  <a
                    key={key}
                    href={url}
                    target="_blank"
                    rel="noreferrer"
                    className="btn sm"
                  >
                    {PIVOT_LABELS[key] || key} ↗
                  </a>
                ))}
              </div>
            </div>
          </div>

          <div className="g2">
            <div className="pan">
              <div className="ph">
                <h3>Authenticity Signals &amp; Photo Verification</h3>
              </div>
              <div className="pb" style={{ display: "grid", gap: 12 }}>
                <div>
                  <span className="lbl" style={{ color: "var(--bad)" }}>
                    Red Flags ({result.authenticity.red_flags.length})
                  </span>
                  {result.authenticity.red_flags.length === 0 ? (
                    <p className="mut" style={{ fontSize: 12.5, margin: "6px 0 0" }}>
                      No authenticity red flags triggered.
                    </p>
                  ) : (
                    <div style={{ display: "grid", gap: 6, marginTop: 6 }}>
                      {result.authenticity.red_flags.map((rf, idx) => (
                        <div key={idx} className="note warn" style={{ margin: 0, fontSize: 12.5 }}>
                          {rf}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div>
                  <span className="lbl" style={{ color: "var(--ok)" }}>
                    Positive Signals ({result.authenticity.positive_signals.length})
                  </span>
                  {result.authenticity.positive_signals.length === 0 ? (
                    <p className="mut" style={{ fontSize: 12.5, margin: "6px 0 0" }}>
                      No positive verification signals collected yet.
                    </p>
                  ) : (
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 6 }}>
                      {result.authenticity.positive_signals.map((ps, idx) => (
                        <span key={idx} className="tag ok">
                          {ps}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                {Object.keys(result.avatar_reverse_search || {}).length > 0 && (
                  <div>
                    <span className="lbl">Avatar Reverse-Image Verification</span>
                    <div className="row" style={{ gap: 8, marginTop: 6, flexWrap: "wrap" }}>
                      {result.avatar_reverse_search.google_lens && (
                        <a
                          className="btn sm"
                          href={result.avatar_reverse_search.google_lens}
                          target="_blank"
                          rel="noreferrer"
                        >
                          Google Lens ↗
                        </a>
                      )}
                      {result.avatar_reverse_search.yandex_images && (
                        <a
                          className="btn sm"
                          href={result.avatar_reverse_search.yandex_images}
                          target="_blank"
                          rel="noreferrer"
                        >
                          Yandex Images ↗
                        </a>
                      )}
                      {result.avatar_reverse_search.tineye && (
                        <a
                          className="btn sm"
                          href={result.avatar_reverse_search.tineye}
                          target="_blank"
                          rel="noreferrer"
                        >
                          TinEye ↗
                        </a>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </div>

            <div className="pan">
              <div className="ph">
                <h3>Relationships, Mentions &amp; Public Content</h3>
              </div>
              <div className="pb" style={{ display: "grid", gap: 12 }}>
                <div>
                  <span className="lbl">
                    Mentioned Handles ({result.relationships.mentioned_handles.length})
                  </span>
                  {result.relationships.mentioned_handles.length === 0 ? (
                    <p className="mut" style={{ fontSize: 12.5, margin: "6px 0 0" }}>
                      No mentioned handles extracted.
                    </p>
                  ) : (
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 6 }}>
                      {result.relationships.mentioned_handles.map((h) => (
                        <button
                          key={h}
                          type="button"
                          className="btn sm"
                          onClick={() => {
                            setHandle(h);
                            setInputType("username");
                            void runAnalysis(platform, h, "username");
                          }}
                        >
                          @{h}
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                {result.relationships.forwarded_channels.length > 0 && (
                  <div>
                    <span className="lbl">
                      Forwarded Channels ({result.relationships.forwarded_channels.length})
                    </span>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 6 }}>
                      {result.relationships.forwarded_channels.map((ch) => (
                        <button
                          key={ch}
                          type="button"
                          className="btn sm"
                          onClick={() => {
                            setPlatform("telegram");
                            setHandle(ch);
                            setInputType("username");
                            void runAnalysis("telegram", ch, "username");
                          }}
                        >
                          t.me/{ch}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {result.relationships.outbound_links.length > 0 && (
                  <div>
                    <span className="lbl">
                      Outbound Links ({result.relationships.outbound_links.length})
                    </span>
                    <div style={{ display: "grid", gap: 4, marginTop: 6 }}>
                      {result.relationships.outbound_links.slice(0, 8).map((url) => (
                        <a
                          key={url}
                          href={url}
                          target="_blank"
                          rel="noreferrer"
                          className="m"
                          style={{ fontSize: 12, wordBreak: "break-all" }}
                        >
                          {url}
                        </a>
                      ))}
                    </div>
                  </div>
                )}

                {result.recent_public_posts.length > 0 && (
                  <div>
                    <span className="lbl">
                      Recent Public Posts ({result.recent_public_posts.length})
                    </span>
                    <div style={{ display: "grid", gap: 6, marginTop: 6 }}>
                      {result.recent_public_posts.slice(0, 5).map((post, idx) => (
                        <div
                          key={idx}
                          style={{
                            border: "1px solid var(--line2)",
                            borderRadius: 8,
                            padding: 8,
                            fontSize: 12.5,
                          }}
                        >
                          {post}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {history.length > 0 && (
        <div className="pan" style={{ marginTop: 18 }}>
          <div className="ph">
            <h3>Recent Social Analyses</h3>
          </div>
          <div className="pb" style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            {history.map((item) => (
              <button
                key={`${item.platform}:${item.handle}`}
                type="button"
                className="btn sm"
                onClick={() => setResult(item)}
              >
                {item.platform.toUpperCase()} {item.handle} ·{" "}
                {item.authenticity.authenticity_score !== null
                  ? `${item.authenticity.authenticity_score}/100`
                  : `${item.discovered_profiles?.length ?? 0} match(es)`}
              </button>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
