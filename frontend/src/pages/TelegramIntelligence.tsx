import React, { useState, useEffect } from "react";
import {
  Download,
  Send,
  ShieldAlert,
  Globe,
  Hash,
  Link2,
  Clock,
  Gift,
  FileCheck2,
  Activity,
  CheckCircle2,
  AlertCircle,
  Info,
  User,
  MessageSquare,
  Radio,
  AtSign,
} from "lucide-react";
import { api } from "../api/client";
import type {
  TelegramIntelligenceReport,
  TelegramSearchMode,
  TelegramRepositoryEvaluation,
  TelegramSelfTestResult,
} from "../types";

type TgTab =
  | "overview"
  | "user_profile"
  | "channels"
  | "posts"
  | "timeline"
  | "links"
  | "analytics"
  | "gift_network"
  | "evidence"
  | "export";

export function TelegramIntelligence() {
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<TelegramSearchMode>("public_channel");
  const [authorizedApproved, setAuthorizedApproved] = useState(false);
  const [allowedChats, setAllowedChats] = useState("");
  const [authReason, setAuthReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [activeTab, setActiveTab] = useState<TgTab>("overview");
  const [report, setReport] = useState<TelegramIntelligenceReport | null>(null);
  const [history, setHistory] = useState<TelegramIntelligenceReport[]>([]);

  // Engine evaluation matrix and self-test state
  const [repositories, setRepositories] = useState<TelegramRepositoryEvaluation[]>([]);
  const [selfTestResult, setSelfTestResult] = useState<TelegramSelfTestResult | null>(null);
  const [testingBusy, setTestingBusy] = useState(false);
  const [showMatrix, setShowMatrix] = useState(false);

  useEffect(() => {
    api.telegram
      .sources()
      .then((res) => {
        if (res?.repositories) {
          setRepositories(res.repositories as unknown as TelegramRepositoryEvaluation[]);
        }
      })
      .catch(() => {});
  }, []);

  async function runSelfTest() {
    setTestingBusy(true);
    try {
      const res = await api.telegram.selfTest();
      setSelfTestResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Self-test execution failed");
    } finally {
      setTestingBusy(false);
    }
  }

  async function handleSearch(e: React.FormEvent) {
    e.preventDefault();
    if (!query.trim()) {
      setError("Enter a @username, t.me URL, or numeric Telegram ID.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const res = await api.telegram.investigate({
        query: query.trim(),
        mode,
        max_posts: 50,
        authorized_scope_approved: authorizedApproved,
        allowed_chat_ids: allowedChats
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        authorization_reason: authReason || undefined,
        include_gift_network: true,
      });
      setReport(res);
      setHistory((prev) => [res, ...prev.slice(0, 9)]);

      // Switch to the most relevant view according to the chosen search mode
      if (mode === "user_profile" && res.user_profile) {
        setActiveTab("user_profile");
      } else if (mode === "public_channel" && res.channels.length > 0) {
        setActiveTab("channels");
      } else if (mode === "channel_posts" && res.posts.length > 0) {
        setActiveTab("posts");
      } else if (mode === "link_discovery") {
        setActiveTab("links");
      } else if (mode === "authorized_analysis") {
        setActiveTab("analytics");
      } else {
        setActiveTab("overview");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Telegram lookup failed");
    } finally {
      setBusy(false);
    }
  }

  function downloadJson() {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `telegram_${report.normalized_identifier || "report"}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function downloadCsv() {
    if (!report) return;
    const rows = [
      ["post_id", "channel", "published_at", "views", "forwarded_from", "post_url", "visibility", "evidence_hash", "text"],
      ...report.posts.map((p) => [
        p.post_id,
        p.channel_username,
        p.published_at || "",
        String(p.views ?? ""),
        p.forwarded_from || "",
        p.post_url,
        p.visibility,
        p.evidence_hash,
        p.text.replace(/"/g, '""'),
      ]),
    ];
    const csv = rows.map((r) => r.map((c) => `"${c}"`).join(",")).join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `telegram_${report.normalized_identifier || "report"}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const tabs: Array<{ id: TgTab; label: string; count?: number }> = [
    { id: "overview", label: "Overview" },
    { id: "user_profile", label: "User Profile", count: report?.user_profile ? 1 : 0 },
    { id: "channels", label: "Public Channels", count: report?.channels?.length },
    { id: "posts", label: "Public Posts", count: report?.posts?.length },
    { id: "timeline", label: "Timeline" },
    { id: "links", label: "Link Intelligence", count: report?.analytics?.extracted_urls?.length },
    { id: "analytics", label: "Channel Analytics" },
    { id: "gift_network", label: "Gift Network", count: report?.gift_edges?.length },
    { id: "evidence", label: "Evidence", count: report?.observations?.length },
    { id: "export", label: "Export" },
  ];

  return (
    <div style={{ marginTop: "1rem" }}>
      <section className="panel" style={{ marginBottom: "1rem" }}>
        <div className="sectionTitle">
          <span className="number">TG</span>
          <div>
            <h2>Telegram Intelligence Module</h2>
            <p>
              Public t.me/s previews, TeleGraphite/tme-s post extraction, analytics, gift network,
              and explicitly authorized group scope.
            </p>
          </div>
        </div>

        <form onSubmit={handleSearch}>
          <div style={{ display: "flex", gap: "10px", flexWrap: "wrap", marginBottom: "12px" }}>
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value as TelegramSearchMode)}
              style={{ width: "240px" }}
            >
              <option value="user_profile">User Profile Lookup</option>
              <option value="public_channel">Public Channel Lookup</option>
              <option value="channel_posts">Public Channel Posts</option>
              <option value="link_discovery">Public Channel Link Discovery</option>
              <option value="authorized_analysis">Authorized Channel Analysis</option>
            </select>
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="@username, t.me/channel, or numeric ID"
              style={{ flex: 1, minWidth: "240px" }}
            />
            <button className="primary" type="submit" disabled={busy}>
              <Send size={15} /> {busy ? "Investigating..." : "Run Telegram Lookup"}
            </button>
            <button
              className="ghost"
              type="button"
              disabled={testingBusy}
              onClick={runSelfTest}
              title="Execute a safe self-test of integrated Telegram engines"
            >
              <Activity size={15} /> {testingBusy ? "Testing..." : "Engine Self-Test"}
            </button>
            <button
              className="ghost"
              type="button"
              onClick={() => setShowMatrix((prev) => !prev)}
            >
              {showMatrix ? "Hide Engine Capabilities" : "Show Engine Capabilities"}
            </button>
          </div>

          {mode === "authorized_analysis" && (
            <div
              style={{
                border: "1px solid #f59e0b",
                background: "rgba(245, 158, 11, 0.08)",
                borderRadius: "8px",
                padding: "12px",
                marginBottom: "12px",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: "6px", fontWeight: 600, color: "#fbbf24" }}>
                <ShieldAlert size={16} /> Explicit Authorization Scope Required
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px", marginTop: "8px" }}>
                <input
                  value={allowedChats}
                  onChange={(e) => setAllowedChats(e.target.value)}
                  placeholder="Approved chat usernames/IDs (comma-separated)"
                />
                <input
                  value={authReason}
                  onChange={(e) => setAuthReason(e.target.value)}
                  placeholder="Authorization context / ticket reference"
                />
              </div>
              <label style={{ display: "flex", alignItems: "center", gap: "8px", marginTop: "8px", fontSize: "13px" }}>
                <input
                  type="checkbox"
                  checked={authorizedApproved}
                  onChange={(e) => setAuthorizedApproved(e.target.checked)}
                  style={{ width: "auto" }}
                />
                I confirm explicit operator authorization for the specified chat scope.
              </label>
            </div>
          )}
        </form>

        {selfTestResult && (
          <div
            style={{
              marginTop: "12px",
              padding: "12px",
              background: "#161b22",
              border: `1px solid ${selfTestResult.status === "healthy" ? "#10b981" : "#f59e0b"}`,
              borderRadius: "6px",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "8px" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "6px", fontWeight: 600, color: selfTestResult.status === "healthy" ? "#10b981" : "#fbbf24" }}>
                <CheckCircle2 size={16} /> Telegram Engine Health: {selfTestResult.status.toUpperCase()} ({selfTestResult.total_latency_ms}ms)
              </div>
              <small className="muted">{selfTestResult.tested_at}</small>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: "8px", fontSize: "12px" }}>
              {Object.entries(selfTestResult.engines).map(([k, eng]) => (
                <div key={k} style={{ padding: "6px 10px", background: "#0d1117", borderRadius: "4px", border: "1px solid #30363d" }}>
                  <strong>{eng.name}</strong>
                  <div style={{ color: eng.status === "operational" ? "#10b981" : "#94a3b8" }}>
                    Status: {eng.status} {eng.latency_ms ? `(${eng.latency_ms}ms)` : ""}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {showMatrix && repositories.length > 0 && (
          <div style={{ marginTop: "16px", borderTop: "1px solid #30363d", paddingTop: "12px" }}>
            <h4>Integrated Telegram Repositories &amp; Capability Matrix</h4>
            <div style={{ overflowX: "auto" }}>
              <table style={{ width: "100%", fontSize: "12px", textAlign: "left", borderCollapse: "collapse" }}>
                <thead>
                  <tr style={{ borderBottom: "1px solid #30363d", color: "#8b949e" }}>
                    <th style={{ padding: "6px 8px" }}>Repository</th>
                    <th style={{ padding: "6px 8px" }}>License</th>
                    <th style={{ padding: "6px 8px" }}>Status</th>
                    <th style={{ padding: "6px 8px" }}>Supported Operations</th>
                    <th style={{ padding: "6px 8px" }}>Capabilities &amp; Exclusions</th>
                  </tr>
                </thead>
                <tbody>
                  {repositories.map((repo) => (
                    <tr key={repo.name} style={{ borderBottom: "1px solid #21262d" }}>
                      <td style={{ padding: "6px 8px" }}>
                        <a href={repo.repository} target="_blank" rel="noreferrer" style={{ fontWeight: 600 }}>
                          {repo.name}
                        </a>
                      </td>
                      <td style={{ padding: "6px 8px" }}>{repo.license}</td>
                      <td style={{ padding: "6px 8px" }}>
                        <span className="badge" style={{ background: repo.auth_required ? "#78350f" : "#064e3b", color: repo.auth_required ? "#fde68a" : "#6ee7b7" }}>
                          {repo.integration_status}
                        </span>
                      </td>
                      <td style={{ padding: "6px 8px" }}>
                        {repo.supported_operations?.join(", ") || "public_channel"}
                      </td>
                      <td style={{ padding: "6px 8px", color: "#8b949e" }}>
                        <div>{repo.public_capabilities?.slice(0, 2).join("; ")}</div>
                        {repo.excluded_capabilities?.length > 0 && (
                          <div style={{ color: "#f87171", fontSize: "11px" }}>
                            Excluded: {repo.excluded_capabilities.join("; ")}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {error && <p className="error" style={{ marginTop: "8px" }}>{error}</p>}
      </section>

      {report && (
        <section className="panel">
          <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", marginBottom: "16px" }}>
            {tabs.map((t) => (
              <button
                key={t.id}
                type="button"
                className={`nav-btn ${activeTab === t.id ? "active" : ""}`}
                onClick={() => setActiveTab(t.id)}
              >
                {t.label}
              </button>
            ))}
          </div>

          {report.resolution_explanation && (
            <div className="warning" style={{ marginBottom: "12px", padding: "10px", border: "1px solid #f59e0b", borderRadius: "6px" }}>
              {report.resolution_explanation}
            </div>
          )}

          {/* Status Banner */}
          {(() => {
            const getStatusBanner = (status: string) => {
              switch (status) {
                case "found":
                  return {
                    bg: "#064e3b",
                    border: "#059669",
                    color: "#6ee7b7",
                    icon: <CheckCircle2 size={18} />,
                    title: "Public Target Discovered",
                    desc: "Public Telegram entity profile, channel metadata, or posts were successfully resolved and parsed.",
                  };
                case "not_found":
                  return {
                    bg: "#1e293b",
                    border: "#475569",
                    color: "#cbd5e1",
                    icon: <Info size={18} />,
                    title: "Target Not Found",
                    desc: "No public Telegram user profile, public channel, or public posts exist for this identifier.",
                  };
                case "rate_limited":
                  return {
                    bg: "#451a03",
                    border: "#d97706",
                    color: "#fde68a",
                    icon: <AlertCircle size={18} />,
                    title: "Telegram Rate Limited",
                    desc: "Public preview endpoints responded with 429 Too Many Requests or anti-scraping throttling.",
                  };
                case "unavailable":
                case "blocked":
                  return {
                    bg: "#450a0a",
                    border: "#dc2626",
                    color: "#fca5a5",
                    icon: <ShieldAlert size={18} />,
                    title: "Source Unavailable / Blocked",
                    desc: "Public Telegram preview endpoint was unreachable, blocked, or encountered connection errors.",
                  };
                case "unsupported":
                  return {
                    bg: "#3b1a4a",
                    border: "#9333ea",
                    color: "#e9d5ff",
                    icon: <AlertCircle size={18} />,
                    title: "Operation Unsupported",
                    desc: "The requested identifier kind is not resolvable publicly without authorized session tokens.",
                  };
                default:
                  return {
                    bg: "#161b22",
                    border: "#30363d",
                    color: "#e6edf3",
                    icon: <Activity size={18} />,
                    title: `Execution Status: ${status.toUpperCase()}`,
                    desc: "Telegram OSINT investigation completed.",
                  };
              }
            };
            const b = getStatusBanner(report.status);
            return (
              <div
                style={{
                  background: b.bg,
                  border: `1px solid ${b.border}`,
                  color: b.color,
                  borderRadius: "6px",
                  padding: "10px 14px",
                  marginBottom: "16px",
                  display: "flex",
                  alignItems: "flex-start",
                  gap: "10px",
                }}
              >
                <div style={{ marginTop: "2px" }}>{b.icon}</div>
                <div>
                  <strong style={{ display: "block", fontSize: "14px" }}>{b.title}</strong>
                  <span style={{ fontSize: "12px", opacity: 0.9 }}>{b.desc}</span>
                </div>
              </div>
            );
          })()}

          {activeTab === "overview" && (
            <div>
              <div style={{ display: "flex", gap: "10px", flexWrap: "wrap", marginBottom: "16px" }}>
                <span className="badge">Identifier: {report.normalized_identifier}</span>
                <span className="badge">Kind: {report.identifier_kind}</span>
                <span className="badge">Status: {report.status.toUpperCase()}</span>
                {report.partial_results && <span className="badge" style={{ background: "#854d0e", color: "#fef08a" }}>PARTIAL RESULTS</span>}
                <span className="badge">
                  Visibility: {report.mode === "authorized_analysis" ? "AUTHORIZED" : "PUBLIC"}
                </span>
              </div>

              {report.warnings.length > 0 && (
                <div style={{ background: "#2e1a05", border: "1px solid #b45309", borderRadius: "6px", padding: "10px 14px", marginBottom: "16px" }}>
                  <strong style={{ color: "#f59e0b", fontSize: "13px" }}>Investigation Warnings:</strong>
                  <ul style={{ color: "#fbbf24", fontSize: "12px", margin: "6px 0 0 16px" }}>
                    {report.warnings.map((w, i) => (
                      <li key={i}>{w}</li>
                    ))}
                  </ul>
                </div>
              )}

              {/* Key Summary Cards Grid */}
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: "12px", marginBottom: "16px" }}>
                {/* Profile Card */}
                {report.user_profile ? (
                  <div style={{ background: "#0d1117", border: "1px solid #30363d", borderRadius: "6px", padding: "12px" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "8px", color: "#58a6ff" }}>
                      <User size={16} />
                      <strong style={{ fontSize: "13px" }}>Public User Profile</strong>
                    </div>
                    <div style={{ fontSize: "15px", fontWeight: 600 }}>{report.user_profile.display_name || report.user_profile.username}</div>
                    <div style={{ color: "#8b949e", fontSize: "12px", marginBottom: "6px" }}>@{report.user_profile.username}</div>
                    {report.user_profile.bio && (
                      <div style={{ fontSize: "12px", color: "#c9d1d9", marginBottom: "8px", fontStyle: "italic" }}>
                        &ldquo;{report.user_profile.bio}&rdquo;
                      </div>
                    )}
                    <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", fontSize: "11px" }}>
                      {report.user_profile.is_bot && <span className="badge" style={{ background: "#6b21a8", color: "#e9d5ff" }}>BOT</span>}
                      {report.user_profile.is_channel && <span className="badge" style={{ background: "#1e3a8a", color: "#93c5fd" }}>CHANNEL</span>}
                      <a href={report.user_profile.profile_url} target="_blank" rel="noreferrer" style={{ fontSize: "11px", color: "#58a6ff" }}>
                        View on t.me &rarr;
                      </a>
                    </div>
                  </div>
                ) : (
                  <div style={{ background: "#0d1117", border: "1px solid #21262d", borderRadius: "6px", padding: "12px", color: "#8b949e" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "4px" }}>
                      <User size={16} />
                      <strong style={{ fontSize: "13px" }}>User Profile</strong>
                    </div>
                    <div style={{ fontSize: "12px" }}>No public individual profile resolved.</div>
                  </div>
                )}

                {/* Channel Summary Card */}
                {report.channels.length > 0 ? (
                  <div style={{ background: "#0d1117", border: "1px solid #30363d", borderRadius: "6px", padding: "12px" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "8px", color: "#38bdf8" }}>
                      <Radio size={16} />
                      <strong style={{ fontSize: "13px" }}>Public Channels ({report.channels.length})</strong>
                    </div>
                    {report.channels.slice(0, 2).map((c) => (
                      <div key={c.entity_id} style={{ marginBottom: "6px" }}>
                        <div style={{ fontSize: "13px", fontWeight: 600 }}>{c.title || c.username}</div>
                        <div style={{ fontSize: "11px", color: "#8b949e" }}>
                          {c.subscribers_count ? `${c.subscribers_count.toLocaleString()} subscribers` : "Subscriber count hidden"}
                        </div>
                      </div>
                    ))}
                    <div style={{ fontSize: "11px", marginTop: "4px" }}>
                      <a href={`https://t.me/s/${report.channels[0].username}`} target="_blank" rel="noreferrer" style={{ color: "#38bdf8" }}>
                        Preview on t.me/s &rarr;
                      </a>
                    </div>
                  </div>
                ) : (
                  <div style={{ background: "#0d1117", border: "1px solid #21262d", borderRadius: "6px", padding: "12px", color: "#8b949e" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "4px" }}>
                      <Radio size={16} />
                      <strong style={{ fontSize: "13px" }}>Channels</strong>
                    </div>
                    <div style={{ fontSize: "12px" }}>No public channel extracted for this identifier.</div>
                  </div>
                )}

                {/* Posts Activity Card */}
                {report.posts.length > 0 ? (
                  <div style={{ background: "#0d1117", border: "1px solid #30363d", borderRadius: "6px", padding: "12px" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "8px", color: "#34d399" }}>
                      <MessageSquare size={16} />
                      <strong style={{ fontSize: "13px" }}>Post Activity ({report.posts.length})</strong>
                    </div>
                    <div style={{ fontSize: "12px", color: "#c9d1d9", marginBottom: "4px" }}>
                      Unique Posts: <strong>{report.analytics.unique_posts}</strong>
                      {report.analytics.duplicate_posts_removed > 0 && ` (${report.analytics.duplicate_posts_removed} duplicates filtered)`}
                    </div>
                    <div style={{ fontSize: "12px", color: "#c9d1d9", marginBottom: "4px" }}>
                      Total Views: <strong>{report.posts.reduce((acc, p) => acc + (p.views || 0), 0).toLocaleString()}</strong>
                    </div>
                    <div style={{ fontSize: "11px", color: "#8b949e" }}>
                      Date span: {report.posts[report.posts.length - 1]?.published_at?.slice(0, 10) || "N/A"} to {report.posts[0]?.published_at?.slice(0, 10) || "N/A"}
                    </div>
                  </div>
                ) : (
                  <div style={{ background: "#0d1117", border: "1px solid #21262d", borderRadius: "6px", padding: "12px", color: "#8b949e" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "4px" }}>
                      <MessageSquare size={16} />
                      <strong style={{ fontSize: "13px" }}>Post Activity</strong>
                    </div>
                    <div style={{ fontSize: "12px" }}>No public posts collected.</div>
                  </div>
                )}

                {/* Intelligence Signals Card */}
                <div style={{ background: "#0d1117", border: "1px solid #30363d", borderRadius: "6px", padding: "12px" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "8px", color: "#f472b6" }}>
                    <AtSign size={16} />
                    <strong style={{ fontSize: "13px" }}>Intelligence Signals</strong>
                  </div>
                  <div style={{ fontSize: "12px", display: "grid", gridTemplateColumns: "1fr 1fr", gap: "4px" }}>
                    <div>Mentions: <strong>{report.analytics.mentioned_usernames?.length || 0}</strong></div>
                    <div>Extracted URLs: <strong>{report.analytics.extracted_urls?.length || 0}</strong></div>
                    <div>Channel Links: <strong>{report.analytics.telegram_channel_urls?.length || 0}</strong></div>
                    <div>Gift/Graph Edges: <strong>{report.gift_edges?.length || 0}</strong></div>
                  </div>
                  {report.analytics.top_hashtags && Object.keys(report.analytics.top_hashtags).length > 0 && (
                    <div style={{ marginTop: "6px", fontSize: "11px", color: "#8b949e" }}>
                      Top tags: {Object.keys(report.analytics.top_hashtags).slice(0, 3).map((t) => `#${t}`).join(" ")}
                    </div>
                  )}
                </div>
              </div>

              <h4>Source Execution Statuses</h4>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: "8px", marginBottom: "16px" }}>
                {Object.entries(report.source_statuses).map(([src, status]) => (
                  <div
                    key={src}
                    style={{
                      padding: "8px 12px",
                      background: "#0d1117",
                      borderRadius: "6px",
                      border: "1px solid #30363d",
                      fontSize: "12px",
                    }}
                  >
                    <strong>{src}</strong>
                    <div style={{ color: status === "success" ? "#10b981" : status === "not_found" ? "#94a3b8" : "#f59e0b" }}>
                      {status.toUpperCase()}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeTab === "user_profile" && (
            <div>
              {report.user_profile ? (
                <div style={{ background: "#0d1117", border: "1px solid #30363d", borderRadius: "6px", padding: "16px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "12px" }}>
                    <div>
                      <h3 style={{ margin: "0 0 4px 0" }}>{report.user_profile.display_name || report.user_profile.username}</h3>
                      <div style={{ color: "#58a6ff", fontSize: "14px" }}>@{report.user_profile.username}</div>
                    </div>
                    <div style={{ display: "flex", gap: "6px" }}>
                      {report.user_profile.is_bot && <span className="badge" style={{ background: "#6b21a8", color: "#e9d5ff" }}>BOT</span>}
                      {report.user_profile.is_channel && <span className="badge" style={{ background: "#1e3a8a", color: "#93c5fd" }}>CHANNEL</span>}
                      <span className="badge">{report.user_profile.visibility.toUpperCase()}</span>
                    </div>
                  </div>
                  <div style={{ marginBottom: "10px" }}>
                    <strong>Bio:</strong>
                    <p style={{ marginTop: "4px", color: "#c9d1d9" }}>{report.user_profile.bio || "No public bio exposed"}</p>
                  </div>
                  <div style={{ fontSize: "13px" }}>
                    <strong>Public Profile URL:</strong>{" "}
                    <a href={report.user_profile.profile_url} target="_blank" rel="noreferrer" style={{ color: "#58a6ff" }}>
                      {report.user_profile.profile_url}
                    </a>
                  </div>
                </div>
              ) : (
                <p className="muted">No public Telegram user profile extracted for this identifier.</p>
              )}
            </div>
          )}

          {activeTab === "channels" && (
            <div>
              {report.channels.length === 0 ? (
                <p className="muted">No public channels extracted.</p>
              ) : (
                report.channels.map((c) => (
                  <div key={c.entity_id} style={{ padding: "10px", border: "1px solid #30363d", borderRadius: "6px", marginBottom: "8px" }}>
                    <strong>{c.title || c.username}</strong> ({c.visibility.toUpperCase()})
                    <div>Subscribers: {c.subscribers_count ?? "Not exposed"}</div>
                    <div>{c.description || "No public description"}</div>
                  </div>
                ))
              )}
            </div>
          )}

          {activeTab === "posts" && (
            <div>
              {report.posts.length === 0 ? (
                <p className="muted">No public posts collected.</p>
              ) : (
                report.posts.map((p) => (
                  <div key={p.post_id} style={{ padding: "12px", borderBottom: "1px solid #30363d" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", fontSize: "12px", color: "#8b949e", marginBottom: "6px" }}>
                      <span>#{p.post_id} · {p.published_at || "No timestamp"} · Views: {p.views ?? "N/A"}</span>
                      {p.forwarded_from && (
                        <span style={{ color: "#38bdf8", fontWeight: 600 }}>
                          Forwarded from: {p.forwarded_from}
                        </span>
                      )}
                    </div>
                    <p style={{ margin: 0, whiteSpace: "pre-wrap" }}>{p.text || "(Media / Empty text)"}</p>
                  </div>
                ))
              )}
            </div>
          )}

          {activeTab === "timeline" && (
            <div>
              <h4><Clock size={15} /> Posting Timeline</h4>
              <pre>{JSON.stringify(report.analytics.posting_frequency_per_day, null, 2)}</pre>
            </div>
          )}

          {activeTab === "links" && (
            <div>
              <h4><Link2 size={15} /> Extracted URLs &amp; Mentions</h4>
              
              {report.analytics.mentioned_usernames && report.analytics.mentioned_usernames.length > 0 && (
                <div style={{ marginBottom: "16px" }}>
                  <strong style={{ fontSize: "13px", color: "#f472b6" }}>Discovered User Mentions:</strong>
                  <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", marginTop: "6px" }}>
                    {report.analytics.mentioned_usernames.map((u) => (
                      <span key={u} className="badge" style={{ background: "#4c1d95", color: "#e9d5ff" }}>
                        {u}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {report.analytics.telegram_channel_urls && report.analytics.telegram_channel_urls.length > 0 && (
                <div style={{ marginBottom: "16px" }}>
                  <strong style={{ fontSize: "13px", color: "#38bdf8" }}>Referenced Telegram Channels:</strong>
                  <ul style={{ margin: "6px 0 0 16px", fontSize: "13px" }}>
                    {report.analytics.telegram_channel_urls.map((u) => (
                      <li key={u}>
                        <a href={u} target="_blank" rel="noreferrer" style={{ color: "#38bdf8" }}>{u}</a>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div>
                <strong style={{ fontSize: "13px", color: "#58a6ff" }}>External Web Links ({report.analytics.extracted_urls.length}):</strong>
                {report.analytics.extracted_urls.length === 0 ? (
                  <p className="muted" style={{ fontSize: "12px", marginTop: "4px" }}>No external URLs extracted.</p>
                ) : (
                  <ul style={{ margin: "6px 0 0 16px", fontSize: "13px" }}>
                    {report.analytics.extracted_urls.map((u) => (
                      <li key={u}><code>{u}</code></li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}

          {activeTab === "analytics" && (
            <div>
              <h4><Hash size={15} /> Hashtags &amp; Deduplication</h4>
              <p>Unique posts: {report.analytics.unique_posts} (Duplicates removed: {report.analytics.duplicate_posts_removed})</p>
              <pre>{JSON.stringify(report.analytics.top_hashtags, null, 2)}</pre>
            </div>
          )}

          {activeTab === "gift_network" && (
            <div>
              <h4><Gift size={15} /> Gift &amp; Channel Relationship Graph ({report.gift_edges.length})</h4>
              <pre>{JSON.stringify(report.gift_edges, null, 2)}</pre>
            </div>
          )}

          {activeTab === "evidence" && (
            <div>
              <h4><FileCheck2 size={15} /> Evidence Observations ({report.observations.length})</h4>
              <pre>{JSON.stringify(report.observations, null, 2)}</pre>
            </div>
          )}

          {activeTab === "export" && (
            <div style={{ display: "flex", gap: "10px" }}>
              <button className="primary" type="button" onClick={downloadJson}>
                <Download size={15} /> Export JSON
              </button>
              <button className="ghost" type="button" onClick={downloadCsv}>
                <Download size={15} /> Export CSV
              </button>
            </div>
          )}
        </section>
      )}

      {history.length > 0 && (
        <section className="panel" style={{ marginTop: "1rem" }}>
          <h4><Globe size={15} /> Session Telegram Search History</h4>
          <ul>
            {history.map((h) => (
              <li key={h.investigation_id}>
                <button type="button" className="ghost" onClick={() => setReport(h)}>
                  {h.query} ({h.mode}) — {h.status}
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
