import React, { useState } from "react";
import { Download, Send, ShieldAlert, Globe, Hash, Link2, Clock, Gift, FileCheck2 } from "lucide-react";
import { api } from "../api/client";
import type { TelegramIntelligenceReport, TelegramSearchMode } from "../types";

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
        max_posts: 25,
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
      setActiveTab("overview");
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
      ["post_id", "channel", "published_at", "views", "post_url", "visibility", "evidence_hash", "text"],
      ...report.posts.map((p) => [
        p.post_id,
        p.channel_username,
        p.published_at || "",
        String(p.views ?? ""),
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

  const tabs: Array<{ id: TgTab; label: string }> = [
    { id: "overview", label: "Overview" },
    { id: "user_profile", label: "User Profile" },
    { id: "channels", label: "Public Channels" },
    { id: "posts", label: "Public Posts" },
    { id: "timeline", label: "Timeline" },
    { id: "links", label: "Link Intelligence" },
    { id: "analytics", label: "Channel Analytics" },
    { id: "gift_network", label: "Gift Network" },
    { id: "evidence", label: "Evidence" },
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

          {activeTab === "overview" && (
            <div>
              <div style={{ display: "flex", gap: "12px", flexWrap: "wrap", marginBottom: "12px" }}>
                <span className="badge">Identifier: {report.normalized_identifier}</span>
                <span className="badge">Kind: {report.identifier_kind}</span>
                <span className="badge">Status: {report.status.toUpperCase()}</span>
                {report.partial_results && <span className="badge">PARTIAL RESULTS</span>}
                <span className="badge">
                  Visibility: {report.mode === "authorized_analysis" ? "AUTHORIZED" : "PUBLIC"}
                </span>
              </div>
              {report.warnings.length > 0 && (
                <ul style={{ color: "#fbbf24", fontSize: "13px", marginBottom: "12px" }}>
                  {report.warnings.map((w, i) => (
                    <li key={i}>{w}</li>
                  ))}
                </ul>
              )}
              <h4>Source Statuses</h4>
              <pre style={{ fontSize: "12px" }}>{JSON.stringify(report.source_statuses, null, 2)}</pre>
            </div>
          )}

          {activeTab === "user_profile" && (
            <div>
              {report.user_profile ? (
                <div>
                  <h3>{report.user_profile.display_name || report.user_profile.username}</h3>
                  <p>URL: <a href={report.user_profile.profile_url} target="_blank" rel="noreferrer">{report.user_profile.profile_url}</a></p>
                  <p>Bio: {report.user_profile.bio || "Not publicly exposed"}</p>
                  <p>Visibility: <strong>{report.user_profile.visibility.toUpperCase()}</strong></p>
                </div>
              ) : (
                <p className="muted">No public Telegram user profile extracted.</p>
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
                  <div key={p.post_id} style={{ padding: "10px", borderBottom: "1px solid #30363d" }}>
                    <small className="muted">#{p.post_id} · {p.published_at || "No timestamp"} · Views: {p.views ?? "N/A"}</small>
                    <p>{p.text || "(Media / Empty text)"}</p>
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
              <h4><Link2 size={15} /> Extracted URLs &amp; Domains</h4>
              <ul>
                {report.analytics.extracted_urls.map((u) => (
                  <li key={u}><code>{u}</code></li>
                ))}
              </ul>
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
