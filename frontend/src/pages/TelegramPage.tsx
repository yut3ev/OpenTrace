import React, { useMemo, useState } from "react";
import { api } from "../api/client";
import { Icon } from "../components/Icons";
import type {
  TelegramIntelligenceReport,
  TelegramSearchMode,
  TelegramSelfTestResult,
} from "../types";
import {
  buildStandaloneHtmlReport,
  downloadTextFile,
  escapeHtml,
  formatUtcTimestamp,
  getPageButtons,
} from "../utils/reference";

type TgTab = "overview" | "channels" | "messages" | "linked" | "activity";

const TG_MODES: Array<{ id: TelegramSearchMode; label: string }> = [
  { id: "user_profile", label: "User Profile" },
  { id: "public_channel", label: "Public Channel" },
  { id: "channel_posts", label: "Channel Posts" },
  { id: "link_discovery", label: "Link Discovery" },
  { id: "authorized_analysis", label: "Authorized (Bot API)" },
];

export interface TelegramPageProps {
  onToast: (msg: string) => void;
}

export function TelegramPage({ onToast }: TelegramPageProps) {
  const [mode, setMode] = useState<TelegramSearchMode>("user_profile");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<TelegramIntelligenceReport | null>(null);
  const [tab, setTab] = useState<TgTab>("overview");
  const [channelPage, setChannelPage] = useState(1);

  const [showMeta, setShowMeta] = useState(false);
  const [repos, setRepos] = useState<Array<Record<string, unknown>>>([]);
  const [selfTest, setSelfTest] = useState<TelegramSelfTestResult | null>(null);
  const [testing, setTesting] = useState(false);

  const runSearch = async (overrideQuery?: string) => {
    const q = (overrideQuery ?? query).trim();
    if (!q) {
      onToast("Enter a Telegram username, channel, or numeric ID");
      return;
    }
    if (overrideQuery) setQuery(overrideQuery);
    setLoading(true);
    setTab("overview");
    setChannelPage(1);
    try {
      const normalizedTarget = q.replace(/^@/, "").replace(/^https?:\/\/t\.me\//i, "");
      const res = await api.telegram.investigate({
        query: q,
        mode,
        max_posts: 25,
        ...(mode === "authorized_analysis"
          ? {
              authorized_scope_approved: true,
              allowed_chat_ids: [normalizedTarget],
              authorization_reason: "Operator-initiated Bot API getChat lookup",
            }
          : {}),
      });
      setReport(res);
      onToast(`Telegram lookup completed (${res.status})`);
    } catch (err) {
      onToast((err as Error).message || "Telegram lookup failed");
    } finally {
      setLoading(false);
    }
  };

  const handleLoadMeta = async () => {
    const next = !showMeta;
    setShowMeta(next);
    if (next && repos.length === 0) {
      try {
        const res = await api.telegram.sources();
        setRepos(res.repositories || []);
      } catch (err) {
        onToast((err as Error).message || "Failed to load Telegram sources");
      }
    }
  };

  const handleSelfTest = async () => {
    setTesting(true);
    try {
      const res = await api.telegram.selfTest();
      setSelfTest(res);
      setShowMeta(true);
      onToast(
        res.status === "healthy" || res.status === "passed"
          ? "Telegram adapter self-test passed"
          : `Telegram adapter self-test: ${res.status}`
      );
    } catch (err) {
      onToast((err as Error).message || "Self-test failed");
    } finally {
      setTesting(false);
    }
  };

  const hourlyBars = useMemo(() => {
    const hours = Array.from({ length: 24 }, () => 0);
    if (!report) return hours;
    report.posts.forEach((p) => {
      if (!p.published_at) return;
      const d = new Date(p.published_at);
      if (!Number.isNaN(d.getTime())) {
        hours[d.getUTCHours()]++;
      }
    });
    return hours;
  }, [report]);

  const maxHour = Math.max(...hourlyBars, 1);
  const peakHour = hourlyBars.indexOf(Math.max(...hourlyBars));

  const handleExportHtml = () => {
    if (!report) return;
    const title = `Telegram profile: ${report.normalized_identifier}`;
    const body = `
      <h2>Summary</h2>
      <div class="k">
        <div><b>${report.channels.length}</b>Channels</div>
        <div><b>${report.posts.length}</b>Public posts</div>
        <div><b>${report.observations.length}</b>Observations</div>
        <div><b>${report.analytics.cross_referenced_channels.length}</b>Cross-refs</div>
      </div>
      <h2>Channels</h2>
      <table><tr><th>Title</th><th>Username</th><th>Visibility</th><th>Subscribers</th></tr>
        ${report.channels
          .map(
            (c) =>
              `<tr><td>${escapeHtml(c.title || c.username)}</td><td>@${escapeHtml(
                c.username
              )}</td><td>${escapeHtml(c.visibility)}</td><td>${
                c.subscribers_count ?? "—"
              }</td></tr>`
          )
          .join("")}
      </table>
      <h2>Public Posts</h2>
      <table><tr><th>Date</th><th>Channel</th><th>Excerpt</th></tr>
        ${report.posts
          .slice(0, 30)
          .map(
            (p) =>
              `<tr><td class="m">${escapeHtml(
                p.published_at || "—"
              )}</td><td>@${escapeHtml(p.channel_username)}</td><td>${escapeHtml(
                p.text.slice(0, 180)
              )}</td></tr>`
          )
          .join("")}
      </table>
    `;
    downloadTextFile(
      `telegram-${report.normalized_identifier.replace(/\W+/g, "_")}.html`,
      "text/html",
      buildStandaloneHtmlReport(title, `Mode: ${report.mode}`, body)
    );
    onToast("HTML report downloaded");
  };

  const chPageSize = 8;
  const chTotalPages = report
    ? Math.max(1, Math.ceil(report.channels.length / chPageSize))
    : 1;
  const safeChPage = Math.min(channelPage, chTotalPages);
  const visibleChannels = report
    ? report.channels.slice(
        (safeChPage - 1) * chPageSize,
        safeChPage * chPageSize
      )
    : [];

  const displayName =
    report?.user_profile?.display_name ||
    report?.user_profile?.username ||
    report?.normalized_identifier ||
    "";

  return (
    <section className="view on" id="v-telegram">
      <div className="ph2">
        <div>
          <span className="lbl" style={{ color: "var(--ac)" }}>
            TELEGRAM INTELLIGENCE · PUBLIC DATA ONLY
          </span>
          <h1 style={{ marginTop: 8 }}>Telegram lookup</h1>
          <p>
            Search by username, public channel, or numeric ID. Collects publicly
            visible profile data, channel presence, public posts, and
            cross-referenced links.
          </p>
        </div>
        <div className="row">
          <button
            type="button"
            className="btn sm"
            onClick={() => void handleLoadMeta()}
          >
            <Icon name="db" /> {showMeta ? "Hide adapters" : "Adapters"}
          </button>
          <button
            type="button"
            className="btn sm"
            disabled={testing}
            onClick={() => void handleSelfTest()}
          >
            <Icon name="shield" /> {testing ? "Testing..." : "Self-test"}
          </button>
        </div>
      </div>

      {showMeta && (
        <div className="pan" style={{ marginBottom: 22 }}>
          <div className="ph">
            <h3>Telegram Repository Evaluation &amp; Self-Test</h3>
            {selfTest && (
              <span
                className={`tag ${
                  selfTest.status === "healthy" || selfTest.status === "passed"
                    ? "ok"
                    : "warn"
                }`}
              >
                {selfTest.status.toUpperCase()}
              </span>
            )}
          </div>
          <div className="pb">
            {selfTest && (
              <p className="mut" style={{ fontSize: 13, marginBottom: 14 }}>
                Engines checked: {Object.keys(selfTest.engines || {}).length} ·
                Total latency: {selfTest.total_latency_ms} ms
              </p>
            )}
            <div className="tw">
              <table>
                <thead>
                  <tr>
                    <th>Repository</th>
                    <th>License</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {repos.length === 0 ? (
                    <tr>
                      <td colSpan={3} className="mut">
                        No repository metadata loaded.
                      </td>
                    </tr>
                  ) : (
                    repos.map((r, i) => (
                      <tr key={i}>
                        <td>
                          <b>{String(r.name || "—")}</b>
                          <small>{String(r.repository || "")}</small>
                        </td>
                        <td className="m">{String(r.license || "—")}</td>
                        <td>
                          <span className="tag ok">
                            {String(r.integration_status || "evaluated")}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      <div className="pan">
        <div
          className="pb row"
          style={{ gap: 14, flexWrap: "wrap", alignItems: "flex-end" }}
        >
          <div className="field" style={{ margin: 0 }}>
            <span className="lbl">Mode</span>
            <div className="seg" style={{ width: "auto" }}>
              {TG_MODES.map((m) => (
                <button
                  key={m.id}
                  type="button"
                  className={mode === m.id ? "on" : ""}
                  onClick={() => setMode(m.id)}
                >
                  {m.label}
                </button>
              ))}
            </div>
          </div>
          <div className="field" style={{ margin: 0, flex: 1, minWidth: 220 }}>
            <span className="lbl">Query</span>
            <input
              className="in"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void runSearch();
              }}
              placeholder="@username, t.me/channel, or 123456789"
            />
          </div>
          <button
            type="button"
            className="btn pri"
            style={{ padding: "14px 26px" }}
            disabled={loading}
            onClick={() => void runSearch()}
          >
            <Icon name="search" />
            {loading ? "Searching..." : "Search"}
          </button>
        </div>
      </div>

      <div className="mt">
        {!report ? (
          <div className="pan">
            <div className="empty">
              <div className="ib">
                <Icon name="send" />
              </div>
              <h3>Search a Telegram identity</h3>
              <p>
                Enter a public username, channel handle, or numeric ID.
                OpenTrace collects publicly visible profile data, channel
                presence, public posts, and cross-platform matches.
              </p>
              <div
                className="row"
                style={{ justifyContent: "center", marginTop: 16 }}
              >
                {["durov", "telegram"].map((ex) => (
                  <button
                    key={ex}
                    type="button"
                    className="btn sm"
                    onClick={() => void runSearch(ex)}
                  >
                    {ex}
                  </button>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <>
            <div className="pan tgh">
              <div
                className="pb row"
                style={{ gap: 22, alignItems: "center", flexWrap: "wrap" }}
              >
                <div
                  className="tgav"
                  style={{
                    background:
                      "linear-gradient(135deg, rgba(45,212,191,.35), rgba(15,23,42,.9))",
                    overflow: "hidden",
                  }}
                >
                  {report.user_profile?.avatar_url ? (
                    <img
                      src={report.user_profile.avatar_url}
                      alt={displayName}
                      style={{
                        width: "100%",
                        height: "100%",
                        objectFit: "cover",
                      }}
                    />
                  ) : (
                    (displayName[0] || "T").toUpperCase()
                  )}
                </div>
                <div style={{ flex: 1, minWidth: 220 }}>
                  <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
                    <h2 style={{ fontSize: 26, letterSpacing: "-.02em" }}>
                      {displayName}
                    </h2>
                    <span className="tag ok">
                      {report.status.toUpperCase()}
                    </span>
                    {report.user_profile?.is_bot && (
                      <span className="tag ac">BOT</span>
                    )}
                  </div>
                  <div className="m mut" style={{ marginTop: 6, fontSize: 13 }}>
                    {report.user_profile?.username
                      ? `@${report.user_profile.username} · `
                      : ""}
                    {report.user_profile?.telegram_id
                      ? `ID ${report.user_profile.telegram_id} · `
                      : ""}
                    {report.identifier_kind} · {report.mode}
                  </div>
                  {report.user_profile?.bio && (
                    <p style={{ marginTop: 10, color: "var(--mut)" }}>
                      {report.user_profile.bio}
                    </p>
                  )}
                </div>
                <div className="row">
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      downloadTextFile(
                        `telegram-${report.normalized_identifier}.json`,
                        "application/json",
                        JSON.stringify(report, null, 2)
                      );
                      onToast("JSON exported");
                    }}
                  >
                    <Icon name="download" /> JSON
                  </button>
                  <button
                    type="button"
                    className="btn pri"
                    onClick={handleExportHtml}
                  >
                    <Icon name="file" /> HTML report
                  </button>
                </div>
              </div>
            </div>

            <div className="g4 mt tgk">
              <div
                className="pan kpi"
                style={{ "--c": "var(--ac)" } as React.CSSProperties}
              >
                <span className="lbl">Channels</span>
                <div className="v">{report.channels.length}</div>
              </div>
              <div
                className="pan kpi"
                style={{ "--c": "var(--sky)" } as React.CSSProperties}
              >
                <span className="lbl">Public posts</span>
                <div className="v">{report.posts.length}</div>
              </div>
              <div
                className="pan kpi"
                style={{ "--c": "var(--vi)" } as React.CSSProperties}
              >
                <span className="lbl">Observations</span>
                <div className="v">{report.observations.length}</div>
              </div>
              <div
                className="pan kpi"
                style={{ "--c": "var(--am)" } as React.CSSProperties}
              >
                <span className="lbl">Cross-ref channels</span>
                <div className="v">
                  {report.analytics.cross_referenced_channels.length}
                </div>
              </div>
            </div>

            <div className="tabs mt">
              {(
                [
                  ["overview", "Overview", null],
                  ["channels", "Channels", report.channels.length],
                  ["messages", "Public messages", report.posts.length],
                  [
                    "linked",
                    "Linked & Mentions",
                    report.analytics.extracted_urls.length,
                  ],
                  ["activity", "Activity", null],
                ] as Array<[TgTab, string, number | null]>
              ).map(([id, label, count]) => (
                <button
                  key={id}
                  type="button"
                  className={tab === id ? "on" : ""}
                  onClick={() => setTab(id)}
                >
                  {label}
                  {count !== null && <span className="n">{count}</span>}
                </button>
              ))}
            </div>

            {tab === "overview" && (
              <div className="g2">
                <div className="pan">
                  <div className="ph">
                    <h3>Profile</h3>
                  </div>
                  <div className="pb">
                    <dl className="kv">
                      <dt>Display name</dt>
                      <dd>{displayName}</dd>
                      <dt>Username</dt>
                      <dd className="m">
                        {report.user_profile?.username
                          ? `@${report.user_profile.username}`
                          : "—"}
                      </dd>
                      <dt>Telegram ID</dt>
                      <dd className="m">
                        {report.user_profile?.telegram_id || "—"}
                      </dd>
                      <dt>Visibility</dt>
                      <dd>{report.user_profile?.visibility || "public"}</dd>
                      <dt>Collected at</dt>
                      <dd className="m">
                        {formatUtcTimestamp(report.collected_at)}
                      </dd>
                    </dl>
                    {report.warnings.length > 0 && (
                      <div className="note warn" style={{ marginTop: 16 }}>
                        {report.warnings.join(" · ")}
                      </div>
                    )}
                  </div>
                </div>
                <div className="pan">
                  <div className="ph">
                    <h3>Observations</h3>
                    <span className="tag">{report.observations.length}</span>
                  </div>
                  <div className="pb">
                    {report.observations.length === 0 ? (
                      <p className="mut" style={{ fontSize: 13 }}>
                        No structured observations recorded.
                      </p>
                    ) : (
                      report.observations.slice(0, 12).map((o) => (
                        <div key={o.observation_id} className="sess">
                          <span className="mut">
                            <Icon name="user" />
                          </span>
                          <div className="sp">
                            <b className="m">{o.value}</b>
                            <small>
                              {o.observation_type} · {o.confidence}
                              {o.source_url ? (
                                <>
                                  {" · "}
                                  <a
                                    href={o.source_url}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    style={{ color: "var(--ac)" }}
                                  >
                                    source
                                  </a>
                                </>
                              ) : null}
                            </small>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
                {report.external_pivots && report.external_pivots.length > 0 && (
                  <div className="pan" style={{ gridColumn: "1 / -1" }}>
                    <div className="ph">
                      <h3>OSINT Pivot Links &amp; Bots</h3>
                      <span className="tag">{report.external_pivots.length}</span>
                    </div>
                    <div className="pb" style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                      {report.external_pivots.map((p) => (
                        <a
                          key={p.name}
                          href={p.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="btn sm"
                          style={{ textDecoration: "none" }}
                        >
                          {p.name} <span className="tag">{p.kind}</span>
                        </a>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {tab === "channels" && (
              <div className="pan">
                <div className="tw">
                  <table>
                    <thead>
                      <tr>
                        <th>Title</th>
                        <th>Handle</th>
                        <th>Visibility</th>
                        <th>Subscribers</th>
                        <th>Preview</th>
                      </tr>
                    </thead>
                    <tbody>
                      {visibleChannels.length === 0 ? (
                        <tr>
                          <td
                            colSpan={5}
                            className="mut"
                            style={{ textAlign: "center", padding: 28 }}
                          >
                            No public channels discovered.
                          </td>
                        </tr>
                      ) : (
                        visibleChannels.map((c) => (
                          <tr key={c.entity_id}>
                            <td>
                              <b>{c.title || c.username}</b>
                            </td>
                            <td className="m mut" style={{ fontSize: 12 }}>
                              @{c.username}
                            </td>
                            <td>
                              <span className="tag">{c.visibility}</span>
                            </td>
                            <td className="m">
                              {c.subscribers_count != null
                                ? c.subscribers_count.toLocaleString()
                                : "—"}
                            </td>
                            <td>
                              <a
                                href={c.channel_url}
                                target="_blank"
                                rel="noreferrer"
                                className="btn sm ghost"
                              >
                                Open
                              </a>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
                {report.channels.length > chPageSize && (
                  <div className="pg">
                    <span>
                      Showing {(safeChPage - 1) * chPageSize + 1}–
                      {Math.min(
                        safeChPage * chPageSize,
                        report.channels.length
                      )}{" "}
                      of {report.channels.length} channels
                    </span>
                    <div className="pgb">
                      <button
                        type="button"
                        disabled={safeChPage <= 1}
                        onClick={() =>
                          setChannelPage((p) => Math.max(1, p - 1))
                        }
                      >
                        Prev
                      </button>
                      {getPageButtons(safeChPage, chTotalPages).map((b, i) =>
                        b === "..." ? (
                          <span key={`ce-${i}`} className="dim">
                            …
                          </span>
                        ) : (
                          <button
                            key={b}
                            type="button"
                            className={safeChPage === b ? "on" : ""}
                            onClick={() => setChannelPage(b)}
                          >
                            {b}
                          </button>
                        )
                      )}
                      <button
                        type="button"
                        disabled={safeChPage >= chTotalPages}
                        onClick={() =>
                          setChannelPage((p) => Math.min(chTotalPages, p + 1))
                        }
                      >
                        Next
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            {tab === "messages" && (
              <div className="pan">
                <div className="pb" style={{ paddingTop: 6, paddingBottom: 6 }}>
                  {report.posts.length === 0 ? (
                    <p
                      className="mut"
                      style={{ padding: "24px 0", textAlign: "center" }}
                    >
                      No public posts captured for this query.
                    </p>
                  ) : (
                    report.posts.map((p) => (
                      <div
                        key={p.post_id}
                        className="sess"
                        style={{ alignItems: "flex-start" }}
                      >
                        <span className="mut">
                          <Icon name="send" />
                        </span>
                        <div className="sp">
                          <b>@{p.channel_username}</b>{" "}
                          <small style={{ display: "inline" }}>
                            {formatUtcTimestamp(p.published_at)}
                          </small>
                          <p style={{ margin: "6px 0 4px" }}>{p.text}</p>
                          <small>{p.post_url}</small>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}

            {tab === "linked" && (
              <div className="pan">
                <div className="tw">
                  <table>
                    <thead>
                      <tr>
                        <th>Extracted URL / Mention</th>
                        <th>Kind</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.analytics.extracted_urls.length === 0 &&
                      (report.analytics.mentioned_usernames || []).length ===
                        0 ? (
                        <tr>
                          <td
                            colSpan={2}
                            className="mut"
                            style={{ padding: 30, textAlign: "center" }}
                          >
                            No cross-platform links or mentions extracted.
                          </td>
                        </tr>
                      ) : (
                        <>
                          {report.analytics.extracted_urls.map((u) => (
                            <tr key={u}>
                              <td className="m">{u}</td>
                              <td>
                                <span className="tag">url</span>
                              </td>
                            </tr>
                          ))}
                          {(report.analytics.mentioned_usernames || []).map(
                            (m) => (
                              <tr key={m}>
                                <td className="m">@{m}</td>
                                <td>
                                  <span className="tag ac">mention</span>
                                </td>
                              </tr>
                            )
                          )}
                        </>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {tab === "activity" && (
              <div className="g2">
                <div className="pan">
                  <div className="ph">
                    <h3>Hourly activity (UTC)</h3>
                  </div>
                  <div className="pb">
                    <svg viewBox="0 0 480 120" style={{ width: "100%" }}>
                      {hourlyBars.map((v, i) => (
                        <rect
                          key={i}
                          x={i * 20 + 2}
                          y={96 - (v / maxHour) * 86}
                          width={15}
                          height={(v / maxHour) * 86 + 1}
                          fill="var(--ac)"
                          opacity={0.35 + (v / maxHour) * 0.65}
                        />
                      ))}
                      {[0, 6, 12, 18, 23].map((i) => (
                        <text
                          key={i}
                          x={i * 20 + 9}
                          y={114}
                          textAnchor="middle"
                          fill="#6c7686"
                          fontSize="9"
                          fontFamily="JetBrains Mono"
                        >
                          {String(i).padStart(2, "0")}
                        </text>
                      ))}
                    </svg>
                  </div>
                </div>
                <div className="pan">
                  <div className="ph">
                    <h3>Reading the pattern</h3>
                  </div>
                  <div className="pb">
                    <p className="mut" style={{ fontSize: 14 }}>
                      Peak window around{" "}
                      <b style={{ color: "var(--ink)" }}>
                        {String(peakHour).padStart(2, "0")}:00 UTC
                      </b>{" "}
                      across {report.posts.length} indexed public posts.
                      Activity timing can hint at a time zone but is not
                      reliable on its own.
                    </p>
                  </div>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </section>
  );
}
