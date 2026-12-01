import React, { useMemo, useState } from "react";
import { Icon } from "../components/Icons";
import type {
  AuditEntry,
  Investigation,
  ManifestSource,
  PlatformStats,
  SystemVerificationResponse,
  User,
} from "../types";
import {
  mapToReferenceCategory,
  prefersReducedMotion,
  REFERENCE_CATEGORIES,
} from "../utils/reference";

interface OverviewPageProps {
  user: User;
  stats: PlatformStats | null;
  investigations: Investigation[];
  sources: ManifestSource[];
  auditEntries: AuditEntry[];
  systemHealth: SystemVerificationResponse | null;
  onNavigate: (view: string) => void;
  onOpenCmd: () => void;
}

function Sparkline({ values, color }: { values: number[]; color: string }) {
  const vals = values.length >= 2 ? values : [0, 0];
  const w = 140;
  const h = 46;
  const mx = Math.max(...vals, 1);
  const pts = vals
    .map((x, i) => `${(i / (vals.length - 1)) * w},${h - 4 - (x / mx) * (h - 12)}`)
    .join(" L");
  return (
    <svg className="sp" viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" aria-hidden="true">
      <path d={`M${pts}`} fill="none" stroke={color} strokeWidth="2" />
    </svg>
  );
}

export function OverviewPage({
  user,
  stats,
  investigations,
  sources,
  auditEntries,
  systemHealth,
  onNavigate,
  onOpenCmd,
}: OverviewPageProps) {
  const [rangeDays, setRangeDays] = useState<7 | 30 | 90>(30);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const rm = prefersReducedMotion();

  const now = new Date();
  const dateStr = now
    .toLocaleDateString("en-GB", {
      weekday: "long",
      day: "numeric",
      month: "long",
      year: "numeric",
    })
    .toUpperCase();
  const hr = now.getHours();
  const greeting = hr < 12 ? "Good morning" : hr < 18 ? "Good afternoon" : "Good evening";
  const userName = user.name || user.email.split("@")[0];

  const series = useMemo(() => {
    const all90 = stats?.daily_investigations_90d || [];
    if (all90.length === 0) {
      return Array.from({ length: rangeDays }, (_, i) => ({
        date: `${rangeDays - 1 - i}d ago`,
        count: 0,
      }));
    }
    return all90.slice(-rangeDays);
  }, [stats, rangeDays]);

  // Real counts from backend
  const totalInv = stats?.total_investigations ?? investigations.length;
  const foundCount =
    stats?.findings_by_status?.found ??
    investigations.reduce(
      (s, inv) => s + (inv.findings?.filter((f) => f.status === "found").length || 0),
      0
    );
  const avgConf = stats?.avg_confidence_pct ?? 0;
  const activeSources =
    stats?.active_sources_count ??
    sources.filter((s) => s.is_active !== false).length;

  // Sparklines from real daily series
  const invSpark = series.slice(-8).map((d) => d.count);
  const recentFoundSpark = investigations
    .slice(0, 8)
    .reverse()
    .map((inv) => inv.findings?.filter((f) => f.status === "found").length || 0);

  const kpis = [
    {
      label: "Investigations",
      value: totalInv,
      suffix: "",
      icon: "search" as const,
      color: "var(--ac)",
      delta: `${stats?.investigations_by_status?.completed ?? 0} completed`,
      deltaCls: "up",
      spark: invSpark,
    },
    {
      label: "Accounts found",
      value: foundCount,
      suffix: "",
      icon: "user" as const,
      color: "var(--ok)",
      delta: `${stats?.total_findings ?? 0} total findings`,
      deltaCls: "up",
      spark: recentFoundSpark,
    },
    {
      label: "Avg. confidence",
      value: Math.round(avgConf),
      suffix: "%",
      icon: "shield" as const,
      color: "var(--vi)",
      delta: foundCount > 0 ? "Verified" : "No hits yet",
      deltaCls: "up",
      spark: [Math.round(avgConf), Math.round(avgConf)],
    },
    {
      label: "Sources active",
      value: activeSources,
      suffix: "",
      icon: "db" as const,
      color: "var(--am)",
      delta: `${stats?.disabled_sources_count ?? 0} disabled`,
      deltaCls: (stats?.disabled_sources_count ?? 0) > 0 ? "dn" : "up",
      spark: [activeSources, activeSources],
    },
  ];

  // Result distribution across investigations (or latest run)
  const fByStatus = stats?.findings_by_status || {};
  const distFound = (fByStatus.found || 0) + (fByStatus.info || 0);
  const distReview = fByStatus.unknown || 0;
  const distError = fByStatus.error || 0;
  const distNotFound = fByStatus.not_found || 0;
  const distParts = [
    { label: "found", count: distFound, color: "#4ade80" },
    { label: "review", count: distReview, color: "#f5a524" },
    { label: "error", count: distError, color: "#f87171" },
    { label: "not found", count: distNotFound, color: "#4a5565" },
  ];
  const distTotal = distParts.reduce((s, p) => s + p.count, 0) || 1;
  const R = 62;
  const C = 2 * Math.PI * R;

  // Findings by category mapped cleanly to reference categories
  const catBars = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const c of REFERENCE_CATEGORIES) counts[c.id] = 0;
    for (const [rawCat, cnt] of Object.entries(stats?.findings_by_category || {})) {
      const mapped = mapToReferenceCategory(rawCat);
      counts[mapped] = (counts[mapped] || 0) + cnt;
    }
    const maxVal = Math.max(...Object.values(counts), 1);
    return REFERENCE_CATEGORIES.map((c) => ({
      id: c.id,
      label: c.label.split(" ")[0],
      color: c.color,
      count: counts[c.id] || 0,
      pct: ((counts[c.id] || 0) / maxVal) * 100,
    }));
  }, [stats]);

  // Top sources by hit rate
  const topSources = stats?.top_sources_hit_rate || [];

  // Source health grid (capped visually at 160 representative sources if >160 so layout remains crisp, while showing real X / TOTAL READY)
  const healthSample = sources.slice(0, 160);
  const readyCount = sources.filter(
    (s) => s.is_active !== false && s.health_state !== "disabled"
  ).length;

  // Line chart geometry
  const W = 640;
  const H = 230;
  const P = { l: 34, r: 12, t: 14, b: 26 };
  const maxY = Math.max(...series.map((d) => d.count), 1) + 1;
  const X = (i: number) =>
    P.l + (series.length > 1 ? (i / (series.length - 1)) * (W - P.l - P.r) : 0);
  const Y = (v: number) => P.t + (1 - v / maxY) * (H - P.t - P.b);

  let linePath = `M${X(0)} ${Y(series[0]?.count || 0)}`;
  for (let i = 1; i < series.length; i++) {
    const x0 = X(i - 1);
    const x1 = X(i);
    const m = (x0 + x1) / 2;
    linePath += ` C${m} ${Y(series[i - 1].count)} ${m} ${Y(series[i].count)} ${x1} ${Y(
      series[i].count
    )}`;
  }

  let donutOffset = 0;

  return (
    <section className="view on" id="v-overview">
      <div className="ph2">
        <div>
          <span className="lbl" id="ov-date" style={{ color: "var(--ac)" }}>
            {dateStr}
          </span>
          <h1 id="ov-hi" style={{ marginTop: 8 }}>
            {greeting}, {userName}
          </h1>
          <p>Live workspace telemetry across your investigations, sources, and audit log.</p>
        </div>
        <div className="row">
          <button type="button" className="btn" id="ov-cmd" onClick={onOpenCmd}>
            <Icon name="cmd" /> Quick actions <kbd>Ctrl K</kbd>
          </button>
          <button type="button" className="btn pri" onClick={() => onNavigate("console")}>
            <Icon name="plus" /> New investigation
          </button>
        </div>
      </div>

      <div className="g4" id="ov-kpi">
        {kpis.map((k) => (
          <div
            key={k.label}
            className="pan kpi"
            style={{ "--c": k.color } as React.CSSProperties}
          >
            <div className="row">
              <div className="ib">
                <Icon name={k.icon} />
              </div>
              <span className={`dl ${k.deltaCls}`}>{k.delta}</span>
            </div>
            <div className="v">
              <span>{k.value.toLocaleString()}</span>
              {k.suffix}
            </div>
            <span className="lbl">{k.label}</span>
            <Sparkline values={k.spark} color={k.color} />
          </div>
        ))}
      </div>

      <div className="gm mt">
        <div className="pan">
          <div className="ph">
            <h3>Investigations</h3>
            <div className="chips" id="ov-rng">
              {([7, 30, 90] as const).map((d) => (
                <button
                  key={d}
                  type="button"
                  className={`chip ${rangeDays === d ? "on" : ""}`}
                  onClick={() => setRangeDays(d)}
                >
                  {d}D
                </button>
              ))}
            </div>
          </div>
          <div className="pb chw" id="ov-line">
            <svg viewBox={`0 0 ${W} ${H}`}>
              <defs>
                <linearGradient id="lg_ov" x1="0" x2="0" y1="0" y2="1">
                  <stop offset="0" stopColor="var(--ac)" stopOpacity=".32" />
                  <stop offset="1" stopColor="var(--ac)" stopOpacity="0" />
                </linearGradient>
              </defs>
              {[0, 0.25, 0.5, 0.75, 1].map((f, idx) => {
                const v = Math.round(maxY * f);
                const y = Y(v);
                return (
                  <g key={idx}>
                    <line
                      x1={P.l}
                      x2={W - P.r}
                      y1={y}
                      y2={y}
                      stroke="#232834"
                      strokeDasharray="3 5"
                    />
                    <text
                      x={P.l - 8}
                      y={y + 4}
                      textAnchor="end"
                      fill="#6c7686"
                      fontSize="10"
                      fontFamily="JetBrains Mono"
                    >
                      {v}
                    </text>
                  </g>
                );
              })}
              <path
                className="cha"
                d={`${linePath} L${X(series.length - 1)} ${H - P.b} L${X(0)} ${H - P.b}Z`}
                fill="url(#lg_ov)"
              />
              <path
                className="chl"
                pathLength={1}
                d={linePath}
                fill="none"
                stroke="var(--ac)"
                strokeWidth="2.4"
              />
              {hoverIdx !== null && series[hoverIdx] && (
                <>
                  <line
                    x1={X(hoverIdx)}
                    x2={X(hoverIdx)}
                    y1={P.t}
                    y2={H - P.b}
                    stroke="var(--ac)"
                    strokeOpacity="0.5"
                  />
                  <circle
                    cx={X(hoverIdx)}
                    cy={Y(series[hoverIdx].count)}
                    r={5}
                    fill="var(--bg)"
                    stroke="var(--ac)"
                    strokeWidth="2.4"
                  />
                </>
              )}
              <rect
                x={P.l}
                y={0}
                width={W - P.l - P.r}
                height={H}
                fill="transparent"
                onMouseMove={(e) => {
                  const r = e.currentTarget.ownerSVGElement?.getBoundingClientRect();
                  if (!r) return;
                  const sx = ((e.clientX - r.left) / r.width) * W;
                  const idx = Math.max(
                    0,
                    Math.min(
                      series.length - 1,
                      Math.round(((sx - P.l) / (W - P.l - P.r)) * (series.length - 1))
                    )
                  );
                  setHoverIdx(idx);
                }}
                onMouseLeave={() => setHoverIdx(null)}
              />
              {[0, Math.floor(series.length / 2), series.length - 1].map((i) => (
                <text
                  key={i}
                  x={X(i)}
                  y={H - 6}
                  textAnchor={i === 0 ? "start" : i === series.length - 1 ? "end" : "middle"}
                  fill="#6c7686"
                  fontSize="10"
                  fontFamily="JetBrains Mono"
                >
                  {series.length - 1 - i === 0 ? "today" : `${series.length - 1 - i}d ago`}
                </text>
              ))}
            </svg>
            {hoverIdx !== null && series[hoverIdx] && (
              <div
                className="tt on"
                style={{
                  left: `${(X(hoverIdx) / W) * 100}%`,
                  top: `${(Y(series[hoverIdx].count) / H) * 100}%`,
                }}
              >
                <b>{series[hoverIdx].count}</b> investigations
                <small>{series[hoverIdx].date}</small>
              </div>
            )}
          </div>
        </div>

        <div className="pan">
          <div className="ph">
            <h3>Result distribution</h3>
            <span className="tag">All runs</span>
          </div>
          <div className="pb" id="ov-donut">
            <div className="row" style={{ gap: 26, alignItems: "center", flexWrap: "wrap" }}>
              <svg className="donut" width="170" height="170" viewBox="0 0 170 170">
                <circle cx="85" cy="85" r={R} fill="none" stroke="#1a1f29" strokeWidth="20" />
                {distParts.map((p) => {
                  const len = (p.count / distTotal) * C;
                  const seg = (
                    <circle
                      key={p.label}
                      className="sg"
                      cx="85"
                      cy="85"
                      r={R}
                      fill="none"
                      stroke={p.color}
                      strokeWidth="20"
                      strokeDasharray={`${Math.max(0, len - (p.count > 0 ? 2 : 0))} ${C}`}
                      strokeDashoffset={-donutOffset}
                      transform="rotate(-90 85 85)"
                    />
                  );
                  donutOffset += len;
                  return seg;
                })}
                <text
                  x="85"
                  y="84"
                  textAnchor="middle"
                  fill="#eef2f6"
                  fontSize="26"
                  fontWeight="800"
                >
                  {distParts.reduce((s, p) => s + p.count, 0)}
                </text>
                <text
                  x="85"
                  y="102"
                  textAnchor="middle"
                  fill="#6c7686"
                  fontSize="9.5"
                  fontFamily="JetBrains Mono"
                  letterSpacing="1.4"
                >
                  RESULTS
                </text>
              </svg>
              <div className="lgd" style={{ flex: 1, minWidth: 130 }}>
                {distParts.map((p) => (
                  <div key={p.label}>
                    <i style={{ background: p.color }} />
                    {p.label}
                    <b>{p.count}</b>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className="g3 mt">
        <div className="pan">
          <div className="ph">
            <h3>Findings by category</h3>
          </div>
          <div className="pb">
            <div className="hb" id="ov-cat">
              {catBars.map((b) => (
                <div key={b.id}>
                  <span>{b.label}</span>
                  <div className="bar">
                    <i
                      style={{
                        background: b.color,
                        width: `${b.pct}%`,
                        transition: rm ? "none" : undefined,
                      }}
                    />
                  </div>
                  <em>{b.count}</em>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="pan">
          <div className="ph">
            <h3>Source health</h3>
            <span className="tag ok" id="ov-hc">
              {readyCount} / {sources.length} READY
            </span>
          </div>
          <div className="pb">
            <div className="hg" id="ov-hg">
              {healthSample.map((s, i) => {
                const cls =
                  s.health_state === "degraded"
                    ? "dg"
                    : s.health_state === "disabled" || !s.is_active
                    ? "ds"
                    : "";
                return (
                  <i
                    key={s.id}
                    className={cls}
                    style={{ "--i": i } as React.CSSProperties}
                    title={`${s.name} · ${s.health_state || s.status}`}
                  />
                );
              })}
            </div>
            <div className="covl" style={{ marginTop: 16, fontSize: 12 }}>
              <span>
                <i style={{ "--c": "var(--ok)" } as React.CSSProperties} />
                active
              </span>
              <span>
                <i style={{ "--c": "var(--warn)" } as React.CSSProperties} />
                degraded
              </span>
              <span>
                <i style={{ "--c": "#2b3440" } as React.CSSProperties} />
                disabled / planned
              </span>
            </div>
          </div>
        </div>

        <div className="pan">
          <div className="ph">
            <h3>Top sources by hit rate</h3>
          </div>
          <div className="pb">
            <div className="hb" id="ov-top">
              {topSources.length === 0 ? (
                <p className="mut" style={{ fontSize: 13 }}>
                  Run an investigation to populate real hit-rate telemetry.
                </p>
              ) : (
                topSources.slice(0, 6).map((t) => (
                  <div key={t.source_name}>
                    <span
                      style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                      title={t.source_name}
                    >
                      {t.source_name}
                    </span>
                    <div className="bar">
                      <i style={{ background: "var(--ac)", width: `${t.hit_rate_pct}%` }} />
                    </div>
                    <em>{Math.round(t.hit_rate_pct)}%</em>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      <div className="gm mt">
        <div className="pan">
          <div className="ph">
            <h3>Recent activity</h3>
            <button type="button" className="btn sm ghost" onClick={() => onNavigate("audit")}>
              Audit log
            </button>
          </div>
          <div className="pb">
            <div className="feed" id="ov-feed">
              {auditEntries.length === 0 ? (
                <p className="mut" style={{ fontSize: 13 }}>
                  No recent audit events recorded yet.
                </p>
              ) : (
                auditEntries.slice(0, 5).map((x) => (
                  <div key={x.id}>
                    <span className="mut">
                      <Icon
                        name={
                          x.action.startsWith("inv")
                            ? "search"
                            : x.action.startsWith("user") || x.action.startsWith("auth")
                            ? "user"
                            : x.action.startsWith("rep")
                            ? "file"
                            : x.action.startsWith("tok")
                            ? "key"
                            : "check"
                        }
                      />
                    </span>
                    <div>
                      <b>{x.action}</b> <span className="mut">{x.object}</span>
                      <small>
                        {x.actor} · {x.created_at.slice(0, 16).replace("T", " ")} UTC
                      </small>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

        <div className="pan">
          <div className="ph">
            <h3>System status</h3>
            <div className="row" style={{ gap: 8 }}>
              <span className="tag ok">
                ● {systemHealth && systemHealth.detected_issues > 0 ? "Degraded" : "Healthy"}
              </span>
              <button
                type="button"
                className="btn sm ghost"
                onClick={() => onNavigate("health")}
              >
                Full audit
              </button>
            </div>
          </div>
          <div className="pb">
            <div className="sysr" id="ov-sys">
              <div>
                <div>
                  <span>Operational adapters</span>
                  <b>
                    {activeSources} / {stats?.total_active_modules ?? activeSources}
                  </b>
                </div>
                <div className="bar">
                  <i
                    style={{
                      background: "var(--ok)",
                      width: `${
                        stats?.total_active_modules
                          ? Math.round((activeSources / stats.total_active_modules) * 100)
                          : 100
                      }%`,
                    }}
                  />
                </div>
              </div>
              <div>
                <div>
                  <span>Verification pillars</span>
                  <b>
                    {systemHealth
                      ? `${systemHealth.verified_features} / ${systemHealth.modules.length}`
                      : "8 / 8"}
                  </b>
                </div>
                <div className="bar">
                  <i style={{ background: "var(--ac)", width: "100%" }} />
                </div>
              </div>
              <div>
                <div>
                  <span>Storage backend</span>
                  <b className="m">{(stats?.storage_mode || "sqlite").toUpperCase()}</b>
                </div>
                <div className="bar">
                  <i style={{ background: "var(--vi)", width: "100%" }} />
                </div>
              </div>
              <div>
                <div>
                  <span>Tests passed (live audit)</span>
                  <b>
                    {systemHealth
                      ? `${systemHealth.tests_passed} / ${systemHealth.total_tests}`
                      : "Ready"}
                  </b>
                </div>
                <div className="bar">
                  <i style={{ background: "var(--ok)", width: "100%" }} />
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
