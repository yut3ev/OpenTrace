import React, { useState } from "react";
import { api } from "../api/client";
import { useLocale } from "../i18n/LocaleContext";

type OrgReconResult = Awaited<ReturnType<typeof api.analytics.orgRecon>>;

export function OrgReconPage({ onToast }: { onToast?: (msg: string) => void }) {
  const { t } = useLocale();
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [res, setRes] = useState<OrgReconResult | null>(null);
  const [tab, setTab] = useState<"overview" | "findings" | "live" | "subdomains" | "github" | "dns">("overview");

  const runRecon = async (e: React.FormEvent) => {
    e.preventDefault();
    const q = query.trim();
    if (!q) return;
    setError(null);
    setLoading(true);
    try {
      const data = await api.analytics.orgRecon(q);
      setRes(data);
      setTab("overview");
      onToast?.(`Attack surface recon completed for ${data.domain}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Organization recon failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ maxWidth: 1320, margin: "0 auto", padding: "0 4px 36px" }}>
      {/* Header */}
      <div
        style={{
          marginBottom: 16,
          padding: "16px 20px",
          borderRadius: 12,
          background: "linear-gradient(135deg, rgba(15,23,42,0.92), rgba(17,24,39,0.82))",
          border: "1px solid rgba(148,163,184,0.16)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span
            style={{
              fontSize: 10,
              fontWeight: 700,
              letterSpacing: "0.08em",
              textTransform: "uppercase",
              padding: "2px 8px",
              borderRadius: 999,
              background: "rgba(56,189,248,0.14)",
              color: "#38bdf8",
              border: "1px solid rgba(56,189,248,0.3)",
            }}
          >
            {t("Organization & Attack Surface")}
          </span>
          <span style={{ fontSize: 11, color: "#94a3b8" }}>
            Subdomains · GitHub Org &amp; Members · Tech Stack · DNS / SPF / DMARC · RDAP
          </span>
        </div>
        <h1 style={{ margin: "6px 0 12px", fontSize: 20, fontWeight: 700, color: "#f8fafc" }}>
          {t("Organization & Domain Recon Studio")}
        </h1>

        <form onSubmit={runRecon} style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input
            type="text"
            placeholder="Enter company name or domain (e.g. vercel.com, stripe, github.com)"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            style={{
              flex: 1,
              minWidth: 260,
              padding: "10px 14px",
              borderRadius: 8,
              border: "1px solid rgba(148,163,184,0.25)",
              background: "rgba(2,6,23,0.75)",
              color: "#f8fafc",
              fontSize: 13.5,
            }}
            required
          />
          <button
            type="submit"
            disabled={loading}
            style={{
              padding: "10px 20px",
              borderRadius: 8,
              border: "none",
              background: "linear-gradient(135deg, #0ea5e9, #14b8a6)",
              color: "#042f2e",
              fontWeight: 700,
              fontSize: 13,
              cursor: "pointer",
            }}
          >
            {loading ? t("Mapping Surface...") : t("Scan Organization")}
          </button>
        </form>
      </div>

      {error && (
        <div
          style={{
            marginBottom: 14,
            padding: "10px 14px",
            borderRadius: 8,
            background: "rgba(239,68,68,0.12)",
            border: "1px solid rgba(239,68,68,0.35)",
            color: "#fca5a5",
            fontSize: 12.5,
          }}
        >
          {error}
        </div>
      )}

      {res && (
        <>
          {/* KPI Strip */}
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))",
              gap: 10,
              marginBottom: 16,
            }}
          >
            {[
              { label: "Target Domain", value: res.domain, color: "#f8fafc" },
              {
                label: "Security Headers Grade",
                value: res.http_surface.security_grade,
                color:
                  res.http_surface.security_grade.startsWith("A")
                    ? "#34d399"
                    : res.http_surface.security_grade === "B"
                      ? "#38bdf8"
                      : "#fbbf24",
              },
              {
                label: "Risk Score",
                value: res.extended ? `${res.extended.risk_score}/100` : "—",
                color:
                  (res.extended?.risk_score ?? 0) >= 60
                    ? "#f87171"
                    : (res.extended?.risk_score ?? 0) >= 25
                      ? "#fbbf24"
                      : "#34d399",
              },
              {
                label: "Live Hosts / Subs",
                value: `${res.extended?.live_hosts.length ?? 0} / ${res.subdomains.length}`,
                color: "#5eead4",
              },
              {
                label: "GitHub Public Repos",
                value: String(res.github.org?.public_repos ?? res.github.repos.length),
                color: "#a78bfa",
              },
              {
                label: "Public Org Members",
                value: String(res.github.members.length),
                color: "#38bdf8",
              },
              {
                label: "CDN / Edge",
                value: res.http_surface.cdn_or_platform || res.http_surface.server || "Direct",
                color: "#cbd5e1",
              },
            ].map((k) => (
              <div
                key={k.label}
                style={{
                  padding: "12px 14px",
                  borderRadius: 10,
                  background: "rgba(15,23,42,0.85)",
                  border: "1px solid rgba(148,163,184,0.16)",
                }}
              >
                <div style={{ fontSize: 10.5, color: "#64748b", fontWeight: 700 }}>{k.label}</div>
                <div
                  style={{
                    fontSize: 17,
                    fontWeight: 700,
                    color: k.color,
                    marginTop: 4,
                    fontFamily: "var(--mono)",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                >
                  {k.value}
                </div>
              </div>
            ))}
          </div>

          {/* Tabs */}
          <div
            style={{
              borderRadius: 12,
              background: "rgba(15,23,42,0.85)",
              border: "1px solid rgba(148,163,184,0.16)",
              overflow: "hidden",
            }}
          >
            <div
              style={{
                display: "flex",
                gap: 6,
                padding: "10px 16px",
                background: "rgba(2,6,23,0.55)",
                borderBottom: "1px solid rgba(148,163,184,0.14)",
                flexWrap: "wrap",
              }}
            >
              {[
                { id: "overview" as const, label: "Tech Stack & Security" },
                { id: "findings" as const, label: `Findings (${res.extended?.findings.length ?? 0})` },
                { id: "live" as const, label: `Live Hosts (${res.extended?.live_hosts.length ?? 0})` },
                { id: "subdomains" as const, label: `Subdomains (${res.subdomains.length})` },
                {
                  id: "github" as const,
                  label: `GitHub Org & Members (${res.github.repos.length})`,
                },
                { id: "dns" as const, label: "DNS, TLS, Wayback & RDAP" },
              ].map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setTab(t.id)}
                  style={{
                    padding: "7px 13px",
                    borderRadius: 8,
                    border:
                      tab === t.id
                        ? "1px solid rgba(56,189,248,0.4)"
                        : "1px solid transparent",
                    background: tab === t.id ? "rgba(56,189,248,0.14)" : "transparent",
                    color: tab === t.id ? "#7dd3fc" : "#94a3b8",
                    fontSize: 12.5,
                    fontWeight: 600,
                    cursor: "pointer",
                  }}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <div style={{ padding: 16 }}>
              {tab === "overview" && (
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))",
                    gap: 14,
                  }}
                >
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 10 }}>
                      DETECTED TECH STACK &amp; INFRASTRUCTURE
                    </div>
                    {res.http_surface.tech_stack.length === 0 ? (
                      <div style={{ fontSize: 12, color: "#94a3b8" }}>
                        No public HTTP stack fingerprints detected.
                      </div>
                    ) : (
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                        {res.http_surface.tech_stack.map((t, i) => (
                          <span
                            key={i}
                            style={{
                              padding: "5px 10px",
                              borderRadius: 6,
                              background: "rgba(45,212,191,0.12)",
                              border: "1px solid rgba(45,212,191,0.3)",
                              color: "#5eead4",
                              fontSize: 12,
                              fontWeight: 600,
                            }}
                          >
                            {t}
                          </span>
                        ))}
                      </div>
                    )}
                    {res.http_surface.security_txt && (
                      <div style={{ marginTop: 14 }}>
                        <div style={{ fontSize: 10.5, color: "#64748b", fontWeight: 700 }}>
                          /.well-known/security.txt
                        </div>
                        <pre
                          style={{
                            marginTop: 6,
                            padding: 10,
                            borderRadius: 7,
                            background: "rgba(15,23,42,0.9)",
                            fontSize: 11,
                            color: "#cbd5e1",
                            whiteSpace: "pre-wrap",
                            wordBreak: "break-word",
                          }}
                        >
                          {res.http_surface.security_txt}
                        </pre>
                      </div>
                    )}
                  </div>

                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 10 }}>
                      HTTP SECURITY HEADERS AUDIT
                    </div>
                    {Object.entries(res.http_surface.security_headers).map(([h, present]) => (
                      <div
                        key={h}
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          padding: "7px 0",
                          borderBottom: "1px solid rgba(148,163,184,0.1)",
                          fontSize: 12,
                        }}
                      >
                        <span style={{ fontFamily: "var(--mono)", color: "#cbd5e1" }}>{h}</span>
                        <span
                          style={{
                            fontWeight: 700,
                            color: present ? "#34d399" : "#f87171",
                          }}
                        >
                          {present ? "PRESENT" : "MISSING"}
                        </span>
                      </div>
                    ))}
                  </div>
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 8 }}>
                      TLS CERTIFICATE &amp; IP INTEL
                    </div>
                    <div style={{ fontSize: 12, color: "#cbd5e1", lineHeight: 1.7 }}>
                      <div>
                        TLS: {res.extended?.tls.valid ? `Valid (${res.extended.tls.protocol})` : res.extended?.tls.error || "—"}
                      </div>
                      <div>Issuer: {res.extended?.tls.issuer || "—"}</div>
                      <div>Expires: {res.extended?.tls.not_after || "—"}</div>
                      <div>
                        Location: {[res.extended?.ip_intel.city, res.extended?.ip_intel.country].filter(Boolean).join(", ") || "—"}
                      </div>
                      <div>ISP / AS: {res.extended?.ip_intel.as || res.extended?.ip_intel.isp || "—"}</div>
                    </div>
                  </div>
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 8 }}>
                      WAYBACK &amp; ROBOTS.TXT
                    </div>
                    <div style={{ fontSize: 12, color: "#cbd5e1", lineHeight: 1.7 }}>
                      <div>Wayback Archived URLs: {res.extended?.wayback.total_urls ?? 0}</div>
                      <div>
                        robots.txt: {res.extended?.robots.robots_found ? `Found (${res.extended.robots.disallowed.length} disallowed)` : "Not found"}
                      </div>
                      <div>
                        HTTPS Redirect: {res.extended?.deep_http.https_redirect === true ? "Yes" : res.extended?.deep_http.https_redirect === false ? "No" : "—"}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {tab === "findings" && (
                <div>
                  {!res.extended || res.extended.findings.length === 0 ? (
                    <div style={{ fontSize: 12.5, color: "#34d399" }}>
                      No security findings or misconfigurations detected.
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                      {res.extended.findings.map((f, i) => {
                        const sevColor =
                          f.severity === "critical"
                            ? "#ef4444"
                            : f.severity === "high"
                              ? "#f87171"
                              : f.severity === "medium"
                                ? "#fbbf24"
                                : f.severity === "low"
                                  ? "#38bdf8"
                                  : "#94a3b8";
                        return (
                          <div
                            key={i}
                            style={{
                              padding: "10px 14px",
                              borderRadius: 8,
                              background: "rgba(2,6,23,0.55)",
                              border: `1px solid ${sevColor}44`,
                              display: "flex",
                              justifyContent: "space-between",
                              alignItems: "center",
                              gap: 12,
                              flexWrap: "wrap",
                            }}
                          >
                            <div>
                              <div style={{ fontSize: 13, fontWeight: 700, color: "#f8fafc" }}>
                                {f.title}
                              </div>
                              <div style={{ fontSize: 11.5, color: "#94a3b8", marginTop: 2, fontFamily: "var(--mono)" }}>
                                {f.detail}
                              </div>
                            </div>
                            <span
                              style={{
                                fontSize: 10.5,
                                fontWeight: 700,
                                textTransform: "uppercase",
                                padding: "3px 8px",
                                borderRadius: 6,
                                background: `${sevColor}22`,
                                color: sevColor,
                              }}
                            >
                              {f.severity}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}

              {tab === "live" && (
                <div>
                  {!res.extended || res.extended.live_hosts.length === 0 ? (
                    <div style={{ fontSize: 12.5, color: "#94a3b8" }}>
                      No live HTTP/HTTPS hosts responded during probing.
                    </div>
                  ) : (
                    <div style={{ overflowX: "auto" }}>
                      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                        <thead>
                          <tr style={{ borderBottom: "1px solid rgba(148,163,184,0.2)", color: "#64748b", textAlign: "left" }}>
                            <th style={{ padding: "8px 10px" }}>HOST</th>
                            <th style={{ padding: "8px 10px" }}>STATUS</th>
                            <th style={{ padding: "8px 10px" }}>TITLE</th>
                            <th style={{ padding: "8px 10px" }}>SERVER / TECH</th>
                          </tr>
                        </thead>
                        <tbody>
                          {res.extended.live_hosts.map((h, i) => (
                            <tr key={i} style={{ borderBottom: "1px solid rgba(148,163,184,0.08)" }}>
                              <td style={{ padding: "8px 10px", fontFamily: "var(--mono)" }}>
                                <a href={h.url} target="_blank" rel="noreferrer" style={{ color: "#5eead4", textDecoration: "none" }}>
                                  {h.host}
                                </a>
                              </td>
                              <td style={{ padding: "8px 10px", fontWeight: 700, color: h.status < 400 ? "#34d399" : "#fbbf24" }}>
                                {h.status}
                              </td>
                              <td style={{ padding: "8px 10px", color: "#cbd5e1", maxWidth: 300 }}>
                                {h.title || "—"}
                              </td>
                              <td style={{ padding: "8px 10px", color: "#94a3b8", fontFamily: "var(--mono)" }}>
                                {[h.server, h.powered_by].filter(Boolean).join(" · ") || "—"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {tab === "subdomains" && (
                <div>
                  {res.subdomains.length === 0 ? (
                    <div style={{ fontSize: 12.5, color: "#94a3b8" }}>
                      No public subdomains returned by passive host index.
                    </div>
                  ) : (
                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))",
                        gap: 8,
                      }}
                    >
                      {res.subdomains.map((s, idx) => (
                        <div
                          key={`${s.host}-${idx}`}
                          style={{
                            padding: "8px 11px",
                            borderRadius: 8,
                            background: "rgba(2,6,23,0.55)",
                            border: "1px solid rgba(148,163,184,0.14)",
                            display: "flex",
                            justifyContent: "space-between",
                            gap: 8,
                            fontSize: 12,
                          }}
                        >
                          <a
                            href={`https://${s.host}`}
                            target="_blank"
                            rel="noreferrer"
                            style={{
                              color: "#5eead4",
                              fontFamily: "var(--mono)",
                              textDecoration: "none",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                            }}
                          >
                            {s.host}
                          </a>
                          <span style={{ color: "#94a3b8", fontFamily: "var(--mono)", flexShrink: 0 }}>
                            {s.ip}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 8 }}>
                      TLS CERTIFICATE &amp; IP INTEL
                    </div>
                    <div style={{ fontSize: 12, color: "#cbd5e1", lineHeight: 1.7 }}>
                      <div>
                        TLS: {res.extended?.tls.valid ? `Valid (${res.extended.tls.protocol})` : res.extended?.tls.error || "—"}
                      </div>
                      <div>Issuer: {res.extended?.tls.issuer || "—"}</div>
                      <div>Expires: {res.extended?.tls.not_after || "—"}</div>
                      <div>
                        Location: {[res.extended?.ip_intel.city, res.extended?.ip_intel.country].filter(Boolean).join(", ") || "—"}
                      </div>
                      <div>ISP / AS: {res.extended?.ip_intel.as || res.extended?.ip_intel.isp || "—"}</div>
                    </div>
                  </div>
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 8 }}>
                      WAYBACK &amp; ROBOTS.TXT
                    </div>
                    <div style={{ fontSize: 12, color: "#cbd5e1", lineHeight: 1.7 }}>
                      <div>Wayback Archived URLs: {res.extended?.wayback.total_urls ?? 0}</div>
                      <div>
                        robots.txt: {res.extended?.robots.robots_found ? `Found (${res.extended.robots.disallowed.length} disallowed)` : "Not found"}
                      </div>
                      <div>
                        HTTPS Redirect: {res.extended?.deep_http.https_redirect === true ? "Yes" : res.extended?.deep_http.https_redirect === false ? "No" : "—"}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {tab === "github" && (
                <div>
                  {!res.github.found || !res.github.org ? (
                    <div style={{ fontSize: 12.5, color: "#94a3b8" }}>
                      No public GitHub organization found matching &quot;{res.org_slug}&quot;.
                    </div>
                  ) : (
                    <>
                      <div
                        style={{
                          display: "flex",
                          gap: 14,
                          alignItems: "center",
                          padding: 14,
                          borderRadius: 10,
                          background: "rgba(2,6,23,0.55)",
                          border: "1px solid rgba(148,163,184,0.16)",
                          marginBottom: 14,
                        }}
                      >
                        {res.github.org.avatar_url && (
                          <img
                            src={res.github.org.avatar_url}
                            alt=""
                            style={{ width: 52, height: 52, borderRadius: 10 }}
                          />
                        )}
                        <div style={{ flex: 1 }}>
                          <div style={{ fontSize: 16, fontWeight: 700, color: "#f8fafc" }}>
                            {res.github.org.name}
                          </div>
                          {res.github.org.description && (
                            <div style={{ fontSize: 12.5, color: "#94a3b8", marginTop: 2 }}>
                              {res.github.org.description}
                            </div>
                          )}
                          <div style={{ fontSize: 11.5, color: "#64748b", marginTop: 4 }}>
                            {res.github.org.location || "Global"} · Created{" "}
                            {res.github.org.created_at || "—"}
                          </div>
                        </div>
                        {res.github.org.html_url && (
                          <a
                            href={res.github.org.html_url}
                            target="_blank"
                            rel="noreferrer"
                            style={{
                              padding: "7px 12px",
                              borderRadius: 7,
                              background: "rgba(45,212,191,0.14)",
                              color: "#5eead4",
                              fontSize: 12,
                              fontWeight: 600,
                              textDecoration: "none",
                            }}
                          >
                            Open GitHub Org ↗
                          </a>
                        )}
                      </div>

                      {res.github.members.length > 0 && (
                        <div style={{ marginBottom: 16 }}>
                          <div style={{ fontSize: 11, fontWeight: 700, color: "#94a3b8", marginBottom: 8 }}>
                            PUBLIC ORGANIZATION MEMBERS ({res.github.members.length})
                          </div>
                          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                            {res.github.members.map((m) => (
                              <a
                                key={m.login}
                                href={m.url}
                                target="_blank"
                                rel="noreferrer"
                                style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: 7,
                                  padding: "5px 10px",
                                  borderRadius: 999,
                                  background: "rgba(2,6,23,0.65)",
                                  border: "1px solid rgba(148,163,184,0.18)",
                                  color: "#e2e8f0",
                                  fontSize: 12,
                                  textDecoration: "none",
                                }}
                              >
                                {m.avatar_url && (
                                  <img
                                    src={m.avatar_url}
                                    alt=""
                                    style={{ width: 20, height: 20, borderRadius: "50%" }}
                                  />
                                )}
                                <span>@{m.login}</span>
                              </a>
                            ))}
                          </div>
                        </div>
                      )}

                      <div style={{ fontSize: 11, fontWeight: 700, color: "#94a3b8", marginBottom: 8 }}>
                        RECENT PUBLIC REPOSITORIES
                      </div>
                      <div
                        style={{
                          display: "grid",
                          gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))",
                          gap: 10,
                        }}
                      >
                        {res.github.repos.map((rp) => (
                          <a
                            key={rp.name}
                            href={rp.url}
                            target="_blank"
                            rel="noreferrer"
                            style={{
                              padding: 12,
                              borderRadius: 9,
                              background: "rgba(2,6,23,0.55)",
                              border: "1px solid rgba(148,163,184,0.14)",
                              textDecoration: "none",
                              color: "inherit",
                            }}
                          >
                            <div style={{ display: "flex", justifyContent: "space-between" }}>
                              <b style={{ fontSize: 13, color: "#7dd3fc" }}>{rp.name}</b>
                              <span style={{ fontSize: 11, color: "#fbbf24" }}>
                                ★ {rp.stars ?? 0}
                              </span>
                            </div>
                            <div style={{ fontSize: 11.5, color: "#94a3b8", marginTop: 4 }}>
                              {rp.description || "Public repository"}
                            </div>
                            {rp.language && (
                              <div style={{ fontSize: 10.5, color: "#64748b", marginTop: 6 }}>
                                {rp.language}
                              </div>
                            )}
                          </a>
                        ))}
                      </div>
                    </>
                  )}
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 8 }}>
                      TLS CERTIFICATE &amp; IP INTEL
                    </div>
                    <div style={{ fontSize: 12, color: "#cbd5e1", lineHeight: 1.7 }}>
                      <div>
                        TLS: {res.extended?.tls.valid ? `Valid (${res.extended.tls.protocol})` : res.extended?.tls.error || "—"}
                      </div>
                      <div>Issuer: {res.extended?.tls.issuer || "—"}</div>
                      <div>Expires: {res.extended?.tls.not_after || "—"}</div>
                      <div>
                        Location: {[res.extended?.ip_intel.city, res.extended?.ip_intel.country].filter(Boolean).join(", ") || "—"}
                      </div>
                      <div>ISP / AS: {res.extended?.ip_intel.as || res.extended?.ip_intel.isp || "—"}</div>
                    </div>
                  </div>
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 8 }}>
                      WAYBACK &amp; ROBOTS.TXT
                    </div>
                    <div style={{ fontSize: 12, color: "#cbd5e1", lineHeight: 1.7 }}>
                      <div>Wayback Archived URLs: {res.extended?.wayback.total_urls ?? 0}</div>
                      <div>
                        robots.txt: {res.extended?.robots.robots_found ? `Found (${res.extended.robots.disallowed.length} disallowed)` : "Not found"}
                      </div>
                      <div>
                        HTTPS Redirect: {res.extended?.deep_http.https_redirect === true ? "Yes" : res.extended?.deep_http.https_redirect === false ? "No" : "—"}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {tab === "dns" && (
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))",
                    gap: 14,
                  }}
                >
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 8 }}>
                      RDAP REGISTRATION
                    </div>
                    <div style={{ fontSize: 12.5, color: "#cbd5e1", lineHeight: 1.8 }}>
                      <div>Registrar: {res.rdap.registrar || "—"}</div>
                      <div>Created: {res.rdap.created || "—"}</div>
                      <div>Expires: {res.rdap.expires || "—"}</div>
                    </div>
                  </div>
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 8 }}>
                      EMAIL AUTHENTICATION (SPF &amp; DMARC)
                    </div>
                    <div style={{ fontSize: 11.5, fontFamily: "var(--mono)", color: "#cbd5e1", wordBreak: "break-all" }}>
                      <div>SPF: {res.dns.spf || "Not found"}</div>
                      <div style={{ marginTop: 6 }}>DMARC: {res.dns.dmarc || "Not found"}</div>
                    </div>
                  </div>
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 8 }}>
                      DNS RECORDS (A / MX / NS)
                    </div>
                    <div style={{ fontSize: 11.5, fontFamily: "var(--mono)", color: "#cbd5e1" }}>
                      <div>A: {res.dns.a.join(", ") || "—"}</div>
                      <div style={{ marginTop: 4 }}>MX: {res.dns.mx.join(", ") || "—"}</div>
                      <div style={{ marginTop: 4 }}>NS: {res.dns.ns.join(", ") || "—"}</div>
                    </div>
                  </div>
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 8 }}>
                      TLS CERTIFICATE &amp; IP INTEL
                    </div>
                    <div style={{ fontSize: 12, color: "#cbd5e1", lineHeight: 1.7 }}>
                      <div>
                        TLS: {res.extended?.tls.valid ? `Valid (${res.extended.tls.protocol})` : res.extended?.tls.error || "—"}
                      </div>
                      <div>Issuer: {res.extended?.tls.issuer || "—"}</div>
                      <div>Expires: {res.extended?.tls.not_after || "—"}</div>
                      <div>
                        Location: {[res.extended?.ip_intel.city, res.extended?.ip_intel.country].filter(Boolean).join(", ") || "—"}
                      </div>
                      <div>ISP / AS: {res.extended?.ip_intel.as || res.extended?.ip_intel.isp || "—"}</div>
                    </div>
                  </div>
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.14)",
                    }}
                  >
                    <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8", marginBottom: 8 }}>
                      WAYBACK &amp; ROBOTS.TXT
                    </div>
                    <div style={{ fontSize: 12, color: "#cbd5e1", lineHeight: 1.7 }}>
                      <div>Wayback Archived URLs: {res.extended?.wayback.total_urls ?? 0}</div>
                      <div>
                        robots.txt: {res.extended?.robots.robots_found ? `Found (${res.extended.robots.disallowed.length} disallowed)` : "Not found"}
                      </div>
                      <div>
                        HTTPS Redirect: {res.extended?.deep_http.https_redirect === true ? "Yes" : res.extended?.deep_http.https_redirect === false ? "No" : "—"}
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
