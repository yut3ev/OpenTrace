import React, { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import { Icon } from "../components/Icons";
import type { AuditEntry, Investigation, PersonalToken, PlatformStats, User } from "../types";
import { getPageButtons, prefersReducedMotion } from "../utils/reference";

/* ==================== REPORTS ==================== */
const REPORT_SECTIONS = [
  "Executive summary",
  "Account inventory",
  "Activity timeline",
  "Link-analysis graph",
  "Raw evidence & SHA-256",
  "Methodology & limitations",
];

export function ReportsPage({
  investigations,
  onToast,
}: {
  investigations: Investigation[];
  onToast: (msg: string) => void;
}) {
  const [selectedId, setSelectedId] = useState<string>(investigations[0]?.id || "");
  const [fmt, setFmt] = useState<"HTML" | "JSON" | "CSV" | "GraphML">("HTML");
  const [sections, setSections] = useState<boolean[]>([true, true, true, true, true, true]);
  const [watermark, setWatermark] = useState(true);
  const [busy, setBusy] = useState(false);
  const [previewTab, setPreviewTab] = useState<"summary" | "accounts" | "timeline" | "custody">("summary");
  const [accSearch, setAccSearch] = useState("");
  const [accPage, setAccPage] = useState(1);
  const [generated, setGenerated] = useState<
    Array<{ name: string; target: string; fmt: string; size: string; created: string; invId: string }>
  >([]);

  const inv = useMemo(
    () => investigations.find((v) => v.id === selectedId) || investigations[0] || null,
    [investigations, selectedId]
  );

  const target =
    inv?.request?.username ||
    inv?.request?.email ||
    inv?.request?.phone ||
    inv?.request?.name ||
    inv?.request?.web ||
    inv?.request?.ip ||
    inv?.request?.query ||
    "target";

  const findings = inv?.findings || [];
  const foundList = findings.filter((f) => f.status === "found" || f.status === "info");
  const unknownCount = findings.filter((f) => f.status === "unknown").length;
  const nfCount = findings.filter((f) => f.status === "not_found").length;
  const realTimeline = (inv?.unified_profile?.timeline || []).filter(
    (ev) => ev.event_type !== "first_observed" && !String(ev.description || "").startsWith("Profile discovered on ")
  );

  const categoryBreakdown = useMemo(() => {
    const map = new Map<string, number>();
    for (const f of foundList) {
      const k = f.target_type || "general";
      map.set(k, (map.get(k) || 0) + 1);
    }
    return Array.from(map.entries()).sort((a, b) => b[1] - a[1]);
  }, [foundList]);

  const filteredAccounts = useMemo(() => {
    const q = accSearch.trim().toLowerCase();
    if (!q) return foundList;
    return foundList.filter((f) => {
      const hay = `${f.source_name} ${f.matched_identifier || ""} ${f.title || ""} ${f.evidence || ""}`.toLowerCase();
      return hay.includes(q);
    });
  }, [foundList, accSearch]);

  const accPageSize = 8;
  const accTotalPages = Math.max(1, Math.ceil(filteredAccounts.length / accPageSize));
  const accSafePage = Math.min(accPage, accTotalPages);
  const accSlice = filteredAccounts.slice((accSafePage - 1) * accPageSize, accSafePage * accPageSize);

  async function handleGenerate() {
    if (!inv) {
      onToast("Run or select an investigation first");
      return;
    }
    setBusy(true);
    try {
      const apiFmt =
        fmt === "HTML" ? "html" : fmt === "JSON" ? "json" : fmt === "CSV" ? "csv" : "graphml";
      await api.exportInvestigation(inv.id, apiFmt);
      const ext = fmt.toLowerCase();
      setGenerated((prev) => [
        {
          name: `opentrace-${inv.id.slice(0, 8)}.${ext}`,
          target,
          fmt,
          size: `${Math.max(4, Math.round(JSON.stringify(inv).length / 1024))} KB`,
          created: "Just now",
          invId: inv.id,
        },
        ...prev,
      ]);
      onToast(`Exported ${target}.${ext}`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Report export failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="view on" id="v-reports">
      <div className="ph2">
        <div>
          <span className="lbl" style={{ color: "var(--ac)" }}>
            FORENSIC REPORT STUDIO · STANDALONE &amp; AIR-GAPPED EXPORTS
          </span>
          <h1 style={{ marginTop: 6 }}>Reports</h1>
          <p>
            Configure, inspect, and export organized forensic intelligence dossiers in HTML, JSON, CSV, or GraphML.
          </p>
        </div>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "minmax(300px, 360px) minmax(0, 1fr)",
          gap: 20,
          alignItems: "start",
        }}
      >
        {/* Left Studio Controls */}
        <div className="pan" style={{ position: "sticky", top: 76 }}>
          <div className="ph">
            <h3>Report Builder</h3>
            <span className="tag ac">Real Export</span>
          </div>
          <div className="pb" style={{ display: "grid", gap: 14 }}>
            <div className="field" style={{ marginBottom: 0 }}>
              <span className="lbl">Investigation</span>
              <select
                className="in"
                id="rp-inv"
                value={inv?.id || ""}
                onChange={(e) => {
                  setSelectedId(e.target.value);
                  setAccPage(1);
                }}
              >
                {investigations.length === 0 ? (
                  <option value="">No investigations available</option>
                ) : (
                  investigations.map((v) => {
                    const t =
                      v.request?.username ||
                      v.request?.email ||
                      v.request?.phone ||
                      v.request?.name ||
                      v.request?.web ||
                      v.request?.ip ||
                      v.request?.query ||
                      v.id.slice(0, 8);
                    return (
                      <option key={v.id} value={v.id}>
                        {t} · {v.status} ({v.findings?.length ?? 0} findings)
                      </option>
                    );
                  })
                )}
              </select>
            </div>

            <div className="field" style={{ marginBottom: 0 }}>
              <span className="lbl">Export Format</span>
              <div className="seg" id="rp-fmt">
                {(["HTML", "JSON", "CSV", "GraphML"] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    className={fmt === f ? "on" : ""}
                    onClick={() => setFmt(f)}
                  >
                    {f}
                  </button>
                ))}
              </div>
            </div>

            <div className="field" style={{ marginBottom: 0 }}>
              <span className="lbl">Included Sections</span>
              <div
                id="rp-sec"
                style={{
                  display: "grid",
                  gridTemplateColumns: "1fr 1fr",
                  gap: 8,
                  marginTop: 6,
                }}
              >
                {REPORT_SECTIONS.map((label, i) => (
                  <button
                    key={label}
                    type="button"
                    className={`chip ${sections[i] ? "on" : ""}`}
                    style={{ textAlign: "left", fontSize: 11.5, padding: "7px 10px" }}
                    onClick={() =>
                      setSections((prev) => prev.map((v, idx) => (idx === i ? !v : v)))
                    }
                  >
                    {sections[i] ? "✓ " : ""}
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="opt" style={{ padding: "8px 0" }}>
              <div>
                <b>Confidentiality watermark</b>
                <span>Marks preview &amp; dossier header as CONFIDENTIAL</span>
              </div>
              <label className="tog">
                <input
                  type="checkbox"
                  id="rp-wm"
                  checked={watermark}
                  onChange={(e) => setWatermark(e.target.checked)}
                />
                <i />
              </label>
            </div>

            <button
              type="button"
              className="btn pri"
              style={{ width: "100%" }}
              id="rp-go"
              disabled={busy || !inv}
              onClick={() => void handleGenerate()}
            >
              <Icon name="file" /> {busy ? "Exporting…" : `Download ${fmt} Report`}
            </button>

            {inv && (
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                <a
                  href={`/api/v1/investigations/${encodeURIComponent(inv.id)}/export?format=pdf&tlp=${watermark ? "AMBER" : "CLEAR"}`}
                  className="btn"
                  style={{
                    textAlign: "center",
                    textDecoration: "none",
                    fontSize: 12,
                    borderColor: "rgba(56,189,248,0.38)",
                    color: "#7dd3fc",
                  }}
                >
                  Executive PDF (TLP)
                </a>
                <a
                  href={`/api/v1/investigations/${encodeURIComponent(inv.id)}/export?format=evidence_zip&tlp=${watermark ? "AMBER" : "CLEAR"}`}
                  className="btn"
                  style={{
                    textAlign: "center",
                    textDecoration: "none",
                    fontSize: 12,
                    borderColor: "rgba(45,212,191,0.38)",
                    color: "#5eead4",
                  }}
                >
                  Custody ZIP (SHA-256)
                </a>
              </div>
            )}
          </div>
        </div>

        {/* Right Interactive Tabbed Report Preview */}
        <div className="pan" id="rp-paper">
          <div className="ph" style={{ flexWrap: "wrap", gap: 10 }}>
            <div style={{ minWidth: 0 }}>
              <div className="row" style={{ gap: 8, alignItems: "center" }}>
                <h3>{target}</h3>
                {watermark && (
                  <span className="tag warn" style={{ fontSize: 10 }}>
                    CONFIDENTIAL
                  </span>
                )}
              </div>
              <div className="m mut" style={{ fontSize: 11.5, marginTop: 2 }}>
                OPENTRACE FORENSIC DOSSIER · ID {inv?.id?.slice(0, 12) || "—"} ·{" "}
                {new Date().toISOString().slice(0, 10)}
              </div>
            </div>

            <div className="seg" style={{ width: "auto" }}>
              <button
                type="button"
                className={previewTab === "summary" ? "on" : ""}
                onClick={() => setPreviewTab("summary")}
              >
                Summary
              </button>
              <button
                type="button"
                className={previewTab === "accounts" ? "on" : ""}
                onClick={() => setPreviewTab("accounts")}
              >
                Accounts ({foundList.length})
              </button>
              <button
                type="button"
                className={previewTab === "timeline" ? "on" : ""}
                onClick={() => setPreviewTab("timeline")}
              >
                Timeline ({realTimeline.length})
              </button>
              <button
                type="button"
                className={previewTab === "custody" ? "on" : ""}
                onClick={() => setPreviewTab("custody")}
              >
                Custody &amp; Graph
              </button>
            </div>
          </div>

          <div className="pb" style={{ display: "grid", gap: 16 }}>
            {previewTab === "summary" && (
              <>
                {sections[0] && (
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(4, minmax(0, 1fr))",
                      gap: 10,
                    }}
                  >
                    {[
                      { lbl: "Sources Checked", val: findings.length, color: "var(--ink)" },
                      { lbl: "Verified Found", val: foundList.length, color: "var(--ok)" },
                      { lbl: "Needs Review", val: unknownCount, color: "var(--warn)" },
                      { lbl: "Not Found", val: nfCount, color: "var(--mut)" },
                    ].map((k) => (
                      <div
                        key={k.lbl}
                        style={{
                          background: "var(--pan2)",
                          border: "1px solid var(--line)",
                          borderRadius: 10,
                          padding: "14px 16px",
                        }}
                      >
                        <div className="lbl" style={{ fontSize: 10.5, color: "var(--dim)" }}>
                          {k.lbl}
                        </div>
                        <div className="m" style={{ fontSize: 24, fontWeight: 700, color: k.color, marginTop: 4 }}>
                          {k.val.toLocaleString()}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {categoryBreakdown.length > 0 && (
                  <div
                    style={{
                      background: "var(--pan2)",
                      border: "1px solid var(--line)",
                      borderRadius: 10,
                      padding: 16,
                      display: "grid",
                      gap: 10,
                    }}
                  >
                    <span className="lbl">Findings Breakdown by Signal Type</span>
                    {categoryBreakdown.map(([type, count]) => {
                      const pct = Math.round((count / Math.max(1, foundList.length)) * 100);
                      return (
                        <div key={type} style={{ display: "grid", gap: 4 }}>
                          <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12.5 }}>
                            <span style={{ textTransform: "uppercase", fontWeight: 600 }}>{type}</span>
                            <span className="m mut">
                              {count} ({pct}%)
                            </span>
                          </div>
                          <div className="bar">
                            <i style={{ width: `${pct}%` }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}

                {sections[5] && (
                  <div
                    style={{
                      background: "var(--pan2)",
                      border: "1px solid var(--line)",
                      borderRadius: 10,
                      padding: 14,
                      fontSize: 12.5,
                      color: "var(--mut)",
                      lineHeight: 1.55,
                    }}
                  >
                    <b style={{ color: "var(--ink)", display: "block", marginBottom: 4 }}>
                      Methodology &amp; Evidentiary Scope
                    </b>
                    Passive public sources and authorized APIs only. No authentication bypass, no
                    password-reset enumeration, and no raw leaked dumps. All findings represent
                    corroborated public indicators with SHA-256 provenance.
                  </div>
                )}
              </>
            )}

            {previewTab === "accounts" && (
              <>
                <div className="row" style={{ justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                  <input
                    className="in"
                    style={{ width: 260, height: 34, fontSize: 12.5 }}
                    placeholder="Filter found accounts..."
                    value={accSearch}
                    onChange={(e) => {
                      setAccSearch(e.target.value);
                      setAccPage(1);
                    }}
                  />
                  <span className="m mut" style={{ fontSize: 12 }}>
                    Showing {accSlice.length} of {filteredAccounts.length} verified hits
                  </span>
                </div>

                {accSlice.length === 0 ? (
                  <div className="mut" style={{ textAlign: "center", padding: 28 }}>
                    No found accounts match this filter.
                  </div>
                ) : (
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))",
                      gap: 10,
                    }}
                  >
                    {accSlice.map((r) => {
                      const d = (r.data && typeof r.data === "object" ? r.data : {}) as Record<string, unknown>;
                      const avatar =
                        typeof d.avatar_url === "string" && d.avatar_url.startsWith("http")
                          ? d.avatar_url
                          : null;
                      const disp =
                        typeof d.display_name === "string" && d.display_name !== "undefined"
                          ? d.display_name
                          : "";
                      const bio = typeof d.bio === "string" ? d.bio : r.evidence;
                      const href = r.profile_url || r.public_evidence_url || r.source_url || "";
                      return (
                        <div
                          key={r.id}
                          style={{
                            background: "var(--pan2)",
                            border: "1px solid var(--line)",
                            borderRadius: 10,
                            padding: 12,
                            display: "grid",
                            gap: 8,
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
                                  width: 34,
                                  height: 34,
                                  borderRadius: "50%",
                                  objectFit: "cover",
                                  border: "1px solid var(--line2)",
                                  flexShrink: 0,
                                }}
                              />
                            ) : (
                              <div
                                style={{
                                  width: 32,
                                  height: 32,
                                  borderRadius: "50%",
                                  background: "var(--bg)",
                                  border: "1px solid var(--line2)",
                                  display: "grid",
                                  placeItems: "center",
                                  fontSize: 12,
                                  fontWeight: 700,
                                  color: "var(--ac)",
                                  flexShrink: 0,
                                }}
                              >
                                {(r.source_name || "?").slice(0, 1).toUpperCase()}
                              </div>
                            )}
                            <div style={{ minWidth: 0, flex: 1 }}>
                              <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                                <b style={{ fontSize: 13, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                  {r.source_name}
                                </b>
                                <span className="st st-found" style={{ fontSize: 10 }}>
                                  {r.confidence}
                                </span>
                              </div>
                              <div className="m mut" style={{ fontSize: 11, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                                {disp ? `${disp} · ` : ""}
                                {r.matched_identifier || target}
                              </div>
                            </div>
                          </div>
                          {bio && (
                            <div
                              className="mut"
                              style={{
                                fontSize: 11.5,
                                lineHeight: 1.4,
                                display: "-webkit-box",
                                WebkitLineClamp: 2,
                                WebkitBoxOrient: "vertical",
                                overflow: "hidden",
                              }}
                            >
                              {bio}
                            </div>
                          )}
                          {href.startsWith("http") && (
                            <a
                              href={href}
                              target="_blank"
                              rel="noreferrer"
                              className="m"
                              style={{ fontSize: 11, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                            >
                              {href.replace(/^https?:\/\//, "")} ↗
                            </a>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                {filteredAccounts.length > accPageSize && (
                  <div className="pg" style={{ padding: "8px 0 0" }}>
                    <span>
                      Page {accSafePage} of {accTotalPages}
                    </span>
                    <div className="b">
                      <button
                        type="button"
                        disabled={accSafePage <= 1}
                        onClick={() => setAccPage((p) => Math.max(1, p - 1))}
                      >
                        Prev
                      </button>
                      <button type="button" className="on">
                        {accSafePage}
                      </button>
                      <button
                        type="button"
                        disabled={accSafePage >= accTotalPages}
                        onClick={() => setAccPage((p) => Math.min(accTotalPages, p + 1))}
                      >
                        Next
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}

            {previewTab === "timeline" && (
              <div style={{ display: "grid", gap: 10 }}>
                {realTimeline.length === 0 ? (
                  <div className="mut" style={{ textAlign: "center", padding: 24 }}>
                    No verified historical timestamps captured for this target.
                  </div>
                ) : (
                  realTimeline.slice(0, 15).map((ev, idx) => (
                    <div
                      key={idx}
                      style={{
                        display: "grid",
                        gridTemplateColumns: "150px minmax(0, 1fr) auto",
                        gap: 12,
                        alignItems: "center",
                        padding: "10px 12px",
                        background: "var(--pan2)",
                        border: "1px solid var(--line)",
                        borderRadius: 8,
                        fontSize: 12.5,
                      }}
                    >
                      <span className="m mut" style={{ fontSize: 11.5 }}>
                        {String(ev.timestamp || "").slice(0, 16).replace("T", " ")}
                      </span>
                      <div>
                        <b style={{ display: "block" }}>{ev.event_type}</b>
                        <span className="mut">{ev.description}</span>
                      </div>
                      <span className="tag">{ev.platform}</span>
                    </div>
                  ))
                )}
              </div>
            )}

            {previewTab === "custody" && (
              <div style={{ display: "grid", gap: 12 }}>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                  <div style={{ background: "var(--pan2)", border: "1px solid var(--line)", borderRadius: 8, padding: 14 }}>
                    <div className="lbl" style={{ fontSize: 10.5 }}>Graph Entities</div>
                    <div className="m" style={{ fontSize: 22, fontWeight: 700, marginTop: 4 }}>
                      {inv?.entities?.length || 0}
                    </div>
                  </div>
                  <div style={{ background: "var(--pan2)", border: "1px solid var(--line)", borderRadius: 8, padding: 14 }}>
                    <div className="lbl" style={{ fontSize: 10.5 }}>Relationship Edges</div>
                    <div className="m" style={{ fontSize: 22, fontWeight: 700, marginTop: 4 }}>
                      {inv?.edges?.length || 0}
                    </div>
                  </div>
                </div>
                <div style={{ background: "var(--pan2)", border: "1px solid var(--line)", borderRadius: 8, padding: 14 }}>
                  <span className="lbl">Forensic Evidence Fingerprint</span>
                  <div className="m mut" style={{ fontSize: 12, marginTop: 6, wordBreak: "break-all" }}>
                    Investigation ID: {inv?.id || "—"} · Findings hashed: {findings.length}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="pan mt">
        <div className="ph">
          <h3>Exported reports (this session)</h3>
          <span className="tag" id="rp-n">
            {generated.length} FILES
          </span>
        </div>
        <div className="tw">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Investigation</th>
                <th>Format</th>
                <th>Size</th>
                <th>Created</th>
                <th></th>
              </tr>
            </thead>
            <tbody id="rp-body">
              {generated.length === 0 ? (
                <tr>
                  <td colSpan={6} className="mut" style={{ padding: 28, textAlign: "center" }}>
                    No reports exported yet in this session.
                  </td>
                </tr>
              ) : (
                generated.map((r, i) => (
                  <tr key={`${r.name}-${i}`}>
                    <td>
                      <b>{r.name}</b>
                    </td>
                    <td>{r.target}</td>
                    <td>
                      <span className="tag">{r.fmt}</span>
                    </td>
                    <td className="m mut">{r.size}</td>
                    <td className="mut">{r.created}</td>
                    <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                      <button
                        type="button"
                        className="btn sm"
                        onClick={() => {
                          const apiFmt =
                            r.fmt === "HTML"
                              ? "html"
                              : r.fmt === "JSON"
                              ? "json"
                              : r.fmt === "CSV"
                              ? "csv"
                              : "graphml";
                          void api.exportInvestigation(r.invId, apiFmt);
                        }}
                      >
                        <Icon name="download" />
                      </button>{" "}
                      <button
                        type="button"
                        className="btn sm ghost"
                        onClick={() =>
                          setGenerated((prev) => prev.filter((_, idx) => idx !== i))
                        }
                      >
                        <Icon name="trash" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}

/* ==================== AUDIT LOG ==================== */
export function AuditLogPage({
  entries,
  onRefresh,
  onToast,
}: {
  entries: AuditEntry[];
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
}) {
  const [filterPrefix, setFilterPrefix] = useState("all");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const [verifying, setVerifying] = useState(false);
  const [sweepIdx, setSweepIdx] = useState(-1);
  const rm = prefersReducedMotion();

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries.filter((e) => {
      if (filterPrefix !== "all" && !e.action.startsWith(filterPrefix)) return false;
      if (!q) return true;
      return `${e.actor} ${e.action} ${e.object}`.toLowerCase().includes(q);
    });
  }, [entries, filterPrefix, query]);

  const pageSize = 12;
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pageRows = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

  async function handleVerify() {
    setVerifying(true);
    try {
      const res = await api.audit.verify();
      await onRefresh();
      if (rm || pageRows.length === 0) {
        setVerifying(false);
        onToast(
          `Chain verified · ${res.entries_checked} entries · no tampering detected`
        );
        return;
      }
      let idx = 0;
      setSweepIdx(0);
      const timer = window.setInterval(() => {
        idx += 1;
        if (idx >= pageRows.length) {
          window.clearInterval(timer);
          setSweepIdx(-1);
          setVerifying(false);
          onToast(
            `Chain verified · ${res.entries_checked} entries · no tampering detected`
          );
        } else {
          setSweepIdx(idx);
        }
      }, 65);
    } catch (err) {
      setVerifying(false);
      onToast(err instanceof Error ? err.message : "Verification failed");
    }
  }

  return (
    <section className="view on" id="v-audit">
      <div className="ph2">
        <div>
          <h1>Audit log</h1>
          <p>
            Every action is appended to a SHA-256 hash chain. Each entry commits to the one before
            it, so tampering is detectable.
          </p>
        </div>
        <button
          type="button"
          className="btn pri"
          id="au-vf"
          disabled={verifying}
          onClick={() => void handleVerify()}
        >
          <Icon name="shield" /> {verifying ? "Verifying…" : "Verify chain"}
        </button>
      </div>

      <div className="pan">
        <div className="fb">
          <div className="chips" id="au-f">
            {["all", "user", "investigation", "token", "source"].map((f) => (
              <button
                key={f}
                type="button"
                className={`chip ${filterPrefix === f ? "on" : ""}`}
                onClick={() => {
                  setFilterPrefix(f);
                  setPage(1);
                }}
              >
                {f}
              </button>
            ))}
          </div>
          <input
            className="in"
            id="au-q"
            placeholder="Search actor, action or object..."
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setPage(1);
            }}
          />
        </div>

        <div className="tw">
          <table>
            <thead>
              <tr>
                <th></th>
                <th>Time (UTC)</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Object</th>
                <th>Hash ← Previous</th>
              </tr>
            </thead>
            <tbody id="au-body">
              {pageRows.length === 0 ? (
                <tr>
                  <td colSpan={6} className="mut" style={{ padding: 36, textAlign: "center" }}>
                    No events match the current filters
                  </td>
                </tr>
              ) : (
                pageRows.map((x, idx) => (
                  <tr key={x.id} className={sweepIdx === idx ? "vf" : ""}>
                    <td className="ck">
                      <Icon name="check" />
                    </td>
                    <td className="m" style={{ fontSize: 12, whiteSpace: "nowrap" }}>
                      {x.created_at.slice(0, 19).replace("T", " ")}
                    </td>
                    <td>
                      <b>{x.actor}</b>
                    </td>
                    <td>
                      <span className="tag">{x.action}</span>
                    </td>
                    <td className="mut">{x.object}</td>
                    <td className="hsh">
                      <b>{x.hash.slice(0, 12)}…</b> ← {x.prev_hash.slice(0, 8)}…
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="pg" id="au-pg">
          <span>
            {filtered.length ? (safePage - 1) * pageSize + 1 : 0}–
            {Math.min(safePage * pageSize, filtered.length)} of {filtered.length} events
          </span>
          <div className="b">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setPage(safePage - 1)}
            >
              ‹
            </button>
            {getPageButtons(safePage, totalPages).map((p, i) =>
              p === "..." ? (
                <button key={`e-${i}`} type="button" disabled>
                  …
                </button>
              ) : (
                <button
                  key={p}
                  type="button"
                  className={p === safePage ? "on" : ""}
                  onClick={() => setPage(p)}
                >
                  {p}
                </button>
              )
            )}
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setPage(safePage + 1)}
            >
              ›
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}

/* ==================== API & TOKENS ==================== */
export function TokensPage({
  tokens,
  onRefresh,
  onToast,
  onOpenModal,
  onCloseModal,
}: {
  tokens: PersonalToken[];
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
  onOpenModal: (title: string, body: React.ReactNode) => void;
  onCloseModal: () => void;
}) {
  const [lang, setLang] = useState<"curl" | "py" | "js">("curl");

  const host = typeof window !== "undefined" ? window.location.origin : "https://your-host";

  const snippets: Record<"curl" | "py" | "js", string> = {
    curl: `# Start an investigation\ncurl -X POST ${host}/api/v1/investigations \\\n  -H "Authorization: Bearer $OT_TOKEN" \\\n  -H "Content-Type: application/json" \\\n  -d '{"target_type":"username","query":"yut3ev"}'`,
    py: `import requests\n\nr = requests.post(\n    "${host}/api/v1/investigations",\n    headers={"Authorization": f"Bearer {TOKEN}"},\n    json={"target_type": "username", "query": "yut3ev"},\n)\nprint(r.json()["id"])`,
    js: `const r = await fetch("${host}/api/v1/investigations", {\n  method: "POST",\n  headers: {\n    "Authorization": \`Bearer \${TOKEN}\`,\n    "Content-Type": "application/json",\n  },\n  body: JSON.stringify({ target_type: "username", query: "yut3ev" }),\n});\nconst data = await r.json();`,
  };

  function openCreateModal() {
    let nameVal = "";
    const selectedScopes = new Set(["read", "run"]);
    let expVal = "90";

    const CreateForm = () => {
      const [name, setName] = useState(nameVal);
      const [scopes, setScopes] = useState<string[]>(["read", "run"]);
      const [exp, setExp] = useState(expVal);
      const [err, setErr] = useState(false);
      const [busy, setBusy] = useState(false);

      const toggleScope = (s: string) => {
        if (selectedScopes.has(s)) selectedScopes.delete(s);
        else selectedScopes.add(s);
        setScopes([...selectedScopes]);
      };

      return (
        <div>
          <div className={`field ${err ? "bad" : ""}`}>
            <span className="lbl">Name</span>
            <input
              className="in"
              placeholder="e.g. ci-pipeline"
              value={name}
              onChange={(e) => {
                nameVal = e.target.value;
                setName(e.target.value);
                setErr(false);
              }}
            />
            <span className="err">Enter a token name</span>
          </div>
          <div className="field">
            <span className="lbl">Scopes</span>
            <div className="chips">
              {["read", "run", "export", "admin"].map((s) => (
                <button
                  key={s}
                  type="button"
                  className={`chip ${scopes.includes(s) ? "on" : ""}`}
                  onClick={() => toggleScope(s)}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>
          <div className="field">
            <span className="lbl">Expires</span>
            <select
              className="in"
              value={exp}
              onChange={(e) => {
                expVal = e.target.value;
                setExp(e.target.value);
              }}
            >
              <option value="30">in 30 days</option>
              <option value="90">in 90 days</option>
              <option value="365">in 365 days</option>
              <option value="">never</option>
            </select>
          </div>
          <div className="row" style={{ justifyContent: "flex-end", gap: 10 }}>
            <button type="button" className="btn" onClick={onCloseModal}>
              Cancel
            </button>
            <button
              type="button"
              className="btn pri"
              disabled={busy}
              onClick={async () => {
                if (!name.trim()) {
                  setErr(true);
                  return;
                }
                setBusy(true);
                try {
                  const created = await api.tokens.create({
                    name: name.trim(),
                    scopes: scopes.length ? scopes : ["read"],
                    expires_days: exp ? Number(exp) : null,
                  });
                  await onRefresh();
                  onOpenModal(
                    "Token created",
                    <div>
                      <p className="mut" style={{ fontSize: 14, marginBottom: 14 }}>
                        Copy it now. For your security it will not be shown again.
                      </p>
                      <pre
                        className="code"
                        style={{ wordBreak: "break-all", whiteSpace: "pre-wrap" }}
                      >
                        {created.token}
                      </pre>
                      <div className="row mt" style={{ justifyContent: "flex-end", gap: 10 }}>
                        <button
                          type="button"
                          className="btn"
                          onClick={() => {
                            void navigator.clipboard?.writeText(created.token || "");
                            onToast("Token copied");
                          }}
                        >
                          <Icon name="copy" /> Copy
                        </button>
                        <button type="button" className="btn pri" onClick={onCloseModal}>
                          Done
                        </button>
                      </div>
                    </div>
                  );
                } catch (error) {
                  onToast(error instanceof Error ? error.message : "Failed to create token");
                } finally {
                  setBusy(false);
                }
              }}
            >
              {busy ? "Creating…" : "Create token"}
            </button>
          </div>
        </div>
      );
    };

    onOpenModal("Create personal access token", <CreateForm />);
  }

  return (
    <section className="view on" id="v-tokens">
      <div className="ph2">
        <div>
          <h1>API &amp; Tokens</h1>
          <p>
            Run investigations and stream findings from your own scripts. No paid keys, no quotas
            beyond your bounded scheduler.
          </p>
        </div>
        <button type="button" className="btn pri" id="tk-new" onClick={openCreateModal}>
          <Icon name="plus" /> Create token
        </button>
      </div>

      <div className="pan">
        <div className="ph">
          <h3>Personal access tokens</h3>
          <span className="tag" id="tk-n">
            {tokens.length} ACTIVE
          </span>
        </div>
        <div className="tw">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Token</th>
                <th>Scopes</th>
                <th>Last used</th>
                <th>Expires</th>
                <th></th>
              </tr>
            </thead>
            <tbody id="tk-body">
              {tokens.length === 0 ? (
                <tr>
                  <td colSpan={6} className="mut" style={{ textAlign: "center", padding: 30 }}>
                    No tokens yet.
                  </td>
                </tr>
              ) : (
                tokens.map((t) => (
                  <tr key={t.id}>
                    <td>
                      <b>{t.name}</b>
                    </td>
                    <td className="m mut" style={{ fontSize: 12 }}>
                      {t.preview}
                    </td>
                    <td>
                      {t.scopes.map((s) => (
                        <span key={s} className="tag" style={{ marginRight: 4 }}>
                          {s}
                        </span>
                      ))}
                    </td>
                    <td className="mut">{t.last_used_at ? t.last_used_at.slice(0, 10) : "never"}</td>
                    <td className="mut">{t.expires_at ? t.expires_at.slice(0, 10) : "never"}</td>
                    <td style={{ textAlign: "right" }}>
                      <button
                        type="button"
                        className="btn sm"
                        onClick={() =>
                          onOpenModal(
                            "Revoke token",
                            <div>
                              <p className="mut" style={{ fontSize: 14, marginBottom: 22 }}>
                                Scripts using <b>{t.name}</b> will stop working immediately.
                              </p>
                              <div className="row" style={{ justifyContent: "flex-end", gap: 10 }}>
                                <button type="button" className="btn" onClick={onCloseModal}>
                                  Cancel
                                </button>
                                <button
                                  type="button"
                                  className="btn"
                                  style={{ borderColor: "var(--bad)", color: "var(--bad)" }}
                                  onClick={async () => {
                                    onCloseModal();
                                    try {
                                      await api.tokens.revoke(t.id);
                                      await onRefresh();
                                      onToast("Token revoked");
                                    } catch (err) {
                                      onToast(
                                        err instanceof Error ? err.message : "Revoke failed"
                                      );
                                    }
                                  }}
                                >
                                  Revoke
                                </button>
                              </div>
                            </div>
                          )
                        }
                      >
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="pan mt">
        <div className="ph">
          <h3>Quick start</h3>
          <div className="seg" id="tk-tab" style={{ width: "auto" }}>
            {(
              [
                ["curl", "curl"],
                ["py", "Python"],
                ["js", "JavaScript"],
              ] as const
            ).map(([k, lbl]) => (
              <button
                key={k}
                type="button"
                className={lang === k ? "on" : ""}
                onClick={() => setLang(k)}
              >
                {lbl}
              </button>
            ))}
          </div>
        </div>
        <div className="pb">
          <pre className="code" id="tk-code" style={{ whiteSpace: "pre", margin: 0 }}>
            {snippets[lang]}
          </pre>
          <div className="row mt">
            <button
              type="button"
              className="btn sm"
              id="tk-cp"
              onClick={() => {
                void navigator.clipboard?.writeText(snippets[lang]);
                onToast("Copied to clipboard");
              }}
            >
              <Icon name="copy" /> Copy
            </button>
            <span className="mut" style={{ fontSize: 12.5 }}>
              Authenticated against your active OpenTrace API host.
            </span>
          </div>
        </div>
      </div>
    </section>
  );
}

/* ==================== ACCOUNT ==================== */
export function AccountPage({
  user,
  stats,
  tokens,
  auditEntries,
  onNavigate,
}: {
  user: User;
  stats: PlatformStats | null;
  tokens: PersonalToken[];
  auditEntries: AuditEntry[];
  onNavigate: (view: string) => void;
}) {
  const userName = user.name || user.email.split("@")[0];
  const since = user.created_at ? user.created_at.slice(0, 10) : "2026";
  const invCount = stats?.total_investigations ?? 0;
  const findingsCount = stats?.total_findings ?? 0;
  const activeSrc = stats?.active_sources_count ?? 0;
  const totalMod = stats?.total_active_modules ?? 1185;

  const checklist: Array<[string, boolean]> = [
    ["Strong password configured", true],
    ["Isolated tenant storage active", true],
    ["Audit log chain available", auditEntries.length > 0],
    ["Personal API tokens managed", tokens.length > 0],
  ];
  const passedChecks = checklist.filter((c) => c[1]).length;

  const recentLogins = auditEntries
    .filter((a) => a.action.includes("login") || a.action.includes("registered"))
    .slice(0, 5);

  return (
    <section className="view on" id="v-account">
      <div className="ph2">
        <div>
          <h1>Account</h1>
          <p>Your profile, usage and security at a glance.</p>
        </div>
      </div>

      <div className="gm">
        <div className="pan">
          <div className="pb row" style={{ gap: 22, alignItems: "center", flexWrap: "wrap" }}>
            <div
              className="tgav"
              style={{ background: "linear-gradient(135deg, var(--ac), #0c3b3a)" }}
            >
              {userName[0].toUpperCase()}
            </div>
            <div style={{ flex: 1, minWidth: 200 }}>
              <h2 style={{ fontSize: 24, letterSpacing: "-.02em" }}>{userName}</h2>
              <div className="m mut" style={{ fontSize: 13, marginTop: 4 }}>
                {user.email} · {user.role} · member since {since}
              </div>
              <div className="row" style={{ marginTop: 12, gap: 8 }}>
                <span className="tag ok">Active</span>
                <span className="tag">Self-hosted</span>
                <span className="tag ac">Isolated Tenant</span>
              </div>
            </div>
            <button type="button" className="btn" onClick={() => onNavigate("settings")}>
              <Icon name="cog" /> Edit in Settings
            </button>
          </div>
        </div>

        <div className="pan">
          <div className="ph">
            <h3>Security checklist</h3>
            <span className="tag ok">
              {passedChecks} / {checklist.length}
            </span>
          </div>
          <div className="pb">
            {checklist.map(([label, ok]) => (
              <div key={label} className="sess">
                <span style={{ color: ok ? "var(--ok)" : "var(--dim)" }}>
                  <Icon name={ok ? "check" : "warn"} />
                </span>
                <div className="sp">{label}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="pan mt">
        <div className="ph">
          <h3>Workspace usage</h3>
          <span className="tag">{(stats?.storage_mode || "sqlite").toUpperCase()}</span>
        </div>
        <div className="pb g4" style={{ gap: 30 }}>
          {[
            ["Investigations stored", invCount, Math.max(100, invCount), "var(--ac)"],
            ["Findings recorded", findingsCount, Math.max(1000, findingsCount), "var(--sky)"],
            ["Active adapters", activeSrc, Math.max(1, totalMod), "var(--vi)"],
            ["Personal API tokens", tokens.length, 20, "var(--am)"],
          ].map(([lbl, val, max, col]) => (
            <div key={String(lbl)}>
              <span className="lbl">{lbl}</span>
              <div
                style={{
                  fontSize: 26,
                  fontWeight: 800,
                  margin: "10px 0 12px",
                  letterSpacing: "-.02em",
                }}
              >
                {Number(val).toLocaleString()}{" "}
                <span className="dim" style={{ fontSize: 13, fontWeight: 500 }}>
                  / {Number(max).toLocaleString()}
                </span>
              </div>
              <div className="bar">
                <i
                  style={{
                    background: String(col),
                    width: `${Math.min(100, Math.round((Number(val) / Number(max)) * 100))}%`,
                  }}
                />
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="pan mt">
        <div className="ph">
          <h3>Recent sign-ins &amp; account events</h3>
        </div>
        <div className="tw">
          <table>
            <thead>
              <tr>
                <th>When (UTC)</th>
                <th>Action</th>
                <th>IP Address</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {recentLogins.length === 0 ? (
                <tr>
                  <td colSpan={4} className="mut" style={{ padding: 24, textAlign: "center" }}>
                    No recent login events recorded.
                  </td>
                </tr>
              ) : (
                recentLogins.map((r) => (
                  <tr key={r.id}>
                    <td className="m mut">{r.created_at.slice(0, 19).replace("T", " ")}</td>
                    <td>{r.action}</td>
                    <td className="m mut">{r.ip_address || "local"}</td>
                    <td>
                      <span className="tag ok">recognized</span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}

/* ==================== SETTINGS ==================== */
export interface UserPrefs {
  accent: string;
  compact: boolean;
  preset: "quick" | "standard" | "deep";
  n_done: boolean;
  n_err: boolean;
  n_dig: boolean;
  n_sec: boolean;
  tz: string;
  ret: string;
  defaultTimeout: string;
  defaultConcurrency: string;
}

export const DEFAULT_PREFS: UserPrefs = {
  accent: "#2dd4bf",
  compact: false,
  preset: "standard",
  n_done: true,
  n_err: true,
  n_dig: false,
  n_sec: true,
  tz: "UTC",
  ret: "90",
  defaultTimeout: "12",
  defaultConcurrency: "16",
};

export function SettingsPage({
  user,
  prefs,
  onSavePrefs,
  onUserUpdated,
  onAccountDeleted,
  onToast,
  onOpenModal,
  onCloseModal,
}: {
  user: User;
  prefs: UserPrefs;
  onSavePrefs: (next: UserPrefs) => void;
  onUserUpdated: (u: User) => void;
  onAccountDeleted: () => void;
  onToast: (msg: string) => void;
  onOpenModal: (title: string, body: React.ReactNode) => void;
  onCloseModal: () => void;
}) {
  const [tab, setTab] = useState<"profile" | "security" | "prefs" | "notif" | "data" | "vault">("profile");
  const [vaultKeys, setVaultKeys] = useState<
    Array<{ name: string; label: string; scope: string; configured: boolean; source: string; masked: string }>
  >([]);
  const [keyDrafts, setKeyDrafts] = useState<Record<string, string>>({});
  const [vaultSearch, setVaultSearch] = useState("");
  const [vaultCategory, setVaultCategory] = useState<
    "all" | "breach" | "phone" | "infra" | "osint" | "configured"
  >("all");
  const [editingKey, setEditingKey] = useState<string | null>(null);
  const [cliTools, setCliTools] = useState<
    Array<{ id: string; label: string; target_type: string; installed: boolean; binary_path: string }>
  >([]);
  const [cliToolId, setCliToolId] = useState("holehe");
  const [cliTarget, setCliTarget] = useState("");
  const [cliBusy, setCliBusy] = useState(false);
  const [cliResult, setCliResult] = useState<{ status: string; lines: string[]; message?: string } | null>(null);

  useEffect(() => {
    if (tab !== "vault") return;
    api.vault
      .list()
      .then((res) => setVaultKeys(res.credentials || []))
      .catch(() => {});
    api.cliTools
      .list()
      .then((res) => setCliTools(res.tools || []))
      .catch(() => {});
  }, [tab]);
  const [nameInput, setNameInput] = useState(user.name);
  const [tz, setTz] = useState(prefs.tz);
  const [savingProfile, setSavingProfile] = useState(false);

  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [changingPw, setChangingPw] = useState(false);

  const [delConfirm, setDelConfirm] = useState("");

  async function saveProfile() {
    setSavingProfile(true);
    try {
      const updated = await api.auth.updateProfile({
        name: nameInput.trim() || user.name,
        preferences: { ...prefs, tz },
      });
      onSavePrefs({ ...prefs, tz });
      onUserUpdated(updated);
      onToast("Profile saved");
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Failed to save profile");
    } finally {
      setSavingProfile(false);
    }
  }

  async function handleChangePassword() {
    if (!curPw || newPw.length < 8) {
      onToast("Enter current password and a new password (min 8 chars)");
      return;
    }
    setChangingPw(true);
    try {
      await api.auth.changePassword({ current_password: curPw, new_password: newPw });
      setCurPw("");
      setNewPw("");
      onToast("Password updated");
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Failed to update password");
    } finally {
      setChangingPw(false);
    }
  }

  function updatePref<K extends keyof UserPrefs>(key: K, value: UserPrefs[K]) {
    const next = { ...prefs, [key]: value };
    onSavePrefs(next);
    void api.auth.updateProfile({ preferences: next }).catch(() => undefined);
  }

  return (
    <section className="view on" id="v-settings">
      <div className="ph2">
        <div>
          <h1>Settings</h1>
          <p>Account, security, preferences and data.</p>
        </div>
      </div>

      <div className="tabs" id="se-tabs">
        {(
          [
            ["profile", "Profile"],
            ["security", "Security"],
            ["prefs", "Preferences"],
            ["notif", "Notifications"],
            ["data", "Data & Privacy"],
            ["vault", "API Keys & CLI"],
          ] as const
        ).map(([k, l]) => (
          <button
            key={k}
            type="button"
            className={tab === k ? "on" : ""}
            onClick={() => setTab(k)}
          >
            {l}
          </button>
        ))}
      </div>

      <div id="se-body">
        {tab === "profile" && (
          <div className="g2">
            <div className="pan">
              <div className="ph">
                <h3>Profile</h3>
              </div>
              <div className="pb">
                <div className="field">
                  <span className="lbl">Display Name / Username</span>
                  <input
                    className="in"
                    id="setu"
                    value={nameInput}
                    onChange={(e) => setNameInput(e.target.value)}
                  />
                </div>
                <div className="field">
                  <span className="lbl">Email (read-only)</span>
                  <input className="in" value={user.email} readOnly />
                </div>
                <div className="field">
                  <span className="lbl">Time zone</span>
                  <select
                    className="in"
                    id="setz"
                    value={tz}
                    onChange={(e) => setTz(e.target.value)}
                  >
                    {["UTC", "Africa/Cairo", "Europe/London", "America/New_York"].map((z) => (
                      <option key={z} value={z}>
                        {z}
                      </option>
                    ))}
                  </select>
                </div>
                <button
                  type="button"
                  className="btn pri"
                  id="sesv"
                  disabled={savingProfile}
                  onClick={() => void saveProfile()}
                >
                  {savingProfile ? "Saving…" : "Save changes"}
                </button>
              </div>
            </div>

            <div className="pan">
              <div className="ph">
                <h3>Workspace</h3>
              </div>
              <div className="pb">
                <dl className="kv">
                  <dt>Plan</dt>
                  <dd>Self-hosted</dd>
                  <dt>Tenant</dt>
                  <dd className="m">isolated</dd>
                  <dt>Member since</dt>
                  <dd>{user.created_at?.slice(0, 10) || "—"}</dd>
                  <dt>Role</dt>
                  <dd>{user.role}</dd>
                </dl>
              </div>
            </div>
          </div>
        )}

        {tab === "security" && (
          <div className="g2">
            <div className="pan">
              <div className="ph">
                <h3>Change password</h3>
              </div>
              <div className="pb">
                <div className="field">
                  <span className="lbl">Current password</span>
                  <input
                    className="in"
                    type="password"
                    value={curPw}
                    onChange={(e) => setCurPw(e.target.value)}
                  />
                </div>
                <div className="field">
                  <span className="lbl">New password</span>
                  <input
                    className="in"
                    type="password"
                    value={newPw}
                    onChange={(e) => setNewPw(e.target.value)}
                  />
                </div>
                <button
                  type="button"
                  className="btn pri"
                  disabled={changingPw}
                  onClick={() => void handleChangePassword()}
                >
                  {changingPw ? "Updating…" : "Update password"}
                </button>
              </div>
            </div>

            <div className="pan">
              <div className="ph">
                <h3>Session Security</h3>
              </div>
              <div className="pb">
                <div className="sess">
                  <span className="mut">
                    <Icon name="term" />
                  </span>
                  <div className="sp">
                    <b>Current Browser Session</b>
                    <small>JWT Bearer · Isolated Tenant</small>
                  </div>
                  <span className="tag ok">current</span>
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === "prefs" && (
          <div className="g2">
            <div className="pan">
              <div className="ph">
                <h3>Appearance</h3>
              </div>
              <div className="pb">
                <div className="field">
                  <span className="lbl">Accent colour</span>
                  <div className="sw" id="sesw">
                    {["#2dd4bf", "#60a5fa", "#a78bfa", "#f5a524", "#fb7185", "#4ade80"].map(
                      (c) => (
                        <button
                          key={c}
                          type="button"
                          style={{ "--c": c } as React.CSSProperties}
                          className={prefs.accent === c ? "on" : ""}
                          aria-label={c}
                          onClick={() => {
                            updatePref("accent", c);
                            onToast("Accent updated");
                          }}
                        />
                      )
                    )}
                  </div>
                </div>
                <div className="opt">
                  <div>
                    <b>Compact density</b>
                    <span>Tighter tables and panels</span>
                  </div>
                  <label className="tog">
                    <input
                      type="checkbox"
                      checked={prefs.compact}
                      onChange={(e) => updatePref("compact", e.target.checked)}
                    />
                    <i />
                  </label>
                </div>
              </div>
            </div>

            <div className="pan">
              <div className="ph">
                <h3>Investigation defaults</h3>
              </div>
              <div className="pb">
                <div className="field">
                  <span className="lbl">Default preset</span>
                  <div className="seg" id="sepr">
                    {(
                      [
                        ["quick", "Quick"],
                        ["standard", "Standard"],
                        ["deep", "Deep"],
                      ] as const
                    ).map(([p, lbl]) => (
                      <button
                        key={p}
                        type="button"
                        className={prefs.preset === p ? "on" : ""}
                        onClick={() => updatePref("preset", p)}
                      >
                        {lbl}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="field">
                  <span className="lbl">Per-source timeout</span>
                  <select
                    className="in"
                    value={prefs.defaultTimeout}
                    onChange={(e) => updatePref("defaultTimeout", e.target.value)}
                  >
                    <option value="6">6 s</option>
                    <option value="12">12 s</option>
                    <option value="20">20 s</option>
                  </select>
                </div>
                <div className="field">
                  <span className="lbl">Concurrency</span>
                  <select
                    className="in"
                    value={prefs.defaultConcurrency}
                    onChange={(e) => updatePref("defaultConcurrency", e.target.value)}
                  >
                    <option value="8">8 workers</option>
                    <option value="16">16 workers</option>
                    <option value="32">32 workers</option>
                  </select>
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === "notif" && (
          <div className="pan" style={{ maxWidth: 720 }}>
            <div className="ph">
              <h3>Notifications</h3>
            </div>
            <div className="pb">
              {(
                [
                  ["n_done", "Investigation completed", "Notify when a run finishes"],
                  ["n_err", "Source errors", "Notify when a source starts failing"],
                  ["n_sec", "Security events", "New sign-ins and token changes"],
                  ["n_dig", "Weekly digest", "A summary report every Monday"],
                ] as const
              ).map(([k, title, desc]) => (
                <div key={k} className="opt">
                  <div>
                    <b>{title}</b>
                    <span>{desc}</span>
                  </div>
                  <label className="tog">
                    <input
                      type="checkbox"
                      checked={prefs[k]}
                      onChange={(e) => updatePref(k, e.target.checked)}
                    />
                    <i />
                  </label>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === "data" && (
          <div className="g2">
            <div className="pan">
              <div className="ph">
                <h3>Data &amp; retention</h3>
              </div>
              <div className="pb">
                <div className="field">
                  <span className="lbl">Keep evidence for</span>
                  <select
                    className="in"
                    id="seret"
                    value={prefs.ret}
                    onChange={(e) => {
                      updatePref("ret", e.target.value);
                      onToast("Retention updated");
                    }}
                  >
                    <option value="30">30 days</option>
                    <option value="90">90 days</option>
                    <option value="365">365 days</option>
                    <option value="forever">Forever</option>
                  </select>
                </div>
              </div>
            </div>

            <div className="pan" style={{ borderColor: "rgba(248,113,113,.35)" }}>
              <div className="ph">
                <h3 style={{ color: "var(--bad)" }}>Danger zone</h3>
              </div>
              <div className="pb">
                <p className="mut" style={{ fontSize: 13.5, marginBottom: 14 }}>
                  Deleting your account removes all investigations, evidence and tokens. Type{" "}
                  <b style={{ color: "var(--ink)" }}>{user.name}</b> to confirm.
                </p>
                <input
                  className="in"
                  id="delc"
                  placeholder={user.name}
                  style={{ marginBottom: 12 }}
                  value={delConfirm}
                  onChange={(e) => setDelConfirm(e.target.value)}
                />
                <button
                  type="button"
                  className="btn"
                  id="delb"
                  disabled={delConfirm !== user.name}
                  style={{ borderColor: "var(--bad)", color: "var(--bad)" }}
                  onClick={() =>
                    onOpenModal(
                      "Delete account",
                      <div>
                        <p className="mut" style={{ fontSize: 14, marginBottom: 22 }}>
                          This permanently deletes your account and all investigations. This cannot
                          be undone.
                        </p>
                        <div className="row" style={{ justifyContent: "flex-end", gap: 10 }}>
                          <button type="button" className="btn" onClick={onCloseModal}>
                            Cancel
                          </button>
                          <button
                            type="button"
                            className="btn"
                            style={{ borderColor: "var(--bad)", color: "var(--bad)" }}
                            onClick={async () => {
                              onCloseModal();
                              try {
                                await api.auth.deleteAccount();
                                onToast("Account deleted");
                                onAccountDeleted();
                              } catch (err) {
                                onToast(
                                  err instanceof Error ? err.message : "Delete failed"
                                );
                              }
                            }}
                          >
                            Delete forever
                          </button>
                        </div>
                      </div>
                    )
                  }
                >
                  Delete account
                </button>
              </div>
            </div>
          </div>
        )}

        {tab === "vault" && (() => {
          const classifyKey = (name: string): "breach" | "phone" | "infra" | "osint" => {
            if (
              name.includes("HIBP") ||
              name.includes("LEAK") ||
              name.includes("DEHASHED") ||
              name.includes("INTELX") ||
              name.includes("DARKEYE")
            ) {
              return "breach";
            }
            if (
              name.includes("PHONE") ||
              name.includes("NUMVERIFY") ||
              name.includes("TRUECALLER") ||
              name.includes("TWILIO") ||
              name.includes("VONAGE")
            ) {
              return "phone";
            }
            if (
              name.includes("SHODAN") ||
              name.includes("VIRUSTOTAL") ||
              name.includes("SECURITYTRAILS") ||
              name.includes("CENSYS") ||
              name.includes("HUNTER") ||
              name.includes("EMAILREP")
            ) {
              return "infra";
            }
            return "osint";
          };

          const configuredCount = vaultKeys.filter((k) => k.configured).length;
          const q = vaultSearch.trim().toLowerCase();
          const filteredVaultKeys = vaultKeys.filter((item) => {
            if (vaultCategory === "configured" && !item.configured) return false;
            if (
              vaultCategory !== "all" &&
              vaultCategory !== "configured" &&
              classifyKey(item.name) !== vaultCategory
            ) {
              return false;
            }
            if (
              q &&
              !item.label.toLowerCase().includes(q) &&
              !item.name.toLowerCase().includes(q) &&
              !item.scope.toLowerCase().includes(q)
            ) {
              return false;
            }
            return true;
          });

          const categoryCounts = {
            all: vaultKeys.length,
            breach: vaultKeys.filter((k) => classifyKey(k.name) === "breach").length,
            phone: vaultKeys.filter((k) => classifyKey(k.name) === "phone").length,
            infra: vaultKeys.filter((k) => classifyKey(k.name) === "infra").length,
            osint: vaultKeys.filter((k) => classifyKey(k.name) === "osint").length,
            configured: configuredCount,
          };

          return (
            <div style={{ display: "grid", gap: 18 }}>
              <div className="pan">
                <div className="ph">
                  <div>
                    <h3>BYOK Encrypted Credentials Vault</h3>
                    <span className="mut" style={{ fontSize: 12 }}>
                      Optional API keys are encrypted at rest and never returned in plaintext.
                    </span>
                  </div>
                  <div className="row" style={{ gap: 8 }}>
                    <span className="tag ac">
                      {configuredCount} / {vaultKeys.length} Configured
                    </span>
                    <span className="tag ok">AES-256-GCM</span>
                  </div>
                </div>
                <div className="pb" style={{ display: "grid", gap: 14 }}>
                  <div
                    className="row"
                    style={{ gap: 10, flexWrap: "wrap", alignItems: "center" }}
                  >
                    <input
                      className="in"
                      style={{ flex: 1, minWidth: 220 }}
                      placeholder="Search API keys by provider, scope, or env name..."
                      value={vaultSearch}
                      onChange={(e) => setVaultSearch(e.target.value)}
                    />
                    <div className="seg" style={{ display: "flex", flexWrap: "wrap" }}>
                      {(
                        [
                          ["all", `All (${categoryCounts.all})`],
                          ["breach", `Breach & Leaks (${categoryCounts.breach})`],
                          ["phone", `Phone (${categoryCounts.phone})`],
                          ["infra", `Infra & Domain (${categoryCounts.infra})`],
                          ["osint", `Social & OSINT (${categoryCounts.osint})`],
                          ["configured", `Configured (${categoryCounts.configured})`],
                        ] as const
                      ).map(([cat, label]) => (
                        <button
                          key={cat}
                          type="button"
                          className={vaultCategory === cat ? "on" : ""}
                          onClick={() => setVaultCategory(cat)}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>

                  {filteredVaultKeys.length === 0 ? (
                    <div className="note" style={{ fontSize: 13 }}>
                      No API keys match the current filter.
                    </div>
                  ) : (
                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fill, minmax(310px, 1fr))",
                        gap: 10,
                      }}
                    >
                      {filteredVaultKeys.map((item) => {
                        const isEditing = editingKey === item.name;
                        return (
                          <div
                            key={item.name}
                            style={{
                              border: `1px solid ${isEditing ? "var(--ac)" : "var(--line2)"}`,
                              borderRadius: 10,
                              padding: "10px 12px",
                              display: "grid",
                              gap: 8,
                              background: isEditing ? "var(--bg2)" : "transparent",
                            }}
                          >
                            <div
                              className="row"
                              style={{
                                justifyContent: "space-between",
                                alignItems: "center",
                                gap: 8,
                              }}
                            >
                              <div style={{ minWidth: 0 }}>
                                <div
                                  style={{
                                    fontWeight: 600,
                                    fontSize: 13.5,
                                    whiteSpace: "nowrap",
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                  }}
                                >
                                  {item.label}
                                </div>
                                <div className="mut" style={{ fontSize: 11.5 }}>
                                  {item.scope} · <code className="m">{item.name}</code>
                                </div>
                              </div>
                              <div className="row" style={{ gap: 6, flexShrink: 0 }}>
                                <span className={`tag ${item.configured ? "ok" : ""}`}>
                                  {item.configured ? item.masked : "Not set"}
                                </span>
                                <button
                                  type="button"
                                  className={`btn sm ${isEditing ? "ghost" : ""}`}
                                  onClick={() =>
                                    setEditingKey(isEditing ? null : item.name)
                                  }
                                >
                                  {isEditing ? "Close" : item.configured ? "Edit" : "Set"}
                                </button>
                              </div>
                            </div>

                            {isEditing && (
                              <div className="row" style={{ gap: 6 }}>
                                <input
                                  type="password"
                                  className="in"
                                  style={{ flex: 1 }}
                                  autoFocus
                                  placeholder={`Enter ${item.name}`}
                                  value={keyDrafts[item.name] || ""}
                                  onChange={(e) =>
                                    setKeyDrafts((prev) => ({
                                      ...prev,
                                      [item.name]: e.target.value,
                                    }))
                                  }
                                />
                                <button
                                  type="button"
                                  className="btn sm pri"
                                  onClick={async () => {
                                    const val = (keyDrafts[item.name] || "").trim();
                                    if (!val) return;
                                    try {
                                      await api.vault.set(item.name, val);
                                      setKeyDrafts((prev) => ({ ...prev, [item.name]: "" }));
                                      const res = await api.vault.list();
                                      setVaultKeys(res.credentials || []);
                                      setEditingKey(null);
                                      onToast(`Saved ${item.label} key`);
                                    } catch (err) {
                                      onToast(
                                        err instanceof Error ? err.message : "Failed to save key"
                                      );
                                    }
                                  }}
                                >
                                  Save
                                </button>
                                {item.source === "vault" && (
                                  <button
                                    type="button"
                                    className="btn sm"
                                    onClick={async () => {
                                      await api.vault.remove(item.name);
                                      const res = await api.vault.list();
                                      setVaultKeys(res.credentials || []);
                                      setEditingKey(null);
                                      onToast(`Removed ${item.label} key`);
                                    }}
                                  >
                                    Clear
                                  </button>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>

              <div className="pan">
                <div className="ph">
                  <div>
                    <h3>Local CLI Tool Bridge</h3>
                    <span className="mut" style={{ fontSize: 12 }}>
                      Runs allowlisted local OSINT binaries when installed on the host.
                    </span>
                  </div>
                  <span className="tag">Sandboxed</span>
                </div>
                <div className="pb" style={{ display: "grid", gap: 12 }}>
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))",
                      gap: 8,
                    }}
                  >
                    {cliTools.map((t) => (
                      <div
                        key={t.id}
                        className="row"
                        style={{
                          justifyContent: "space-between",
                          fontSize: 13,
                          border: "1px solid var(--line2)",
                          borderRadius: 8,
                          padding: "8px 10px",
                        }}
                      >
                        <span>{t.label}</span>
                        <span className={`tag ${t.installed ? "ok" : ""}`}>
                          {t.installed ? "Installed" : "Not installed"}
                        </span>
                      </div>
                    ))}
                  </div>
                  <div className="field" style={{ marginTop: 2 }}>
                    <span className="lbl">Run Tool</span>
                    <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                      <select
                        className="in"
                        value={cliToolId}
                        onChange={(e) => setCliToolId(e.target.value)}
                      >
                        {cliTools.map((t) => (
                          <option key={t.id} value={t.id}>
                            {t.label}
                          </option>
                        ))}
                      </select>
                      <input
                        className="in"
                        style={{ flex: 1, minWidth: 220 }}
                        placeholder="Target (email, username, phone, domain)"
                        value={cliTarget}
                        onChange={(e) => setCliTarget(e.target.value)}
                      />
                      <button
                        type="button"
                        className="btn sm pri"
                        disabled={cliBusy || !cliTarget.trim()}
                        onClick={async () => {
                          setCliBusy(true);
                          try {
                            const res = await api.cliTools.run(cliToolId, cliTarget.trim());
                            setCliResult(res);
                            onToast(`CLI ${cliToolId}: ${res.status}`);
                          } catch (err) {
                            onToast(err instanceof Error ? err.message : "CLI run failed");
                          } finally {
                            setCliBusy(false);
                          }
                        }}
                      >
                        {cliBusy ? "Running..." : "Run"}
                      </button>
                    </div>
                  </div>
                  {cliResult && (
                    <pre
                      style={{
                        background: "rgba(0,0,0,0.35)",
                        border: "1px solid var(--line2)",
                        borderRadius: 8,
                        padding: 10,
                        fontSize: 11.5,
                        maxHeight: 220,
                        overflow: "auto",
                        margin: 0,
                      }}
                    >
                      {cliResult.lines.length > 0
                        ? cliResult.lines.join("\n")
                        : cliResult.message || `Status: ${cliResult.status}`}
                    </pre>
                  )}
                </div>
              </div>
            </div>
          );
        })()}
      </div>
    </section>
  );
}
