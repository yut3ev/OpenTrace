import React, { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import { Icon } from "../components/Icons";
import { SourceFavicon } from "../components/SourceFavicon";
import type {
  DirectSearchSource,
  ManifestSource,
  ModuleInfo,
} from "../types";
import {
  CATEGORY_COLOR_MAP,
  getPageButtons,
  mapToReferenceCategory,
  REFERENCE_CATEGORIES,
} from "../utils/reference";

interface SourcesModulesPageProps {
  sources: ManifestSource[];
  modules: ModuleInfo[];
  directSources: DirectSearchSource[];
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
}

export function SourcesModulesPage({
  sources,
  modules,
  directSources,
  onRefresh,
  onToast,
}: SourcesModulesPageProps) {
  const [tab, setTab] = useState<"reg" | "mod" | "direct" | "custom">("reg");
  const [customList, setCustomList] = useState<
    Array<{
      id: string;
      name: string;
      target_type: string;
      url_template: string;
      match_mode: "status_200" | "json_key" | "regex" | "text_contains";
      match_expression: string;
      absent_text: string;
      extract_fields: Record<string, string>;
      enabled: boolean;
    }>
  >([]);
  const [csId, setCsId] = useState("hackernews_api");
  const [csName, setCsName] = useState("HackerNews JSON Profile");
  const [csTargetType, setCsTargetType] = useState("username");
  const [csUrl, setCsUrl] = useState("https://hacker-news.firebaseio.com/v0/user/{target}.json");
  const [csMatchMode, setCsMatchMode] = useState<
    "status_200" | "json_key" | "regex" | "text_contains"
  >("json_key");
  const [csMatchExpr, setCsMatchExpr] = useState("id");
  const [csAbsent, setCsAbsent] = useState("");
  const [csExtract, setCsExtract] = useState("display_name=id, bio=about");
  const [csSample, setCsSample] = useState("pg");
  const [csBusy, setCsBusy] = useState(false);
  const [csTestOut, setCsTestOut] = useState<{
    matched: boolean;
    elapsed_ms: number;
    url_tested: string;
    findings: Array<Record<string, unknown>>;
  } | null>(null);

  const loadCustomSources = async () => {
    try {
      const res = await api.customSources.list();
      setCustomList(res.sources || []);
    } catch {
      setCustomList([]);
    }
  };

  useEffect(() => {
    void loadCustomSources();
  }, []);

  const parseExtractMap = (raw: string): Record<string, string> => {
    const out: Record<string, string> = {};
    for (const part of raw.split(",")) {
      const idx = part.indexOf("=");
      if (idx > 0) {
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        if (k && v) out[k] = v;
      }
    }
    return out;
  };
  const [query, setQuery] = useState("");
  const [catFilter, setCatFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [page, setPage] = useState(1);
  const [expandedModId, setExpandedModId] = useState<string | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);

  const filteredSources = useMemo(() => {
    const q = query.trim().toLowerCase();
    return sources.filter((s) => {
      const refCat = mapToReferenceCategory(s.category, s.target_type);
      if (catFilter && refCat !== catFilter) return false;
      const health = s.health_state || (s.is_active ? "active" : "disabled");
      if (statusFilter && health !== statusFilter) return false;
      if (!q) return true;
      return `${s.name} ${s.id} ${s.category} ${s.provider || ""} ${s.canonical_domain || ""}`
        .toLowerCase()
        .includes(q);
    });
  }, [sources, query, catFilter, statusFilter]);

  const filteredModules = useMemo(() => {
    const q = query.trim().toLowerCase();
    return modules.filter((m) => {
      const refCat = mapToReferenceCategory(m.category, m.supported_targets[0]);
      if (catFilter && refCat !== catFilter) return false;
      const st = !m.enabled
        ? "disabled"
        : m.requires_api_key && !m.is_configured
        ? "missing_credentials"
        : m.implementation_status === "implemented"
        ? "active"
        : m.implementation_status;
      if (statusFilter && st !== statusFilter) return false;
      if (!q) return true;
      return `${m.id} ${m.name} ${m.source} ${m.supported_targets.join(" ")}`
        .toLowerCase()
        .includes(q);
    });
  }, [modules, query, catFilter, statusFilter]);

  const filteredDirect = useMemo(() => {
    const q = query.trim().toLowerCase();
    return directSources.filter((d) => {
      const refCat = mapToReferenceCategory(d.category, d.supported_input_types[0]);
      if (catFilter && refCat !== catFilter) return false;
      if (!q) return true;
      return `${d.source_name} ${d.category} ${d.what_it_adds} ${d.safety_and_implementation_notes}`
        .toLowerCase()
        .includes(q);
    });
  }, [directSources, query, catFilter]);

  const pageSize = tab === "reg" ? 12 : 10;
  const currentRows =
    tab === "reg" ? filteredSources : tab === "mod" ? filteredModules : filteredDirect;
  const totalPages = Math.max(1, Math.ceil(currentRows.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const startIdx = (safePage - 1) * pageSize;

  async function handleToggle(sourceId: string, nextEnabled: boolean) {
    setTogglingId(sourceId);
    try {
      await api.toggleSource(sourceId, nextEnabled);
      await onRefresh();
      onToast(`${sourceId} ${nextEnabled ? "enabled" : "disabled"}`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Failed to update source state");
    } finally {
      setTogglingId(null);
    }
  }

  return (
    <section className="view on" id="v-sources">
      <div className="ph2">
        <div>
          <h1>Source Catalog &amp; Adapter Registry</h1>
          <p>
            Explore all {sources.length.toLocaleString()} registered sources,{" "}
            {modules.length.toLocaleString()} operational modules, and curated direct-search
            references. Operational adapters are transparently separated from planned or unconfigured
            sources.
          </p>
        </div>
      </div>

      <div className="tabs" id="stabs">
        <button
          type="button"
          className={tab === "reg" ? "on" : ""}
          onClick={() => {
            setTab("reg");
            setPage(1);
          }}
        >
          Source Registry <span className="n">{sources.length}</span>
        </button>
        <button
          type="button"
          className={tab === "mod" ? "on" : ""}
          onClick={() => {
            setTab("mod");
            setPage(1);
          }}
        >
          Operational Modules <span className="n">{modules.length}</span>
        </button>
        <button
          type="button"
          className={tab === "direct" ? "on" : ""}
          onClick={() => {
            setTab("direct");
            setPage(1);
          }}
        >
          Curated Direct Search <span className="n">{directSources.length}</span>
        </button>
        <button
          type="button"
          className={tab === "custom" ? "on" : ""}
          onClick={() => {
            setTab("custom");
            void loadCustomSources();
          }}
        >
          No-Code Source Builder <span className="n">{customList.length}</span>
        </button>
      </div>

      {tab === "custom" ? (
        <div style={{ display: "grid", gap: 18 }}>
          <div className="pan">
            <div className="ph">
              <h3>No-Code Custom OSINT Source Builder</h3>
              <span className="tag ok">SSRF-Protected · Live Sandbox</span>
            </div>
            <div className="pb" style={{ display: "grid", gap: 12 }}>
              <div className="g3" style={{ gap: 10 }}>
                <div className="field">
                  <span className="lbl">Source ID Slug</span>
                  <input className="in" value={csId} onChange={(e) => setCsId(e.target.value)} />
                </div>
                <div className="field">
                  <span className="lbl">Display Name</span>
                  <input className="in" value={csName} onChange={(e) => setCsName(e.target.value)} />
                </div>
                <div className="field">
                  <span className="lbl">Target Type</span>
                  <select
                    className="in"
                    value={csTargetType}
                    onChange={(e) => setCsTargetType(e.target.value)}
                  >
                    <option value="username">username</option>
                    <option value="email">email</option>
                    <option value="phone">phone</option>
                    <option value="web">web (domain)</option>
                    <option value="ip">ip</option>
                    <option value="name">name</option>
                  </select>
                </div>
              </div>
              <div className="field">
                <span className="lbl">URL Template (must include &#123;target&#125;)</span>
                <input className="in" value={csUrl} onChange={(e) => setCsUrl(e.target.value)} />
              </div>
              <div className="g3" style={{ gap: 10 }}>
                <div className="field">
                  <span className="lbl">Match Mode</span>
                  <select
                    className="in"
                    value={csMatchMode}
                    onChange={(e) =>
                      setCsMatchMode(
                        e.target.value as "status_200" | "json_key" | "regex" | "text_contains",
                      )
                    }
                  >
                    <option value="json_key">JSON Key / Dot-Path</option>
                    <option value="regex">Regex Match</option>
                    <option value="text_contains">Text Contains</option>
                    <option value="status_200">HTTP 200 Only</option>
                  </select>
                </div>
                <div className="field">
                  <span className="lbl">Match Expression (JSON path / Regex / Text)</span>
                  <input
                    className="in"
                    value={csMatchExpr}
                    onChange={(e) => setCsMatchExpr(e.target.value)}
                  />
                </div>
                <div className="field">
                  <span className="lbl">Soft-404 Absent Text (optional)</span>
                  <input
                    className="in"
                    placeholder="e.g. User not found"
                    value={csAbsent}
                    onChange={(e) => setCsAbsent(e.target.value)}
                  />
                </div>
              </div>
              <div className="g2" style={{ gap: 10 }}>
                <div className="field">
                  <span className="lbl">Extract Fields (key=json.path or key=re:pattern)</span>
                  <input
                    className="in"
                    value={csExtract}
                    onChange={(e) => setCsExtract(e.target.value)}
                  />
                </div>
                <div className="field">
                  <span className="lbl">Sandbox Sample Target</span>
                  <input
                    className="in"
                    value={csSample}
                    onChange={(e) => setCsSample(e.target.value)}
                  />
                </div>
              </div>
              <div className="row" style={{ gap: 10 }}>
                <button
                  type="button"
                  className="btn sm"
                  disabled={csBusy}
                  onClick={async () => {
                    setCsBusy(true);
                    try {
                      const res = await api.customSources.test(
                        {
                          id: csId,
                          name: csName,
                          target_type: csTargetType,
                          url_template: csUrl,
                          match_mode: csMatchMode,
                          match_expression: csMatchExpr,
                          absent_text: csAbsent,
                          extract_fields: parseExtractMap(csExtract),
                        },
                        csSample,
                      );
                      setCsTestOut(res);
                      onToast(
                        res.matched
                          ? `Sandbox matched in ${res.elapsed_ms}ms`
                          : `No match (${res.elapsed_ms}ms)`,
                      );
                    } catch (err) {
                      onToast(err instanceof Error ? err.message : "Test failed");
                    } finally {
                      setCsBusy(false);
                    }
                  }}
                >
                  Test Live
                </button>
                <button
                  type="button"
                  className="btn sm pri"
                  disabled={csBusy}
                  onClick={async () => {
                    setCsBusy(true);
                    try {
                      await api.customSources.save({
                        id: csId,
                        name: csName,
                        target_type: csTargetType,
                        url_template: csUrl,
                        match_mode: csMatchMode,
                        match_expression: csMatchExpr,
                        absent_text: csAbsent,
                        extract_fields: parseExtractMap(csExtract),
                        enabled: true,
                      });
                      await loadCustomSources();
                      await onRefresh();
                      onToast(`Saved & activated custom source '${csName}' in unified engine`);
                    } catch (err) {
                      onToast(err instanceof Error ? err.message : "Save failed");
                    } finally {
                      setCsBusy(false);
                    }
                  }}
                >
                  Save &amp; Register in Engine
                </button>
              </div>
              {csTestOut && (
                <div className="card" style={{ padding: 10, fontSize: 12 }}>
                  Result:{" "}
                  <span className={`tag ${csTestOut.matched ? "ok" : "warn"}`}>
                    {csTestOut.matched ? "MATCHED" : "NO MATCH"}
                  </span>{" "}
                  · {csTestOut.elapsed_ms}ms · <code>{csTestOut.url_tested}</code>
                  {csTestOut.findings.length > 0 && (
                    <pre style={{ marginTop: 8, overflow: "auto", maxHeight: 140 }}>
                      {JSON.stringify(csTestOut.findings[0]?.data || {}, null, 2)}
                    </pre>
                  )}
                </div>
              )}
            </div>
          </div>

          <div className="pan">
            <div className="ph">
              <h3>Saved Custom OSINT Sources</h3>
              <span className="tag">{customList.length} active</span>
            </div>
            <div className="tw">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Name</th>
                    <th>Target</th>
                    <th>Match Mode</th>
                    <th>URL Template</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {customList.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="mut">
                        No custom sources saved yet. Build and test one above to add it live to OpenTrace.
                      </td>
                    </tr>
                  ) : (
                    customList.map((cs) => (
                      <tr key={cs.id}>
                        <td className="m">{cs.id}</td>
                        <td>
                          <b>{cs.name}</b>
                        </td>
                        <td>
                          <span className="tag">{cs.target_type}</span>
                        </td>
                        <td>{cs.match_mode}</td>
                        <td className="m mut" style={{ fontSize: 12 }}>
                          {cs.url_template}
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn sm"
                            onClick={async () => {
                              try {
                                await api.customSources.remove(cs.id);
                                await loadCustomSources();
                                await onRefresh();
                                onToast(`Removed ${cs.id}`);
                              } catch (err) {
                                onToast(err instanceof Error ? err.message : "Delete failed");
                              }
                            }}
                          >
                            Delete
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : (
      <div className="pan">
        <div className="fb">
          <input
            className="in"
            id="sq"
            placeholder="Search sources by name, ID, domain or provider..."
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setPage(1);
            }}
          />
          <select
            className="in"
            id="scat"
            value={catFilter}
            onChange={(e) => {
              setCatFilter(e.target.value);
              setPage(1);
            }}
          >
            <option value="">All categories ({REFERENCE_CATEGORIES.length})</option>
            {REFERENCE_CATEGORIES.map((c) => (
              <option key={c.id} value={c.id}>
                {c.label}
              </option>
            ))}
          </select>
          {tab !== "direct" && (
            <select
              className="in"
              id="sst"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setPage(1);
              }}
            >
              <option value="">All statuses</option>
              <option value="active">active</option>
              <option value="degraded">degraded</option>
              <option value="disabled">disabled</option>
              <option value="missing_credentials">missing credentials</option>
              <option value="planned">planned</option>
            </select>
          )}
        </div>

        <div className="tw">
          <table>
            <thead id="shead">
              {tab === "reg" ? (
                <tr>
                  <th>Source</th>
                  <th>Category</th>
                  <th>Target</th>
                  <th>Access</th>
                  <th>Health</th>
                  <th>Enabled</th>
                </tr>
              ) : tab === "mod" ? (
                <tr>
                  <th>Module</th>
                  <th>Source</th>
                  <th>Targets</th>
                  <th>Status</th>
                  <th></th>
                </tr>
              ) : (
                <tr>
                  <th>Source</th>
                  <th>Category</th>
                  <th>Priority</th>
                  <th>Mode</th>
                  <th>Targets</th>
                </tr>
              )}
            </thead>
            <tbody id="sbody">
              {currentRows.length === 0 ? (
                <tr>
                  <td colSpan={6} className="mut" style={{ padding: 36, textAlign: "center" }}>
                    No {tab === "mod" ? "modules" : "sources"} match the current filters
                  </td>
                </tr>
              ) : tab === "reg" ? (
                filteredSources.slice(startIdx, startIdx + pageSize).map((s) => {
                  const refCat = mapToReferenceCategory(s.category, s.target_type);
                  const hState = s.health_state || (s.is_active ? "active" : "disabled");
                  const tagCls =
                    hState === "active"
                      ? "ok"
                      : hState === "degraded" || hState === "missing_credentials"
                      ? "warn"
                      : "";
                  const canToggle = hState !== "planned" && hState !== "unavailable";

                  return (
                    <tr key={s.id}>
                      <td>
                        <SourceFavicon
                          url={s.source_url}
                          name={s.name}
                          color={CATEGORY_COLOR_MAP[refCat] || "#2dd4bf"}
                          size={22}
                          showDomain
                        />
                      </td>
                      <td>
                        <span
                          className="cdot"
                          style={{ background: CATEGORY_COLOR_MAP[refCat] || "var(--ac)" }}
                        />
                        {refCat}
                        <small>{s.category}</small>
                      </td>
                      <td className="mut">{s.target_type}</td>
                      <td className="m mut" style={{ fontSize: 12 }}>
                        {s.access_type}
                      </td>
                      <td>
                        <span className={`tag ${tagCls}`}>{hState.replace(/_/g, " ")}</span>
                      </td>
                      <td>
                        <label className="tog" title={canToggle ? "Enable or disable source" : "Planned source"}>
                          <input
                            type="checkbox"
                            checked={Boolean(s.enabled ?? s.is_active)}
                            disabled={!canToggle || togglingId === s.id}
                            onChange={(e) => void handleToggle(s.id, e.target.checked)}
                          />
                          <i />
                        </label>
                      </td>
                    </tr>
                  );
                })
              ) : tab === "mod" ? (
                filteredModules.slice(startIdx, startIdx + pageSize).map((m) => {
                  const isOpen = expandedModId === m.id;
                  const statusLabel = !m.enabled
                    ? "disabled"
                    : m.requires_api_key && !m.is_configured
                    ? "missing credentials"
                    : m.implementation_status === "implemented"
                    ? "Implemented"
                    : m.implementation_status;
                  const statusCls = !m.enabled
                    ? ""
                    : m.requires_api_key && !m.is_configured
                    ? "warn"
                    : m.implementation_status === "implemented"
                    ? "ok"
                    : "warn";
                  return (
                    <React.Fragment key={m.id}>
                      <tr
                        className="click"
                        onClick={() => setExpandedModId(isOpen ? null : m.id)}
                      >
                        <td>
                          <code>{m.id}</code>
                          <small>v{m.version}</small>
                        </td>
                        <td>
                          <SourceFavicon
                            url={m.source}
                            name={m.name}
                            size={22}
                            showDomain
                          />
                        </td>
                        <td className="mut">{m.supported_targets.join(", ")}</td>
                        <td>
                          <span className={`tag ${statusCls}`}>{statusLabel}</span>
                        </td>
                        <td>
                          <Icon
                            name="chev"
                            className="dim"
                            style={{
                              transform: isOpen ? "rotate(90deg)" : undefined,
                              transition: "transform .15s",
                            }}
                          />
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="exp">
                          <td colSpan={5}>
                            <b style={{ color: "var(--ink)" }}>Known limitations &amp; boundaries</b>
                            <br />
                            {m.limitations && m.limitations.length > 0 ? (
                              m.limitations.join(" · ")
                            ) : (
                              <>
                                Public endpoint adapter ({m.access_type || "public_web"}). Returns{" "}
                                <code>blocked</code> or <code>rate_limited</code> instead of guessing
                                when upstream challenges automated access.
                              </>
                            )}
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              ) : (
                filteredDirect.slice(startIdx, startIdx + pageSize).map((d) => {
                  const refCat = mapToReferenceCategory(d.category, d.supported_input_types[0]);
                  return (
                    <tr key={d.id}>
                      <td>
                        <SourceFavicon
                          url={d.official_url}
                          name={d.source_name}
                          color={CATEGORY_COLOR_MAP[refCat] || "#2dd4bf"}
                          size={22}
                          showDomain
                        />
                      </td>
                      <td>
                        <span
                          className="cdot"
                          style={{ background: CATEGORY_COLOR_MAP[refCat] || "var(--ac)" }}
                        />
                        {d.category}
                      </td>
                      <td>
                        <span className={`tag ${d.priority === "P0" ? "ac" : ""}`}>
                          {d.priority}
                        </span>
                      </td>
                      <td className="m mut" style={{ fontSize: 12 }}>
                        {d.integration_mode}
                      </td>
                      <td className="mut">{d.supported_input_types.join(", ")}</td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="pg" id="spg">
          <span>
            {currentRows.length ? startIdx + 1 : 0}–
            {Math.min(startIdx + pageSize, currentRows.length)} of {currentRows.length}{" "}
            {tab === "mod" ? "modules" : "sources"}
          </span>
          <div className="b">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setPage(safePage - 1)}
            >
              ‹
            </button>
            {getPageButtons(safePage, totalPages).map((p, idx) =>
              p === "..." ? (
                <button key={`e-${idx}`} type="button" disabled>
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
      )}
    </section>
  );
}
