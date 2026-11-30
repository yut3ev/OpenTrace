import { useEffect, useMemo, useState } from "react";
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  Database,
  ExternalLink,
  Globe,
  KeyRound,
  Layers,
  Lock,
  RotateCcw,
  Search,
  Server,
  ShieldCheck,
} from "lucide-react";
import { api } from "../api/client";
import type { DirectSearchSource, DirectSearchSummary, GoSearchDetails, ManifestSource, PlatformStats } from "../types";

export function SourcesCatalog() {
  const [sources, setSources] = useState<ManifestSource[]>([]);
  const [stats, setStats] = useState<PlatformStats | null>(null);
  const [gosearch, setGosearch] = useState<GoSearchDetails | null>(null);
  const [togglingGosearch, setTogglingGosearch] = useState(false);
  const [loading, setLoading] = useState(true);

  // View Mode: Executable vs Curated 100-source Package
  const [viewMode, setViewMode] = useState<"executable" | "curated100">("executable");
  const [directSources, setDirectSources] = useState<DirectSearchSource[]>([]);
  const [directSummary, setDirectSummary] = useState<DirectSearchSummary | null>(null);
  const [curatedPriorityFilter, setCuratedPriorityFilter] = useState("all");
  const [curatedCategoryFilter, setCuratedCategoryFilter] = useState("all");

  // Filters & Search
  const [filterText, setFilterText] = useState("");
  const [targetFilter, setTargetFilter] = useState("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [providerFilter, setProviderFilter] = useState("all");
  const [sortBy, setSortBy] = useState("name");

  // Pagination
  const [currentPage, setCurrentPage] = useState(1);
  const [itemsPerPage, setItemsPerPage] = useState(48);

  useEffect(() => {
    void Promise.all([
      api.sources().then((data) => setSources(data)),
      api.stats().then((st) => setStats(st)).catch(() => undefined),
      api.gosearchDetails().then((gs) => setGosearch(gs)).catch(() => undefined),
      api.directSearch.sources().then((ds) => setDirectSources(ds)).catch(() => undefined),
      api.directSearch.summary().then((sum) => setDirectSummary(sum)).catch(() => undefined),
    ]).finally(() => setLoading(false));
  }, []);

  const handleToggleGosearch = async () => {
    if (!gosearch) return;
    setTogglingGosearch(true);
    try {
      const updated = await api.toggleGosearch(!gosearch.enabled);
      setGosearch(updated);
    } finally {
      setTogglingGosearch(false);
    }
  };

  const handleResetFilters = () => {
    setFilterText("");
    setTargetFilter("all");
    setCategoryFilter("all");
    setStatusFilter("all");
    setProviderFilter("all");
    setSortBy("name");
    setCurrentPage(1);
  };

  // Distinct metadata options
  const categories = useMemo(() => {
    return Array.from(new Set(sources.map((s) => s.category).filter(Boolean))).sort();
  }, [sources]);

  const providers = useMemo(() => {
    return Array.from(new Set(sources.map((s) => s.provider).filter(Boolean) as string[])).sort();
  }, [sources]);

  const targetTypes = useMemo(() => {
    const map: Record<string, number> = {};
    for (const s of sources) {
      const t = s.target_type || "unknown";
      map[t] = (map[t] || 0) + 1;
    }
    return map;
  }, [sources]);

  // Telemetry metrics
  const telemetry = useMemo(() => {
    const totalExecutable = sources.length;
    const operationalCount = sources.filter((s) => s.is_active || s.status === "implemented").length;
    const requiresKeyCount = sources.filter(
      (s) => s.access_type === "requires_api_key" || s.status === "requires_api_key"
    ).length;

    let canonicalCount = 0;
    if (stats?.category_coverage) {
      canonicalCount = Object.values(stats.category_coverage).reduce(
        (sum, cov) => sum + (cov.unique_sources || 0),
        0
      );
    }
    if (canonicalCount === 0) {
      canonicalCount = new Set(sources.map((s) => s.canonical_domain || s.name)).size;
    }

    return {
      totalExecutable,
      canonicalCount,
      operationalCount,
      requiresKeyCount,
    };
  }, [sources, stats]);

  // Filter & Sort
  const filtered = useMemo(() => {
    const text = filterText.toLowerCase().trim();

    const matches = sources.filter((s) => {
      if (targetFilter !== "all" && s.target_type.toLowerCase() !== targetFilter.toLowerCase()) {
        return false;
      }
      if (categoryFilter !== "all" && s.category.toLowerCase() !== categoryFilter.toLowerCase()) {
        return false;
      }
      if (providerFilter !== "all" && s.provider !== providerFilter) {
        return false;
      }
      if (statusFilter !== "all") {
        if (statusFilter === "active" && !s.is_active) return false;
        if (statusFilter === "implemented" && s.status !== "implemented" && !s.is_active) return false;
        if (statusFilter === "requires_api_key" && s.status !== "requires_api_key" && s.access_type !== "requires_api_key") return false;
        if (statusFilter === "planned" && s.status !== "planned") return false;
      }
      if (text) {
        const inName = s.name.toLowerCase().includes(text);
        const inId = s.id.toLowerCase().includes(text);
        const inDesc = s.description.toLowerCase().includes(text);
        const inDomain = s.canonical_domain ? s.canonical_domain.toLowerCase().includes(text) : false;
        const inUrl = s.source_url ? s.source_url.toLowerCase().includes(text) : false;
        const inProv = s.provider ? s.provider.toLowerCase().includes(text) : false;
        if (!inName && !inId && !inDesc && !inDomain && !inUrl && !inProv) {
          return false;
        }
      }
      return true;
    });

    matches.sort((a, b) => {
      if (sortBy === "name") {
        return a.name.localeCompare(b.name);
      }
      if (sortBy === "name_desc") {
        return b.name.localeCompare(a.name);
      }
      if (sortBy === "category") {
        return a.category.localeCompare(b.category) || a.name.localeCompare(b.name);
      }
      if (sortBy === "target") {
        return a.target_type.localeCompare(b.target_type) || a.name.localeCompare(b.name);
      }
      if (sortBy === "provider") {
        return (a.provider || "").localeCompare(b.provider || "") || a.name.localeCompare(b.name);
      }
      if (sortBy === "status") {
        return a.status.localeCompare(b.status) || a.name.localeCompare(b.name);
      }
      return 0;
    });

    return matches;
  }, [sources, filterText, targetFilter, categoryFilter, statusFilter, providerFilter, sortBy]);

  const filteredCurated = useMemo(() => {
    return directSources.filter((s) => {
      if (curatedPriorityFilter !== "all" && s.priority.toUpperCase() !== curatedPriorityFilter.toUpperCase()) {
        return false;
      }
      if (curatedCategoryFilter !== "all" && !s.category.toLowerCase().includes(curatedCategoryFilter.toLowerCase())) {
        return false;
      }
      if (filterText) {
        const text = filterText.toLowerCase();
        const inName = s.source_name.toLowerCase().includes(text);
        const inAdds = s.what_it_adds.toLowerCase().includes(text);
        const inNotes = s.safety_and_implementation_notes.toLowerCase().includes(text);
        if (!inName && !inAdds && !inNotes) return false;
      }
      return true;
    });
  }, [directSources, curatedPriorityFilter, curatedCategoryFilter, filterText]);

  // Reset page when filters change
  useEffect(() => {
    setCurrentPage(1);
  }, [filterText, targetFilter, categoryFilter, statusFilter, providerFilter, itemsPerPage]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / itemsPerPage));
  const safePage = Math.min(currentPage, totalPages);
  const startIndex = (safePage - 1) * itemsPerPage;
  const endIndex = Math.min(startIndex + itemsPerPage, filtered.length);
  const currentItems = filtered.slice(startIndex, endIndex);

  const isFiltered =
    filterText !== "" ||
    targetFilter !== "all" ||
    categoryFilter !== "all" ||
    statusFilter !== "all" ||
    providerFilter !== "all";

  return (
    <div className="panel" style={{ marginTop: "18px" }}>
      {/* Header and Mode Switcher */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: "12px",
          marginBottom: "18px",
        }}
      >
        <div className="sectionTitle" style={{ margin: 0 }}>
          <span className="number">SRC</span>
          <div>
            <h2>Public Source Registry & Coverage Catalog</h2>
            <p>
              {viewMode === "executable"
                ? `${sources.length.toLocaleString()} cataloged sources · Transparently separating operational adapters from roadmap definitions.`
                : `${directSources.length || 100} curated expansion sources · Manual direct-search, APIs, tools, datasets, and crawler targets.`}
            </p>
          </div>
        </div>

        <div
          style={{
            display: "flex",
            gap: "6px",
            background: "#161b22",
            padding: "4px",
            borderRadius: "8px",
            border: "1px solid #30363d",
          }}
        >
          <button
            type="button"
            onClick={() => setViewMode("executable")}
            style={{
              background: viewMode === "executable" ? "#21262d" : "transparent",
              color: viewMode === "executable" ? "#58a6ff" : "#8b949e",
              border: viewMode === "executable" ? "1px solid #388bfd" : "1px solid transparent",
              padding: "6px 12px",
              borderRadius: "6px",
              fontSize: "12px",
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            Executable Engine ({sources.length})
          </button>
          <button
            type="button"
            onClick={() => setViewMode("curated100")}
            style={{
              background: viewMode === "curated100" ? "#1f3a2b" : "transparent",
              color: viewMode === "curated100" ? "#3fb950" : "#8b949e",
              border: viewMode === "curated100" ? "1px solid #2ea043" : "1px solid transparent",
              padding: "6px 12px",
              borderRadius: "6px",
              fontSize: "12px",
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            100-Source Curated & Direct Search ({directSources.length || 100})
          </button>
        </div>
      </div>

      {viewMode === "curated100" ? (
        <div>
          {/* Curated Telemetry Summary */}
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
              gap: "12px",
              marginBottom: "18px",
            }}
          >
            <div style={{ background: "#161b22", border: "1px solid #30363d", borderRadius: "8px", padding: "14px" }}>
              <div style={{ color: "#58a6ff", fontSize: "0.8rem", fontWeight: "600" }}>TOTAL CURATED SOURCES</div>
              <div style={{ fontSize: "1.6rem", fontWeight: "700", color: "#f0f6fc", marginTop: "4px" }}>
                {directSummary?.total_curated_sources || directSources.length || 100}
              </div>
              <div style={{ fontSize: "0.75rem", color: "#8b949e", marginTop: "2px" }}>Complete expansion package</div>
            </div>
            <div style={{ background: "#161b22", border: "1px solid #30363d", borderRadius: "8px", padding: "14px" }}>
              <div style={{ color: "#3fb950", fontSize: "0.8rem", fontWeight: "600" }}>P0 CORE INTEGRATIONS</div>
              <div style={{ fontSize: "1.6rem", fontWeight: "700", color: "#3fb950", marginTop: "4px" }}>
                {directSummary?.p0_sources || 14}
              </div>
              <div style={{ fontSize: "0.75rem", color: "#8b949e", marginTop: "2px" }}>Primary engines & datasets</div>
            </div>
            <div style={{ background: "#161b22", border: "1px solid #30363d", borderRadius: "8px", padding: "14px" }}>
              <div style={{ color: "#f1b343", fontSize: "0.8rem", fontWeight: "600" }}>P1 ENRICHMENT & CTI</div>
              <div style={{ fontSize: "1.6rem", fontWeight: "700", color: "#f1b343", marginTop: "4px" }}>
                {directSummary?.p1_sources || 62}
              </div>
              <div style={{ fontSize: "0.75rem", color: "#8b949e", marginTop: "2px" }}>Specialized OSINT & threat APIs</div>
            </div>
            <div style={{ background: "#161b22", border: "1px solid #30363d", borderRadius: "8px", padding: "14px" }}>
              <div style={{ color: "#00f0ff", fontSize: "0.8rem", fontWeight: "600" }}>P2 DIRECT SEARCH / MANUAL</div>
              <div style={{ fontSize: "1.6rem", fontWeight: "700", color: "#00f0ff", marginTop: "4px" }}>
                {directSummary?.p2_direct_search || 23}
              </div>
              <div style={{ fontSize: "0.75rem", color: "#8b949e", marginTop: "2px" }}>Operator-facing portals</div>
            </div>
            <div style={{ background: "#161b22", border: "1px solid #30363d", borderRadius: "8px", padding: "14px" }}>
              <div style={{ color: "#f85149", fontSize: "0.8rem", fontWeight: "600" }}>POLICY REJECTED</div>
              <div style={{ fontSize: "1.6rem", fontWeight: "700", color: "#f85149", marginTop: "4px" }}>
                {directSummary?.rejected_sources || 1}
              </div>
              <div style={{ fontSize: "0.75rem", color: "#8b949e", marginTop: "2px" }}>Account enumeration disabled</div>
            </div>
          </div>

          {/* Transparent Notice */}
          <div
            style={{
              background: "#0d1117",
              border: "1px solid #388bfd",
              borderRadius: "6px",
              padding: "10px 14px",
              marginBottom: "16px",
              fontSize: "12px",
              color: "#c9d1d9",
              lineHeight: 1.5,
            }}
          >
            <strong>Note on Direct Search & Safe Intelligence:</strong> Direct search links open the official provider's search page in a new tab; they do not count as automated executions. Safe breach intelligence returns metadata, incident names, dates, and affected categories only — raw stolen credentials, stealer logs, and private messages are explicitly excluded.
          </div>

          {/* Filter Bar */}
          <div style={{ display: "flex", gap: "10px", flexWrap: "wrap", marginBottom: "16px", alignItems: "center" }}>
            <div style={{ position: "relative", flex: "1 1 240px" }}>
              <Search size={14} style={{ position: "absolute", left: "10px", top: "10px", color: "#8b949e" }} />
              <input
                type="text"
                placeholder="Search curated 100 sources..."
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                style={{
                  width: "100%",
                  padding: "8px 10px 8px 32px",
                  background: "#161b22",
                  border: "1px solid #30363d",
                  borderRadius: "6px",
                  color: "#f0f6fc",
                  fontSize: "13px",
                }}
              />
            </div>
            <select
              value={curatedPriorityFilter}
              onChange={(e) => setCuratedPriorityFilter(e.target.value)}
              style={{
                padding: "8px 12px",
                background: "#161b22",
                border: "1px solid #30363d",
                borderRadius: "6px",
                color: "#c9d1d9",
                fontSize: "13px",
              }}
            >
              <option value="all">All Priorities</option>
              <option value="P0">P0 Core Integrations</option>
              <option value="P1">P1 Enrichment & CTI</option>
              <option value="P2">P2 Direct Search</option>
              <option value="Reject">Rejected / Blocked</option>
            </select>
            <select
              value={curatedCategoryFilter}
              onChange={(e) => setCuratedCategoryFilter(e.target.value)}
              style={{
                padding: "8px 12px",
                background: "#161b22",
                border: "1px solid #30363d",
                borderRadius: "6px",
                color: "#c9d1d9",
                fontSize: "13px",
              }}
            >
              <option value="all">All Categories</option>
              <option value="Username">Username / SOCMINT</option>
              <option value="Email">Email / Breach / CTI</option>
              <option value="Domain">Domain / Search / Web Archive</option>
              <option value="Public Records">Public Records / Academic</option>
              <option value="Scraping">Scraping / Crawling</option>
            </select>
            <span style={{ fontSize: "12px", color: "#8b949e" }}>
              Showing {filteredCurated.length} of {directSources.length || 100} sources
            </span>
          </div>

          {/* Cards Grid */}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(310px, 1fr))", gap: "12px" }}>
            {filteredCurated.map((s) => (
              <div
                key={s.id}
                style={{
                  background: s.is_rejected ? "#1a0f0f" : "#161b22",
                  border: s.is_rejected ? "1px solid #da3633" : "1px solid #30363d",
                  borderRadius: "8px",
                  padding: "14px",
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "space-between",
                }}
              >
                <div>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "6px" }}>
                    <h3 style={{ margin: 0, fontSize: "15px", color: s.is_rejected ? "#f85149" : "#f0f6fc", fontWeight: 600 }}>
                      {s.source_name}
                    </h3>
                    <span
                      style={{
                        fontSize: "10px",
                        fontWeight: 700,
                        padding: "2px 6px",
                        borderRadius: "4px",
                        background:
                          s.priority === "P0"
                            ? "#1f3a2b"
                            : s.priority === "P1"
                            ? "#382400"
                            : s.is_rejected
                            ? "#3d1414"
                            : "#162b3a",
                        color:
                          s.priority === "P0"
                            ? "#3fb950"
                            : s.priority === "P1"
                            ? "#f1b343"
                            : s.is_rejected
                            ? "#f85149"
                            : "#58a6ff",
                        border:
                          s.priority === "P0"
                            ? "1px solid #2ea043"
                            : s.priority === "P1"
                            ? "1px solid #795400"
                            : s.is_rejected
                            ? "1px solid #da3633"
                            : "1px solid #388bfd",
                      }}
                    >
                      {s.priority}
                    </span>
                  </div>
                  <div style={{ fontSize: "11px", color: "#58a6ff", marginBottom: "6px" }}>{s.category}</div>
                  <p style={{ margin: "0 0 8px 0", fontSize: "12px", color: "#c9d1d9", lineHeight: 1.4 }}>
                    {s.what_it_adds}
                  </p>
                  <div style={{ fontSize: "11px", color: "#8b949e", marginBottom: "8px" }}>
                    <strong>Mode:</strong> {s.integration_mode} · <strong>Auth:</strong> {s.login_requirement}
                  </div>
                  {s.safety_and_implementation_notes && (
                    <div
                      style={{
                        fontSize: "10px",
                        color: s.is_rejected ? "#f85149" : "#8b949e",
                        background: "#0d1117",
                        padding: "6px 8px",
                        borderRadius: "4px",
                        border: "1px solid #21262d",
                        marginBottom: "10px",
                      }}
                    >
                      {s.safety_and_implementation_notes}
                    </div>
                  )}
                </div>

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: "8px" }}>
                  <span style={{ fontSize: "10px", color: "#8b949e" }}>
                    Targets: {s.supported_input_types.join(", ")}
                  </span>
                  {s.official_url && (
                    <a
                      href={s.official_url}
                      target="_blank"
                      rel="noopener noreferrer"
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: "4px",
                        fontSize: "11px",
                        color: s.is_rejected ? "#8b949e" : "#58a6ff",
                        textDecoration: "none",
                        padding: "4px 8px",
                        borderRadius: "4px",
                        background: "#21262d",
                        border: "1px solid #30363d",
                      }}
                    >
                      <ExternalLink size={11} /> Open Site
                    </a>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      ) : (
        <>
          {/* Telemetry Metrics Banner */}
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
              gap: "12px",
              marginBottom: "18px",
            }}
          >
            <div
          style={{
            background: "#161b22",
            border: "1px solid #30363d",
            borderRadius: "8px",
            padding: "14px 16px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "8px", color: "#58a6ff", fontSize: "0.8rem", fontWeight: "600" }}>
            <Database size={14} /> UNIQUE CANONICAL SOURCES
          </div>
          <div style={{ fontSize: "1.6rem", fontWeight: "700", color: "#f0f6fc", marginTop: "4px" }}>
            {telemetry.canonicalCount.toLocaleString()}
          </div>
          <div style={{ fontSize: "0.75rem", color: "#8b949e", marginTop: "2px" }}>
            Correlated public platforms & entities
          </div>
        </div>

        <div
          style={{
            background: "#161b22",
            border: "1px solid #30363d",
            borderRadius: "8px",
            padding: "14px 16px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "8px", color: "#3fb950", fontSize: "0.8rem", fontWeight: "600" }}>
            <Server size={14} /> EXECUTABLE MODULE CHECKS
          </div>
          <div style={{ fontSize: "1.6rem", fontWeight: "700", color: "#3fb950", marginTop: "4px" }}>
            {telemetry.totalExecutable.toLocaleString()}
          </div>
          <div style={{ fontSize: "0.75rem", color: "#8b949e", marginTop: "2px" }}>
            Active runnable source adapters
          </div>
        </div>

        <div
          style={{
            background: "#161b22",
            border: "1px solid #30363d",
            borderRadius: "8px",
            padding: "14px 16px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "8px", color: "#00f0ff", fontSize: "0.8rem", fontWeight: "600" }}>
            <ShieldCheck size={14} /> OPERATIONAL READY
          </div>
          <div style={{ fontSize: "1.6rem", fontWeight: "700", color: "#00f0ff", marginTop: "4px" }}>
            {telemetry.operationalCount.toLocaleString()}
          </div>
          <div style={{ fontSize: "0.75rem", color: "#8b949e", marginTop: "2px" }}>
            Zero-key public OSINT sources
          </div>
        </div>

        <div
          style={{
            background: "#161b22",
            border: "1px solid #30363d",
            borderRadius: "8px",
            padding: "14px 16px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "8px", color: "#d29922", fontSize: "0.8rem", fontWeight: "600" }}>
            <KeyRound size={14} /> REQUIRES CREDENTIALS
          </div>
          <div style={{ fontSize: "1.6rem", fontWeight: "700", color: "#d29922", marginTop: "4px" }}>
            {telemetry.requiresKeyCount.toLocaleString()}
          </div>
          <div style={{ fontSize: "0.75rem", color: "#8b949e", marginTop: "2px" }}>
            Optional authorized API key integrations
          </div>
        </div>
      </div>

      {/* Target Quick Filter Chips */}
      <div
        style={{
          display: "flex",
          gap: "8px",
          flexWrap: "wrap",
          marginBottom: "16px",
        }}
      >
        <button
          type="button"
          onClick={() => setTargetFilter("all")}
          style={{
            padding: "6px 12px",
            fontSize: "0.8rem",
            fontWeight: targetFilter === "all" ? "700" : "500",
            background: targetFilter === "all" ? "#00f0ff" : "#161b22",
            color: targetFilter === "all" ? "#0a0c10" : "#8b949e",
            border: "1px solid #30363d",
            borderRadius: "16px",
            cursor: "pointer",
          }}
        >
          All Targets ({sources.length})
        </button>

        {Object.entries(targetTypes).map(([t, count]) => {
          const isSelected = targetFilter.toLowerCase() === t.toLowerCase();
          const label =
            t === "username"
              ? "Username"
              : t === "email"
              ? "Email"
              : t === "phone"
              ? "Phone"
              : t === "name"
              ? "Full Name"
              : t === "web"
              ? "Domain / Web"
              : t === "ip"
              ? "IP Address"
              : t === "telegram"
              ? "Telegram"
              : t.toUpperCase();

          return (
            <button
              key={t}
              type="button"
              onClick={() => setTargetFilter(isSelected ? "all" : t)}
              style={{
                padding: "6px 12px",
                fontSize: "0.8rem",
                fontWeight: isSelected ? "700" : "500",
                background: isSelected ? "#00f0ff" : "#161b22",
                color: isSelected ? "#0a0c10" : "#c9d1d9",
                border: "1px solid #30363d",
                borderRadius: "16px",
                cursor: "pointer",
                transition: "all 0.15s ease",
              }}
            >
              {label} ({count})
            </button>
          );
        })}
      </div>

      {/* GoSearch Provider Card */}
      {gosearch && (
        <div
          style={{
            marginBottom: "16px",
            padding: "14px",
            borderRadius: "8px",
            border: "1px solid #30363d",
            background: "rgba(22, 27, 34, 0.7)",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
            <div>
              <strong>GoSearch External Username Engine</strong>{" "}
              <span style={{ opacity: 0.75, fontSize: "0.85rem" }}>
                (GPL-3.0 optional external binary · Pinned{" "}
                <code>{gosearch.pinned_version.slice(0, 12)}</code>)
              </span>
            </div>
            <button
              type="button"
              className="btn-secondary"
              disabled={togglingGosearch}
              onClick={() => void handleToggleGosearch()}
            >
              {gosearch.enabled ? "Disable GoSearch" : "Enable GoSearch"}
            </button>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: "8px", marginTop: "10px", fontSize: "0.85rem" }}>
            <div>
              <strong>Status:</strong> {gosearch.enabled ? (gosearch.installed ? "Installed & Enabled" : "Enabled (Binary Missing)") : "Disabled"}
            </div>
            <div>
              <strong>Go Toolchain:</strong> {gosearch.go_toolchain.installed ? `Go ${gosearch.go_toolchain.version}` : "Not installed"}
            </div>
            <div>
              <strong>Coverage:</strong> {gosearch.coverage.deterministic_checks}/{gosearch.coverage.total_upstream_definitions} deterministic ({gosearch.coverage.uncertain_definitions} uncertain)
            </div>
            <div>
              <strong>Last Run:</strong> {gosearch.last_run.status} ({gosearch.last_run.confirmed_profiles} confirmed, {gosearch.last_run.uncertain_matches} uncertain, {gosearch.last_run.duration_ms.toFixed(0)} ms)
            </div>
          </div>
          {gosearch.last_run.error_details && (
            <div style={{ marginTop: "8px", color: "#ff7b72", fontSize: "0.85rem" }}>
              Last error: {gosearch.last_run.error_details}
            </div>
          )}
        </div>
      )}

      {/* Filter and Search Bar */}
      <div
        style={{
          display: "flex",
          gap: "10px",
          marginBottom: "16px",
          flexWrap: "wrap",
          alignItems: "center",
        }}
      >
        <div style={{ position: "relative", flex: 2, minWidth: "220px" }}>
          <Search
            size={14}
            style={{
              position: "absolute",
              left: "10px",
              top: "50%",
              transform: "translateY(-50%)",
              color: "#6b7280",
            }}
          />
          <input
            type="text"
            placeholder="Search by name, ID, domain, provider, or keyword..."
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            style={{ paddingLeft: "32px", width: "100%", margin: 0 }}
          />
        </div>

        <select
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          style={{
            padding: "8px 12px",
            background: "#161b22",
            color: "#e6edf3",
            border: "1px solid #30363d",
            borderRadius: "6px",
            fontSize: "0.85rem",
          }}
        >
          <option value="all">All Categories ({categories.length})</option>
          {categories.map((c) => (
            <option key={c} value={c}>
              {c.toUpperCase()}
            </option>
          ))}
        </select>

        <select
          value={providerFilter}
          onChange={(e) => setProviderFilter(e.target.value)}
          style={{
            padding: "8px 12px",
            background: "#161b22",
            color: "#e6edf3",
            border: "1px solid #30363d",
            borderRadius: "6px",
            fontSize: "0.85rem",
          }}
        >
          <option value="all">All Providers ({providers.length})</option>
          {providers.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          style={{
            padding: "8px 12px",
            background: "#161b22",
            color: "#e6edf3",
            border: "1px solid #30363d",
            borderRadius: "6px",
            fontSize: "0.85rem",
          }}
        >
          <option value="all">All Statuses</option>
          <option value="active">Active & Running ({telemetry.operationalCount})</option>
          <option value="implemented">Implemented</option>
          <option value="requires_api_key">Requires API Key ({telemetry.requiresKeyCount})</option>
          <option value="planned">Planned Roadmap</option>
        </select>

        <select
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value)}
          style={{
            padding: "8px 12px",
            background: "#161b22",
            color: "#e6edf3",
            border: "1px solid #30363d",
            borderRadius: "6px",
            fontSize: "0.85rem",
          }}
        >
          <option value="name">Sort: Name (A-Z)</option>
          <option value="name_desc">Sort: Name (Z-A)</option>
          <option value="target">Sort: Target Type</option>
          <option value="category">Sort: Category</option>
          <option value="provider">Sort: Provider Engine</option>
          <option value="status">Sort: Status</option>
        </select>

        {isFiltered && (
          <button
            type="button"
            onClick={handleResetFilters}
            className="btn-secondary"
            style={{
              display: "flex",
              alignItems: "center",
              gap: "4px",
              padding: "7px 12px",
              fontSize: "0.85rem",
            }}
          >
            <RotateCcw size={12} /> Reset
          </button>
        )}
      </div>

      {/* Results Telemetry & Pagination Bar */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: "14px",
          padding: "6px 2px",
          borderBottom: "1px solid #21262d",
          fontSize: "0.85rem",
          color: "#8b949e",
          flexWrap: "wrap",
          gap: "8px",
        }}
      >
        <div>
          Showing <strong>{filtered.length === 0 ? 0 : startIndex + 1}–{endIndex}</strong> of{" "}
          <strong>{filtered.length.toLocaleString()}</strong> matching sources
          {isFiltered && ` (filtered from ${sources.length.toLocaleString()})`}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "4px" }}>
            <span style={{ fontSize: "0.8rem" }}>Per page:</span>
            <select
              value={itemsPerPage}
              onChange={(e) => setItemsPerPage(Number(e.target.value))}
              style={{
                padding: "3px 6px",
                background: "#161b22",
                color: "#c9d1d9",
                border: "1px solid #30363d",
                borderRadius: "4px",
                fontSize: "0.8rem",
              }}
            >
              <option value={24}>24</option>
              <option value={48}>48</option>
              <option value={96}>96</option>
            </select>
          </div>

          {totalPages > 1 && (
            <div style={{ display: "flex", alignItems: "center", gap: "4px" }}>
              <button
                type="button"
                className="btn-secondary"
                disabled={safePage <= 1}
                onClick={() => setCurrentPage(1)}
                style={{ padding: "4px 6px" }}
                title="First Page"
              >
                <ChevronsLeft size={14} />
              </button>
              <button
                type="button"
                className="btn-secondary"
                disabled={safePage <= 1}
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                style={{ padding: "4px 8px" }}
                title="Previous Page"
              >
                <ChevronLeft size={14} />
              </button>
              <span style={{ padding: "0 6px", fontSize: "0.85rem", color: "#c9d1d9" }}>
                {safePage} / {totalPages}
              </span>
              <button
                type="button"
                className="btn-secondary"
                disabled={safePage >= totalPages}
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                style={{ padding: "4px 8px" }}
                title="Next Page"
              >
                <ChevronRight size={14} />
              </button>
              <button
                type="button"
                className="btn-secondary"
                disabled={safePage >= totalPages}
                onClick={() => setCurrentPage(totalPages)}
                style={{ padding: "4px 6px" }}
                title="Last Page"
              >
                <ChevronsRight size={14} />
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Sources Grid */}
      {loading ? (
        <div style={{ padding: "40px", textAlign: "center", color: "#8b949e" }}>
          Loading canonical source registry & coverage catalog...
        </div>
      ) : filtered.length === 0 ? (
        <div
          style={{
            padding: "40px",
            textAlign: "center",
            background: "#0d1117",
            border: "1px dashed #30363d",
            borderRadius: "8px",
            color: "#8b949e",
          }}
        >
          <Search size={24} style={{ marginBottom: "8px", opacity: 0.6 }} />
          <div>No sources matched the selected filters.</div>
          <button
            type="button"
            className="btn-secondary"
            onClick={handleResetFilters}
            style={{ marginTop: "12px" }}
          >
            Reset Filters
          </button>
        </div>
      ) : (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fill, minmax(320px, 1fr))",
            gap: "12px",
          }}
        >
          {currentItems.map((s) => {
            const isOperational = s.is_active || s.status === "implemented";
            const requiresKey = s.status === "requires_api_key" || s.access_type === "requires_api_key";
            const statusBg = isOperational ? "#0e4429" : requiresKey ? "#4d3800" : "#21262d";
            const statusColor = isOperational ? "#3fb950" : requiresKey ? "#d29922" : "#8b949e";

            // Provider badge coloring
            const prov = s.provider || "OpenTrace Core";
            const provBg =
              prov === "WhatsMyName"
                ? "rgba(138, 43, 226, 0.15)"
                : prov === "GoSearch"
                ? "rgba(0, 240, 255, 0.12)"
                : prov === "Sherlock"
                ? "rgba(210, 153, 34, 0.15)"
                : prov === "Maigret"
                ? "rgba(235, 87, 87, 0.15)"
                : "rgba(56, 139, 253, 0.15)";
            const provColor =
              prov === "WhatsMyName"
                ? "#bc8cff"
                : prov === "GoSearch"
                ? "#00f0ff"
                : prov === "Sherlock"
                ? "#d29922"
                : prov === "Maigret"
                ? "#ff7b72"
                : "#58a6ff";

            return (
              <div
                key={s.id}
                style={{
                  background: "#0d1117",
                  border: "1px solid #30363d",
                  borderRadius: "8px",
                  padding: "14px",
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "space-between",
                  transition: "border-color 0.15s ease",
                }}
              >
                <div>
                  {/* Top metadata tags */}
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "flex-start",
                      marginBottom: "6px",
                      gap: "6px",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
                      <span
                        style={{
                          fontSize: "10px",
                          fontFamily: "monospace",
                          color: "#58a6ff",
                          background: "rgba(56, 139, 253, 0.1)",
                          padding: "2px 6px",
                          borderRadius: "4px",
                          textTransform: "uppercase",
                          fontWeight: "600",
                        }}
                      >
                        {s.target_type}
                      </span>

                      <span
                        style={{
                          fontSize: "10px",
                          fontFamily: "monospace",
                          color: provColor,
                          background: provBg,
                          padding: "2px 6px",
                          borderRadius: "4px",
                          fontWeight: "600",
                        }}
                      >
                        {prov}
                      </span>
                    </div>

                    <span
                      style={{
                        padding: "2px 8px",
                        borderRadius: "12px",
                        fontSize: "10px",
                        fontWeight: "600",
                        background: statusBg,
                        color: statusColor,
                        whiteSpace: "nowrap",
                      }}
                    >
                      {s.is_active ? "ACTIVE" : s.status.toUpperCase()}
                    </span>
                  </div>

                  {/* Title & Domain */}
                  <h4
                    style={{
                      margin: "4px 0 2px 0",
                      fontSize: "14px",
                      fontWeight: "600",
                      color: "#f0f6fc",
                      lineHeight: "1.3",
                    }}
                  >
                    {s.name}
                  </h4>

                  {(s.canonical_domain || s.source_url) && (
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "4px",
                        fontSize: "11px",
                        color: "#58a6ff",
                        marginBottom: "6px",
                      }}
                    >
                      <Globe size={11} />
                      {s.source_url ? (
                        <a
                          href={s.source_url}
                          target="_blank"
                          rel="noreferrer"
                          style={{
                            color: "#58a6ff",
                            textDecoration: "none",
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "2px",
                          }}
                        >
                          {s.canonical_domain || s.source_url.replace(/^https?:\/\//, "").slice(0, 32)}
                          <ExternalLink size={10} style={{ opacity: 0.7 }} />
                        </a>
                      ) : (
                        <span>{s.canonical_domain}</span>
                      )}
                    </div>
                  )}

                  {/* Description */}
                  <p
                    style={{
                      fontSize: "12px",
                      color: "#8b949e",
                      margin: "6px 0 10px 0",
                      lineHeight: "1.4",
                      display: "-webkit-box",
                      WebkitLineClamp: 3,
                      WebkitBoxOrient: "vertical",
                      overflow: "hidden",
                    }}
                  >
                    {s.description || "No description provided."}
                  </p>
                </div>

                {/* Footer metadata */}
                <div
                  style={{
                    borderTop: "1px solid #21262d",
                    paddingTop: "8px",
                    fontSize: "11px",
                    color: "#8b949e",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                  }}
                >
                  <span style={{ display: "flex", alignItems: "center", gap: "4px" }}>
                    {requiresKey ? (
                      <KeyRound size={12} color="#d29922" />
                    ) : s.access_type === "public_api" ? (
                      <Layers size={12} color="#58a6ff" />
                    ) : (
                      <Lock size={12} color="#8b949e" />
                    )}
                    {s.access_type || "public_web"}
                  </span>

                  {isOperational && (
                    <span
                      style={{
                        color: "#3fb950",
                        display: "flex",
                        alignItems: "center",
                        gap: "4px",
                        fontWeight: "500",
                      }}
                    >
                      <CheckCircle2 size={12} /> Ready
                    </span>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Bottom Pagination Bar */}
      {totalPages > 1 && (
        <div
          style={{
            display: "flex",
            justifyContent: "center",
            alignItems: "center",
            marginTop: "20px",
            gap: "8px",
          }}
        >
          <button
            type="button"
            className="btn-secondary"
            disabled={safePage <= 1}
            onClick={() => setCurrentPage(1)}
            style={{ padding: "6px 10px" }}
          >
            <ChevronsLeft size={14} /> First
          </button>
          <button
            type="button"
            className="btn-secondary"
            disabled={safePage <= 1}
            onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
            style={{ padding: "6px 12px" }}
          >
            <ChevronLeft size={14} /> Prev
          </button>
          <span style={{ padding: "0 10px", fontSize: "0.85rem", color: "#c9d1d9" }}>
            Page <strong>{safePage}</strong> of <strong>{totalPages}</strong>
          </span>
          <button
            type="button"
            className="btn-secondary"
            disabled={safePage >= totalPages}
            onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
            style={{ padding: "6px 12px" }}
          >
            Next <ChevronRight size={14} />
          </button>
          <button
            type="button"
            className="btn-secondary"
            disabled={safePage >= totalPages}
            onClick={() => setCurrentPage(totalPages)}
            style={{ padding: "6px 10px" }}
          >
            Last <ChevronsRight size={14} />
          </button>
        </div>
      )}
      </>
      )}
    </div>
  );
}
