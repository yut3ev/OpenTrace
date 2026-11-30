import React, { useEffect, useMemo, useState } from "react";
import { api, authStorage } from "../api/client";
import type {
  BreachIncident,
  BreachProvider,
  BreachSearch,
  BreachSearchType,
  PasswordKAnonResponse,
  ProviderAvailability,
  SearchExecutionState,
} from "../types";

const SEARCH_TYPE_OPTIONS: Array<{
  value: BreachSearchType;
  label: string;
  placeholder: string;
  helper: string;
}> = [
  {
    value: "email",
    label: "Email Address",
    placeholder: "e.g. analyst@example.com",
    helper: "Queries compatible breach catalogs (XposedOrNot, Hudson Rock, LeakCheck, WhatBreach, HIBP, etc.).",
  },
  {
    value: "username",
    label: "Username",
    placeholder: "e.g. johndoe_sec",
    helper: "Queries providers supporting username breach & infostealer compromise metadata (Hudson Rock, LeakCheck, etc.).",
  },
  {
    value: "name",
    label: "Full Name",
    placeholder: "e.g. Jane Doe",
    helper: "Heuristic only — name matches are never treated as confirmed identity.",
  },
  {
    value: "phone",
    label: "Phone Number (E.164)",
    placeholder: "e.g. +14155552671",
    helper: "Normalized to international E.164 format before querying compatible providers.",
  },
  {
    value: "ip",
    label: "IP Address (IPv4 / IPv6)",
    placeholder: "e.g. 93.184.216.34",
    helper: "Public IPs only. Distinguishes reputation vs breach-reported IP metadata (Hudson Rock, IntelX).",
  },
  {
    value: "domain",
    label: "Domain (Authorized Only)",
    placeholder: "e.g. example.org",
    helper: "Requires explicit operator authorization for organizational domain assessment.",
  },
];

export const BreachIntelligence: React.FC = () => {
  const [searchType, setSearchType] = useState<BreachSearchType>("email");
  const [query, setQuery] = useState("");
  const [domainAuthorized, setDomainAuthorized] = useState(false);
  const [authorizationPurpose, setAuthorizationPurpose] = useState("");
  const [providers, setProviders] = useState<BreachProvider[]>([]);
  const [recentSearches, setRecentSearches] = useState<BreachSearch[]>([]);
  const [activeSearch, setActiveSearch] = useState<BreachSearch | null>(null);
  const [expandedIncidentId, setExpandedIncidentId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [executionState, setExecutionState] = useState<SearchExecutionState>("idle");
  const [error, setError] = useState<string | null>(null);

  const [pwInput, setPwInput] = useState("");
  const [pwLoading, setPwLoading] = useState(false);
  const [pwResult, setPwResult] = useState<PasswordKAnonResponse | null>(null);
  const [pwError, setPwError] = useState<string | null>(null);

  const currentTypeMeta = useMemo(
    () => SEARCH_TYPE_OPTIONS.find((o) => o.value === searchType) ?? SEARCH_TYPE_OPTIONS[0],
    [searchType]
  );

  const eligibleProviders = useMemo(() => {
    return providers.filter((p) => p.supported_search_types.includes(searchType));
  }, [providers, searchType]);

  const operationalProviders = useMemo(() => {
    return eligibleProviders.filter(
      (p) => p.availability === "operational" || p.availability === "configured"
    );
  }, [eligibleProviders]);

  const loadInitial = async () => {
    try {
      const [provList, history] = await Promise.all([
        api.breach.providers(),
        api.breach.listSearches(10),
      ]);
      setProviders(provList);
      setRecentSearches(history);
    } catch {
      // Non-fatal on initial load if unauthenticated
    }
  };

  useEffect(() => {
    void loadInitial();
  }, []);

  const handleSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!query.trim()) {
      setError("Please enter a target value to search.");
      return;
    }
    if (searchType === "domain" && !domainAuthorized) {
      setError("Domain breach assessment requires explicit operator authorization.");
      return;
    }
    setExecutionState("validating");
    setLoading(true);
    try {
      setExecutionState("running");
      const result = await api.breach.search({
        query: query.trim(),
        search_type: searchType,
        domain_authorized: searchType === "domain" ? domainAuthorized : false,
        authorization_purpose:
          searchType === "domain" && authorizationPurpose.trim()
            ? authorizationPurpose.trim()
            : undefined,
      });
      setActiveSearch(result);
      setExpandedIncidentId(result.incidents[0]?.incident_id ?? null);
      setExecutionState(
        result.execution_state ||
          (result.incidents.length > 0
            ? "completed_found"
            : result.successful_providers > 0
            ? "completed_no_exposure"
            : "completed_all_failed")
      );
      const history = await api.breach.listSearches(10);
      setRecentSearches(history);
    } catch (err) {
      setExecutionState("completed_all_failed");
      setError(err instanceof Error ? err.message : "Breach search failed.");
    } finally {
      setLoading(false);
    }
  };

  const handlePasswordCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwError(null);
    setPwResult(null);
    if (!pwInput) {
      setPwError("Enter a password to check via Keccak-512 k-anonymity.");
      return;
    }
    setPwLoading(true);
    try {
      const res = await api.breach.checkPassword(pwInput);
      setPwResult(res);
      setPwInput("");
    } catch (err) {
      setPwError(err instanceof Error ? err.message : "Password check failed.");
    } finally {
      setPwLoading(false);
    }
  };

  const handleExport = async (fmt: "json" | "csv" | "html") => {
    if (!activeSearch) return;
    const url = api.breach.exportUrl(activeSearch.search_id, fmt);
    const token = authStorage.getToken();
    const res = await fetch(url, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) return;
    const text = await res.text();
    if (fmt === "html") {
      const w = window.open("", "_blank", "noopener,noreferrer");
      if (w) {
        w.document.open();
        w.document.write(text);
        w.document.close();
      }
      return;
    }
    const blob = new Blob([text], {
      type: fmt === "csv" ? "text/csv;charset=utf-8" : "application/json;charset=utf-8",
    });
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = `breach_${activeSearch.search_id}.${fmt}`;
    a.click();
    URL.revokeObjectURL(objUrl);
  };

  const timelineIncidents: BreachIncident[] = useMemo(() => {
    if (!activeSearch) return [];
    return [...activeSearch.incidents].sort((a, b) =>
      (b.incident_date || "").localeCompare(a.incident_date || "")
    );
  }, [activeSearch]);

  const renderAvailabilityBadge = (avail: ProviderAvailability) => {
    switch (avail) {
      case "operational":
      case "configured":
        return (
          <span
            className="badge badge-success"
            style={{
              background: "rgba(16,185,129,0.2)",
              color: "#10b981",
              padding: "0.2rem 0.5rem",
              borderRadius: 4,
              fontSize: "0.8rem",
              fontWeight: 600,
            }}
          >
            Operational
          </span>
        );
      case "missing_api_key":
        return (
          <span
            className="badge badge-warning"
            style={{
              background: "rgba(245,158,11,0.2)",
              color: "#f59e0b",
              padding: "0.2rem 0.5rem",
              borderRadius: 4,
              fontSize: "0.8rem",
              fontWeight: 600,
            }}
          >
            Missing API Key
          </span>
        );
      case "invalid_api_key":
        return (
          <span
            className="badge badge-danger"
            style={{
              background: "rgba(239,68,68,0.2)",
              color: "#ef4444",
              padding: "0.2rem 0.5rem",
              borderRadius: 4,
              fontSize: "0.8rem",
              fontWeight: 600,
            }}
          >
            Invalid API Key
          </span>
        );
      case "rate_limited":
        return (
          <span
            className="badge badge-warning"
            style={{
              background: "rgba(249,115,22,0.2)",
              color: "#f97316",
              padding: "0.2rem 0.5rem",
              borderRadius: 4,
              fontSize: "0.8rem",
              fontWeight: 600,
            }}
          >
            Rate Limited
          </span>
        );
      case "unavailable":
      case "temporarily_unavailable":
        return (
          <span
            className="badge"
            style={{
              background: "rgba(107,114,128,0.2)",
              color: "#9ca3af",
              padding: "0.2rem 0.5rem",
              borderRadius: 4,
              fontSize: "0.8rem",
              fontWeight: 600,
            }}
          >
            Unavailable
          </span>
        );
      case "disabled":
        return (
          <span
            className="badge"
            style={{
              background: "rgba(107,114,128,0.2)",
              color: "#6b7280",
              padding: "0.2rem 0.5rem",
              borderRadius: 4,
              fontSize: "0.8rem",
            }}
          >
            Disabled
          </span>
        );
      case "configuration_error":
        return (
          <span
            className="badge badge-danger"
            style={{
              background: "rgba(239,68,68,0.2)",
              color: "#ef4444",
              padding: "0.2rem 0.5rem",
              borderRadius: 4,
              fontSize: "0.8rem",
              fontWeight: 600,
            }}
          >
            Configuration Error
          </span>
        );
      default:
        return (
          <span
            className="badge"
            style={{
              background: "rgba(107,114,128,0.2)",
              color: "#9ca3af",
              padding: "0.2rem 0.5rem",
              borderRadius: 4,
              fontSize: "0.8rem",
            }}
          >
            {avail}
          </span>
        );
    }
  };

  const renderStateBanner = (state: SearchExecutionState, search: BreachSearch) => {
    switch (state) {
      case "completed_found":
        return (
          <div
            style={{
              padding: "0.75rem 1rem",
              background: "rgba(16,185,129,0.15)",
              borderLeft: "4px solid #10b981",
              borderRadius: 4,
              marginBottom: "1rem",
            }}
          >
            <strong>Completed — Findings Found:</strong> Identified {search.incidents.length} deduplicated breach incident(s) across {search.successful_providers} responding provider(s).
          </div>
        );
      case "completed_no_exposure":
        return (
          <div
            style={{
              padding: "0.75rem 1rem",
              background: "rgba(59,130,246,0.15)",
              borderLeft: "4px solid #3b82f6",
              borderRadius: 4,
              marginBottom: "1rem",
            }}
          >
            <strong>Completed — No Exposure Found:</strong> All {search.successful_providers} eligible provider(s) completed checks successfully. No exposure or compromise records were found for this target.
          </div>
        );
      case "completed_no_compatible":
        return (
          <div
            style={{
              padding: "0.75rem 1rem",
              background: "rgba(245,158,11,0.15)",
              borderLeft: "4px solid #f59e0b",
              borderRadius: 4,
              marginBottom: "1rem",
            }}
          >
            <strong>Completed — No Compatible Providers:</strong> No active provider supports this search type without missing credentials.
          </div>
        );
      case "completed_all_failed":
        return (
          <div
            style={{
              padding: "0.75rem 1rem",
              background: "rgba(239,68,68,0.15)",
              borderLeft: "4px solid #ef4444",
              borderRadius: 4,
              marginBottom: "1rem",
            }}
          >
            <strong>Completed — All Providers Failed:</strong> All queried providers returned errors or timeouts. Unable to determine exposure.
          </div>
        );
      case "completed_rate_limited":
        return (
          <div
            style={{
              padding: "0.75rem 1rem",
              background: "rgba(249,115,22,0.15)",
              borderLeft: "4px solid #f97316",
              borderRadius: 4,
              marginBottom: "1rem",
            }}
          >
            <strong>Completed — Rate Limited:</strong> Provider request quotas exceeded. Please retry after the cooldown period.
          </div>
        );
      case "partial":
        return (
          <div
            style={{
              padding: "0.75rem 1rem",
              background: "rgba(245,158,11,0.15)",
              borderLeft: "4px solid #f59e0b",
              borderRadius: 4,
              marginBottom: "1rem",
            }}
          >
            <strong>Partial Results:</strong> Responding providers returned {search.incidents.length} incident(s), while {search.failed_providers} provider(s) were rate-limited or timed out.
          </div>
        );
      default:
        return null;
    }
  };

  return (
    <section className="page-container" style={{ maxWidth: 1200, margin: "0 auto", padding: "1.5rem" }}>
      <header style={{ marginBottom: "1.5rem" }}>
        <h1 style={{ margin: 0, fontSize: "1.75rem" }}>Breach Intelligence &amp; Exposure Analysis</h1>
        <p style={{ opacity: 0.8, marginTop: "0.4rem" }}>
          Metadata-only exposure correlation across configured breach intelligence providers. Never stores or displays raw credentials, hashes, or session tokens.
        </p>
      </header>

      {/* Search Form */}
      <div className="panel-card" style={{ padding: "1.25rem", marginBottom: "1.25rem" }}>
        <form onSubmit={handleSearch} style={{ display: "grid", gap: "1rem" }}>
          <div style={{ display: "grid", gridTemplateColumns: "220px 1fr auto", gap: "0.75rem", alignItems: "end" }}>
            <div>
              <label htmlFor="breach-search-type" style={{ display: "block", fontSize: "0.85rem", marginBottom: 4 }}>
                Search Type
              </label>
              <select
                id="breach-search-type"
                value={searchType}
                onChange={(e) => setSearchType(e.target.value as BreachSearchType)}
                style={{ width: "100%", padding: "0.55rem" }}
              >
                {SEARCH_TYPE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="breach-query-input" style={{ display: "block", fontSize: "0.85rem", marginBottom: 4 }}>
                Target Identifier
              </label>
              <input
                id="breach-query-input"
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={currentTypeMeta.placeholder}
                style={{ width: "100%", padding: "0.55rem" }}
              />
            </div>
            <button type="submit" className="btn-primary" disabled={loading} style={{ padding: "0.6rem 1.25rem" }}>
              {loading ? "Searching..." : "Run Exposure Search"}
            </button>
          </div>

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: "0.85rem", opacity: 0.85, flexWrap: "wrap", gap: "0.5rem" }}>
            <div>{currentTypeMeta.helper}</div>
            <div style={{ fontWeight: 600 }}>
              Eligible providers: {eligibleProviders.length} ({operationalProviders.length} operational)
            </div>
          </div>

          {searchType === "domain" && (
            <div style={{ padding: "0.75rem", border: "1px solid rgba(255,180,0,0.4)", borderRadius: 6 }}>
              <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", fontWeight: 600 }}>
                <input
                  type="checkbox"
                  checked={domainAuthorized}
                  onChange={(e) => setDomainAuthorized(e.target.checked)}
                />
                I confirm I am authorized to assess breach exposure for this domain.
              </label>
              <input
                type="text"
                value={authorizationPurpose}
                onChange={(e) => setAuthorizationPurpose(e.target.value)}
                placeholder="Authorization purpose / ticket reference (optional)"
                style={{ width: "100%", marginTop: "0.5rem", padding: "0.45rem" }}
              />
            </div>
          )}

          {error && (
            <div style={{ color: "#ff6b6b", fontWeight: 500 }} role="alert">
              {error}
            </div>
          )}
        </form>
      </div>

      {/* Results Area */}
      {activeSearch && (
        <div style={{ display: "grid", gap: "1.25rem", marginBottom: "1.5rem" }}>
          {/* Search & Exposure Overview */}
          <div className="panel-card" style={{ padding: "1.25rem" }}>
            {renderStateBanner(executionState, activeSearch)}

            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem" }}>
              <div>
                <h2 style={{ margin: 0, fontSize: "1.2rem" }}>
                  Exposure Overview — <code>{activeSearch.masked_query}</code> ({activeSearch.search_type})
                </h2>
                <div style={{ fontSize: "0.85rem", opacity: 0.75, marginTop: 4 }}>
                  Search ID: {activeSearch.search_id} | Scope: {activeSearch.authorization_scope}
                  {activeSearch.ip_version ? ` | IPv${activeSearch.ip_version}` : ""}
                </div>
              </div>
              <div style={{ display: "flex", gap: "0.5rem" }}>
                <button type="button" className="btn-secondary" onClick={() => void handleExport("json")}>
                  Export JSON
                </button>
                <button type="button" className="btn-secondary" onClick={() => void handleExport("csv")}>
                  Export CSV
                </button>
                <button type="button" className="btn-secondary" onClick={() => void handleExport("html")}>
                  Print / HTML Report
                </button>
              </div>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))", gap: "0.75rem", marginTop: "1rem" }}>
              <div style={{ padding: "0.75rem", background: "rgba(255,255,255,0.04)", borderRadius: 6 }}>
                <div style={{ fontSize: "0.8rem", opacity: 0.7 }}>Deduplicated Incidents</div>
                <div style={{ fontSize: "1.5rem", fontWeight: 700 }}>{activeSearch.incidents.length}</div>
              </div>
              <div style={{ padding: "0.75rem", background: "rgba(255,255,255,0.04)", borderRadius: 6 }}>
                <div style={{ fontSize: "0.8rem", opacity: 0.7 }}>Raw Findings</div>
                <div style={{ fontSize: "1.5rem", fontWeight: 700 }}>{activeSearch.findings.length}</div>
              </div>
              <div style={{ padding: "0.75rem", background: "rgba(255,255,255,0.04)", borderRadius: 6 }}>
                <div style={{ fontSize: "0.8rem", opacity: 0.7 }}>Providers Succeeded</div>
                <div style={{ fontSize: "1.5rem", fontWeight: 700 }}>{activeSearch.successful_providers}</div>
              </div>
              <div style={{ padding: "0.75rem", background: "rgba(255,255,255,0.04)", borderRadius: 6 }}>
                <div style={{ fontSize: "0.8rem", opacity: 0.7 }}>Providers Failed/Limited</div>
                <div style={{ fontSize: "1.5rem", fontWeight: 700 }}>{activeSearch.failed_providers}</div>
              </div>
            </div>

            {activeSearch.warnings.length > 0 && (
              <div style={{ marginTop: "1rem", padding: "0.75rem", background: "rgba(255,193,7,0.12)", borderRadius: 6 }}>
                {activeSearch.warnings.map((w, idx) => (
                  <div key={idx} style={{ fontSize: "0.9rem" }}>
                    Warning: {w}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Expandable Breach Details */}
          <div className="panel-card" style={{ padding: "1.25rem" }}>
            <h3 style={{ marginTop: 0 }}>Deduplicated Breach Incidents</h3>
            {activeSearch.incidents.length === 0 ? (
              <p style={{ opacity: 0.75 }}>
                {activeSearch.successful_providers > 0
                  ? "No breach exposure records identified across responding providers."
                  : "Unable to confirm exposure status — all eligible providers were skipped or failed."}
              </p>
            ) : (
              <div style={{ display: "grid", gap: "0.6rem" }}>
                {activeSearch.incidents.map((inc) => {
                  const isOpen = expandedIncidentId === inc.incident_id;
                  return (
                    <div
                      key={inc.incident_id}
                      style={{ border: "1px solid rgba(255,255,255,0.12)", borderRadius: 6, padding: "0.75rem" }}
                    >
                      <div
                        style={{ display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer" }}
                        onClick={() => setExpandedIncidentId(isOpen ? null : inc.incident_id)}
                      >
                        <div>
                          <strong>{inc.breach_name}</strong>{" "}
                          {inc.affected_domain && <span style={{ opacity: 0.75 }}>({inc.affected_domain})</span>}
                        </div>
                        <div style={{ display: "flex", gap: "0.5rem", fontSize: "0.85rem" }}>
                          <span>{inc.incident_date || "Date unknown"}</span>
                          <span className="badge">{inc.verification_status}</span>
                          <span className="badge">confidence: {inc.confidence}</span>
                        </div>
                      </div>
                      {isOpen && (
                        <div style={{ marginTop: "0.75rem", fontSize: "0.9rem", borderTop: "1px solid rgba(255,255,255,0.08)", paddingTop: "0.6rem" }}>
                          <div>
                            <strong>Exposed Categories:</strong>{" "}
                            {inc.exposed_data_categories.length > 0
                              ? inc.exposed_data_categories.join(", ")
                              : "Metadata not specified"}
                          </div>
                          {inc.reported_record_count !== null && inc.reported_record_count !== undefined && (
                            <div>
                              <strong>Reported Record Count:</strong> {inc.reported_record_count.toLocaleString()}
                            </div>
                          )}
                          <div style={{ marginTop: "0.4rem" }}>
                            <strong>Sources:</strong>{" "}
                            {inc.source_references.map((r) => r.provider_name).join(", ")}
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Timeline */}
          {timelineIncidents.length > 0 && (
            <div className="panel-card" style={{ padding: "1.25rem" }}>
              <h3 style={{ marginTop: 0 }}>Exposure Timeline</h3>
              <ul style={{ margin: 0, paddingLeft: "1.2rem" }}>
                {timelineIncidents.map((inc) => (
                  <li key={`tl-${inc.incident_id}`} style={{ marginBottom: "0.35rem" }}>
                    <strong>{inc.incident_date || "Unknown date"}</strong> — {inc.breach_name} ({inc.confidence} confidence)
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Provider Diagnostics */}
          <div className="panel-card" style={{ padding: "1.25rem" }}>
            <h3 style={{ marginTop: 0 }}>Provider Execution &amp; Diagnostics</h3>
            <table className="data-table" style={{ width: "100%" }}>
              <thead>
                <tr>
                  <th>Provider</th>
                  <th>Search Type</th>
                  <th>Status</th>
                  <th>Availability</th>
                  <th>Findings</th>
                  <th>Latency</th>
                  <th>Details / Reason</th>
                </tr>
              </thead>
              <tbody>
                {activeSearch.provider_runs.map((run) => (
                  <tr key={run.provider_id}>
                    <td><strong>{run.provider_name}</strong></td>
                    <td><code>{activeSearch.search_type}</code></td>
                    <td>
                      <span className={`badge ${run.status === "succeeded" ? "badge-success" : run.status === "no_match" ? "badge-info" : run.status === "skipped" ? "badge-warning" : "badge-danger"}`}>
                        {run.status}
                      </span>
                    </td>
                    <td>{renderAvailabilityBadge(run.availability)}</td>
                    <td>{run.findings_count}</td>
                    <td>{run.duration_ms.toFixed(1)} ms</td>
                    <td>{run.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* K-Anonymity Password Check */}
      <div className="panel-card" style={{ padding: "1.25rem", marginBottom: "1.25rem" }}>
        <h3 style={{ marginTop: 0 }}>Password Exposure Check (K-Anonymity Keccak-512)</h3>
        <p style={{ fontSize: "0.85rem", opacity: 0.8 }}>
          Only the first 10 hex characters of the SHA3 Keccak-512 digest are transmitted to XposedOrNot. Plaintext passwords are never logged, stored, or transmitted over the wire.
        </p>
        <form onSubmit={handlePasswordCheck} style={{ display: "flex", gap: "0.75rem", alignItems: "center" }}>
          <input
            type="password"
            value={pwInput}
            onChange={(e) => setPwInput(e.target.value)}
            placeholder="Enter password to test exposure anonymously..."
            style={{ flex: 1, padding: "0.55rem" }}
          />
          <button type="submit" className="btn-secondary" disabled={pwLoading}>
            {pwLoading ? "Checking..." : "Check K-Anonymity"}
          </button>
        </form>
        {pwError && <div style={{ color: "#ff6b6b", marginTop: "0.5rem" }}>{pwError}</div>}
        {pwResult && (
          <div style={{ marginTop: "0.75rem", fontSize: "0.9rem" }}>
            <strong>Algorithm:</strong> <code>{pwResult.algorithm || "keccak_512_k_anon"}</code> |{" "}
            <strong>Exposed:</strong> {pwResult.exposed ? `Yes (${pwResult.count.toLocaleString()} sightings)` : "No"} |{" "}
            <strong>Prefix Sent:</strong> <code>{pwResult.prefix_sent}</code>
            {pwResult.char && <span> | <strong>Complexity:</strong> <code>{pwResult.char}</code></span>}
          </div>
        )}
      </div>

      {/* Provider Capability Matrix */}
      <div className="panel-card" style={{ padding: "1.25rem", marginBottom: "1.25rem" }}>
        <h3 style={{ marginTop: 0 }}>Provider Capability &amp; Key Matrix</h3>
        <table className="data-table" style={{ width: "100%" }}>
          <thead>
            <tr>
              <th>Provider</th>
              <th>Supported Types</th>
              <th>Status</th>
              <th>API Key</th>
              <th>Pricing / Notes</th>
            </tr>
          </thead>
          <tbody>
            {providers.map((p) => (
              <tr key={p.provider_id}>
                <td><strong>{p.name}</strong></td>
                <td>{p.supported_search_types.join(", ")}</td>
                <td>{renderAvailabilityBadge(p.availability)}</td>
                <td>
                  {p.requires_api_key
                    ? p.env_key_name
                      ? `Requires ${p.env_key_name}`
                      : "API Key Required"
                    : "Not required (Free)"}
                </td>
                <td>{p.pricing_note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Recent Searches */}
      {recentSearches.length > 0 && (
        <div className="panel-card" style={{ padding: "1.25rem" }}>
          <h3 style={{ marginTop: 0 }}>Recent Breach Searches</h3>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem" }}>
            {recentSearches.map((s) => (
              <button
                key={s.search_id}
                type="button"
                className="btn-secondary"
                onClick={() => {
                  setActiveSearch(s);
                  setExpandedIncidentId(s.incidents[0]?.incident_id ?? null);
                  setExecutionState(
                    (s.execution_state as SearchExecutionState) ||
                      (s.incidents.length > 0 ? "completed_found" : "completed_no_exposure")
                  );
                }}
              >
                {s.masked_query} ({s.search_type}) — {s.incidents.length} incidents
              </button>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};
