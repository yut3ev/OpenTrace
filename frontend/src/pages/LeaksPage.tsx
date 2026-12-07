import { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import { Icon } from "../components/Icons";
import type {
  BreachProvider,
  BreachSearch,
  BreachSearchType,
  ExposureFinding,
  PasswordKAnonResponse,
} from "../types";
import {
  buildStandaloneHtmlReport,
  downloadTextFile,
  escapeHtml,
  getPageButtons,
} from "../utils/reference";

const SEARCH_TYPES: Array<{
  id: BreachSearchType;
  label: string;
  placeholder: string;
}> = [
  { id: "email", label: "Email", placeholder: "name@example.org" },
  { id: "username", label: "Username", placeholder: "torvalds" },
  { id: "name", label: "Full name", placeholder: "Ada Lovelace" },
  { id: "phone", label: "Phone", placeholder: "+14155552671" },
  { id: "domain", label: "Domain", placeholder: "example.org" },
  { id: "ip", label: "IP", placeholder: "203.0.113.42" },
];

export interface LeaksPageProps {
  onToast: (msg: string) => void;
}

export function LeaksPage({ onToast }: LeaksPageProps) {
  const [searchType, setSearchType] = useState<BreachSearchType>("email");
  const [query, setQuery] = useState("");
  const [providers, setProviders] = useState<BreachProvider[]>([]);
  const [selectedProviders, setSelectedProviders] = useState<Set<string>>(
    new Set()
  );
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<BreachSearch | null>(null);
  const [recentSearches, setRecentSearches] = useState<BreachSearch[]>([]);
  const [page, setPage] = useState(1);
  const [selectedFinding, setSelectedFinding] =
    useState<ExposureFinding | null>(null);

  // k-anonymity password check
  const [showPwdCheck, setShowPwdCheck] = useState(false);
  const [pwdCandidate, setPwdCandidate] = useState("");
  const [pwdResult, setPwdResult] = useState<PasswordKAnonResponse | null>(
    null
  );
  const [pwdLoading, setPwdLoading] = useState(false);

  // Threat-Intel Source Directory (148 sources: 56 ransomware + 92 breach + infostealer families)
  const [threatDir, setThreatDir] = useState<Awaited<
    ReturnType<typeof api.cti.threatDirectory>
  > | null>(null);
  const [dirKind, setDirKind] = useState<"all" | "ransomware" | "breach">(
    "all"
  );
  const [dirQuery, setDirQuery] = useState("");
  const [dirShowAll, setDirShowAll] = useState(false);

  useEffect(() => {
    api.breach
      .providers()
      .then((list) => {
        setProviders(list);
        setSelectedProviders(
          new Set(list.filter((p) => p.enabled).map((p) => p.provider_id))
        );
      })
      .catch(() => {
        // ignore
      });
    api.breach
      .listSearches(10)
      .then((list) => setRecentSearches(list))
      .catch(() => {
        // ignore
      });
    api.cti
      .threatDirectory("all", "", 200)
      .then((data) => setThreatDir(data))
      .catch(() => {
        // ignore
      });
  }, []);

  const filteredDirectorySources = useMemo(() => {
    if (!threatDir) return [];
    const needle = dirQuery.trim().toLowerCase();
    return threatDir.sources.filter((s) => {
      if (dirKind !== "all" && s.kind !== dirKind) return false;
      if (
        needle &&
        !s.name.toLowerCase().includes(needle) &&
        !s.slug.toLowerCase().includes(needle)
      ) {
        return false;
      }
      return true;
    });
  }, [threatDir, dirKind, dirQuery]);

  const compatibleProviders = useMemo(
    () =>
      providers.filter((p) => p.supported_search_types.includes(searchType)),
    [providers, searchType]
  );

  const toggleProvider = (id: string) => {
    setSelectedProviders((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleSearch = async () => {
    const q = query.trim();
    if (!q) {
      onToast("Enter an identifier to check");
      return;
    }
    const chosen = compatibleProviders
      .map((p) => p.provider_id)
      .filter((id) => selectedProviders.has(id));
    if (compatibleProviders.length > 0 && chosen.length === 0) {
      onToast("Select at least one compatible source");
      return;
    }
    setLoading(true);
    setPage(1);
    setSelectedFinding(null);
    try {
      const res = await api.breach.search({
        query: q,
        search_type: searchType,
        providers: chosen.length > 0 ? chosen : undefined,
      });
      setResult(res);
      setRecentSearches((prev) => [
        res,
        ...prev.filter((x) => x.search_id !== res.search_id),
      ]);
      onToast(
        `Exposure check completed: ${res.findings.length} finding(s) across ${res.providers_queried} providers`
      );
    } catch (err) {
      onToast((err as Error).message || "Exposure check failed");
    } finally {
      setLoading(false);
    }
  };

  const handlePasswordCheck = async () => {
    if (!pwdCandidate) return;
    setPwdLoading(true);
    try {
      const res = await api.breach.checkPassword(pwdCandidate);
      setPwdResult(res);
    } catch (err) {
      onToast((err as Error).message || "Password check failed");
    } finally {
      setPwdLoading(false);
    }
  };

  const analytics = useMemo(() => {
    if (!result) return null;
    const rows = result.findings || [];
    const dataClasses: Record<string, number> = {};
    const byYear: Record<string, number> = {};
    let highCount = 0;

    rows.forEach((r) => {
      const sev = (r.risk_classification || "").toLowerCase();
      if (sev === "high" || sev === "critical") highCount++;
      r.exposed_data_categories.forEach((c) => {
        dataClasses[c] = (dataClasses[c] || 0) + 1;
      });
      const year = (r.incident_date || r.indexed_date || r.retrieved_at || "")
        .slice(0, 4);
      if (/^\d{4}$/.test(year)) {
        byYear[year] = (byYear[year] || 0) + 1;
      }
    });

    const score =
      rows.length === 0
        ? 0
        : Math.min(98, Math.round(rows.length * 10 + highCount * 16));
    const level = score > 66 ? "High" : score > 36 ? "Moderate" : "Low";
    const color =
      score > 66 ? "var(--bad)" : score > 36 ? "var(--warn)" : "var(--ok)";

    return {
      rows,
      highCount,
      score,
      level,
      color,
      dataClasses,
      maxClass: Math.max(...Object.values(dataClasses), 1),
      byYear,
      maxYear: Math.max(...Object.values(byYear), 1),
    };
  }, [result]);

  const pageSize = 6;
  const totalPages = analytics
    ? Math.max(1, Math.ceil(analytics.rows.length / pageSize))
    : 1;
  const safePage = Math.min(page, totalPages);
  const pageRows = analytics
    ? analytics.rows.slice((safePage - 1) * pageSize, safePage * pageSize)
    : [];

  const handleExportCsv = () => {
    if (!result) return;
    const lines = [
      "provider,breach_name,date,data_classes,verification_status,risk",
      ...result.findings.map((r) =>
        [
          r.provider_name,
          r.breach_name,
          r.incident_date || r.indexed_date || "",
          `"${r.exposed_data_categories.join("; ")}"`,
          r.verification_status,
          r.risk_classification || r.confidence,
        ].join(",")
      ),
    ];
    downloadTextFile(
      `leaks-${result.masked_query.replace(/\W+/g, "_")}.csv`,
      "text/csv",
      lines.join("\n")
    );
    onToast("CSV exported");
  };

  const handleExportHtml = () => {
    if (!result || !analytics) return;
    const body = `
      <h2>Summary</h2>
      <div class="k">
        <div><b>${analytics.rows.length}</b>Exposures</div>
        <div><b>${analytics.highCount}</b>High risk</div>
        <div><b>${analytics.score}</b>Risk score</div>
      </div>
      <h2>Exposures</h2>
      <table><tr><th>Provider</th><th>Breach</th><th>Date</th><th>Data classes</th><th>Status</th></tr>
        ${analytics.rows
          .map(
            (r) =>
              `<tr><td>${escapeHtml(r.provider_name)}</td><td>${escapeHtml(
                r.breach_name
              )}</td><td class="m">${escapeHtml(
                r.incident_date || r.indexed_date || "—"
              )}</td><td>${r.exposed_data_categories
                .map((c) => `<span class="t">${escapeHtml(c)}</span>`)
                .join("")}</td><td>${escapeHtml(r.verification_status)}</td></tr>`
          )
          .join("")}
      </table>
    `;
    downloadTextFile(
      "leaks-report.html",
      "text/html",
      buildStandaloneHtmlReport(
        `Leak exposure: ${result.masked_query}`,
        `${result.search_type.toUpperCase()} search · risk ${analytics.score}/100 (${analytics.level})`,
        body
      )
    );
    onToast("HTML report downloaded");
  };

  const circumference = 2 * Math.PI * 52;

  return (
    <section className="view on" id="v-leaks">
      <div className="ph2">
        <div>
          <span className="lbl" style={{ color: "var(--ac)" }}>
            LEAK &amp; EXPOSURE CHECK · METADATA ONLY
          </span>
          <h1 style={{ marginTop: 8 }}>Leaks</h1>
          <p>
            Find where an identifier appears in public breach, paste, and
            threat-intel sources. Credential values are never displayed.
          </p>
        </div>
        <button
          type="button"
          className="btn sm"
          onClick={() => setShowPwdCheck((s) => !s)}
        >
          <Icon name="lock" />{" "}
          {showPwdCheck ? "Hide password check" : "k-Anonymity Password Check"}
        </button>
      </div>

      {showPwdCheck && (
        <div className="pan" style={{ marginBottom: 22 }}>
          <div className="ph">
            <h3>k-Anonymity Password Exposure Check</h3>
            <span className="tag ac">SHA-1 5-char prefix only</span>
          </div>
          <div className="pb">
            <div className="row" style={{ gap: 12, flexWrap: "wrap" }}>
              <input
                type="password"
                className="in"
                style={{ flex: 1, minWidth: 220 }}
                value={pwdCandidate}
                onChange={(e) => setPwdCandidate(e.target.value)}
                placeholder="Enter password to check locally via k-anonymity"
              />
              <button
                type="button"
                className="btn pri"
                disabled={pwdLoading || !pwdCandidate}
                onClick={() => void handlePasswordCheck()}
              >
                {pwdLoading ? "Checking..." : "Check hash prefix"}
              </button>
            </div>
            {pwdResult && (
              <div
                className={`note ${pwdResult.exposed ? "warn" : "ok"}`}
                style={{ marginTop: 14 }}
              >
                {pwdResult.exposed
                  ? `Prefix ${pwdResult.prefix_sent} matched ${pwdResult.count.toLocaleString()} known breach occurrences.`
                  : `Prefix ${pwdResult.prefix_sent} returned 0 known breach occurrences.`}
              </div>
            )}
          </div>
        </div>
      )}

      <div className="pan">
        <div className="pb">
          <div className="field">
            <span className="lbl">Search type</span>
            <div
              className="seg"
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(6,1fr)",
              }}
            >
              {SEARCH_TYPES.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  className={searchType === t.id ? "on" : ""}
                  onClick={() => setSearchType(t.id)}
                >
                  {t.label}
                </button>
              ))}
            </div>
          </div>

          <div className="field">
            <span className="lbl">Identifier</span>
            <input
              className="in"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void handleSearch();
              }}
              placeholder={
                SEARCH_TYPES.find((t) => t.id === searchType)?.placeholder
              }
            />
          </div>

          <div className="field">
            <span className="lbl">Sources</span>
            <div className="chips">
              {compatibleProviders.length === 0 ? (
                <span className="mut" style={{ fontSize: 13 }}>
                  No providers registered for {searchType}.
                </span>
              ) : (
                compatibleProviders.map((p) => (
                  <button
                    key={p.provider_id}
                    type="button"
                    className={`chip ${
                      selectedProviders.has(p.provider_id) ? "on" : ""
                    }`}
                    onClick={() => toggleProvider(p.provider_id)}
                  >
                    {p.name}
                    {p.requires_api_key &&
                      p.availability === "missing_api_key" &&
                      " (key needed)"}
                  </button>
                ))
              )}
            </div>
          </div>

          <button
            type="button"
            className="btn pri"
            style={{ padding: "14px 26px" }}
            disabled={loading}
            onClick={() => void handleSearch()}
          >
            <Icon name="search" />
            {loading ? "Checking..." : "Check exposure"}
          </button>
        </div>
      </div>

      <div className="mt">
        {!result || !analytics ? (
          <div className="pan">
            <div className="empty">
              <div className="ib">
                <Icon name="unlock" />
              </div>
              <h3>Check exposure in public leak sources</h3>
              <p>
                Search an email, username, full name, phone, domain, or IP.
                Results list which public leak and paste sources mention it and
                which data classes were exposed. Secrets are never displayed.
              </p>
            </div>
          </div>
        ) : (
          <>
            <div className="gm">
              <div className="pan">
                <div
                  className="pb row"
                  style={{ gap: 30, alignItems: "center", flexWrap: "wrap" }}
                >
                  <svg width="132" height="132" viewBox="0 0 132 132">
                    <circle
                      cx="66"
                      cy="66"
                      r="52"
                      fill="none"
                      stroke="#1a1f29"
                      strokeWidth="12"
                    />
                    <circle
                      cx="66"
                      cy="66"
                      r="52"
                      fill="none"
                      stroke={analytics.color}
                      strokeWidth="12"
                      strokeDasharray={`${
                        (analytics.score / 100) * circumference
                      } ${circumference}`}
                      transform="rotate(-90 66 66)"
                      style={{ transition: "stroke-dasharray 1s" }}
                    />
                    <text
                      x="66"
                      y="70"
                      textAnchor="middle"
                      fill="#eef2f6"
                      fontSize="30"
                      fontWeight="800"
                    >
                      {analytics.score}
                    </text>
                    <text
                      x="66"
                      y="88"
                      textAnchor="middle"
                      fill="#6c7686"
                      fontSize="9"
                      fontFamily="JetBrains Mono"
                      letterSpacing="1.4"
                    >
                      RISK
                    </text>
                  </svg>

                  <div style={{ flex: 1, minWidth: 220 }}>
                    <span className="lbl">EXPOSURE LEVEL</span>
                    <h2
                      style={{
                        fontSize: 30,
                        color: analytics.color,
                        letterSpacing: "-.02em",
                        margin: "6px 0",
                      }}
                    >
                      {analytics.level}
                    </h2>
                    <p className="mut" style={{ fontSize: 14 }}>
                      <b className="m" style={{ color: "var(--ink)" }}>
                        {result.masked_query}
                      </b>{" "}
                      returned{" "}
                      <b style={{ color: "var(--ink)" }}>
                        {analytics.rows.length}
                      </b>{" "}
                      {result.search_type === "ip" ? "listings" : "exposures"}
                      {analytics.highCount > 0
                        ? `, ${analytics.highCount} high severity`
                        : ""}
                      .
                    </p>
                  </div>

                  <div className="row">
                    <button
                      type="button"
                      className="btn"
                      onClick={handleExportCsv}
                    >
                      <Icon name="download" /> CSV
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

              <div className="pan">
                <div className="ph">
                  <h3>Recommended actions</h3>
                </div>
                <div className="pb">
                  <ul className="recs">
                    {(result.search_type === "ip"
                      ? [
                          "Check whether the address is shared or dynamic",
                          "Review firewall logs for the listed activity",
                          "Request delisting if the host was cleaned",
                        ]
                      : [
                          "Change reused passwords and enable 2FA",
                          "Rotate any API keys linked to the account",
                          "Watch for phishing that uses the exposed data",
                        ]
                    ).map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>

            <div className="pan mt">
              <div className="ph">
                <h3>Provider Execution Status</h3>
                <span className="tag">
                  {result.successful_providers} / {result.providers_queried} queried
                </span>
              </div>
              <div className="tw">
                <table>
                  <thead>
                    <tr>
                      <th>Provider</th>
                      <th>Status</th>
                      <th>Findings</th>
                      <th>Latency</th>
                      <th>Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(result.provider_runs || []).map((pr) => (
                      <tr key={pr.provider_id}>
                        <td>
                          <b>{pr.provider_name}</b>
                        </td>
                        <td>
                          <span
                            className={`tag ${
                              pr.status === "succeeded"
                                ? "ok"
                                : pr.status === "error" ||
                                    pr.status === "rate_limited"
                                  ? "bad"
                                  : pr.status === "skipped"
                                    ? "warn"
                                    : ""
                            }`}
                          >
                            {pr.status}
                          </span>
                        </td>
                        <td className="m">{pr.findings_count}</td>
                        <td className="m mut">
                          {pr.duration_ms > 0 ? `${Math.round(pr.duration_ms)} ms` : "—"}
                        </td>
                        <td className="mut" style={{ fontSize: 12 }}>
                          {pr.reason}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="g2 mt">
              <div className="pan">
                <div className="ph">
                  <h3>Exposed data classes</h3>
                </div>
                <div className="pb">
                  <div className="hb">
                    {Object.keys(analytics.dataClasses).length === 0 ? (
                      <span className="mut" style={{ fontSize: 13 }}>
                        No exposed data classes reported.
                      </span>
                    ) : (
                      Object.entries(analytics.dataClasses)
                        .sort((a, b) => b[1] - a[1])
                        .map(([k, v]) => (
                          <div
                            key={k}
                            style={{ gridTemplateColumns: "150px 1fr 30px" }}
                          >
                            <span>{k}</span>
                            <div className="bar">
                              <i
                                style={{
                                  background: "var(--vi)",
                                  width: `${(v / analytics.maxClass) * 100}%`,
                                }}
                              />
                            </div>
                            <em>{v}</em>
                          </div>
                        ))
                    )}
                  </div>
                </div>
              </div>

              <div className="pan">
                <div className="ph">
                  <h3>By year</h3>
                </div>
                <div className="pb">
                  {Object.keys(analytics.byYear).length === 0 ? (
                    <span className="mut" style={{ fontSize: 13 }}>
                      No dated incidents reported.
                    </span>
                  ) : (
                    <div className="yb">
                      {Object.entries(analytics.byYear)
                        .sort()
                        .map(([y, v]) => (
                          <div key={y}>
                            <i
                              style={{
                                height: `${
                                  (v / analytics.maxYear) * 90 + 6
                                }px`,
                              }}
                            />
                            <span>{y}</span>
                          </div>
                        ))}
                    </div>
                  )}
                </div>
              </div>
            </div>

            <div className="pan mt">
              <div className="ph">
                <h3>
                  {result.search_type === "ip" ? "Listings" : "Exposures"}
                </h3>
                <span className="tag">{analytics.rows.length}</span>
              </div>
              <div className="tw">
                <table>
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Name</th>
                      <th>Date</th>
                      <th>Data classes</th>
                      <th>Status</th>
                      <th>Risk</th>
                    </tr>
                  </thead>
                  <tbody>
                    {pageRows.length === 0 ? (
                      <tr>
                        <td
                          colSpan={6}
                          className="mut"
                          style={{ textAlign: "center", padding: 28 }}
                        >
                          No exposures reported by the queried providers.
                        </td>
                      </tr>
                    ) : (
                      pageRows.map((r) => (
                        <tr
                          key={r.finding_id}
                          className="click"
                          onClick={() => setSelectedFinding(r)}
                        >
                          <td className="mut">{r.provider_name}</td>
                          <td>
                            <b>{r.breach_name}</b>
                          </td>
                          <td className="m mut" style={{ fontSize: 12 }}>
                            {(
                              r.incident_date ||
                              r.indexed_date ||
                              r.retrieved_at
                            ).slice(0, 10)}
                          </td>
                          <td>
                            {r.exposed_data_categories.slice(0, 3).map((c) => (
                              <span
                                key={c}
                                className="tag"
                                style={{ margin: 1 }}
                              >
                                {c}
                              </span>
                            ))}
                          </td>
                          <td className="m" style={{ fontSize: 12 }}>
                            {r.verification_status}
                          </td>
                          <td>
                            <span
                              className={`tag ${
                                (r.risk_classification || "").toLowerCase() ===
                                "high"
                                  ? "bad"
                                  : (
                                        r.risk_classification || ""
                                      ).toLowerCase() === "medium"
                                    ? "warn"
                                    : "ok"
                              }`}
                            >
                              {r.risk_classification || r.confidence}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
              {analytics.rows.length > pageSize && (
                <div className="pg">
                  <span>
                    Showing {(safePage - 1) * pageSize + 1}–
                    {Math.min(safePage * pageSize, analytics.rows.length)} of{" "}
                    {analytics.rows.length} exposures
                  </span>
                  <div className="pgb">
                    <button
                      type="button"
                      disabled={safePage <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                    >
                      Prev
                    </button>
                    {getPageButtons(safePage, totalPages).map((b, i) =>
                      b === "..." ? (
                        <span key={`le-${i}`} className="dim">
                          …
                        </span>
                      ) : (
                        <button
                          key={b}
                          type="button"
                          className={safePage === b ? "on" : ""}
                          onClick={() => setPage(b)}
                        >
                          {b}
                        </button>
                      )
                    )}
                    <button
                      type="button"
                      disabled={safePage >= totalPages}
                      onClick={() =>
                        setPage((p) => Math.min(totalPages, p + 1))
                      }
                    >
                      Next
                    </button>
                  </div>
                </div>
              )}
            </div>

            {selectedFinding && (
              <div className="pan mt">
                <div className="ph">
                  <h3>{selectedFinding.breach_name}</h3>
                  <button
                    type="button"
                    className="btn sm ghost"
                    onClick={() => setSelectedFinding(null)}
                  >
                    Close
                  </button>
                </div>
                <div className="pb">
                  <dl className="kv">
                    <dt>Provider</dt>
                    <dd>{selectedFinding.provider_name}</dd>
                    <dt>Domain</dt>
                    <dd className="m">{selectedFinding.affected_domain || "—"}</dd>
                    <dt>Date</dt>
                    <dd className="m">
                      {selectedFinding.incident_date ||
                        selectedFinding.indexed_date ||
                        "—"}
                    </dd>
                    <dt>Records</dt>
                    <dd>
                      {selectedFinding.reported_record_count?.toLocaleString() ||
                        "—"}
                    </dd>
                    <dt>Verification</dt>
                    <dd>{selectedFinding.verification_status}</dd>
                    {selectedFinding.source_reference && (
                      <>
                        <dt>Reference</dt>
                        <dd className="m" style={{ fontSize: 12 }}>
                          <a
                            href={selectedFinding.source_reference}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {selectedFinding.source_reference}
                          </a>
                        </dd>
                      </>
                    )}
                  </dl>
                  <p className="mut" style={{ fontSize: 13, marginTop: 14 }}>
                    Credential values are never shown. Metadata indicates only
                    which data classes were reported in the incident.
                  </p>
                </div>
              </div>
            )}
          </>
        )}

        {recentSearches.length > 0 && (
          <div className="pan mt">
            <div className="ph">
              <h3>Recent leak checks</h3>
            </div>
            <div className="pb" style={{ paddingTop: 6, paddingBottom: 6 }}>
              {recentSearches.slice(0, 5).map((s) => (
                <div
                  key={s.search_id}
                  className="act click"
                  onClick={() => {
                    setResult(s);
                    setPage(1);
                  }}
                >
                  <div>
                    <b className="m">{s.masked_query}</b>
                    <small>
                      {s.search_type} · {s.findings.length} finding(s)
                    </small>
                  </div>
                  <span className="tag">{s.status}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {threatDir && (
          <div className="pan mt">
            <div className="ph">
              <div>
                <h3>Threat-Intel Source Directory</h3>
                <span className="mut" style={{ fontSize: 12 }}>
                  {threatDir.summary.total_sources} indexed sources ·{" "}
                  {threatDir.summary.ransomware_groups.count} Ransomware groups ·{" "}
                  {threatDir.summary.breach_channels.count} Breach channels ·{" "}
                  {threatDir.summary.infostealer_logs.families.length}{" "}
                  Infostealer families
                </span>
              </div>
              <span className="tag ac">Reference &amp; Correlation Catalog</span>
            </div>
            <div className="pb">
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                  gap: 12,
                  marginBottom: 16,
                }}
              >
                <div
                  style={{
                    border: "1px solid var(--bd)",
                    borderRadius: 10,
                    padding: 14,
                    background: "var(--bg2)",
                  }}
                >
                  <span className="lbl" style={{ color: "var(--bad)" }}>
                    RANSOMWARE LEAK SITES
                  </span>
                  <div style={{ fontSize: 22, fontWeight: 700, marginTop: 6 }}>
                    {threatDir.summary.ransomware_groups.count} groups
                  </div>
                  <div className="mut" style={{ fontSize: 12, marginTop: 4 }}>
                    {threatDir.summary.ransomware_groups.leaks_indexed.toLocaleString()}{" "}
                    leaks · 10.7B records ·{" "}
                    {threatDir.summary.ransomware_groups.countries} countries
                  </div>
                </div>
                <div
                  style={{
                    border: "1px solid var(--bd)",
                    borderRadius: 10,
                    padding: 14,
                    background: "var(--bg2)",
                  }}
                >
                  <span className="lbl" style={{ color: "var(--warn)" }}>
                    BREACH CHANNELS
                  </span>
                  <div style={{ fontSize: 22, fontWeight: 700, marginTop: 6 }}>
                    {threatDir.summary.breach_channels.count} channels
                  </div>
                  <div className="mut" style={{ fontSize: 12, marginTop: 4 }}>
                    {threatDir.summary.breach_channels.datasets_indexed.toLocaleString()}{" "}
                    datasets · 94.3B records ·{" "}
                    {threatDir.summary.breach_channels.countries} countries
                  </div>
                </div>
                <div
                  style={{
                    border: "1px solid var(--bd)",
                    borderRadius: 10,
                    padding: 14,
                    background: "var(--bg2)",
                  }}
                >
                  <span className="lbl" style={{ color: "var(--ac)" }}>
                    INFOSTEALER LOGS (METADATA)
                  </span>
                  <div style={{ fontSize: 22, fontWeight: 700, marginTop: 6 }}>
                    172.4M machines
                  </div>
                  <div className="mut" style={{ fontSize: 12, marginTop: 4 }}>
                    402.5M creds (redacted) · 1.8M TG sessions · 131,891 wallets
                  </div>
                </div>
              </div>

              <div
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  gap: 6,
                  marginBottom: 14,
                  alignItems: "center",
                }}
              >
                <span className="lbl" style={{ marginRight: 6 }}>
                  Infostealer Families:
                </span>
                {threatDir.summary.infostealer_logs.families.map((fam) => (
                  <span
                    key={fam.family}
                    className="tag"
                    title={fam.focus}
                  >
                    {fam.family}
                  </span>
                ))}
              </div>

              <div className="note" style={{ marginBottom: 14, fontSize: 12 }}>
                {threatDir.summary.transparency_note}
              </div>

              <div
                className="row"
                style={{
                  gap: 10,
                  marginBottom: 12,
                  flexWrap: "wrap",
                  alignItems: "center",
                }}
              >
                <input
                  className="in"
                  style={{ flex: 1, minWidth: 200 }}
                  value={dirQuery}
                  onChange={(e) => {
                    setDirQuery(e.target.value);
                    setDirShowAll(false);
                  }}
                  placeholder="Filter 148 sources by name or slug (e.g. play, akira, lockbit, durov)..."
                />
                <div className="seg" style={{ display: "flex" }}>
                  <button
                    type="button"
                    className={dirKind === "all" ? "on" : ""}
                    onClick={() => {
                      setDirKind("all");
                      setDirShowAll(false);
                    }}
                  >
                    All ({threatDir.summary.total_sources})
                  </button>
                  <button
                    type="button"
                    className={dirKind === "ransomware" ? "on" : ""}
                    onClick={() => {
                      setDirKind("ransomware");
                      setDirShowAll(false);
                    }}
                  >
                    Ransomware ({threatDir.summary.ransomware_groups.count})
                  </button>
                  <button
                    type="button"
                    className={dirKind === "breach" ? "on" : ""}
                    onClick={() => {
                      setDirKind("breach");
                      setDirShowAll(false);
                    }}
                  >
                    Breach ({threatDir.summary.breach_channels.count})
                  </button>
                </div>
              </div>

              <div style={{ overflowX: "auto", maxHeight: 420, overflowY: "auto" }}>
                <table className="tbl">
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Kind</th>
                      <th>Leaks / Datasets</th>
                      <th>Records</th>
                      <th>First seen</th>
                      <th>Last seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(dirShowAll
                      ? filteredDirectorySources
                      : filteredDirectorySources.slice(0, 25)
                    ).map((src) => (
                      <tr key={src.slug}>
                        <td>
                          <a
                            href={src.reference_url}
                            target="_blank"
                            rel="noreferrer"
                            style={{ fontWeight: 600 }}
                          >
                            {src.name}
                          </a>
                        </td>
                        <td>
                          <span
                            className={`tag ${src.kind === "ransomware" ? "bad" : "warn"}`}
                          >
                            {src.kind === "ransomware" ? "Ransomware" : "Breach"}
                          </span>
                        </td>
                        <td className="m">{src.leaks_indexed.toLocaleString()}</td>
                        <td className="m">{src.records_parsed.toLocaleString()}</td>
                        <td className="m">{src.first_seen}</td>
                        <td className="m">{src.last_seen}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {filteredDirectorySources.length > 25 && (
                <div
                  style={{
                    marginTop: 12,
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                  }}
                >
                  <span className="mut" style={{ fontSize: 12 }}>
                    Showing{" "}
                    {dirShowAll
                      ? filteredDirectorySources.length
                      : Math.min(25, filteredDirectorySources.length)}{" "}
                    of {filteredDirectorySources.length} matching sources
                  </span>
                  <button
                    type="button"
                    className="btn sm"
                    onClick={() => setDirShowAll((v) => !v)}
                  >
                    {dirShowAll
                      ? "Show top 25"
                      : `Show all ${filteredDirectorySources.length}`}
                  </button>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
