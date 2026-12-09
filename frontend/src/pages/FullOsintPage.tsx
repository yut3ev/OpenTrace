import { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import { downloadTextFile } from "../utils/reference";

export interface FullOsintPageProps {
  onToast: (msg: string) => void;
}

type FullOsintStatus = Awaited<ReturnType<typeof api.fullOsint.status>>;
type FullOsintSearchResp = Awaited<ReturnType<typeof api.fullOsint.search>>;

export function FullOsintPage({ onToast }: FullOsintPageProps) {
  const [status, setStatus] = useState<FullOsintStatus | null>(null);
  const [checking, setChecking] = useState(true);
  const [tokenInput, setTokenInput] = useState("");
  const [activating, setActivating] = useState(false);

  const [selectedDbs, setSelectedDbs] = useState<Set<string>>(new Set());
  const [query, setQuery] = useState("");
  const [field, setField] = useState("");
  const [exact, setExact] = useState(false);
  const [limit, setLimit] = useState(50);
  const [searching, setSearching] = useState(false);
  const [searchResp, setSearchResp] = useState<FullOsintSearchResp | null>(null);

  const loadStatus = async () => {
    setChecking(true);
    try {
      const res = await api.fullOsint.status();
      setStatus(res);
      if (res.unlocked && res.databases.length > 0) {
        setSelectedDbs(new Set(res.databases.map((d) => d.slug)));
        if (res.limits?.max_results) {
          setLimit(Math.min(50, res.limits.max_results));
        }
      }
    } catch {
      setStatus({ unlocked: false, databases: [], limits: null });
    } finally {
      setChecking(false);
    }
  };

  useEffect(() => {
    void loadStatus();
  }, []);

  const availableFields = useMemo(() => {
    if (!status?.databases) return [];
    const set = new Set<string>();
    for (const db of status.databases) {
      if (selectedDbs.size === 0 || selectedDbs.has(db.slug)) {
        for (const f of db.fields || []) set.add(f);
      }
    }
    return Array.from(set).sort();
  }, [status, selectedDbs]);

  const handleActivate = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = tokenInput.trim();
    if (!trimmed) return;
    setActivating(true);
    try {
      const res = await api.fullOsint.activate(trimmed);
      setStatus({
        unlocked: true,
        key_label: res.key_label,
        expires_at: res.expires_at,
        limits: res.limits,
        databases: res.databases,
      });
      setSelectedDbs(new Set(res.databases.map((d) => d.slug)));
      setTokenInput("");
      onToast(`Full OSINT unlocked (${res.databases.length} databases ready)`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Activation failed");
    } finally {
      setActivating(false);
    }
  };

  const handleDeactivate = async () => {
    try {
      await api.fullOsint.deactivate();
      setStatus({ unlocked: false, databases: [], limits: null });
      setSearchResp(null);
      setSelectedDbs(new Set());
      onToast("Full OSINT locked and key wiped");
    } catch {
      onToast("Failed to lock Full OSINT");
    }
  };

  const toggleDb = (slug: string) => {
    setSelectedDbs((prev) => {
      const next = new Set(prev);
      if (next.has(slug)) next.delete(slug);
      else next.add(slug);
      return next;
    });
  };

  const handleSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!query.trim()) return;
    setSearching(true);
    try {
      const dbs = selectedDbs.size > 0 ? Array.from(selectedDbs) : null;
      const res = await api.fullOsint.search({
        query: query.trim(),
        databases: dbs,
        field: field || null,
        exact,
        limit,
      });
      setSearchResp(res);
      if (status && res.quota) {
        setStatus({
          ...status,
          limits: status.limits
            ? {
                ...status.limits,
                requests_today: res.quota.requests_today,
                remaining_today: res.quota.remaining_today,
              }
            : null,
        });
      }
      onToast(`Found ${res.total_matches.toLocaleString()} matches across ${res.databases_searched} DB(s)`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Search failed";
      onToast(msg);
      if (msg.toLowerCase().includes("locked") || msg.toLowerCase().includes("denied")) {
        void loadStatus();
      }
    } finally {
      setSearching(false);
    }
  };

  const handleLoadMoreDb = async (slug: string, nextCursor: number) => {
    if (!query.trim()) return;
    setSearching(true);
    try {
      const res = await api.fullOsint.search({
        query: query.trim(),
        databases: [slug],
        field: field || null,
        exact,
        limit,
        after_id: nextCursor,
      });
      const moreDb = res.results.find((d) => d.database === slug);
      if (moreDb && searchResp) {
        setSearchResp({
          ...searchResp,
          total_matches: searchResp.total_matches + moreDb.count,
          quota: res.quota,
          results: searchResp.results.map((d) =>
            d.database === slug
              ? {
                  ...d,
                  count: d.count + moreDb.count,
                  has_more: moreDb.has_more,
                  next_cursor: moreDb.next_cursor,
                  results: [...d.results, ...moreDb.results],
                }
              : d
          ),
        });
      }
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Failed to load more");
    } finally {
      setSearching(false);
    }
  };

  const handleExportJson = () => {
    if (!searchResp) return;
    downloadTextFile(
      `full_osint_${searchResp.query.replace(/[^a-zA-Z0-9_-]/g, "_")}.json`,
      JSON.stringify(searchResp, null, 2),
      "application/json"
    );
  };

  if (checking) {
    return (
      <div className="panel" style={{ padding: "2rem", textAlign: "center" }}>
        <p className="muted">Verifying encrypted Full OSINT channel...</p>
      </div>
    );
  }

  if (!status?.unlocked) {
    return (
      <div className="panel" style={{ maxWidth: 640, margin: "2rem auto", padding: "2rem" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", marginBottom: "1rem" }}>
          <span
            style={{
              display: "inline-flex",
              alignItems: "center",
              justifyContent: "center",
              width: 40,
              height: 40,
              borderRadius: 10,
              background: "rgba(45, 212, 191, 0.12)",
              color: "var(--ac, #2dd4bf)",
              fontSize: 20,
            }}
          >
            🔐
          </span>
          <div>
            <h2 style={{ margin: 0, fontSize: "1.25rem" }}>Full OSINT — Private Encrypted Module</h2>
            <p className="muted" style={{ margin: "0.2rem 0 0", fontSize: "0.875rem" }}>
              End-to-end AES-256-GCM encrypted bridge · Activated exclusively via Telegram Bot
            </p>
          </div>
        </div>

        {status?.error && (
          <div
            style={{
              padding: "0.75rem 1rem",
              borderRadius: 8,
              background: "rgba(239, 68, 68, 0.12)",
              border: "1px solid rgba(239, 68, 68, 0.35)",
              color: "#fca5a5",
              marginBottom: "1rem",
              fontSize: "0.875rem",
            }}
          >
            {status.error}
          </div>
        )}

        <p style={{ fontSize: "0.9rem", lineHeight: 1.6, marginBottom: "1.25rem" }}>
          This feature connects to isolated private datasets managed by your Telegram Bot. No server URLs,
          credentials, or database definitions are stored in the public repository. Paste an{" "}
          <code>OT-FULL-...</code> activation key generated from your bot dashboard to unlock.
        </p>

        <form onSubmit={handleActivate} style={{ display: "flex", flexDirection: "column", gap: "0.85rem" }}>
          <label style={{ fontSize: "0.85rem", fontWeight: 600 }}>
            Bot Activation Key (<code>OT-FULL-...</code>)
          </label>
          <input
            type="password"
            className="inp"
            placeholder="OT-FULL-eyJ1Ijoi..."
            value={tokenInput}
            onChange={(e) => setTokenInput(e.target.value)}
            required
            autoComplete="off"
          />
          <button type="submit" className="btn pri" disabled={activating || !tokenInput.trim()}>
            {activating ? "Verifying encrypted handshake..." : "🔓 Unlock Full OSINT"}
          </button>
        </form>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.25rem" }}>
      {/* Header & Quota Bar */}
      <div
        className="panel"
        style={{
          padding: "1.25rem",
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "1rem",
        }}
      >
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <span style={{ color: "#2dd4bf", fontWeight: 700 }}>● ENCRYPTED CHANNEL ACTIVE</span>
            <span className="muted">· {status.key_label}</span>
          </div>
          <div className="muted" style={{ fontSize: "0.82rem", marginTop: "0.35rem" }}>
            Databases: <b>{status.databases.length}</b> · Max Results/Req:{" "}
            <b>{status.limits?.max_results ?? 50}</b> · Daily Usage:{" "}
            <b>
              {status.limits?.requests_today ?? 0} / {status.limits?.daily_limit ?? "∞"}
            </b>
            {status.expires_at ? ` · Expires: ${status.expires_at.slice(0, 10)}` : ""}
          </div>
        </div>
        <div style={{ display: "flex", gap: "0.5rem" }}>
          <button type="button" className="btn" onClick={() => void loadStatus()}>
            ↻ Refresh DBs
          </button>
          <button type="button" className="btn" onClick={() => void handleDeactivate()}>
            🔒 Lock &amp; Wipe Key
          </button>
        </div>
      </div>

      {/* Database Selector */}
      <div className="panel" style={{ padding: "1.25rem" }}>
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: "0.75rem",
          }}
        >
          <strong style={{ fontSize: "0.9rem" }}>
            Isolated Databases ({selectedDbs.size}/{status.databases.length} selected)
          </strong>
          <div style={{ display: "flex", gap: "0.5rem" }}>
            <button
              type="button"
              className="btn"
              style={{ padding: "0.25rem 0.6rem", fontSize: "0.78rem" }}
              onClick={() => setSelectedDbs(new Set(status.databases.map((d) => d.slug)))}
            >
              Select All
            </button>
            <button
              type="button"
              className="btn"
              style={{ padding: "0.25rem 0.6rem", fontSize: "0.78rem" }}
              onClick={() => setSelectedDbs(new Set())}
            >
              Clear
            </button>
          </div>
        </div>

        {status.databases.length === 0 ? (
          <p className="muted" style={{ margin: 0 }}>
            No databases available for this key yet. Create a database and upload files in your Telegram Bot.
          </p>
        ) : (
          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem" }}>
            {status.databases.map((db) => {
              const active = selectedDbs.has(db.slug);
              return (
                <button
                  key={db.slug}
                  type="button"
                  onClick={() => toggleDb(db.slug)}
                  className={active ? "btn pri" : "btn"}
                  style={{ fontSize: "0.82rem", padding: "0.4rem 0.75rem" }}
                >
                  🗄️ {db.display_name} ({db.record_count.toLocaleString()})
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Search Form */}
      <form
        onSubmit={handleSearch}
        className="panel"
        style={{
          padding: "1.25rem",
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))",
          gap: "0.75rem",
          alignItems: "end",
        }}
      >
        <div>
          <label style={{ display: "block", fontSize: "0.8rem", marginBottom: "0.35rem" }}>
            Search Query (Name, Phone, Email, National ID, Username...)
          </label>
          <input
            type="text"
            className="inp"
            placeholder="Enter search term..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            required
          />
        </div>

        <div>
          <label style={{ display: "block", fontSize: "0.8rem", marginBottom: "0.35rem" }}>
            Column Filter (Optional)
          </label>
          <select className="inp" value={field} onChange={(e) => setField(e.target.value)}>
            <option value="">All Columns</option>
            {availableFields.map((f) => (
              <option key={f} value={f}>
                {f}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label style={{ display: "block", fontSize: "0.8rem", marginBottom: "0.35rem" }}>
            Limit
          </label>
          <input
            type="number"
            className="inp"
            min={1}
            max={status.limits?.max_results || 500}
            value={limit}
            onChange={(e) => setLimit(Math.max(1, Number(e.target.value) || 50))}
          />
        </div>

        <div style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
          <label style={{ fontSize: "0.8rem", display: "flex", alignItems: "center", gap: "0.3rem" }}>
            <input type="checkbox" checked={exact} onChange={(e) => setExact(e.target.checked)} />
            Exact
          </label>
          <button type="submit" className="btn pri" disabled={searching || !query.trim()}>
            {searching ? "Searching..." : "🔍 Search"}
          </button>
        </div>
      </form>

      {/* Results */}
      {searchResp && (
        <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
            }}
          >
            <div>
              <strong>Total Matches: {searchResp.total_matches.toLocaleString()}</strong>{" "}
              <span className="muted">
                across {searchResp.databases_searched} isolated database(s)
              </span>
            </div>
            <button type="button" className="btn" onClick={handleExportJson}>
              ⬇ Export JSON
            </button>
          </div>

          {searchResp.results.map((dbRes) => (
            <div key={dbRes.database} className="panel" style={{ padding: "1.25rem" }}>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: "0.75rem",
                }}
              >
                <h3 style={{ margin: 0, fontSize: "1rem" }}>
                  🗄️ {dbRes.display_name}{" "}
                  <span className="muted" style={{ fontSize: "0.82rem", fontWeight: 400 }}>
                    ({dbRes.database})
                  </span>
                </h3>
                <span className="muted" style={{ fontSize: "0.85rem" }}>
                  {dbRes.timed_out
                    ? "⏱ Timed out"
                    : `Showing ${dbRes.count}${dbRes.has_more ? "+" : ` of ${dbRes.total.toLocaleString()}`}`}
                </span>
              </div>

              {dbRes.error ? (
                <p style={{ margin: 0, fontSize: "0.85rem", color: "#fca5a5" }}>
                  ⚠️ {dbRes.error}
                </p>
              ) : dbRes.results.length === 0 ? (
                <p className="muted" style={{ margin: 0, fontSize: "0.85rem" }}>
                  No matches in this database.
                </p>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: "0.6rem" }}>
                  {dbRes.results.map((item) => (
                    <div
                      key={item.id}
                      style={{
                        padding: "0.75rem",
                        borderRadius: 8,
                        background: "rgba(255, 255, 255, 0.03)",
                        border: "1px solid rgba(255, 255, 255, 0.08)",
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          flexWrap: "wrap",
                          gap: "0.5rem 1.25rem",
                          fontSize: "0.85rem",
                        }}
                      >
                        {Object.entries(item.record).map(([k, v]) => (
                          <div key={k}>
                            <span className="muted">{k}:</span>{" "}
                            <strong style={{ wordBreak: "break-word" }}>{v}</strong>
                          </div>
                        ))}
                      </div>
                      <div className="muted" style={{ fontSize: "0.74rem", marginTop: "0.4rem" }}>
                        Source: {item.source}
                      </div>
                    </div>
                  ))}
                  {dbRes.has_more && dbRes.next_cursor && (
                    <button
                      type="button"
                      className="btn"
                      disabled={searching}
                      onClick={() => void handleLoadMoreDb(dbRes.database, dbRes.next_cursor!)}
                      style={{ alignSelf: "flex-start", marginTop: "0.35rem" }}
                    >
                      {searching ? "Loading..." : "Load More Results →"}
                    </button>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
