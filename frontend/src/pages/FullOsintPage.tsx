import { useEffect, useMemo, useState } from "react";
import { api } from "../api/client";
import { useLocale } from "../i18n/LocaleContext";
import { downloadTextFile } from "../utils/reference";

export interface FullOsintPageProps {
  onToast: (msg: string) => void;
}

type FullOsintStatus = Awaited<ReturnType<typeof api.fullOsint.status>>;
type FullOsintSearchResp = Awaited<ReturnType<typeof api.fullOsint.search>>;

type SearchMode =
  | "auto"
  | "name"
  | "username"
  | "phone"
  | "email"
  | "national_id"
  | "ip"
  | "domain";

interface SearchModeConfig {
  id: SearchMode;
  label: string;
  placeholder: string;
  hint: string;
}

const SEARCH_MODES: SearchModeConfig[] = [
  {
    id: "auto",
    label: "Auto Detect",
    placeholder: "Enter name (عربي/EN), phone, email, username, National ID, or IP...",
    hint: "Automatically detects target type and queries all selected isolated schemas.",
  },
  {
    id: "name",
    label: "Name (AR/EN)",
    placeholder: "أحمد محمد علي  or  John Smith",
    hint: "Supports Arabic normalization (أ/إ/آ→ا, ة→ه, ى→ي) and English full/partial names.",
  },
  {
    id: "username",
    label: "Username",
    placeholder: "@username  or  yut3ev",
    hint: "Strips leading @ and searches handles, logins, and usernames.",
  },
  {
    id: "phone",
    label: "Phone",
    placeholder: "01012345678  or  +201012345678",
    hint: "Strips spaces, dashes, and parentheses for clean mobile/phone matching.",
  },
  {
    id: "email",
    label: "Email",
    placeholder: "target@gmail.com  or  @company.com",
    hint: "Searches full email addresses or email domains across all datasets.",
  },
  {
    id: "national_id",
    label: "National ID",
    placeholder: "29901011234567 (14 digits or partial)",
    hint: "Cleans non-digits for fast National ID / SSN / Identity lookups.",
  },
  {
    id: "ip",
    label: "IP Address",
    placeholder: "196.150.42.10  or  2001:db8::1",
    hint: "Matches IPv4 and IPv6 addresses in logs, sessions, and breach records.",
  },
  {
    id: "domain",
    label: "Domain / URL",
    placeholder: "example.com  or  https://portal.site.eg",
    hint: "Matches websites, URLs, origins, and corporate domains.",
  },
];

interface RecentItem {
  query: string;
  mode: SearchMode;
  matches: number;
  ts: number;
}

const RECENT_STORAGE_KEY = "ot_full_osint_recent_v2";

function loadRecent(): RecentItem[] {
  try {
    const raw = localStorage.getItem(RECENT_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, 8) : [];
  } catch {
    return [];
  }
}

function saveRecent(items: RecentItem[]) {
  try {
    localStorage.setItem(RECENT_STORAGE_KEY, JSON.stringify(items.slice(0, 8)));
  } catch {
    // ignore
  }
}

function detectMode(raw: string): SearchMode {
  const q = raw.trim();
  if (!q) return "auto";
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(q)) return "email";
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(q) || q.includes("::")) return "ip";
  const digits = q.replace(/[\s\-().+]/g, "");
  if (/^\d{14}$/.test(digits)) return "national_id";
  if (/^\+?\d{7,15}$/.test(digits)) return "phone";
  if (q.startsWith("@")) return "username";
  if (/^(https?:\/\/)?[a-zA-Z0-9-]+(\.[a-zA-Z]{2,})+(\/\S*)?$/.test(q)) return "domain";
  if (/[\u0600-\u06FF]/.test(q) || q.includes(" ")) return "name";
  return "username";
}

function normalizeQueryForMode(raw: string, mode: SearchMode): string {
  const q = raw.trim();
  if (mode === "username") return q.replace(/^@+/, "");
  if (mode === "phone") return q.replace(/[\s\-()]/g, "");
  if (mode === "national_id") return q.replace(/\D/g, "") || q;
  if (mode === "domain") return q.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
  return q;
}

function cleanDbTitle(name: string): string {
  const firstLine = name.split(/\r?\n/)[0]?.trim() || name;
  return firstLine.length > 42 ? firstLine.slice(0, 42) + "…" : firstLine;
}

function pickRecordHeadline(record: Record<string, string>): string {
  for (const key of [
    "full_name",
    "name",
    "الاسم",
    "username",
    "email",
    "phone",
    "mobile",
    "national_id",
    "domain",
    "ip",
  ]) {
    const hit = Object.entries(record).find(([k, v]) => k.toLowerCase().includes(key) && v?.trim());
    if (hit) return hit[1];
  }
  const firstVal = Object.values(record).find((v) => v && v.trim());
  return firstVal || "Matched Record";
}

export function FullOsintPage({ onToast }: FullOsintPageProps) {
  const { locale } = useLocale();
  const isAr = locale === "ar";

  const [status, setStatus] = useState<FullOsintStatus | null>(null);
  const [checking, setChecking] = useState(true);
  const [tokenInput, setTokenInput] = useState("");
  const [activating, setActivating] = useState(false);

  const [selectedDbs, setSelectedDbs] = useState<Set<string>>(new Set());
  const [showDbPicker, setShowDbPicker] = useState(false);
  const [dbFilter, setDbFilter] = useState("");

  const [searchMode, setSearchMode] = useState<SearchMode>("auto");
  const [query, setQuery] = useState("");
  const [field, setField] = useState("");
  const [exact, setExact] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [limit, setLimit] = useState(50);

  const [searching, setSearching] = useState(false);
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [searchResp, setSearchResp] = useState<FullOsintSearchResp | null>(null);
  const [activeDbTab, setActiveDbTab] = useState<string>("__ALL__");
  const [viewMode, setViewMode] = useState<"cards" | "table">("cards");
  const [resultFilter, setResultFilter] = useState("");
  const [recent, setRecent] = useState<RecentItem[]>(() => loadRecent());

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

  const totalIndexedRecords = useMemo(
    () => (status?.databases || []).reduce((acc, d) => acc + (d.record_count || 0), 0),
    [status]
  );

  const filteredDatabases = useMemo(() => {
    const list = status?.databases || [];
    const f = dbFilter.trim().toLowerCase();
    if (!f) return list;
    return list.filter(
      (d) =>
        d.display_name.toLowerCase().includes(f) ||
        d.slug.toLowerCase().includes(f) ||
        (d.fields || []).some((col) => col.toLowerCase().includes(f))
    );
  }, [status, dbFilter]);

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

  const currentModeConfig = useMemo(
    () => SEARCH_MODES.find((m) => m.id === searchMode) || SEARCH_MODES[0],
    [searchMode]
  );

  const autoDetected = useMemo(
    () => (searchMode === "auto" && query.trim() ? detectMode(query) : searchMode),
    [searchMode, query]
  );

  const limitOptions = useMemo(() => {
    const maxCap = status?.limits?.max_results || 500;
    const base = [25, 50, 100, 250, 500, 1000].filter((n) => n <= maxCap);
    if (!base.length) base.push(maxCap);
    return base;
  }, [status]);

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
      onToast(`Full OSINT unlocked (${res.databases.length} database(s) ready)`);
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

  const executeSearch = async (overrideQuery?: string, overrideMode?: SearchMode) => {
    const rawQ = (overrideQuery ?? query).trim();
    if (!rawQ) return;
    const activeMode = overrideMode ?? searchMode;
    const effectiveMode = activeMode === "auto" ? detectMode(rawQ) : activeMode;
    const normalizedQ = normalizeQueryForMode(rawQ, effectiveMode);

    if (!exact && normalizedQ.length < 3) {
      onToast("Enter at least 3 characters (or enable Exact Match)");
      return;
    }

    setSearching(true);
    const t0 = performance.now();
    try {
      const dbs = selectedDbs.size > 0 ? Array.from(selectedDbs) : null;
      const res = await api.fullOsint.search({
        query: normalizedQ,
        databases: dbs,
        field: field || null,
        exact,
        limit,
      });
      const elapsed = Math.round(performance.now() - t0);
      setLatencyMs(elapsed);
      setSearchResp(res);
      setResultFilter("");
      setActiveDbTab("__ALL__");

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

      const nextRecent: RecentItem[] = [
        { query: rawQ, mode: activeMode, matches: res.total_matches, ts: Date.now() },
        ...recent.filter((r) => r.query.toLowerCase() !== rawQ.toLowerCase()),
      ].slice(0, 8);
      setRecent(nextRecent);
      saveRecent(nextRecent);

      onToast(
        `${res.total_matches.toLocaleString()} match(es) in ${elapsed} ms across ${res.databases_searched} DB(s)`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Search failed";
      onToast(msg);
      if (msg.toLowerCase().includes("locked") || msg.toLowerCase().includes("revoked")) {
        void loadStatus();
      }
    } finally {
      setSearching(false);
    }
  };

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void executeSearch();
  };

  const handleLoadMoreDb = async (slug: string, nextCursor: number) => {
    const rawQ = query.trim();
    if (!rawQ) return;
    const effectiveMode = searchMode === "auto" ? detectMode(rawQ) : searchMode;
    const normalizedQ = normalizeQueryForMode(rawQ, effectiveMode);

    setSearching(true);
    try {
      const res = await api.fullOsint.search({
        query: normalizedQ,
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

  const handleCopyText = (val: string, label = "Copied") => {
    navigator.clipboard?.writeText(val).then(
      () => onToast(label),
      () => onToast("Copy failed")
    );
  };

  const handleExportJson = () => {
    if (!searchResp) return;
    downloadTextFile(
      `full_osint_${searchResp.query.replace(/[^a-zA-Z0-9_-]/g, "_")}.json`,
      "application/json",
      JSON.stringify(searchResp, null, 2)
    );
    onToast("Exported JSON report");
  };

  const handleExportCsv = () => {
    if (!searchResp) return;
    const allCols = new Set<string>(["database", "source"]);
    const flatRows: Array<Record<string, string>> = [];
    for (const db of searchResp.results) {
      for (const item of db.results) {
        const row: Record<string, string> = {
          database: db.database,
          source: item.source,
          ...item.record,
        };
        Object.keys(item.record).forEach((k) => allCols.add(k));
        flatRows.push(row);
      }
    }
    const cols = Array.from(allCols);
    const escCsv = (v: string) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const lines = [
      cols.map(escCsv).join(","),
      ...flatRows.map((r) => cols.map((c) => escCsv(r[c] || "")).join(",")),
    ];
    downloadTextFile(
      `full_osint_${searchResp.query.replace(/[^a-zA-Z0-9_-]/g, "_")}.csv`,
      "text/csv",
      lines.join("\n")
    );
    onToast(`Exported ${flatRows.length} rows as CSV`);
  };

  const highlightMatch = (text: string, term: string) => {
    const clean = term.trim();
    if (!clean || clean.length < 2) return text;
    const idx = text.toLowerCase().indexOf(clean.toLowerCase());
    if (idx === -1) return text;
    return (
      <>
        {text.slice(0, idx)}
        <mark
          style={{
            background: "rgba(45, 212, 191, 0.25)",
            color: "#5eead4",
            padding: "0 3px",
            borderRadius: 4,
          }}
        >
          {text.slice(idx, idx + clean.length)}
        </mark>
        {text.slice(idx + clean.length)}
      </>
    );
  };

  if (checking) {
    return (
      <div
        style={{
          maxWidth: 560,
          margin: "48px auto",
          padding: 36,
          textAlign: "center",
          borderRadius: 14,
          background: "linear-gradient(135deg, rgba(15,23,42,0.92), rgba(17,24,39,0.84))",
          border: "1px solid rgba(148,163,184,0.18)",
        }}
      >
        <span
          style={{
            fontSize: 10.5,
            fontWeight: 700,
            letterSpacing: "0.08em",
            padding: "3px 10px",
            borderRadius: 999,
            background: "rgba(45,212,191,0.14)",
            color: "#2dd4bf",
            border: "1px solid rgba(45,212,191,0.3)",
          }}
        >
          AES-256-GCM HANDSHAKE
        </span>
        <p style={{ margin: "14px 0 0", color: "#94a3b8", fontSize: 13 }}>
          {isAr ? "جاري التحقق من القناة المشفرة..." : "Verifying encrypted Full OSINT channel..."}
        </p>
      </div>
    );
  }

  // ═══════════════════════════════════════════════════════════════
  //                      LOCKED GATE SCREEN
  // ═══════════════════════════════════════════════════════════════
  if (!status?.unlocked) {
    return (
      <div
        style={{
          maxWidth: 640,
          margin: "36px auto",
          padding: "28px 30px",
          borderRadius: 14,
          background: "linear-gradient(145deg, rgba(15,23,42,0.94), rgba(2,6,23,0.9))",
          border: "1px solid rgba(45,212,191,0.28)",
          boxShadow: "0 20px 50px rgba(0,0,0,0.45)",
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 12,
            marginBottom: 16,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div
              style={{
                width: 44,
                height: 44,
                borderRadius: 11,
                display: "grid",
                placeItems: "center",
                background: "rgba(45,212,191,0.14)",
                border: "1px solid rgba(45,212,191,0.35)",
                color: "#2dd4bf",
                fontWeight: 800,
                fontSize: 14,
                fontFamily: "var(--mono)",
              }}
            >
              KEY
            </div>
            <div>
              <h2 style={{ margin: 0, fontSize: 18, fontWeight: 700, color: "#f8fafc" }}>
                {isAr ? "Full OSINT — القناة المشفرة الخاصة" : "Full OSINT — Private Encrypted Vault"}
              </h2>
              <p style={{ margin: "3px 0 0", fontSize: 12, color: "#94a3b8" }}>
                Zero-Trust AES-256-GCM Tunnel · Telegram Bot Activation
              </p>
            </div>
          </div>
          <span
            style={{
              fontSize: 10.5,
              fontWeight: 700,
              padding: "3px 10px",
              borderRadius: 999,
              background: "rgba(251,191,36,0.12)",
              color: "#fbbf24",
              border: "1px solid rgba(251,191,36,0.32)",
            }}
          >
            LOCKED
          </span>
        </div>

        {status?.error && (
          <div
            style={{
              padding: "10px 14px",
              borderRadius: 8,
              background: "rgba(239, 68, 68, 0.12)",
              border: "1px solid rgba(239, 68, 68, 0.35)",
              color: "#fca5a5",
              marginBottom: 14,
              fontSize: 12.5,
            }}
          >
            {status.error}
          </div>
        )}

        <p style={{ fontSize: 13, lineHeight: 1.65, color: "#94a3b8", marginBottom: 18 }}>
          {isAr
            ? "يربط OpenTrace بقواعد البيانات المعزولة الخاصة بك (الاسم، الهاتف، الإيميل، اليوزر، الرقم القومي، IP، الدومين) بتشفير AES-256-GCM كامل."
            : "Connects OpenTrace directly to your isolated private databases (Name, Phone, Email, Username, National ID, IP, Domain) with end-to-end AES-256-GCM encryption."}
        </p>

        <form onSubmit={handleActivate}>
          <div style={{ marginBottom: 14 }}>
            <label
              style={{
                display: "block",
                fontSize: 11,
                fontWeight: 700,
                letterSpacing: "0.06em",
                color: "#cbd5e1",
                marginBottom: 6,
              }}
            >
              BOT ACTIVATION KEY (OT-FULL-...)
            </label>
            <input
              type="password"
              placeholder="Paste OT-FULL-... key generated from your Telegram Bot"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              required
              autoComplete="off"
              style={{
                width: "100%",
                padding: "11px 14px",
                borderRadius: 9,
                border: "1px solid rgba(148,163,184,0.28)",
                background: "rgba(2,6,23,0.75)",
                color: "#f8fafc",
                fontSize: 13,
                fontFamily: "var(--mono)",
              }}
            />
          </div>
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 10,
              flexWrap: "wrap",
            }}
          >
            <span style={{ fontSize: 11.5, color: "#64748b" }}>
              Stored locally in AES-256-GCM vault (gitignored)
            </span>
            <button
              type="submit"
              disabled={activating || !tokenInput.trim()}
              style={{
                padding: "10px 20px",
                borderRadius: 9,
                border: "none",
                background: "linear-gradient(135deg, #14b8a6, #0ea5e9)",
                color: "#042f2e",
                fontWeight: 700,
                fontSize: 13,
                cursor: "pointer",
              }}
            >
              {activating ? "Verifying Handshake..." : "Unlock Full OSINT"}
            </button>
          </div>
        </form>
      </div>
    );
  }

  // ═══════════════════════════════════════════════════════════════
  //                    UNLOCKED STUDIO WORKSPACE
  // ═══════════════════════════════════════════════════════════════
  const quotaUsed = status.limits?.requests_today ?? 0;
  const quotaMax = status.limits?.daily_limit ?? 0;
  const quotaPct = quotaMax > 0 ? Math.min(100, Math.round((quotaUsed / quotaMax) * 100)) : 0;

  const visibleDbResults = searchResp
    ? activeDbTab === "__ALL__"
      ? searchResp.results
      : searchResp.results.filter((d) => d.database === activeDbTab)
    : [];

  return (
    <div style={{ maxWidth: 1320, margin: "0 auto", padding: "0 4px 36px" }}>
      {/* 1. Sleek Studio Header Bar */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 12,
          marginBottom: 16,
          padding: "14px 18px",
          borderRadius: 12,
          background: "linear-gradient(135deg, rgba(15,23,42,0.92), rgba(17,24,39,0.84))",
          border: "1px solid rgba(148,163,184,0.16)",
        }}
      >
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span
              style={{
                fontSize: 10,
                fontWeight: 700,
                letterSpacing: "0.08em",
                textTransform: "uppercase",
                padding: "2px 8px",
                borderRadius: 999,
                background: "rgba(45,212,191,0.14)",
                color: "#2dd4bf",
                border: "1px solid rgba(45,212,191,0.3)",
              }}
            >
              AES-256-GCM · {status.key_label || "ACTIVE"}
            </span>
            <span style={{ fontSize: 11.5, color: "#94a3b8", fontFamily: "var(--mono)" }}>
              {totalIndexedRecords.toLocaleString()} records · {status.databases.length} DBs · Quota{" "}
              {quotaUsed}/{quotaMax > 0 ? quotaMax : "∞"} ({quotaPct}%)
              {latencyMs !== null ? ` · ${latencyMs}ms` : ""}
            </span>
          </div>
          <h1 style={{ margin: "6px 0 0", fontSize: 20, fontWeight: 700, color: "#f8fafc" }}>
            {isAr ? "استطلاع قواعد البيانات الخاصة (Full OSINT)" : "Full OSINT Intelligence Studio"}
          </h1>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <button
            type="button"
            onClick={() => setShowDbPicker((v) => !v)}
            style={{
              padding: "7px 12px",
              borderRadius: 8,
              border: showDbPicker
                ? "1px solid rgba(56,189,248,0.45)"
                : "1px solid rgba(148,163,184,0.22)",
              background: showDbPicker ? "rgba(56,189,248,0.14)" : "rgba(2,6,23,0.55)",
              color: showDbPicker ? "#7dd3fc" : "#cbd5e1",
              fontSize: 12,
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            Databases: {selectedDbs.size}/{status.databases.length} {showDbPicker ? "▲" : "▼"}
          </button>
          <button
            type="button"
            onClick={() => void loadStatus()}
            style={{
              padding: "7px 12px",
              borderRadius: 8,
              border: "1px solid rgba(148,163,184,0.22)",
              background: "rgba(2,6,23,0.55)",
              color: "#cbd5e1",
              fontSize: 12,
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            ↻ Sync
          </button>
          <button
            type="button"
            onClick={() => void handleDeactivate()}
            style={{
              padding: "7px 12px",
              borderRadius: 8,
              border: "1px solid rgba(239,68,68,0.32)",
              background: "rgba(239,68,68,0.1)",
              color: "#fca5a5",
              fontSize: 12,
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            Lock Vault
          </button>
        </div>
      </div>

      {/* 2. Collapsible Isolated Databases Selector */}
      {showDbPicker && (
        <div
          style={{
            marginBottom: 16,
            padding: 16,
            borderRadius: 12,
            background: "rgba(15,23,42,0.85)",
            border: "1px solid rgba(56,189,248,0.25)",
          }}
        >
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 10,
              marginBottom: 12,
            }}
          >
            <div>
              <b style={{ fontSize: 13.5, color: "#f8fafc" }}>
                Isolated PostgreSQL Schemas ({selectedDbs.size}/{status.databases.length} active)
              </b>
              <div style={{ fontSize: 11.5, color: "#94a3b8", marginTop: 2 }}>
                Choose which private schemas to query in parallel
              </div>
            </div>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {status.databases.length > 4 && (
                <input
                  type="text"
                  placeholder="Filter DBs..."
                  value={dbFilter}
                  onChange={(e) => setDbFilter(e.target.value)}
                  style={{
                    width: 170,
                    padding: "6px 10px",
                    borderRadius: 7,
                    border: "1px solid rgba(148,163,184,0.22)",
                    background: "rgba(2,6,23,0.7)",
                    color: "#f8fafc",
                    fontSize: 12,
                  }}
                />
              )}
              <button
                type="button"
                onClick={() => setSelectedDbs(new Set(status.databases.map((d) => d.slug)))}
                style={{
                  padding: "6px 11px",
                  borderRadius: 7,
                  border: "1px solid rgba(45,212,191,0.35)",
                  background: "rgba(45,212,191,0.12)",
                  color: "#5eead4",
                  fontSize: 11.5,
                  fontWeight: 600,
                  cursor: "pointer",
                }}
              >
                Select All
              </button>
              <button
                type="button"
                onClick={() => setSelectedDbs(new Set())}
                style={{
                  padding: "6px 11px",
                  borderRadius: 7,
                  border: "1px solid rgba(148,163,184,0.22)",
                  background: "transparent",
                  color: "#94a3b8",
                  fontSize: 11.5,
                  cursor: "pointer",
                }}
              >
                Clear
              </button>
            </div>
          </div>

          {filteredDatabases.length === 0 ? (
            <p style={{ margin: 0, fontSize: 12.5, color: "#94a3b8" }}>
              No databases available for this key yet.
            </p>
          ) : (
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fill, minmax(245px, 1fr))",
                gap: 9,
              }}
            >
              {filteredDatabases.map((db) => {
                const active = selectedDbs.has(db.slug);
                return (
                  <button
                    key={db.slug}
                    type="button"
                    onClick={() => toggleDb(db.slug)}
                    style={{
                      textAlign: "left",
                      padding: "10px 12px",
                      borderRadius: 9,
                      cursor: "pointer",
                      background: active ? "rgba(45,212,191,0.1)" : "rgba(2,6,23,0.6)",
                      border: active
                        ? "1px solid rgba(45,212,191,0.45)"
                        : "1px solid rgba(148,163,184,0.16)",
                      color: "#e2e8f0",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 6,
                      }}
                    >
                      <span
                        style={{
                          fontWeight: 700,
                          fontSize: 12.5,
                          color: active ? "#5eead4" : "#f1f5f9",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {cleanDbTitle(db.display_name)}
                      </span>
                      <span
                        style={{
                          fontSize: 10,
                          fontWeight: 700,
                          color: active ? "#2dd4bf" : "#64748b",
                        }}
                      >
                        {active ? "ON" : "OFF"}
                      </span>
                    </div>
                    <div
                      style={{
                        fontSize: 11,
                        marginTop: 5,
                        color: "#94a3b8",
                        fontFamily: "var(--mono)",
                      }}
                    >
                      {db.record_count.toLocaleString()} rows · {db.fields.length} cols
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* 3. Search Studio Console */}
      <form
        onSubmit={handleSearchSubmit}
        style={{
          marginBottom: 18,
          padding: "18px 20px",
          borderRadius: 12,
          background: "rgba(15,23,42,0.82)",
          border: "1px solid rgba(148,163,184,0.16)",
        }}
      >
        {/* Mode Pills */}
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 8,
            marginBottom: 12,
          }}
        >
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            {SEARCH_MODES.map((m) => {
              const active = searchMode === m.id;
              return (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setSearchMode(m.id)}
                  style={{
                    padding: "6px 11px",
                    borderRadius: 8,
                    border: active
                      ? "1px solid rgba(45,212,191,0.45)"
                      : "1px solid rgba(148,163,184,0.16)",
                    background: active ? "rgba(45,212,191,0.14)" : "rgba(2,6,23,0.45)",
                    color: active ? "#5eead4" : "#94a3b8",
                    fontSize: 12,
                    fontWeight: 600,
                    cursor: "pointer",
                  }}
                >
                  {m.label}
                </button>
              );
            })}
          </div>

          {query.trim() && (
            <span
              style={{
                fontSize: 10.5,
                fontWeight: 700,
                fontFamily: "var(--mono)",
                padding: "3px 9px",
                borderRadius: 999,
                background: "rgba(56,189,248,0.14)",
                color: "#7dd3fc",
                border: "1px solid rgba(56,189,248,0.3)",
              }}
            >
              TARGET: {autoDetected.toUpperCase()}
            </span>
          )}
        </div>

        {/* Search Input + Primary Action */}
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input
            type="text"
            dir="auto"
            placeholder={currentModeConfig.placeholder}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            required
            style={{
              flex: 1,
              minWidth: 260,
              padding: "11px 14px",
              borderRadius: 9,
              border: "1px solid rgba(148,163,184,0.28)",
              background: "rgba(2,6,23,0.75)",
              color: "#f8fafc",
              fontSize: 14,
            }}
          />
          <button
            type="submit"
            disabled={searching || !query.trim()}
            style={{
              minWidth: 155,
              padding: "11px 20px",
              borderRadius: 9,
              border: "none",
              background: "linear-gradient(135deg, #14b8a6, #0ea5e9)",
              color: "#042f2e",
              fontWeight: 700,
              fontSize: 13.5,
              cursor: "pointer",
            }}
          >
            {searching ? "Scanning..." : "Run Full OSINT"}
          </button>
          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            style={{
              padding: "11px 13px",
              borderRadius: 9,
              border: "1px solid rgba(148,163,184,0.22)",
              background: showAdvanced ? "rgba(56,189,248,0.12)" : "rgba(2,6,23,0.5)",
              color: showAdvanced ? "#7dd3fc" : "#94a3b8",
              fontSize: 12,
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            Filters {showAdvanced ? "▲" : "▼"}
          </button>
        </div>

        <div style={{ fontSize: 11.5, color: "#64748b", marginTop: 8 }}>{currentModeConfig.hint}</div>

        {/* Collapsible Advanced Filters */}
        {showAdvanced && (
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))",
              gap: 10,
              marginTop: 14,
              paddingTop: 14,
              borderTop: "1px solid rgba(148,163,184,0.14)",
              alignItems: "end",
            }}
          >
            <div>
              <label style={{ display: "block", fontSize: 10.5, color: "#94a3b8", marginBottom: 5 }}>
                COLUMN FILTER
              </label>
              <select
                value={field}
                onChange={(e) => setField(e.target.value)}
                style={{
                  width: "100%",
                  padding: "8px 10px",
                  borderRadius: 7,
                  border: "1px solid rgba(148,163,184,0.22)",
                  background: "rgba(2,6,23,0.7)",
                  color: "#f8fafc",
                  fontSize: 12.5,
                }}
              >
                <option value="">All Indexed Columns</option>
                {availableFields.map((f) => (
                  <option key={f} value={f}>
                    {f}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label style={{ display: "block", fontSize: 10.5, color: "#94a3b8", marginBottom: 5 }}>
                RESULTS PER DB
              </label>
              <select
                value={limit}
                onChange={(e) => setLimit(Number(e.target.value) || 50)}
                style={{
                  width: "100%",
                  padding: "8px 10px",
                  borderRadius: 7,
                  border: "1px solid rgba(148,163,184,0.22)",
                  background: "rgba(2,6,23,0.7)",
                  color: "#f8fafc",
                  fontSize: 12.5,
                }}
              >
                {limitOptions.map((n) => (
                  <option key={n} value={n}>
                    {n} records
                  </option>
                ))}
              </select>
            </div>

            <label
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                padding: "8px 12px",
                borderRadius: 7,
                background: "rgba(2,6,23,0.6)",
                border: "1px solid rgba(148,163,184,0.18)",
                fontSize: 12.5,
                color: "#cbd5e1",
                cursor: "pointer",
              }}
            >
              <span>Exact Match Only</span>
              <input
                type="checkbox"
                checked={exact}
                onChange={(e) => setExact(e.target.checked)}
              />
            </label>
          </div>
        )}

        {/* Recent Queries */}
        {recent.length > 0 && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: 6,
              flexWrap: "wrap",
              marginTop: 12,
              paddingTop: 10,
              borderTop: "1px solid rgba(148,163,184,0.1)",
            }}
          >
            <span style={{ fontSize: 10.5, fontWeight: 700, color: "#64748b", marginRight: 4 }}>
              RECENT:
            </span>
            {recent.map((item) => (
              <button
                key={`${item.query}-${item.ts}`}
                type="button"
                onClick={() => {
                  setQuery(item.query);
                  setSearchMode(item.mode);
                  void executeSearch(item.query, item.mode);
                }}
                style={{
                  padding: "3px 9px",
                  borderRadius: 999,
                  border: "1px solid rgba(148,163,184,0.2)",
                  background: "rgba(2,6,23,0.5)",
                  color: "#cbd5e1",
                  fontSize: 11.5,
                  cursor: "pointer",
                }}
              >
                {item.query} ({item.matches})
              </button>
            ))}
            <button
              type="button"
              onClick={() => {
                setRecent([]);
                saveRecent([]);
              }}
              style={{
                marginLeft: "auto",
                background: "transparent",
                border: "none",
                color: "#64748b",
                fontSize: 11,
                cursor: "pointer",
              }}
            >
              Clear history
            </button>
          </div>
        )}
      </form>

      {/* 4. Results Studio */}
      {searchResp && (
        <div
          style={{
            borderRadius: 12,
            background: "rgba(15,23,42,0.85)",
            border: "1px solid rgba(148,163,184,0.16)",
            overflow: "hidden",
          }}
        >
          {/* Results Top Toolbar */}
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 10,
              padding: "12px 16px",
              background: "rgba(2,6,23,0.55)",
              borderBottom: "1px solid rgba(148,163,184,0.14)",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <span
                style={{
                  fontSize: 13,
                  fontWeight: 700,
                  padding: "3px 10px",
                  borderRadius: 999,
                  background:
                    searchResp.total_matches > 0
                      ? "rgba(16,185,129,0.16)"
                      : "rgba(148,163,184,0.14)",
                  color: searchResp.total_matches > 0 ? "#34d399" : "#94a3b8",
                }}
              >
                {searchResp.total_matches.toLocaleString()} Match(es)
              </span>
              <span style={{ fontSize: 12, color: "#94a3b8" }}>
                across {searchResp.databases_searched} schema(s)
                {latencyMs !== null ? ` · ${latencyMs} ms` : ""}
              </span>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <input
                type="text"
                placeholder="Filter results..."
                value={resultFilter}
                onChange={(e) => setResultFilter(e.target.value)}
                style={{
                  width: 175,
                  padding: "6px 10px",
                  borderRadius: 7,
                  border: "1px solid rgba(148,163,184,0.22)",
                  background: "rgba(2,6,23,0.7)",
                  color: "#f8fafc",
                  fontSize: 12,
                }}
              />
              <div
                style={{
                  display: "inline-flex",
                  padding: 2,
                  borderRadius: 7,
                  background: "rgba(2,6,23,0.75)",
                  border: "1px solid rgba(148,163,184,0.18)",
                }}
              >
                <button
                  type="button"
                  onClick={() => setViewMode("cards")}
                  style={{
                    padding: "5px 10px",
                    borderRadius: 5,
                    border: "none",
                    cursor: "pointer",
                    fontSize: 11.5,
                    fontWeight: 600,
                    background: viewMode === "cards" ? "rgba(45,212,191,0.18)" : "transparent",
                    color: viewMode === "cards" ? "#5eead4" : "#94a3b8",
                  }}
                >
                  Cards
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode("table")}
                  style={{
                    padding: "5px 10px",
                    borderRadius: 5,
                    border: "none",
                    cursor: "pointer",
                    fontSize: 11.5,
                    fontWeight: 600,
                    background: viewMode === "table" ? "rgba(45,212,191,0.18)" : "transparent",
                    color: viewMode === "table" ? "#5eead4" : "#94a3b8",
                  }}
                >
                  Table
                </button>
              </div>
              <button
                type="button"
                onClick={handleExportCsv}
                style={{
                  padding: "6px 10px",
                  borderRadius: 7,
                  border: "1px solid rgba(148,163,184,0.22)",
                  background: "rgba(2,6,23,0.6)",
                  color: "#cbd5e1",
                  fontSize: 11.5,
                  fontWeight: 600,
                  cursor: "pointer",
                }}
              >
                CSV
              </button>
              <button
                type="button"
                onClick={handleExportJson}
                style={{
                  padding: "6px 10px",
                  borderRadius: 7,
                  border: "1px solid rgba(148,163,184,0.22)",
                  background: "rgba(2,6,23,0.6)",
                  color: "#cbd5e1",
                  fontSize: 11.5,
                  fontWeight: 600,
                  cursor: "pointer",
                }}
              >
                JSON
              </button>
            </div>
          </div>

          {/* Database Filter Tabs */}
          {searchResp.results.length > 1 && (
            <div
              style={{
                display: "flex",
                gap: 6,
                padding: "10px 16px",
                borderBottom: "1px solid rgba(148,163,184,0.12)",
                overflowX: "auto",
              }}
            >
              <button
                type="button"
                onClick={() => setActiveDbTab("__ALL__")}
                style={{
                  padding: "5px 11px",
                  borderRadius: 999,
                  border:
                    activeDbTab === "__ALL__"
                      ? "1px solid rgba(45,212,191,0.45)"
                      : "1px solid rgba(148,163,184,0.18)",
                  background:
                    activeDbTab === "__ALL__" ? "rgba(45,212,191,0.14)" : "rgba(2,6,23,0.4)",
                  color: activeDbTab === "__ALL__" ? "#5eead4" : "#94a3b8",
                  fontSize: 11.5,
                  fontWeight: 600,
                  whiteSpace: "nowrap",
                  cursor: "pointer",
                }}
              >
                All DBs ({searchResp.total_matches})
              </button>
              {searchResp.results.map((dbRes) => (
                <button
                  key={dbRes.database}
                  type="button"
                  onClick={() => setActiveDbTab(dbRes.database)}
                  style={{
                    padding: "5px 11px",
                    borderRadius: 999,
                    border:
                      activeDbTab === dbRes.database
                        ? "1px solid rgba(56,189,248,0.45)"
                        : "1px solid rgba(148,163,184,0.18)",
                    background:
                      activeDbTab === dbRes.database
                        ? "rgba(56,189,248,0.14)"
                        : "rgba(2,6,23,0.4)",
                    color:
                      activeDbTab === dbRes.database
                        ? "#7dd3fc"
                        : dbRes.results.length > 0
                          ? "#cbd5e1"
                          : "#64748b",
                    fontSize: 11.5,
                    fontWeight: 600,
                    whiteSpace: "nowrap",
                    cursor: "pointer",
                  }}
                >
                  {cleanDbTitle(dbRes.display_name)} ({dbRes.results.length}
                  {dbRes.has_more ? "+" : ""})
                </button>
              ))}
            </div>
          )}

          {/* Per-Database Content */}
          <div style={{ padding: 16, display: "flex", flexDirection: "column", gap: 16 }}>
            {visibleDbResults.map((dbRes) => {
              const rf = resultFilter.trim().toLowerCase();
              const visibleRows = rf
                ? dbRes.results.filter((item) =>
                    Object.values(item.record).some((v) => String(v).toLowerCase().includes(rf))
                  )
                : dbRes.results;

              const tableCols = Array.from(
                new Set(visibleRows.flatMap((r) => Object.keys(r.record)))
              ).slice(0, 10);

              return (
                <div
                  key={dbRes.database}
                  style={{
                    borderRadius: 10,
                    background: "rgba(2,6,23,0.48)",
                    border: "1px solid rgba(148,163,184,0.14)",
                    padding: 14,
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      flexWrap: "wrap",
                      gap: 8,
                      marginBottom: 12,
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <b style={{ fontSize: 14, color: "#f8fafc" }}>
                        {cleanDbTitle(dbRes.display_name)}
                      </b>
                      <span
                        style={{
                          fontSize: 11,
                          color: "#64748b",
                          fontFamily: "var(--mono)",
                        }}
                      >
                        {dbRes.database}
                      </span>
                    </div>
                    <span
                      style={{
                        fontSize: 10.5,
                        fontWeight: 700,
                        fontFamily: "var(--mono)",
                        padding: "3px 9px",
                        borderRadius: 999,
                        background: dbRes.timed_out
                          ? "rgba(245,158,11,0.15)"
                          : "rgba(148,163,184,0.12)",
                        color: dbRes.timed_out ? "#fbbf24" : "#94a3b8",
                      }}
                    >
                      {dbRes.timed_out
                        ? "TIMED OUT"
                        : `${visibleRows.length}${dbRes.has_more ? "+" : ` / ${dbRes.total.toLocaleString()}`} ROWS`}
                    </span>
                  </div>

                  {dbRes.error ? (
                    <div style={{ fontSize: 12.5, color: "#fca5a5" }}>{dbRes.error}</div>
                  ) : visibleRows.length === 0 ? (
                    <div style={{ fontSize: 12.5, color: "#64748b" }}>
                      No matching records in this database.
                    </div>
                  ) : viewMode === "cards" ? (
                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fill, minmax(310px, 1fr))",
                        gap: 10,
                      }}
                    >
                      {visibleRows.map((item) => {
                        const headline = pickRecordHeadline(item.record);
                        return (
                          <div
                            key={item.id}
                            style={{
                              padding: 13,
                              borderRadius: 9,
                              background: "rgba(15,23,42,0.86)",
                              border: "1px solid rgba(148,163,184,0.16)",
                              display: "flex",
                              flexDirection: "column",
                              gap: 8,
                            }}
                          >
                            <div
                              style={{
                                display: "flex",
                                justifyContent: "space-between",
                                alignItems: "center",
                                gap: 8,
                                paddingBottom: 8,
                                borderBottom: "1px solid rgba(148,163,184,0.12)",
                              }}
                            >
                              <b
                                dir="auto"
                                style={{
                                  fontSize: 13.5,
                                  color: "#5eead4",
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {highlightMatch(headline, searchResp.query)}
                              </b>
                              <button
                                type="button"
                                onClick={() =>
                                  handleCopyText(
                                    Object.entries(item.record)
                                      .map(([k, v]) => `${k}: ${v}`)
                                      .join("\n"),
                                    "Record summary copied"
                                  )
                                }
                                style={{
                                  padding: "3px 8px",
                                  borderRadius: 6,
                                  border: "1px solid rgba(148,163,184,0.22)",
                                  background: "rgba(2,6,23,0.6)",
                                  color: "#cbd5e1",
                                  fontSize: 10.5,
                                  cursor: "pointer",
                                  flexShrink: 0,
                                }}
                              >
                                Copy
                              </button>
                            </div>

                            <div style={{ display: "grid", gap: 5 }}>
                              {Object.entries(item.record)
                                .filter(([, v]) => v !== null && v !== undefined && String(v).trim() !== "")
                                .map(([k, v]) => (
                                  <div
                                    key={k}
                                    style={{
                                      display: "grid",
                                      gridTemplateColumns: "110px minmax(0, 1fr)",
                                      gap: 8,
                                      fontSize: 12,
                                      alignItems: "start",
                                    }}
                                  >
                                    <span
                                      style={{
                                        color: "#64748b",
                                        fontFamily: "var(--mono)",
                                        fontSize: 11,
                                        overflow: "hidden",
                                        textOverflow: "ellipsis",
                                      }}
                                    >
                                      {k}
                                    </span>
                                    <span
                                      dir="auto"
                                      title="Click to copy value"
                                      onClick={() => handleCopyText(v, `Copied ${k}`)}
                                      style={{
                                        color: "#e2e8f0",
                                        wordBreak: "break-word",
                                        cursor: "pointer",
                                      }}
                                    >
                                      {highlightMatch(v, searchResp.query)}
                                    </span>
                                  </div>
                                ))}
                            </div>

                            <div
                              style={{
                                display: "flex",
                                justifyContent: "space-between",
                                alignItems: "center",
                                paddingTop: 6,
                                borderTop: "1px solid rgba(148,163,184,0.1)",
                                fontSize: 10.5,
                                color: "#64748b",
                              }}
                            >
                              <span>Source: {item.source}</span>
                              <button
                                type="button"
                                onClick={() =>
                                  handleCopyText(JSON.stringify(item.record, null, 2), "JSON copied")
                                }
                                style={{
                                  background: "transparent",
                                  border: "none",
                                  color: "#94a3b8",
                                  fontSize: 10.5,
                                  cursor: "pointer",
                                }}
                              >
                                Copy JSON
                              </button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <div style={{ overflowX: "auto" }}>
                      <table
                        style={{
                          width: "100%",
                          borderCollapse: "collapse",
                          fontSize: 12.5,
                        }}
                      >
                        <thead>
                          <tr style={{ borderBottom: "1px solid rgba(148,163,184,0.2)" }}>
                            {tableCols.map((col) => (
                              <th
                                key={col}
                                style={{
                                  textAlign: "left",
                                  padding: "9px 10px",
                                  color: "#94a3b8",
                                  fontFamily: "var(--mono)",
                                  fontSize: 11,
                                  textTransform: "uppercase",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {col}
                              </th>
                            ))}
                            <th
                              style={{
                                textAlign: "right",
                                padding: "9px 10px",
                                color: "#94a3b8",
                                fontSize: 11,
                              }}
                            >
                              ACTION
                            </th>
                          </tr>
                        </thead>
                        <tbody>
                          {visibleRows.map((item) => (
                            <tr
                              key={item.id}
                              style={{
                                borderBottom: "1px solid rgba(148,163,184,0.08)",
                              }}
                            >
                              {tableCols.map((col) => {
                                const val = item.record[col] || "";
                                return (
                                  <td
                                    key={col}
                                    dir="auto"
                                    style={{
                                      padding: "9px 10px",
                                      maxWidth: 260,
                                      wordBreak: "break-word",
                                      color: "#e2e8f0",
                                    }}
                                  >
                                    {val ? (
                                      highlightMatch(val, searchResp.query)
                                    ) : (
                                      <span style={{ color: "#475569" }}>—</span>
                                    )}
                                  </td>
                                );
                              })}
                              <td
                                style={{
                                  padding: "9px 10px",
                                  textAlign: "right",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                <button
                                  type="button"
                                  onClick={() =>
                                    handleCopyText(
                                      JSON.stringify(item.record, null, 2),
                                      "Record copied"
                                    )
                                  }
                                  style={{
                                    padding: "4px 8px",
                                    borderRadius: 6,
                                    border: "1px solid rgba(148,163,184,0.22)",
                                    background: "transparent",
                                    color: "#cbd5e1",
                                    fontSize: 11,
                                    cursor: "pointer",
                                  }}
                                >
                                  Copy
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {dbRes.has_more && dbRes.next_cursor && (
                    <div style={{ marginTop: 12 }}>
                      <button
                        type="button"
                        disabled={searching}
                        onClick={() => void handleLoadMoreDb(dbRes.database, dbRes.next_cursor!)}
                        style={{
                          padding: "7px 14px",
                          borderRadius: 7,
                          border: "1px solid rgba(45,212,191,0.35)",
                          background: "rgba(45,212,191,0.12)",
                          color: "#5eead4",
                          fontSize: 12,
                          fontWeight: 600,
                          cursor: "pointer",
                        }}
                      >
                        {searching ? "Loading..." : "Load More Results →"}
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
