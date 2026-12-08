import { useEffect, useMemo, useRef, useState } from "react";
import { useLocale } from "../i18n/LocaleContext";
import { API_PREFIX, api, authStorage } from "../api/client";
import { Icon } from "../components/Icons";
import { SourceFavicon } from "../components/SourceFavicon";
import type {
  DryRunResponse,
  Finding,
  Investigation,
  InvestigationRequest,
  MaigretMeta,
  ModuleInfo,
  PlatformStats,
  SherlockMeta,
  TargetType,
} from "../types";
import {
  CATEGORY_COLOR_MAP,
  REFERENCE_CATEGORIES,
  downloadTextFile,
  getPageButtons,
  mapToReferenceCategory,
  normalizeFindingStatus,
} from "../utils/reference";

const TARGET_TYPES: Array<{ id: TargetType; label: string; desc: string }> = [
  { id: "username", label: "Username", desc: "Social & developer platforms" },
  { id: "email", label: "Email", desc: "44 sources: Gmail/Yahoo/Yandex/MS, avatars, activity & breach metadata" },
  { id: "phone", label: "Phone", desc: "46 sources: MENA/Global carriers, Twilio/Vonage/IPQS BYOK, spam, OSM, ENUM & breach metadata" },
  { id: "name", label: "Full Name", desc: "Public registries, Wikidata & people search" },
  { id: "web", label: "Domain / Web", desc: "WHOIS, DNS, TLS, CT logs & live web search" },
  { id: "ip", label: "IP Address", desc: "ASN, RDAP, BGP routing, geolocation & CTI" },
];

function autoDetectTargetType(raw: string): TargetType | null {
  const s = raw.trim();
  if (s.length < 3) return null;
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s)) return "email";
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(s) || /^\[?[0-9a-fA-F:]{4,}\]?$/.test(s) && s.includes(":")) {
    return "ip";
  }
  const digits = s.replace(/\D/g, "");
  if (/^\+?[\d\s().-]{7,22}$/.test(s) && digits.length >= 8 && digits.length <= 15) {
    return "phone";
  }
  if (/^https?:\/\//i.test(s) || /^[a-zA-Z0-9-]+\.[a-zA-Z]{2,10}(?:\/.*)?$/.test(s)) {
    return "web";
  }
  if (/\s+/.test(s) || /[^\x00-\x7F]/.test(s)) {
    return "name";
  }
  return null;
}

export interface ConsolePageProps {
  modules: ModuleInfo[];
  stats: PlatformStats | null;
  investigations: Investigation[];
  activeInvestigation: Investigation | null;
  onInvestigationUpdated: (inv: Investigation) => void;
  onOpenDossier: (inv: Investigation) => void;
  onSelectFinding: (f: Finding) => void;
  onNavigate: (route: string) => void;
  onToast: (msg: string) => void;
  defaultPreset?: "quick" | "std" | "deep";
}

export function ConsolePage({
  modules,
  stats,
  investigations,
  activeInvestigation,
  onInvestigationUpdated,
  onOpenDossier,
  onSelectFinding,
  onNavigate,
  onToast,
  defaultPreset = "std",
}: ConsolePageProps) {
  const { t } = useLocale();
  const [preset, setPreset] = useState<"quick" | "std" | "deep">(defaultPreset);
  const [mode, setMode] = useState<"unified" | "multi">("unified");
  const [targetType, setTargetType] = useState<TargetType>("username");
  const [query, setQuery] = useState("");
  const [caseName, setCaseName] = useState("");
  const [multiFields, setMultiFields] = useState({
    username: "",
    email: "",
    phone: "",
    name: "",
    web: "",
    ip: "",
  });

  const [selectedCats, setSelectedCats] = useState<Set<string>>(
    () => new Set(REFERENCE_CATEGORIES.map((c) => c.id))
  );
  const [pivotDepth, setPivotDepth] = useState<number>(2);
  const [pivotBudget, setPivotBudget] = useState<number>(6);
  const [includeCliTools, setIncludeCliTools] = useState(false);
  const [enablePermutations, setEnablePermutations] = useState(false);
  const [concurrency, setConcurrency] = useState<number>(20);
  const [timeoutSec, setTimeoutSec] = useState<number>(12);
  const [tagsText, setTagsText] = useState("");
  const [enablePivot, setEnablePivot] = useState(true);
  const [synthesizeProfile, setSynthesizeProfile] = useState(true);
  const [captureWarc, setCaptureWarc] = useState(true);
  const [autoExport, setAutoExport] = useState(false);

  // Unified Sherlock Engine configuration (NSFW excluded by default)
  const [sherlockMeta, setSherlockMeta] = useState<SherlockMeta | null>(null);
  const [sherlockEnabled, setSherlockEnabled] = useState(true);
  const [sherlockCategories, setSherlockCategories] = useState<string[]>([]);
  const [sherlockExcludedText, setSherlockExcludedText] = useState("");
  const [sherlockIncludeNsfw, setSherlockIncludeNsfw] = useState(false);
  const [showSherlockConfig, setShowSherlockConfig] = useState(false);

  // Unified Maigret Full Engine configuration (overlap dedup ON, NSFW excluded by default)
  const [maigretMeta, setMaigretMeta] = useState<MaigretMeta | null>(null);
  const [maigretEnabled, setMaigretEnabled] = useState(true);
  const [maigretCategories, setMaigretCategories] = useState<string[]>([]);
  const [maigretExcludedText, setMaigretExcludedText] = useState("");
  const [maigretIncludeNsfw, setMaigretIncludeNsfw] = useState(false);
  const [maigretIncludeEngines, setMaigretIncludeEngines] = useState(false);
  const [maigretDedupOverlaps, setMaigretDedupOverlaps] = useState(true);
  const [maigretMaxSites, setMaigretMaxSites] = useState<number>(450);
  const [showMaigretConfig, setShowMaigretConfig] = useState(false);

  const [launching, setLaunching] = useState(false);
  const [dryRunResult, setDryRunResult] = useState<DryRunResponse | null>(null);
  const [streamProgress, setStreamProgress] = useState<{
    completed: number;
    total: number;
  } | null>(null);

  // Findings table controls
  const [statusFilter, setStatusFilter] = useState<
    "all" | "found" | "unknown" | "not_found" | "error"
  >("all");
  const [searchFilter, setSearchFilter] = useState("");
  const [catFilter, setCatFilter] = useState("");
  const [sortBy, setSortBy] = useState<"status" | "name" | "conf">("status");
  const [page, setPage] = useState(1);

  const abortRef = useRef<AbortController | null>(null);
  const streamingIdRef = useRef<string | null>(null);
  const activeInvRef = useRef<Investigation | null>(activeInvestigation);
  activeInvRef.current = activeInvestigation;

  useEffect(() => {
    setPreset(defaultPreset);
    if (defaultPreset === "quick") {
      setTimeoutSec(10);
      setConcurrency(16);
    } else if (defaultPreset === "deep") {
      setTimeoutSec(20);
      setConcurrency(28);
    } else {
      setTimeoutSec(12);
      setConcurrency(20);
    }
  }, [defaultPreset]);

  useEffect(() => {
    api.sherlock
      .meta(sherlockIncludeNsfw)
      .then((m) => setSherlockMeta(m))
      .catch(() => undefined);
  }, [sherlockIncludeNsfw]);

  useEffect(() => {
    api.maigret
      .meta({
        includeNsfw: maigretIncludeNsfw,
        excludeOverlaps: maigretDedupOverlaps,
        includeEngines: maigretIncludeEngines,
      })
      .then((m) => setMaigretMeta(m))
      .catch(() => undefined);
  }, [maigretIncludeNsfw, maigretDedupOverlaps, maigretIncludeEngines]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      streamingIdRef.current = null;
    };
  }, []);

  // Automatically re-attach live progress polling & SSE when returning to a running investigation
  useEffect(() => {
    if (
      activeInvestigation &&
      (activeInvestigation.status === "running" ||
        activeInvestigation.status === "queued") &&
      streamingIdRef.current !== activeInvestigation.id
    ) {
      void startSseStream(activeInvestigation);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeInvestigation?.id, activeInvestigation?.status]);

  const enabledModulesForTarget = useMemo(() => {
    const activeTypes = new Set<TargetType>();
    if (mode === "unified") {
      activeTypes.add(targetType);
    } else {
      if (multiFields.username.trim()) activeTypes.add("username");
      if (multiFields.email.trim()) activeTypes.add("email");
      if (multiFields.phone.trim()) activeTypes.add("phone");
      if (multiFields.name.trim()) activeTypes.add("name");
      if (multiFields.web.trim()) activeTypes.add("web");
      if (multiFields.ip.trim()) activeTypes.add("ip");
      if (activeTypes.size === 0) activeTypes.add(targetType);
    }

    return modules.filter((m) => {
      if (!m.enabled || m.implementation_status === "disabled") return false;
      const supportsTarget = m.supported_targets.some((t) => activeTypes.has(t));
      if (!supportsTarget) return false;
      const cat = mapToReferenceCategory(m.category, m.supported_targets[0]);
      return selectedCats.has(cat);
    });
  }, [modules, mode, targetType, multiFields, selectedCats]);

  const moduleCategoryMap = useMemo(() => {
    const map = new Map<string, string>();
    modules.forEach((m) => {
      map.set(m.id, mapToReferenceCategory(m.category, m.supported_targets[0]));
    });
    return map;
  }, [modules]);

  const buildPayload = (): InvestigationRequest | null => {
    const tags = tagsText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const profileMap = {
      quick: "quick",
      std: "standard",
      deep: "deep",
    } as const;

    const base: InvestigationRequest = {
      profile: profileMap[preset],
      max_runtime_seconds:
        preset === "quick" ? 120 : preset === "deep" ? 1200 : 900,
      enable_pivot: enablePivot && pivotDepth > 0,
      include_cli_tools: includeCliTools,
      enable_username_permutations: enablePermutations,
      max_pivot_depth: enablePivot ? pivotDepth : 0,
      max_pivot_budget: pivotBudget,
      concurrency,
      case_name: caseName.trim() || undefined,
      tags: tags.length > 0 ? tags : undefined,
      sherlock_enabled: sherlockEnabled,
      sherlock_categories:
        sherlockEnabled && sherlockCategories.length > 0
          ? sherlockCategories
          : undefined,
      sherlock_excluded_sites: sherlockExcludedText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      sherlock_include_nsfw: sherlockIncludeNsfw,
      maigret_enabled: maigretEnabled,
      maigret_categories:
        maigretEnabled && maigretCategories.length > 0
          ? maigretCategories
          : undefined,
      maigret_excluded_sites: maigretExcludedText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean),
      maigret_include_nsfw: maigretIncludeNsfw,
      maigret_include_engines: maigretIncludeEngines,
      maigret_dedup_overlaps: maigretDedupOverlaps,
      maigret_max_sites: maigretMaxSites,
    };

    if (selectedCats.size < REFERENCE_CATEGORIES.length) {
      base.modules = enabledModulesForTarget.map((m) => m.id);
    }

    if (mode === "unified") {
      const q = query.trim();
      if (!q) return null;
      return {
        ...base,
        target_type: targetType,
        query: q,
        [targetType]: q,
      };
    }

    const payload: InvestigationRequest = { ...base };
    let anyField = false;
    (Object.keys(multiFields) as TargetType[]).forEach((k) => {
      const v = multiFields[k].trim();
      if (v) {
        payload[k] = v;
        if (!payload.target_type) {
          payload.target_type = k;
          payload.query = v;
        }
        anyField = true;
      }
    });
    return anyField ? payload : null;
  };

  const handlePresetChange = (p: "quick" | "std" | "deep") => {
    setPreset(p);
    if (p === "quick") {
      setTimeoutSec(10);
      setConcurrency(16);
    } else if (p === "deep") {
      setTimeoutSec(20);
      setConcurrency(28);
    } else {
      setTimeoutSec(12);
      setConcurrency(20);
    }
  };

  const toggleCategory = (catId: string) => {
    setSelectedCats((prev) => {
      const next = new Set(prev);
      if (next.has(catId)) {
        if (next.size > 1) next.delete(catId);
      } else {
        next.add(catId);
      }
      return next;
    });
  };

  const startSseStream = async (initialInv: Investigation) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    streamingIdRef.current = initialInv.id;

    let currentInv: Investigation = {
      ...initialInv,
      findings: [...(initialInv.findings || [])],
    };
    const seenIds = new Set(currentInv.findings.map((f) => f.id));
    const pendingFindings: Finding[] = [];
    let flushTimer: number | null = null;
    let streamFinished = false;

    const totalTarget =
      initialInv.summary?.metrics?.eligible ||
      enabledModulesForTarget.length ||
      1;
    let completedModules = initialInv.summary?.metrics?.attempted || 0;
    setStreamProgress({
      completed: Math.min(completedModules, totalTarget),
      total: totalTarget,
    });

    // Live 2-second progress & findings heartbeat alongside SSE (handles proxy buffering & tab switches)
    const livePollId = window.setInterval(async () => {
      if (controller.signal.aborted || streamFinished) return;
      try {
        const latest = await api.get(initialInv.id);
        const att = latest.summary?.metrics?.attempted;
        const elig = latest.summary?.metrics?.eligible || totalTarget;
        if (typeof att === "number") {
          completedModules = Math.max(completedModules, att);
          setStreamProgress({
            completed: Math.min(completedModules, elig),
            total: elig,
          });
        }
        if ((latest.findings?.length || 0) > currentInv.findings.length || latest.status !== currentInv.status) {
          currentInv = latest;
          latest.findings?.forEach((f) => seenIds.add(f.id));
          onInvestigationUpdated(latest);
        }
        if (
          latest.status === "completed" ||
          latest.status === "partial" ||
          latest.status === "failed" ||
          latest.status === "cancelled"
        ) {
          streamFinished = true;
          window.clearInterval(livePollId);
          setStreamProgress(null);
          controller.abort();
        }
      } catch {
        // ignore transient poll errors
      }
    }, 2000);

    const flush = () => {
      flushTimer = null;
      if (pendingFindings.length === 0) return;
      const batch = pendingFindings.splice(0, pendingFindings.length);
      currentInv = {
        ...currentInv,
        findings: [...currentInv.findings, ...batch],
      };
      onInvestigationUpdated(currentInv);
    };

    const scheduleFlush = () => {
      if (flushTimer === null) {
        flushTimer = window.setTimeout(flush, 100);
      }
    };

    try {
      const token = authStorage.getToken();
      const headers: Record<string, string> = {};
      if (token) headers["Authorization"] = `Bearer ${token}`;

      const res = await fetch(
        `${API_PREFIX}/investigations/${encodeURIComponent(initialInv.id)}/events`,
        { headers, signal: controller.signal }
      );
      if (!res.ok || !res.body) {
        throw new Error(`SSE unavailable (${res.status})`);
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const frames = buffer.split("\n\n");
        buffer = frames.pop() || "";

        for (const frame of frames) {
          let eventType = "message";
          const dataLines: string[] = [];
          for (const line of frame.split("\n")) {
            if (line.startsWith("event:")) {
              eventType = line.slice(6).trim();
            } else if (line.startsWith("data:")) {
              dataLines.push(line.slice(5).trim());
            }
          }
          if (dataLines.length === 0) continue;
          const rawData = dataLines.join("\n");
          let rawPayload: Record<string, unknown>;
          try {
            rawPayload = JSON.parse(rawData) as Record<string, unknown>;
          } catch {
            continue;
          }
          const dataObj = (
            rawPayload.data && typeof rawPayload.data === "object"
              ? rawPayload.data
              : rawPayload
          ) as Record<string, unknown>;

          if (
            eventType === "finding.created" ||
            eventType === "finding_emitted"
          ) {
            const f = (dataObj.finding || dataObj) as Finding;
            if (f && f.id && !seenIds.has(f.id)) {
              seenIds.add(f.id);
              pendingFindings.push(f);
              scheduleFlush();
            }
          } else if (
            eventType === "module.completed" ||
            eventType === "module.failed" ||
            eventType === "progress" ||
            eventType === "source_completed"
          ) {
            completedModules += 1;
            const cVal =
              typeof dataObj.completed === "number"
                ? dataObj.completed
                : completedModules;
            const tVal =
              typeof dataObj.total === "number" ? dataObj.total : totalTarget;
            setStreamProgress({
              completed: Math.min(cVal, tVal),
              total: tVal,
            });
          } else if (
            eventType === "investigation.completed" ||
            eventType === "investigation.failed" ||
            eventType === "investigation.cancelled" ||
            eventType === "investigation_completed" ||
            eventType === "investigation_failed" ||
            eventType === "investigation_cancelled"
          ) {
            streamFinished = true;
            if (flushTimer !== null) {
              clearTimeout(flushTimer);
              flush();
            }
            try {
              const finalInv = await api.get(initialInv.id);
              onInvestigationUpdated(finalInv);
              if (autoExport) {
                downloadTextFile(
                  `opentrace-${finalInv.id.slice(0, 8)}.json`,
                  "application/json",
                  JSON.stringify(finalInv, null, 2)
                );
              }
            } catch {
              // ignore fetch error
            }
            setStreamProgress(null);
          }
        }
      }
    } catch (err) {
      if ((err as Error).name !== "AbortError") {
        // Fallback polling if SSE disconnects before completion
      }
    } finally {
      window.clearInterval(livePollId);
      if (streamingIdRef.current === initialInv.id) {
        streamingIdRef.current = null;
      }
      if (flushTimer !== null) {
        clearTimeout(flushTimer);
        flush();
      }
      if (!streamFinished && !controller.signal.aborted) {
        // Poll until terminal state (up to 15 min for full 1,100+ source sweeps)
        for (let attempt = 0; attempt < 600; attempt++) {
          if (controller.signal.aborted) break;
          await new Promise((r) => setTimeout(r, 1500));
          try {
            const latest = await api.get(initialInv.id);
            onInvestigationUpdated(latest);
            if (
              latest.status !== "running" &&
              latest.status !== "queued"
            ) {
              setStreamProgress(null);
              if (autoExport) {
                downloadTextFile(
                  `opentrace-${latest.id.slice(0, 8)}.json`,
                  "application/json",
                  JSON.stringify(latest, null, 2)
                );
              }
              break;
            }
          } catch {
            break;
          }
        }
      }
    }
  };

  const handleLaunch = async () => {
    const payload = buildPayload();
    if (!payload) {
      onToast("Enter a target identifier before launching");
      return;
    }
    setLaunching(true);
    setDryRunResult(null);
    setPage(1);
    try {
      const inv = await api.createStream(payload);
      onInvestigationUpdated(inv);
      onToast(`Investigation ${inv.id.slice(0, 8)} started`);
      void startSseStream(inv);
    } catch (err) {
      onToast((err as Error).message || "Failed to launch investigation");
    } finally {
      setLaunching(false);
    }
  };

  const handleDryRun = async () => {
    const payload = buildPayload();
    if (!payload) {
      onToast("Enter a target identifier to preview dry run");
      return;
    }
    try {
      const res = await api.dryRun(payload);
      setDryRunResult(res);
      onToast(
        `Dry run: ${res.eligible_sources} modules ready (~${res.estimated_seconds}s max)`
      );
    } catch (err) {
      onToast((err as Error).message || "Dry run failed");
    }
  };

  const handleCancel = async () => {
    if (!activeInvestigation) return;
    try {
      abortRef.current?.abort();
      await api.cancel(activeInvestigation.id);
      const updated = await api.get(activeInvestigation.id).catch(() => ({
        ...activeInvestigation,
        status: "cancelled" as const,
      }));
      onInvestigationUpdated(updated);
      setStreamProgress(null);
      onToast("Investigation cancelled");
    } catch (err) {
      onToast((err as Error).message || "Cancel failed");
    }
  };

  const handleRetryFailed = async () => {
    if (!activeInvestigation) return;
    try {
      const updated = await api.retry(activeInvestigation.id);
      onInvestigationUpdated(updated);
      onToast("Retried failed/rate-limited sources");
    } catch (err) {
      onToast((err as Error).message || "Retry failed");
    }
  };

  const findings = activeInvestigation?.findings || [];
  const isRunning =
    activeInvestigation?.status === "running" ||
    activeInvestigation?.status === "queued";

  const counts = useMemo(() => {
    let found = 0;
    let unknown = 0;
    let not_found = 0;
    let error = 0;
    let confSum = 0;
    let confCount = 0;
    findings.forEach((f) => {
      const b = normalizeFindingStatus(f).bucket;
      if (b === "found") found++;
      else if (b === "unknown") unknown++;
      else if (b === "error") error++;
      else not_found++;

      const score =
        f.confidence === "high"
          ? 90
          : f.confidence === "medium"
            ? 65
            : f.confidence === "low"
              ? 35
              : 0;
      if (score > 0) {
        confSum += score;
        confCount++;
      }
    });
    return {
      found,
      unknown,
      not_found,
      error,
      total: findings.length,
      avgConf: confCount > 0 ? Math.round(confSum / confCount) : 0,
    };
  }, [findings]);

  const filteredFindings = useMemo(() => {
    const q = searchFilter.trim().toLowerCase();
    const list = findings.filter((f) => {
      const st = normalizeFindingStatus(f);
      if (statusFilter !== "all" && st.bucket !== statusFilter) return false;
      const cat =
        moduleCategoryMap.get(f.module_id) ||
        mapToReferenceCategory(
          typeof f.data?.category === "string" ? f.data.category : undefined,
          f.target_type
        );
      if (catFilter && cat !== catFilter) return false;
      if (
        q &&
        !`${f.source_name} ${f.module_id} ${f.title} ${f.evidence}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });

    const rankStatus: Record<string, number> = {
      found: 0,
      unknown: 1,
      error: 2,
      not_found: 3,
    };
    const rankConf: Record<string, number> = {
      high: 0,
      medium: 1,
      low: 2,
      none: 3,
    };

    return [...list].sort((a, b) => {
      if (sortBy === "name") {
        return a.source_name.localeCompare(b.source_name);
      }
      if (sortBy === "conf") {
        return (
          (rankConf[a.confidence] ?? 9) - (rankConf[b.confidence] ?? 9)
        );
      }
      return (
        (rankStatus[normalizeFindingStatus(a).bucket] ?? 9) -
        (rankStatus[normalizeFindingStatus(b).bucket] ?? 9)
      );
    });
  }, [
    findings,
    statusFilter,
    catFilter,
    searchFilter,
    sortBy,
    moduleCategoryMap,
  ]);

  const pageSize = 12;
  const totalPages = Math.max(1, Math.ceil(filteredFindings.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pageRows = filteredFindings.slice(
    (safePage - 1) * pageSize,
    safePage * pageSize
  );

  const activeTargetDisplay = activeInvestigation
    ? activeInvestigation.request.username ||
      activeInvestigation.request.email ||
      activeInvestigation.request.phone ||
      activeInvestigation.request.name ||
      activeInvestigation.request.web ||
      activeInvestigation.request.ip ||
      activeInvestigation.request.query ||
      activeInvestigation.id
    : "";

  const totalSources = Math.max(
    streamProgress?.total || 0,
    activeInvestigation?.summary?.metrics?.eligible || 0,
    counts.total,
    1
  );
  const completedSources = Math.min(
    totalSources,
    Math.max(
      streamProgress?.completed || 0,
      activeInvestigation?.summary?.metrics?.attempted || 0,
      counts.total
    )
  );
  const pct = isRunning
    ? Math.min(99, Math.round((completedSources / totalSources) * 100))
    : 100;

  return (
    <section className="view on" id="v-console">
      <div className="ph2">
        <div>
          <span className="lbl" style={{ color: "var(--ac)" }}>
            OPERATIONAL RECONNAISSANCE CONSOLE · EVIDENCE FIRST
          </span>
          <h1 style={{ marginTop: 8 }}>
            Investigate signals.{" "}
            <span style={{ color: "var(--ac)" }}>Preserve the evidence.</span>
          </h1>
          <p>
            Run bounded asynchronous queries across{" "}
            {stats?.active_sources_count ?? modules.length} active public
            sources. Findings represent corroborated public indicators for
            investigation leads.
          </p>
        </div>
      </div>

      <div className="cons">
        {/* Launch Panel */}
        <div className="pan lp">
          <div className="ph">
            <div>
              <h3>{t("Launch New Investigation")}</h3>
            </div>
            <div className="row">
              <div className="seg" style={{ width: "auto" }}>
                {(
                  [
                    ["quick", "Quick"],
                    ["std", "Standard"],
                    ["deep", "Deep"],
                  ] as const
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    className={preset === id ? "on" : ""}
                    onClick={() => handlePresetChange(id)}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                className={`btn sm ${enablePivot ? "pri" : "ghost"}`}
                onClick={() => setEnablePivot((v) => !v)}
                title="Automatically pivot Depth 2 across discovered emails, usernames, phones & websites"
                style={{ fontSize: 11.5 }}
              >
                {enablePivot ? `Auto-Pivot Depth ${pivotDepth}: ON` : "Auto-Pivot: OFF"}
              </button>
              <div className="seg" style={{ width: "auto" }}>
                <button
                  type="button"
                  className={mode === "unified" ? "on" : ""}
                  onClick={() => setMode("unified")}
                >
                  Unified
                </button>
                <button
                  type="button"
                  className={mode === "multi" ? "on" : ""}
                  onClick={() => setMode("multi")}
                >
                  Multi-Field
                </button>
              </div>
            </div>
          </div>

          <div className="pb">
            {mode === "unified" ? (
              <>
                <div className="field">
                  <span className="lbl">Target type</span>
                  <div className="seg">
                    {TARGET_TYPES.map((t) => (
                      <button
                        key={t.id}
                        type="button"
                        className={targetType === t.id ? "on" : ""}
                        onClick={() => setTargetType(t.id)}
                      >
                        {t.label}
                      </button>
                    ))}
                  </div>
                  <p className="mut" style={{ marginTop: 10, fontSize: 14 }}>
                    {TARGET_TYPES.find((t) => t.id === targetType)?.desc}
                  </p>
                </div>

                <div className="g2">
                  <div className="field">
                    <span className="lbl">Target identifier</span>
                    <input
                      className="in"
                      value={query}
                      onChange={(e) => {
                        const val = e.target.value;
                        setQuery(val);
                        const detected = autoDetectTargetType(val);
                        if (detected && detected !== targetType) {
                          setTargetType(detected);
                        }
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void handleLaunch();
                      }}
                      placeholder={
                        targetType === "username"
                          ? "e.g. torvalds, @octocat (auto-detects email/phone/IP/domain/name)"
                          : targetType === "email"
                            ? "name@gmail.com / yahoo / yandex / outlook"
                            : targetType === "phone"
                              ? "01012345678 or +201012345678"
                              : targetType === "ip"
                                ? "8.8.8.8 or 1.1.1.1"
                                : targetType === "web"
                                  ? "example.org"
                                  : "Ada Lovelace / محمد صلاح"
                      }
                    />
                  </div>
                  <div className="field">
                    <span className="lbl">Case name</span>
                    <input
                      className="in"
                      value={caseName}
                      onChange={(e) => setCaseName(e.target.value)}
                      placeholder="Optional case label"
                    />
                  </div>
                </div>
              </>
            ) : (
              <div className="g3">
                <div className="field">
                  <span className="lbl">Username</span>
                  <input
                    className="in"
                    value={multiFields.username}
                    onChange={(e) =>
                      setMultiFields((p) => ({ ...p, username: e.target.value }))
                    }
                    placeholder="torvalds"
                  />
                </div>
                <div className="field">
                  <span className="lbl">Email</span>
                  <input
                    className="in"
                    value={multiFields.email}
                    onChange={(e) =>
                      setMultiFields((p) => ({ ...p, email: e.target.value }))
                    }
                    placeholder="name@example.org"
                  />
                </div>
                <div className="field">
                  <span className="lbl">Phone (E.164)</span>
                  <input
                    className="in"
                    value={multiFields.phone}
                    onChange={(e) =>
                      setMultiFields((p) => ({ ...p, phone: e.target.value }))
                    }
                    placeholder="+14155552671"
                  />
                </div>
                <div className="field">
                  <span className="lbl">Full Name</span>
                  <input
                    className="in"
                    value={multiFields.name}
                    onChange={(e) =>
                      setMultiFields((p) => ({ ...p, name: e.target.value }))
                    }
                    placeholder="Ada Lovelace"
                  />
                </div>
                <div className="field">
                  <span className="lbl">Domain / Web</span>
                  <input
                    className="in"
                    value={multiFields.web}
                    onChange={(e) =>
                      setMultiFields((p) => ({ ...p, web: e.target.value }))
                    }
                    placeholder="example.org"
                  />
                </div>
                <div className="field">
                  <span className="lbl">IP Address</span>
                  <input
                    className="in"
                    value={multiFields.ip}
                    onChange={(e) =>
                      setMultiFields((p) => ({ ...p, ip: e.target.value }))
                    }
                    placeholder="8.8.8.8"
                  />
                </div>
              </div>
            )}

            <div className="field">
              <span className="lbl">
                Source categories{" "}
                <b style={{ color: "var(--ac)", marginLeft: 8 }}>
                  {enabledModulesForTarget.length} SOURCES SELECTED
                </b>
              </span>
              <div className="chips">
                {REFERENCE_CATEGORIES.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    className={`chip ${selectedCats.has(c.id) ? "on" : ""}`}
                    onClick={() => toggleCategory(c.id)}
                  >
                    <span
                      className="cdot"
                      style={{ background: c.color }}
                    />
                    {c.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="g4" style={{ gap: 22 }}>
              <div className="field">
                <span className="lbl">Pivot depth</span>
                <select
                  className="in"
                  value={pivotDepth}
                  onChange={(e) => setPivotDepth(Number(e.target.value))}
                >
                  <option value={0}>0 · Off</option>
                  <option value={1}>1 · Direct links (Email / Domain / Phone)</option>
                  <option value={2}>2 · 2-Hop Recursive Chain</option>
                  <option value={3}>3 · Deep 3-Hop Multi-Entity Chain</option>
                </select>
              </div>
              <div className="field">
                <span className="lbl">Pivot budget / hop</span>
                <select
                  className="in"
                  value={pivotBudget}
                  onChange={(e) => setPivotBudget(Number(e.target.value))}
                >
                  <option value={3}>3 entities / hop (Fast)</option>
                  <option value={6}>6 entities / hop (Balanced)</option>
                  <option value={12}>12 entities / hop (Deep)</option>
                </select>
              </div>
              <div className="field">
                <span className="lbl">Concurrency</span>
                <select
                  className="in"
                  value={concurrency}
                  onChange={(e) => setConcurrency(Number(e.target.value))}
                >
                  <option value={8}>8 workers</option>
                  <option value={10}>10 workers</option>
                  <option value={16}>16 workers</option>
                </select>
              </div>
              <div className="field">
                <span className="lbl">
                  Timeout / source{" "}
                  <b style={{ color: "var(--ink)", marginLeft: 8 }}>
                    {timeoutSec}s
                  </b>
                </span>
                <input
                  type="range"
                  min={4}
                  max={30}
                  value={timeoutSec}
                  onChange={(e) => setTimeoutSec(Number(e.target.value))}
                  style={{ marginTop: 18 }}
                />
              </div>
              <div className="field">
                <span className="lbl">Tags</span>
                <input
                  className="in"
                  value={tagsText}
                  onChange={(e) => setTagsText(e.target.value)}
                  placeholder="case-24, triage"
                />
              </div>
            </div>

            <div className="g2 optg">
              <div className="opt">
                <div>
                  <b>Enable Recursive Pivoting</b>
                  <span>
                    Follow discovered handles and domains to the selected depth
                  </span>
                </div>
                <label className="tog">
                  <input
                    type="checkbox"
                    checked={enablePivot}
                    onChange={(e) => setEnablePivot(e.target.checked)}
                  />
                  <i />
                </label>
              </div>
              <div className="opt">
                <div>
                  <b>Include Local CLI Tools</b>
                  <span>
                    Run installed allowlisted CLI tools (e.g. Holehe) and merge results
                  </span>
                </div>
                <label className="tog">
                  <input
                    type="checkbox"
                    checked={includeCliTools}
                    onChange={(e) => setIncludeCliTools(e.target.checked)}
                  />
                  <i />
                </label>
              </div>
              <div className="opt">
                <div>
                  <b>Username Permutator</b>
                  <span>
                    Generate &amp; check smart handle variants (_dev, .official, the..., 99)
                  </span>
                </div>
                <label className="tog">
                  <input
                    type="checkbox"
                    checked={enablePermutations}
                    onChange={(e) => setEnablePermutations(e.target.checked)}
                  />
                  <i />
                </label>
              </div>
              <div className="opt">
                <div>
                  <b>
                    Adult / NSFW Platforms (Opt-in ·{" "}
                    {(sherlockMeta?.nsfw_sites ?? 19) + (maigretMeta?.nsfw_sites ?? 118)} sites)
                  </b>
                  <span>
                    Strict exact-username check across Sherlock &amp; Maigret NSFW catalogs (off by default)
                  </span>
                </div>
                <label className="tog">
                  <input
                    type="checkbox"
                    checked={sherlockIncludeNsfw || maigretIncludeNsfw}
                    onChange={(e) => {
                      const next = e.target.checked;
                      setSherlockIncludeNsfw(next);
                      setMaigretIncludeNsfw(next);
                    }}
                  />
                  <i />
                </label>
              </div>
              <div className="opt">
                <div>
                  <b>Synthesize Unified Profile</b>
                  <span>
                    Merge observations and preserve conflicting values
                  </span>
                </div>
                <label className="tog">
                  <input
                    type="checkbox"
                    checked={synthesizeProfile}
                    onChange={(e) => setSynthesizeProfile(e.target.checked)}
                  />
                  <i />
                </label>
              </div>
              <div className="opt">
                <div>
                  <b>Capture WARC Evidence</b>
                  <span>
                    Seal raw responses with SHA-256 for chain of custody
                  </span>
                </div>
                <label className="tog">
                  <input
                    type="checkbox"
                    checked={captureWarc}
                    onChange={(e) => setCaptureWarc(e.target.checked)}
                  />
                  <i />
                </label>
              </div>
              <div className="opt">
                <div>
                  <b>Auto-export on completion</b>
                  <span>Save a JSON report when the run finishes</span>
                </div>
                <label className="tog">
                  <input
                    type="checkbox"
                    checked={autoExport}
                    onChange={(e) => setAutoExport(e.target.checked)}
                  />
                  <i />
                </label>
              </div>
              <div className="opt" style={{ gridColumn: "1 / -1", display: "block" }}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 12,
                  }}
                >
                  <div>
                    <b>Sherlock Username Database Engine</b>
                    <span>
                      {sherlockMeta
                        ? `${sherlockMeta.enabled_default} default-safe sites (${sherlockMeta.total_imported} imported · ${sherlockMeta.dataset_version} · ${sherlockMeta.license})`
                        : "Native pinned Sherlock multi-site catalog (NSFW excluded by default)"}
                    </span>
                  </div>
                  <div className="row" style={{ gap: 10 }}>
                    {sherlockEnabled && (
                      <button
                        type="button"
                        className="btn ghost sm"
                        onClick={() => setShowSherlockConfig((v) => !v)}
                      >
                        {showSherlockConfig ? "Hide filters" : "Categories & filters"}
                      </button>
                    )}
                    <label className="tog">
                      <input
                        type="checkbox"
                        checked={sherlockEnabled}
                        onChange={(e) => setSherlockEnabled(e.target.checked)}
                      />
                      <i />
                    </label>
                  </div>
                </div>
                {sherlockEnabled && showSherlockConfig && (
                  <div
                    style={{
                      marginTop: 12,
                      paddingTop: 12,
                      borderTop: "1px solid var(--bd)",
                      display: "grid",
                      gap: 10,
                    }}
                  >
                    <div>
                      <span className="lbl" style={{ display: "block", marginBottom: 6 }}>
                        Category filter ({sherlockCategories.length === 0 ? "All categories" : `${sherlockCategories.length} selected`} · domain/keyword classified)
                      </span>
                      <div className="chips">
                        <button
                          type="button"
                          className={`chip ${sherlockCategories.length === 0 ? "on" : ""}`}
                          onClick={() => setSherlockCategories([])}
                        >
                          All
                        </button>
                        {(sherlockMeta?.categories_order || [
                          "Social Networks",
                          "Developer Platforms",
                          "Forums & Communities",
                          "Gaming",
                          "Creative & Portfolio",
                          "Music & Media",
                          "Blogging & Publishing",
                          "Professional Networks",
                          "Education & Research",
                          "E-commerce & Marketplaces",
                          "Other Public Platforms",
                        ]).map((cat) => {
                          const active = sherlockCategories.includes(cat);
                          const cnt = sherlockMeta?.category_counts?.[cat];
                          return (
                            <button
                              key={cat}
                              type="button"
                              className={`chip ${active ? "on" : ""}`}
                              onClick={() =>
                                setSherlockCategories((prev) =>
                                  prev.includes(cat)
                                    ? prev.filter((c) => c !== cat)
                                    : [...prev, cat]
                                )
                              }
                            >
                              {cat}
                              {typeof cnt === "number" ? ` (${cnt})` : ""}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                    <div className="row" style={{ gap: 12, flexWrap: "wrap" }}>
                      <div style={{ flex: "1 1 240px" }}>
                        <span className="lbl" style={{ display: "block", marginBottom: 4 }}>
                          Exclude specific sites (comma-separated)
                        </span>
                        <input
                          className="inp"
                          value={sherlockExcludedText}
                          onChange={(e) => setSherlockExcludedText(e.target.value)}
                          placeholder="e.g. TikTok, Instagram, Steam"
                        />
                      </div>
                      <label
                        style={{
                          display: "inline-flex",
                          alignItems: "center",
                          gap: 8,
                          fontSize: 12,
                          color: "var(--tx2)",
                          cursor: "pointer",
                        }}
                      >
                        <input
                          type="checkbox"
                          checked={sherlockIncludeNsfw}
                          onChange={(e) => setSherlockIncludeNsfw(e.target.checked)}
                        />
                        Include NSFW definitions ({sherlockMeta?.nsfw_sites ?? 19} sites, off by default)
                      </label>
                    </div>
                  </div>
                )}
              </div>
              <div className="opt" style={{ gridColumn: "1 / -1", display: "block" }}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 12,
                  }}
                >
                  <div>
                    <b>Maigret Full Database Engine (User ID / Lang / Country / Links)</b>
                    <span>
                      {maigretMeta
                        ? `${maigretMeta.direct_unique_default.toLocaleString()} curated unique sites (${maigretMeta.total_imported.toLocaleString()} total · ${maigretMeta.overlap_sherlock + maigretMeta.overlap_whatsmyname} overlaps skipped · ${maigretMeta.dataset_version})`
                        : "Native pinned Maigret multi-site engine with deduplication and profile extractor"}
                    </span>
                  </div>
                  <div className="row" style={{ gap: 10 }}>
                    {maigretEnabled && (
                      <button
                        type="button"
                        className="btn ghost sm"
                        onClick={() => setShowMaigretConfig((v) => !v)}
                      >
                        {showMaigretConfig ? "Hide filters" : "Scope & filters"}
                      </button>
                    )}
                    <label className="tog">
                      <input
                        type="checkbox"
                        checked={maigretEnabled}
                        onChange={(e) => setMaigretEnabled(e.target.checked)}
                      />
                      <i />
                    </label>
                  </div>
                </div>
                {maigretEnabled && showMaigretConfig && (
                  <div
                    style={{
                      marginTop: 12,
                      paddingTop: 12,
                      borderTop: "1px solid var(--bd)",
                      display: "grid",
                      gap: 10,
                    }}
                  >
                    <div>
                      <span className="lbl" style={{ display: "block", marginBottom: 6 }}>
                        Category filter ({maigretCategories.length === 0 ? "All categories" : `${maigretCategories.length} selected`})
                      </span>
                      <div className="chips">
                        <button
                          type="button"
                          className={`chip ${maigretCategories.length === 0 ? "on" : ""}`}
                          onClick={() => setMaigretCategories([])}
                        >
                          All
                        </button>
                        {(maigretMeta?.categories_order || [
                          "Social Networks",
                          "Developer Platforms",
                          "Forums & Communities",
                          "Gaming",
                          "Creative & Portfolio",
                          "Music & Media",
                          "Blogging & Publishing",
                          "Professional Networks",
                          "Education & Research",
                          "E-commerce & Marketplaces",
                          "Other Public Platforms",
                        ]).map((cat) => {
                          const active = maigretCategories.includes(cat);
                          const cnt = maigretMeta?.category_counts?.[cat];
                          return (
                            <button
                              key={cat}
                              type="button"
                              className={`chip ${active ? "on" : ""}`}
                              onClick={() =>
                                setMaigretCategories((prev) =>
                                  prev.includes(cat)
                                    ? prev.filter((c) => c !== cat)
                                    : [...prev, cat]
                                )
                              }
                            >
                              {cat}
                              {typeof cnt === "number" ? ` (${cnt})` : ""}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                    <div className="row" style={{ gap: 12, flexWrap: "wrap" }}>
                      <div style={{ flex: "1 1 200px" }}>
                        <span className="lbl" style={{ display: "block", marginBottom: 4 }}>
                          Site coverage cap (ranked by traffic)
                        </span>
                        <select
                          className="inp"
                          value={maigretMaxSites}
                          onChange={(e) => setMaigretMaxSites(Number(e.target.value))}
                        >
                          <option value={250}>Top 250 unique sites (Fast)</option>
                          <option value={450}>Top 450 unique sites (Standard)</option>
                          <option value={1000}>Top 1,000 unique sites</option>
                          <option value={0}>All eligible sites ({maigretMeta?.eligible_with_filters?.toLocaleString() ?? "2,236+"})</option>
                        </select>
                      </div>
                      <div style={{ flex: "1 1 220px" }}>
                        <span className="lbl" style={{ display: "block", marginBottom: 4 }}>
                          Exclude Maigret sites (comma-separated)
                        </span>
                        <input
                          className="inp"
                          value={maigretExcludedText}
                          onChange={(e) => setMaigretExcludedText(e.target.value)}
                          placeholder="e.g. VK, Pikabu"
                        />
                      </div>
                    </div>
                    <div className="row" style={{ gap: 16, flexWrap: "wrap", fontSize: 12, color: "var(--tx2)" }}>
                      <label style={{ display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer" }}>
                        <input
                          type="checkbox"
                          checked={maigretDedupOverlaps}
                          onChange={(e) => setMaigretDedupOverlaps(e.target.checked)}
                        />
                        Exclude overlaps with Sherlock &amp; WhatsMyName
                      </label>
                      <label style={{ display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer" }}>
                        <input
                          type="checkbox"
                          checked={maigretIncludeEngines}
                          onChange={(e) => setMaigretIncludeEngines(e.target.checked)}
                        />
                        Include forum/CMS engines (XenForo, phpBB, WordPress — up to 14.7k sites)
                      </label>
                      <label style={{ display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer" }}>
                        <input
                          type="checkbox"
                          checked={maigretIncludeNsfw}
                          onChange={(e) => setMaigretIncludeNsfw(e.target.checked)}
                        />
                        Include NSFW ({maigretMeta?.nsfw_sites ?? 118}, off by default)
                      </label>
                    </div>
                  </div>
                )}
              </div>
            </div>

            <div className="row" style={{ marginTop: 22 }}>
              <button
                type="button"
                className="btn pri sp"
                style={{ flex: 1, padding: 15 }}
                disabled={launching || isRunning}
                onClick={() => void handleLaunch()}
              >
                <Icon name="play" />
                {launching ? "Launching..." : "Launch Investigation"}
              </button>
              <button
                type="button"
                className="btn"
                style={{ padding: "15px 26px" }}
                onClick={() => void handleDryRun()}
              >
                Dry run
              </button>
              {isRunning && (
                <button
                  type="button"
                  className="btn"
                  style={{ padding: "15px 26px" }}
                  onClick={() => void handleCancel()}
                >
                  <Icon name="stop" /> Cancel
                </button>
              )}
            </div>

            {dryRunResult && (
              <div
                className="note ok"
                style={{ marginTop: 14, display: "flex", justifyContent: "space-between", gap: 12 }}
              >
                <span>
                  Dry run ready: <b>{dryRunResult.eligible_sources}</b> modules
                  selected · Estimated max {dryRunResult.estimated_seconds}s
                </span>
                <button
                  type="button"
                  className="btn sm ghost"
                  onClick={() => setDryRunResult(null)}
                >
                  Dismiss
                </button>
              </div>
            )}

            <p
              className="mut"
              style={{ fontSize: 12, marginTop: 16, lineHeight: 1.6 }}
            >
              Strict compliance: public sources only. Zero paid APIs required.
              Strictly no password dumps, private mailbox probing, credential
              stuffing, or CAPTCHA bypass. Matches are candidates, not proof of
              personal identity.
            </p>
          </div>
        </div>

        {/* Current Findings */}
        <div className="pan" id="resPan">
          <div className="ph">
            <div className="cf">
              <div className="row" style={{ gap: 12 }}>
                <h3>Current findings</h3>
                <span
                  className={`tag ${
                    activeInvestigation?.status === "completed"
                      ? "ok"
                      : isRunning
                        ? "ac"
                        : activeInvestigation?.status === "failed"
                          ? "bad"
                          : ""
                  }`}
                >
                  {activeInvestigation
                    ? activeInvestigation.status.toUpperCase()
                    : "IDLE"}
                </span>
              </div>
              <span
                className="mut m"
                style={{ fontSize: 12, marginTop: 6, display: "block" }}
              >
                {activeInvestigation
                  ? `${activeTargetDisplay} · ${
                      activeInvestigation.request.target_type || "multi"
                    }`
                  : "Launch an investigation or select a recent run below"}
              </span>
            </div>
            {activeInvestigation && (
              <div className="row">
                <button
                  type="button"
                  className="btn sm"
                  onClick={() => void handleRetryFailed()}
                >
                  <Icon name="refresh" /> Retry failed
                </button>
                <button
                  type="button"
                  className="btn sm pri"
                  onClick={() => onOpenDossier(activeInvestigation)}
                >
                  Open dossier <Icon name="chev" />
                </button>
              </div>
            )}
          </div>

          {activeInvestigation && (
            <>
              <div className="idb">
                <span className="dim">INVESTIGATION</span>
                <b>{activeInvestigation.id}</b>
                <button
                  type="button"
                  className="btn sm ghost"
                  onClick={() => {
                    navigator.clipboard?.writeText(activeInvestigation.id);
                    onToast("Copied investigation ID");
                  }}
                >
                  <Icon name="copy" /> Copy ID
                </button>
              </div>

              {isRunning && (() => {
                const totalSquares = 80;
                const doneSquares = Math.round((pct / 100) * totalSquares);
                const foundSquares =
                  counts.total > 0
                    ? Math.min(
                        doneSquares,
                        Math.max(
                          counts.found > 0 ? 1 : 0,
                          Math.round((counts.found / Math.max(1, counts.total)) * doneSquares)
                        )
                      )
                    : 0;
                const warnSquares =
                  counts.total > 0
                    ? Math.min(
                        doneSquares - foundSquares,
                        Math.round((counts.unknown / Math.max(1, counts.total)) * doneSquares)
                      )
                    : 0;
                const errSquares =
                  counts.total > 0
                    ? Math.min(
                        doneSquares - foundSquares - warnSquares,
                        Math.round((counts.error / Math.max(1, counts.total)) * doneSquares)
                      )
                    : 0;
                const activeCount = Math.min(4, Math.max(1, totalSquares - doneSquares));
                return (
                  <div className="scan-wrap">
                    <div className="scan-head">
                      <div className="row" style={{ gap: 10 }}>
                        <div className="spin" />
                        <span>SCANNING PUBLIC SOURCES</span>
                        <span className="mut">
                          {`${completedSources.toLocaleString()} / ${totalSources.toLocaleString()} sources`}
                          {counts.found > 0 ? ` · ${counts.found} found` : ""}
                        </span>
                      </div>
                      <span className="scan-pct">{pct}%</span>
                    </div>
                    <div className="scan-grid" aria-label={`Scan progress ${pct}%`}>
                      {Array.from({ length: totalSquares }, (_, idx) => {
                        let cls = "scan-sq";
                        if (idx < foundSquares) cls += " ok";
                        else if (idx < foundSquares + warnSquares) cls += " warn";
                        else if (idx < foundSquares + warnSquares + errSquares) cls += " bad";
                        else if (idx < doneSquares) cls += " nm";
                        else if (idx < doneSquares + activeCount) cls += " act";
                        return <i key={idx} className={cls} />;
                      })}
                    </div>
                  </div>
                );
              })()}

              <div className="sum">
                <div>
                  <span className="lbl">Found</span>
                  <b style={{ color: "var(--ok)" }}>{counts.found}</b>
                </div>
                <div>
                  <span className="lbl">Needs review</span>
                  <b style={{ color: "var(--warn)" }}>{counts.unknown}</b>
                </div>
                <div>
                  <span className="lbl">Not found</span>
                  <b className="mut">{counts.not_found}</b>
                </div>
                <div>
                  <span className="lbl">Errors</span>
                  <b style={{ color: "var(--bad)" }}>{counts.error}</b>
                </div>
                <div>
                  <span className="lbl">Sources checked</span>
                  <b>
                    {activeInvestigation.summary?.metrics?.attempted ??
                      counts.total}
                  </b>
                </div>
                <div>
                  <span className="lbl">Avg confidence</span>
                  <b>{counts.avgConf ? `${counts.avgConf}%` : "—"}</b>
                </div>
              </div>

              {activeInvestigation.sherlock_execution && (
                <div
                  style={{
                    marginTop: 10,
                    padding: "10px 14px",
                    borderRadius: 10,
                    border: "1px solid var(--bd)",
                    background: "rgba(255,255,255,0.02)",
                    display: "flex",
                    flexWrap: "wrap",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 10,
                    fontSize: 12,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span className="tag ac">Sherlock Engine</span>
                    <span className="m mut">
                      {activeInvestigation.sherlock_execution.dataset_version} ·{" "}
                      {activeInvestigation.sherlock_execution.attempted} attempted /{" "}
                      {activeInvestigation.sherlock_execution.remaining} remaining (
                      {activeInvestigation.sherlock_execution.eligible_for_investigation} eligible)
                    </span>
                  </div>
                  <div className="row" style={{ gap: 10 }}>
                    <span className="st ok">
                      {activeInvestigation.sherlock_execution.found} Found
                    </span>
                    <span className="st warn">
                      {activeInvestigation.sherlock_execution.inconclusive} Candidates
                    </span>
                    <span className="st nm">
                      {activeInvestigation.sherlock_execution.not_found} No match
                    </span>
                    <span className="st bad">
                      {activeInvestigation.sherlock_execution.blocked +
                        activeInvestigation.sherlock_execution.rate_limited +
                        activeInvestigation.sherlock_execution.timeout +
                        activeInvestigation.sherlock_execution.error}{" "}
                      Blocked/Err
                    </span>
                  </div>
                </div>
              )}

              {activeInvestigation.maigret_execution && (
                <div
                  style={{
                    marginTop: 8,
                    padding: "10px 14px",
                    borderRadius: 10,
                    border: "1px solid var(--bd)",
                    background: "rgba(255,255,255,0.02)",
                    display: "flex",
                    flexWrap: "wrap",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 10,
                    fontSize: 12,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span className="tag ac">Maigret Engine</span>
                    <span className="m mut">
                      {activeInvestigation.maigret_execution.dataset_version} ·{" "}
                      {activeInvestigation.maigret_execution.attempted} attempted ·{" "}
                      {activeInvestigation.maigret_execution.excluded_overlaps} overlaps deduplicated ·{" "}
                      {activeInvestigation.maigret_execution.profiles_with_extracted_metadata} enriched profiles
                    </span>
                  </div>
                  <div className="row" style={{ gap: 10 }}>
                    <span className="st ok">
                      {activeInvestigation.maigret_execution.found} Found
                    </span>
                    <span className="st warn">
                      {activeInvestigation.maigret_execution.inconclusive} Candidates
                    </span>
                    <span className="st nm">
                      {activeInvestigation.maigret_execution.not_found} No match
                    </span>
                    <span className="st bad">
                      {activeInvestigation.maigret_execution.blocked +
                        activeInvestigation.maigret_execution.rate_limited +
                        activeInvestigation.maigret_execution.timeout +
                        activeInvestigation.maigret_execution.error}{" "}
                      Blocked/Err
                    </span>
                  </div>
                </div>
              )}

              {counts.total > 0 && (
                <>
                  <div className="sbar">
                    {counts.found > 0 && (
                      <i
                        style={{
                          width: `${(counts.found / counts.total) * 100}%`,
                          background: "var(--ok)",
                        }}
                      />
                    )}
                    {counts.unknown > 0 && (
                      <i
                        style={{
                          width: `${(counts.unknown / counts.total) * 100}%`,
                          background: "var(--warn)",
                        }}
                      />
                    )}
                    {counts.error > 0 && (
                      <i
                        style={{
                          width: `${(counts.error / counts.total) * 100}%`,
                          background: "var(--bad)",
                        }}
                      />
                    )}
                    {counts.not_found > 0 && (
                      <i
                        style={{
                          width: `${(counts.not_found / counts.total) * 100}%`,
                          background: "#323b4a",
                        }}
                      />
                    )}
                  </div>
                  <div className="slg">
                    <span>
                      <i style={{ background: "var(--ok)" }} />
                      Found ({counts.found})
                    </span>
                    <span>
                      <i style={{ background: "var(--warn)" }} />
                      Needs review ({counts.unknown})
                    </span>
                    <span>
                      <i style={{ background: "var(--bad)" }} />
                      Error ({counts.error})
                    </span>
                    <span>
                      <i style={{ background: "#4a5565" }} />
                      Not found ({counts.not_found})
                    </span>
                  </div>
                </>
              )}

              <div className="fb">
                <div className="chips">
                  {(
                    [
                      ["all", "All"],
                      ["found", "Found"],
                      ["unknown", "Needs review"],
                      ["not_found", "Not found"],
                      ["error", "Errors"],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      className={`chip ${statusFilter === id ? "on" : ""}`}
                      onClick={() => {
                        setStatusFilter(id);
                        setPage(1);
                      }}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <input
                  className="in"
                  value={searchFilter}
                  onChange={(e) => {
                    setSearchFilter(e.target.value);
                    setPage(1);
                  }}
                  placeholder="Search source or message..."
                />
                <select
                  className="in"
                  value={catFilter}
                  onChange={(e) => {
                    setCatFilter(e.target.value);
                    setPage(1);
                  }}
                >
                  <option value="">All categories</option>
                  {REFERENCE_CATEGORIES.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.label}
                    </option>
                  ))}
                </select>
                <select
                  className="in"
                  value={sortBy}
                  onChange={(e) =>
                    setSortBy(e.target.value as "status" | "name" | "conf")
                  }
                >
                  <option value="status">Sort: Status</option>
                  <option value="name">Sort: Source</option>
                  <option value="conf">Sort: Confidence</option>
                </select>
              </div>

              <div className="tw">
                <table>
                  <thead>
                    <tr>
                      <th>Status</th>
                      <th>Source</th>
                      <th>Category</th>
                      <th>Message</th>
                      <th>Conf.</th>
                      <th />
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
                          No findings match the current filters.
                        </td>
                      </tr>
                    ) : (
                      pageRows.map((f) => {
                        const st = normalizeFindingStatus(f);
                        const cat =
                          moduleCategoryMap.get(f.module_id) ||
                          mapToReferenceCategory(
                            typeof f.data?.category === "string"
                              ? f.data.category
                              : undefined,
                            f.target_type
                          );
                        const rowData = (f.data && typeof f.data === "object" ? f.data : {}) as Record<string, unknown>;
                        const rowAvatar =
                          typeof rowData.avatar_url === "string" && rowData.avatar_url.startsWith("http")
                            ? rowData.avatar_url
                            : typeof rowData.avatar === "string" && rowData.avatar.startsWith("http")
                              ? rowData.avatar
                              : null;
                        const rowBio =
                          typeof rowData.bio === "string" && rowData.bio.trim()
                            ? rowData.bio.trim()
                            : null;
                        const rowDisplayName =
                          typeof rowData.display_name === "string" && rowData.display_name.trim()
                            ? rowData.display_name.trim()
                            : null;
                        const rowSummary = rowBio
                          ? `${rowDisplayName ? `${rowDisplayName} — ` : ""}${rowBio}`
                          : f.evidence || f.title;
                        return (
                          <tr
                            key={f.id}
                            className="click"
                            onClick={() => onSelectFinding(f)}
                          >
                            <td>
                              <span className={`st ${st.cssClass}`}>
                                {st.label}
                              </span>
                            </td>
                            <td>
                              <SourceFavicon
                                url={
                                  (typeof rowData.profile_url === "string" && rowData.profile_url) ||
                                  f.profile_url ||
                                  f.public_evidence_url
                                }
                                fallbackUrl={f.source_url}
                                name={f.source_name}
                                color={CATEGORY_COLOR_MAP[cat] || "#2dd4bf"}
                                size={22}
                                showDomain
                              />
                            </td>
                            <td>
                              <span
                                className="cdot"
                                style={{
                                  background:
                                    CATEGORY_COLOR_MAP[cat] || "#60a5fa",
                                }}
                              />
                              {cat}
                            </td>
                            <td style={{ maxWidth: 320 }}>
                              <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                                {rowAvatar && (
                                  <img
                                    src={rowAvatar}
                                    alt=""
                                    onError={(e) => {
                                      (e.currentTarget as HTMLImageElement).style.display = "none";
                                    }}
                                    style={{
                                      width: 24,
                                      height: 24,
                                      borderRadius: "50%",
                                      objectFit: "cover",
                                      border: "1px solid var(--line2)",
                                      flexShrink: 0,
                                    }}
                                  />
                                )}
                                <span
                                  className="mut"
                                  style={{
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap",
                                  }}
                                  title={rowSummary}
                                >
                                  {rowSummary}
                                </span>
                              </div>
                            </td>
                            <td className="m">{f.confidence}</td>
                            <td>
                              <Icon name="chev" className="ic dim" />
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {filteredFindings.length > pageSize && (
                <div className="pg">
                  <span>
                    Showing {(safePage - 1) * pageSize + 1}–
                    {Math.min(safePage * pageSize, filteredFindings.length)} of{" "}
                    {filteredFindings.length} findings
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
                        <span key={`e-${i}`} className="dim">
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
            </>
          )}
        </div>

        {/* Recent Investigations */}
        <div className="pan">
          <div className="ph">
            <h3>Recent investigations</h3>
            <button
              type="button"
              className="btn sm ghost"
              onClick={() => onNavigate("app/investigations")}
            >
              View all
            </button>
          </div>
          <div className="pb" style={{ paddingTop: 8, paddingBottom: 8 }}>
            {investigations.length === 0 ? (
              <p className="mut" style={{ padding: "14px 0", fontSize: 13 }}>
                No investigations recorded yet.
              </p>
            ) : (
              investigations.slice(0, 4).map((inv) => {
                const target =
                  inv.request.username ||
                  inv.request.email ||
                  inv.request.phone ||
                  inv.request.name ||
                  inv.request.web ||
                  inv.request.ip ||
                  inv.request.query ||
                  inv.id;
                const foundCount = inv.findings.filter(
                  (f) => normalizeFindingStatus(f).bucket === "found"
                ).length;
                return (
                  <div
                    key={inv.id}
                    className="act click"
                    onClick={() => onOpenDossier(inv)}
                  >
                    <div>
                      <b>{target}</b>
                      <small className="m">
                        {inv.id.slice(0, 12)} · {inv.findings.length} sources ·{" "}
                        {foundCount} found
                      </small>
                    </div>
                    <span
                      className={`tag ${
                        inv.status === "completed"
                          ? "ok"
                          : inv.status === "failed"
                            ? "bad"
                            : "ac"
                      }`}
                    >
                      {inv.status}
                    </span>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
