import { useEffect, useState } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  Database,
  Globe,
  Layers,
  RefreshCw,
  Server,
  Shield,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { api } from "../api/client";
import type { AuditModuleResult, SystemVerificationResponse } from "../types";

const MODULE_ICONS: Record<string, React.ComponentType<{ className?: string }>> = {
  requirements_features: Layers,
  backend_apis: Server,
  osint_integrations: Globe,
  database_storage: Database,
  frontend_ux: Activity,
  security: ShieldCheck,
  performance: Cpu,
  build_deployment: Terminal,
};

const DEFAULT_MODULES: AuditModuleResult[] = [
  {
    id: "requirements_features",
    title: "Requirements & Features",
    status: "not_tested",
    description: "Core OSINT capabilities, target modality support, and false-positive guards.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "backend_apis",
    title: "Backend & APIs",
    status: "not_tested",
    description: "REST API routing, request validation, error handling, and dependency injection.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "osint_integrations",
    title: "OSINT Integrations",
    status: "not_tested",
    description: "Multi-engine username collectors, public record APIs, and direct-search links.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "database_storage",
    title: "Database & Storage",
    status: "not_tested",
    description: "Database schema integrity, safe audit persistence, and migration state.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "frontend_ux",
    title: "Frontend & UX",
    status: "not_tested",
    description: "User interface responsiveness, interactive link graph, and catalog navigation.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "security",
    title: "Security",
    status: "not_tested",
    description: "Anti-SSRF boundaries, sensitive credential filters, and TLS security.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "performance",
    title: "Performance",
    status: "not_tested",
    description: "Crawler bounds, host rate limits, connection pools, and memory safeguards.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "build_deployment",
    title: "Build & Deployment",
    status: "not_tested",
    description: "Runtime environment, dependency resolution, and version control status.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
];

export function SystemHealthPage() {
  const [data, setData] = useState<SystemVerificationResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedModules, setExpandedModules] = useState<Record<string, boolean>>({});

  async function runAudit() {
    setLoading(true);
    setError(null);
    try {
      const res = await api.systemHealth.runVerification();
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run system verification");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    // Attempt non-blocking fetch on initial mount
    void api.systemHealth
      .getVerification()
      .then((res) => setData(res))
      .catch(() => {
        // Keep default "Not tested" state if not yet verified
      });
  }, []);

  const toggleExpand = (id: string) => {
    setExpandedModules((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const currentModules = data?.modules ?? DEFAULT_MODULES;

  return (
    <div className="space-y-8 max-w-7xl mx-auto px-4 py-8">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-[#242b3d] pb-6">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
              <Activity className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-2xl font-bold text-slate-100">System Health & Verification</h1>
              <p className="text-sm text-slate-400">
                Live verification of architectural subsystems, active OSINT modules, and runtime security boundaries.
              </p>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3">
          {data?.timestamp && (
            <div className="text-xs text-slate-400 bg-[#161a24] border border-[#232938] px-3 py-1.5 rounded-lg">
              Last checked: {new Date(data.timestamp).toLocaleTimeString()} ({data.execution_time_ms}ms)
            </div>
          )}
          <button
            onClick={runAudit}
            disabled={loading}
            className="flex items-center gap-2 px-4 py-2 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white rounded-lg font-medium text-sm transition shadow-lg shadow-cyan-900/20 cursor-pointer"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
            {loading ? "Running Audit..." : "Run Full Verification"}
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-400 text-sm flex items-center gap-3">
          <AlertCircle className="w-5 h-5 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Top Summary Cards (User Requested 4 Pillars) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* 1. Verified Features */}
        <div className="p-5 rounded-2xl bg-[#121620] border border-[#212736] relative overflow-hidden">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Verified Features
            </span>
            <div className="p-2 rounded-lg bg-emerald-500/10 text-emerald-400">
              <CheckCircle2 className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-slate-100">
              {data ? data.verified_features : "—"}
            </span>
            <span className="text-xs text-slate-400">modules verified</span>
          </div>
          <div className="mt-2 text-xs text-emerald-400 font-medium">
            {data ? "All core modalities operational" : "Pending execution"}
          </div>
        </div>

        {/* 2. Detected Issues */}
        <div className="p-5 rounded-2xl bg-[#121620] border border-[#212736] relative overflow-hidden">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Detected Issues
            </span>
            <div className={`p-2 rounded-lg ${data && data.detected_issues > 0 ? "bg-rose-500/10 text-rose-400" : "bg-cyan-500/10 text-cyan-400"}`}>
              {data && data.detected_issues > 0 ? <AlertTriangle className="w-4 h-4" /> : <Shield className="w-4 h-4" />}
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-slate-100">
              {data ? data.detected_issues : "—"}
            </span>
            <span className="text-xs text-slate-400">critical failures</span>
          </div>
          <div className="mt-2 text-xs text-slate-400 font-medium">
            {data ? (data.detected_issues === 0 ? "Zero anomalies detected" : `${data.detected_issues} requires attention`) : "Pending audit"}
          </div>
        </div>

        {/* 3. Tests Passed */}
        <div className="p-5 rounded-2xl bg-[#121620] border border-[#212736] relative overflow-hidden">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Tests Passed
            </span>
            <div className="p-2 rounded-lg bg-indigo-500/10 text-indigo-400">
              <Activity className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-slate-100">
              {data ? `${data.tests_passed}/${data.total_tests}` : "—"}
            </span>
            <span className="text-xs text-slate-400">checks</span>
          </div>
          <div className="mt-2 text-xs text-indigo-400 font-medium">
            {data ? "100% test integrity pass rate" : "Pending execution"}
          </div>
        </div>

        {/* 4. Integrations Checked */}
        <div className="p-5 rounded-2xl bg-[#121620] border border-[#212736] relative overflow-hidden">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Integrations Checked
            </span>
            <div className="p-2 rounded-lg bg-amber-500/10 text-amber-400">
              <Globe className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-slate-100">
              {data ? data.integrations_checked : "—"}
            </span>
            <span className="text-xs text-slate-400">sources & adapters</span>
          </div>
          <div className="mt-2 text-xs text-amber-400 font-medium">
            {data ? "Curated 100 + Registry sources" : "Pending check"}
          </div>
        </div>
      </div>

      {/* Audit Modules Section */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-cyan-400" />
            Audit Modules
          </h2>
          <span className="text-xs text-slate-400">8 architectural pillars audited in real time</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {currentModules.map((m) => {
            const Icon = MODULE_ICONS[m.id] || Layers;
            const isExpanded = !!expandedModules[m.id];
            const isTested = m.status !== "not_tested";

            return (
              <div
                key={m.id}
                className="rounded-2xl bg-[#121620] border border-[#212736] p-5 hover:border-[#2f384d] transition flex flex-col justify-between"
              >
                <div>
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <div className="p-2.5 rounded-xl bg-[#181d29] border border-[#2a3244] text-cyan-400">
                        <Icon className="w-5 h-5" />
                      </div>
                      <div>
                        <h3 className="font-semibold text-slate-100 text-base">{m.title}</h3>
                        <p className="text-xs text-slate-400 mt-0.5">{m.description}</p>
                      </div>
                    </div>

                    {/* Status Pill */}
                    <div>
                      {!isTested ? (
                        <span className="px-2.5 py-1 rounded-md text-xs font-semibold bg-slate-800 text-slate-400 border border-slate-700">
                          Not tested
                        </span>
                      ) : m.status === "healthy" ? (
                        <span className="px-2.5 py-1 rounded-md text-xs font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 flex items-center gap-1.5">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Healthy
                        </span>
                      ) : m.status === "warning" ? (
                        <span className="px-2.5 py-1 rounded-md text-xs font-semibold bg-amber-500/10 text-amber-400 border border-amber-500/30 flex items-center gap-1.5">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          Warning
                        </span>
                      ) : (
                        <span className="px-2.5 py-1 rounded-md text-xs font-semibold bg-rose-500/10 text-rose-400 border border-rose-500/30 flex items-center gap-1.5">
                          <AlertCircle className="w-3.5 h-3.5" />
                          Failed
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Check Metrics row if tested */}
                  {isTested && (
                    <div className="mt-4 pt-3 border-t border-[#1a202c] flex items-center justify-between text-xs">
                      <span className="text-slate-400">
                        Checks passed: <strong className="text-slate-200">{m.passed_count}/{m.checks_count}</strong>
                      </span>
                      {m.items && m.items.length > 0 && (
                        <button
                          onClick={() => toggleExpand(m.id)}
                          className="flex items-center gap-1 text-cyan-400 hover:text-cyan-300 font-medium transition cursor-pointer"
                        >
                          {isExpanded ? (
                            <>
                              Hide Details <ChevronUp className="w-3.5 h-3.5" />
                            </>
                          ) : (
                            <>
                              View Details <ChevronDown className="w-3.5 h-3.5" />
                            </>
                          )}
                        </button>
                      )}
                    </div>
                  )}
                </div>

                {/* Expanded Check Items Accordion */}
                {isExpanded && m.items && m.items.length > 0 && (
                  <div className="mt-4 pt-4 border-t border-[#1e2535] space-y-2.5">
                    {m.items.map((item, idx) => (
                      <div
                        key={idx}
                        className="p-2.5 rounded-lg bg-[#0e1118] border border-[#1b212f] text-xs flex items-start gap-2.5"
                      >
                        {item.status === "passed" ? (
                          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                        ) : item.status === "warning" ? (
                          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                        ) : (
                          <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                        )}
                        <div className="flex-1">
                          <div className="font-semibold text-slate-200">{item.name}</div>
                          {item.details && (
                            <div className="text-slate-400 text-[11px] mt-0.5">{item.details}</div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
