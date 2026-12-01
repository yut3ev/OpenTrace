import React, { useEffect, useState } from "react";
import { api } from "../api/client";
import { Icon } from "../components/Icons";
import type { AuditModuleResult, SystemVerificationResponse } from "../types";

const DEFAULT_MODULES: AuditModuleResult[] = [
  {
    id: "requirements_features",
    title: "Requirements & Features",
    status: "not_tested",
    description:
      "Core OSINT capabilities, target modality support, and false-positive guards.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "backend_apis",
    title: "Backend & APIs",
    status: "not_tested",
    description:
      "REST API routing, request validation, error handling, and dependency injection.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "osint_integrations",
    title: "OSINT Integrations",
    status: "not_tested",
    description:
      "Multi-engine username collectors, public record APIs, and direct-search links.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "database_storage",
    title: "Database & Storage",
    status: "not_tested",
    description:
      "SQLite/PostgreSQL schema migrations, CRUD integrity, and audit log hash chaining.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "frontend_ux",
    title: "Frontend & UX",
    status: "not_tested",
    description:
      "React/TypeScript workspace integrity, console, dossier, and graph rendering.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "security",
    title: "Security",
    status: "not_tested",
    description:
      "SSRF loopback/metadata guards, credential stripping, and HMAC-SHA256 evidence.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "performance",
    title: "Performance",
    status: "not_tested",
    description:
      "Bounded async concurrency, timeout enforcement, and stream batching.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
  {
    id: "build_deployment",
    title: "Build & Deployment",
    status: "not_tested",
    description:
      "Runtime environment, dependency resolution, and version control status.",
    checks_count: 0,
    passed_count: 0,
    items: [],
  },
];

export function SystemHealthPage() {
  const [data, setData] = useState<SystemVerificationResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedModules, setExpandedModules] = useState<
    Record<string, boolean>
  >({});

  async function runAudit() {
    setLoading(true);
    setError(null);
    try {
      const res = await api.systemHealth.runVerification();
      setData(res);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to run system verification"
      );
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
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

  const modulesList = data?.modules?.length ? data.modules : DEFAULT_MODULES;

  return (
    <section className="view on" id="v-health">
      <div className="ph2">
        <div>
          <span className="lbl" style={{ color: "var(--ac)" }}>
            LIVE VERIFICATION &amp; SELF-HEALING AUDIT
          </span>
          <h1 style={{ marginTop: 8 }}>System Health &amp; Verification</h1>
          <p>
            Execute real backend verification probes across security guards,
            REST endpoints, OSINT integrations, database storage, and frontend
            build artifacts.
          </p>
        </div>
        <button
          type="button"
          className="btn pri"
          disabled={loading}
          onClick={() => void runAudit()}
        >
          <Icon name="refresh" />
          {loading ? "Running Audit..." : "Run Verification"}
        </button>
      </div>

      {error && (
        <div className="note bad" style={{ marginBottom: 22 }}>
          {error}
        </div>
      )}

      <div className="g4" style={{ marginBottom: 24 }}>
        <div
          className="pan kpi"
          style={{ "--c": "var(--ok)" } as React.CSSProperties}
        >
          <span className="lbl">Verified Features</span>
          <div className="v">{data ? data.verified_features : "—"}</div>
        </div>
        <div
          className="pan kpi"
          style={{ "--c": "var(--bad)" } as React.CSSProperties}
        >
          <span className="lbl">Detected Issues</span>
          <div className="v">{data ? data.detected_issues : "—"}</div>
        </div>
        <div
          className="pan kpi"
          style={{ "--c": "var(--ac)" } as React.CSSProperties}
        >
          <span className="lbl">Tests Passed</span>
          <div className="v">
            {data ? `${data.tests_passed}/${data.total_tests}` : "—"}
          </div>
        </div>
        <div
          className="pan kpi"
          style={{ "--c": "var(--sky)" } as React.CSSProperties}
        >
          <span className="lbl">Integrations Checked</span>
          <div className="v">{data ? data.integrations_checked : "—"}</div>
        </div>
      </div>

      <div style={{ display: "grid", gap: 16 }}>
        {modulesList.map((mod) => {
          const isOpen = !!expandedModules[mod.id];
          const statusClass =
            mod.status === "healthy"
              ? "ok"
              : mod.status === "failed"
                ? "bad"
                : mod.status === "warning"
                  ? "warn"
                  : "";
          return (
            <div key={mod.id} className="pan">
              <div
                className="ph click"
                onClick={() => toggleExpand(mod.id)}
              >
                <div>
                  <h3>{mod.title}</h3>
                  <p className="mut" style={{ fontSize: 13, marginTop: 4 }}>
                    {mod.description}
                  </p>
                </div>
                <div className="row">
                  {mod.checks_count > 0 && (
                    <span className="m mut" style={{ fontSize: 12 }}>
                      {mod.passed_count}/{mod.checks_count} passed
                    </span>
                  )}
                  <span className={`tag ${statusClass}`}>
                    {mod.status.replace(/_/g, " ").toUpperCase()}
                  </span>
                </div>
              </div>
              {isOpen && mod.items.length > 0 && (
                <div className="pb">
                  {mod.items.map((item, idx) => (
                    <div key={idx} className="act">
                      <div>
                        <b>{item.name}</b>
                        <small>{item.details}</small>
                      </div>
                      <span
                        className={`tag ${
                          item.status === "passed"
                            ? "ok"
                            : item.status === "failed"
                              ? "bad"
                              : "warn"
                        }`}
                      >
                        {item.status}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
