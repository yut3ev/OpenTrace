import { useState } from "react";
import { ArrowLeft, Clock, Download, RefreshCw, XCircle, UserCheck, Calendar, Image as ImageIcon, ListFilter, Network, MapPin } from "lucide-react";
import { FindingsList } from "../components/FindingsList";
import { UnifiedProfileCard } from "../components/UnifiedProfileCard";
import { AccountMatrix } from "../components/AccountMatrix";
import { ProfileTimeline } from "../components/ProfileTimeline";
import { ProfileMediaGallery } from "../components/ProfileMediaGallery";
import { InteractiveLinkGraph } from "../components/InteractiveLinkGraph";
import { GeoMapCanvas } from "../components/GeoMapCanvas";
import { DirectSearchLinksCard } from "../components/DirectSearchLinksCard";
import { api } from "../api/client";
import type { Investigation } from "../types";

interface InvestigationDetailProps {
  investigation: Investigation;
  onBack: () => void;
  onUpdate?: (updated: Investigation) => void;
}

export function InvestigationDetail({
  investigation,
  onBack,
  onUpdate,
}: InvestigationDetailProps) {
  const [cancelling, setCancelling] = useState(false);
  const [retrying, setRetrying] = useState(false);
  const [cancelledLocally, setCancelledLocally] = useState(false);
  const [exporting, setExporting] = useState<string | null>(null);
  const [currentInv, setCurrentInv] = useState<Investigation>(investigation);
  const [activeTab, setActiveTab] = useState<"profile" | "timeline" | "media" | "graph" | "geoint" | "findings">("profile");

  async function handleExport(format: "json" | "csv" | "html") {
    setExporting(format);
    try {
      await api.exportInvestigation(currentInv.id, format);
    } catch (e) {
      console.error("Export failed:", e);
      alert(e instanceof Error ? e.message : "Export failed");
    } finally {
      setExporting(null);
    }
  }

  async function handleCancel() {
    setCancelling(true);
    try {
      await api.cancel(currentInv.id);
      setCancelledLocally(true);
    } catch (e) {
      console.error("Cancel failed:", e);
    } finally {
      setCancelling(false);
    }
  }

  async function handleRetry() {
    setRetrying(true);
    try {
      const updated = await api.retry(currentInv.id);
      setCurrentInv(updated);
      onUpdate?.(updated);
    } catch (e) {
      console.error("Retry failed:", e);
    } finally {
      setRetrying(false);
    }
  }

  const metrics = currentInv.summary?.metrics;
  const currentStatus = cancelledLocally ? "cancelled" : currentInv.status;
  const hasFailures =
    metrics &&
    (metrics.error > 0 ||
      metrics.unavailable > 0 ||
      metrics.rate_limited > 0 ||
      metrics.blocked > 0);

  const req = currentInv.request;
  const targetIdentifier =
    req?.username ||
    req?.email ||
    req?.phone ||
    req?.name ||
    req?.web ||
    req?.ip ||
    req?.query ||
    currentInv.findings?.[0]?.matched_identifier ||
    "";
  const targetTypeStr =
    req?.target_type ||
    (req?.username
      ? "username"
      : req?.email
      ? "email"
      : req?.phone
      ? "phone"
      : req?.name
      ? "name"
      : req?.web
      ? "domain"
      : req?.ip
      ? "ip"
      : "query");

  return (
    <div>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: "16px",
          flexWrap: "wrap",
          gap: "8px",
        }}
      >
        <button className="ghost" onClick={onBack}>
          <ArrowLeft size={16} /> Back to dashboard
        </button>

        <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
          {(currentStatus === "running" || currentStatus === "queued") && (
            <button
              onClick={handleCancel}
              disabled={cancelling}
              style={{
                background: "#b91c1c",
                color: "#fff",
                border: "none",
                padding: "6px 12px",
                borderRadius: "6px",
                fontSize: "12px",
                cursor: "pointer",
                display: "flex",
                alignItems: "center",
                gap: "4px",
              }}
            >
              <XCircle size={14} /> {cancelling ? "Cancelling…" : "Cancel Search"}
            </button>
          )}

          {currentStatus !== "running" && hasFailures && (
            <button
              onClick={handleRetry}
              disabled={retrying}
              style={{
                background: "#1f6feb",
                color: "#fff",
                border: "none",
                padding: "6px 12px",
                borderRadius: "6px",
                fontSize: "12px",
                cursor: "pointer",
                display: "flex",
                alignItems: "center",
                gap: "4px",
              }}
            >
              <RefreshCw size={14} className={retrying ? "spin" : ""} />{" "}
              {retrying ? "Retrying Sources…" : "Retry Failed Sources"}
            </button>
          )}

          <button
            className="ghost"
            onClick={() => handleExport("json")}
            disabled={exporting !== null}
            title="Download JSON Report"
          >
            <Download size={14} /> {exporting === "json" ? "Exporting…" : "JSON"}
          </button>
          <button
            className="ghost"
            onClick={() => handleExport("csv")}
            disabled={exporting !== null}
            title="Download CSV Report"
          >
            <Download size={14} /> {exporting === "csv" ? "Exporting…" : "CSV"}
          </button>
          <button
            className="ghost"
            onClick={() => handleExport("html")}
            disabled={exporting !== null}
            title="Download Standalone HTML Report"
          >
            <Download size={14} /> {exporting === "html" ? "Exporting…" : "HTML"}
          </button>
        </div>
      </div>

      <div className="panel resultsPanel">
        <div className="sectionTitle">
          <span className="number">RES</span>
          <div>
            <h2>Investigation Findings</h2>
            <p>
              {currentInv.findings.length} findings · Status:{" "}
              <strong className={`status ${currentStatus}`}>
                {currentStatus.toUpperCase()}
              </strong>
              {currentInv.summary?.duration_seconds !== undefined && (
                <span style={{ marginLeft: "10px", color: "#8b949e" }}>
                  <Clock size={12} style={{ display: "inline", marginRight: "3px" }} />
                  {currentInv.summary.duration_seconds}s
                </span>
              )}
            </p>
          </div>
        </div>

        <div className="resultMeta">
          <span>ID</span>
          <code>{currentInv.id}</code>
          <button
            className="textButton"
            onClick={() => {
              void navigator.clipboard?.writeText(currentInv.id);
            }}
          >
            Copy ID
          </button>
        </div>

        {metrics && (
          <div
            style={{
              background: "#0d1117",
              border: "1px solid #30363d",
              borderRadius: "6px",
              padding: "10px 14px",
              margin: "12px 0",
              fontSize: "12px",
              display: "flex",
              gap: "16px",
              flexWrap: "wrap",
            }}
          >
            <div>
              <span style={{ color: "#8b949e" }}>Registered Sources: </span>
              <strong>{metrics.registered}</strong>
            </div>
            <div>
              <span style={{ color: "#8b949e" }}>Eligible: </span>
              <strong>{metrics.eligible}</strong>
            </div>
            <div>
              <span style={{ color: "#8b949e" }}>Attempted: </span>
              <strong style={{ color: "#58a6ff" }}>{metrics.attempted}</strong>
            </div>
            <div>
              <span style={{ color: "#8b949e" }}>Succeeded: </span>
              <strong style={{ color: "#3fb950" }}>{metrics.succeeded}</strong>
            </div>
            <div>
              <span style={{ color: "#8b949e" }}>No Match: </span>
              <strong style={{ color: "#8b949e" }}>{metrics.no_match}</strong>
            </div>
            {metrics.rate_limited > 0 && (
              <div>
                <span style={{ color: "#8b949e" }}>Rate Limited: </span>
                <strong style={{ color: "#d29922" }}>{metrics.rate_limited}</strong>
              </div>
            )}
            {metrics.blocked > 0 && (
              <div>
                <span style={{ color: "#8b949e" }}>Blocked: </span>
                <strong style={{ color: "#f85149" }}>{metrics.blocked}</strong>
              </div>
            )}
            {metrics.error > 0 && (
              <div>
                <span style={{ color: "#8b949e" }}>Errors: </span>
                <strong style={{ color: "#f85149" }}>{metrics.error}</strong>
              </div>
            )}
          </div>
        )}

        {(currentInv.cancellation_reason || cancelledLocally) && (
          <div className="warning" style={{ marginBottom: "14px" }}>
            Investigation was cancelled:{" "}
            {currentInv.cancellation_reason || "Cancelled by user request."}
          </div>
        )}

        {currentInv.warnings && currentInv.warnings.length > 0 && (
          <div style={{ marginBottom: "14px" }}>
            {currentInv.warnings.map((warning, i) => (
              <div className="warning" key={i}>
                {warning}
              </div>
            ))}
          </div>
        )}

        {targetIdentifier && (
          <DirectSearchLinksCard target={targetIdentifier} targetType={targetTypeStr} />
        )}

        {currentInv.unified_profile && (
          <div className="intelligence-tabs-row" style={{ display: "flex", gap: "8px", margin: "16px 0", borderBottom: "1px solid #30363d", paddingBottom: "8px" }}>
            <button
              className={`tab-btn ${activeTab === "profile" ? "active" : ""}`}
              onClick={() => setActiveTab("profile")}
              style={{
                background: activeTab === "profile" ? "#21262d" : "transparent",
                color: activeTab === "profile" ? "#58a6ff" : "#8b949e",
                border: activeTab === "profile" ? "1px solid #388bfd" : "1px solid transparent",
                padding: "8px 14px",
                borderRadius: "6px",
                cursor: "pointer",
                fontSize: "13px",
                display: "flex",
                alignItems: "center",
                gap: "6px",
              }}
            >
              <UserCheck size={14} /> Profile & Accounts ({currentInv.unified_profile.accounts.length})
            </button>
            <button
              className={`tab-btn ${activeTab === "timeline" ? "active" : ""}`}
              onClick={() => setActiveTab("timeline")}
              style={{
                background: activeTab === "timeline" ? "#21262d" : "transparent",
                color: activeTab === "timeline" ? "#58a6ff" : "#8b949e",
                border: activeTab === "timeline" ? "1px solid #388bfd" : "1px solid transparent",
                padding: "8px 14px",
                borderRadius: "6px",
                cursor: "pointer",
                fontSize: "13px",
                display: "flex",
                alignItems: "center",
                gap: "6px",
              }}
            >
              <Calendar size={14} /> Activity Timeline ({currentInv.unified_profile.timeline.length})
            </button>
            <button
              className={`tab-btn ${activeTab === "media" ? "active" : ""}`}
              onClick={() => setActiveTab("media")}
              style={{
                background: activeTab === "media" ? "#21262d" : "transparent",
                color: activeTab === "media" ? "#58a6ff" : "#8b949e",
                border: activeTab === "media" ? "1px solid #388bfd" : "1px solid transparent",
                padding: "8px 14px",
                borderRadius: "6px",
                cursor: "pointer",
                fontSize: "13px",
                display: "flex",
                alignItems: "center",
                gap: "6px",
              }}
            >
              <ImageIcon size={14} /> Public Media ({currentInv.unified_profile.media.length})
            </button>
            <button
              className={`tab-btn ${activeTab === "graph" ? "active" : ""}`}
              onClick={() => setActiveTab("graph")}
              style={{
                background: activeTab === "graph" ? "#21262d" : "transparent",
                color: activeTab === "graph" ? "#58a6ff" : "#8b949e",
                border: activeTab === "graph" ? "1px solid #388bfd" : "1px solid transparent",
                padding: "8px 14px",
                borderRadius: "6px",
                cursor: "pointer",
                fontSize: "13px",
                display: "flex",
                alignItems: "center",
                gap: "6px",
              }}
            >
              <Network size={14} /> Link Analysis Graph ({currentInv.entities?.length || 0})
            </button>
            <button
              className={`tab-btn ${activeTab === "geoint" ? "active" : ""}`}
              onClick={() => setActiveTab("geoint")}
              style={{
                background: activeTab === "geoint" ? "#21262d" : "transparent",
                color: activeTab === "geoint" ? "#58a6ff" : "#8b949e",
                border: activeTab === "geoint" ? "1px solid #388bfd" : "1px solid transparent",
                padding: "8px 14px",
                borderRadius: "6px",
                cursor: "pointer",
                fontSize: "13px",
                display: "flex",
                alignItems: "center",
                gap: "6px",
              }}
            >
              <MapPin size={14} /> Geospatial GEOINT ({currentInv.unified_profile.geo_points?.length || 0})
            </button>
            <button
              className={`tab-btn ${activeTab === "findings" ? "active" : ""}`}
              onClick={() => setActiveTab("findings")}
              style={{
                background: activeTab === "findings" ? "#21262d" : "transparent",
                color: activeTab === "findings" ? "#58a6ff" : "#8b949e",
                border: activeTab === "findings" ? "1px solid #388bfd" : "1px solid transparent",
                padding: "8px 14px",
                borderRadius: "6px",
                cursor: "pointer",
                fontSize: "13px",
                display: "flex",
                alignItems: "center",
                gap: "6px",
              }}
            >
              <ListFilter size={14} /> Raw Evidence & Sources ({currentInv.findings.length})
            </button>
          </div>
        )}

        {currentInv.unified_profile && activeTab === "profile" && (
          <div>
            <UnifiedProfileCard profile={currentInv.unified_profile} />
            <h3 style={{ margin: "20px 0 12px", fontSize: "15px", color: "#e6edf3" }}>Verified Accounts & Platforms</h3>
            <AccountMatrix accounts={currentInv.unified_profile.accounts} />
          </div>
        )}

        {currentInv.unified_profile && activeTab === "timeline" && (
          <ProfileTimeline timeline={currentInv.unified_profile.timeline} />
        )}

        {currentInv.unified_profile && activeTab === "media" && (
          <ProfileMediaGallery media={currentInv.unified_profile.media} />
        )}

        {currentInv.unified_profile && activeTab === "graph" && (
          <InteractiveLinkGraph 
            entities={currentInv.entities || []} 
            edges={currentInv.edges || []} 
          />
        )}

        {currentInv.unified_profile && activeTab === "geoint" && (
          <GeoMapCanvas points={currentInv.unified_profile.geo_points || []} />
        )}

        {(!currentInv.unified_profile || activeTab === "findings") && (
          <FindingsList findings={currentInv.findings} />
        )}
      </div>
    </div>
  );
}
