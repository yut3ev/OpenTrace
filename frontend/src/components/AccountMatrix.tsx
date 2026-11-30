import React, { useState } from "react";
import { 
  ExternalLink, 
  Users, 
  FolderGit2, 
  MapPin, 
  Globe, 
  Calendar,
  CheckCircle2,
  Mail,
  Key,
  Activity,
  GitCommit,
  Clock,
  ChevronDown,
  ChevronUp
} from "lucide-react";
import type { AccountMetadata } from "../types";

interface AccountMatrixProps {
  accounts: AccountMetadata[];
}

export const AccountMatrix: React.FC<AccountMatrixProps> = ({ accounts }) => {
  const [expandedIndex, setExpandedIndex] = useState<number | null>(null);
  const [selectedFilter, setSelectedFilter] = useState<"all" | "verified" | "candidate" | "unverified">("all");

  if (!accounts || accounts.length === 0) {
    return (
      <div className="empty-state-card">
        <p>No verified public accounts discovered.</p>
      </div>
    );
  }

  const toggleExpand = (idx: number) => {
    setExpandedIndex(expandedIndex === idx ? null : idx);
  };

  const verifiedCount = accounts.filter(a => !a.verification_state || a.verification_state === "verified").length;
  const candidateCount = accounts.filter(a => a.verification_state === "candidate").length;
  const unverifiedCount = accounts.filter(a => a.verification_state === "unverified").length;

  const filteredAccounts = accounts.filter(a => {
    if (selectedFilter === "all") return true;
    if (selectedFilter === "verified") return !a.verification_state || a.verification_state === "verified";
    if (selectedFilter === "candidate") return a.verification_state === "candidate";
    if (selectedFilter === "unverified") return a.verification_state === "unverified";
    return true;
  });

  return (
    <div>
      {/* Category separation tabs */}
      <div style={{ display: "flex", gap: "8px", marginBottom: "12px", flexWrap: "wrap" }}>
        <button
          type="button"
          onClick={() => setSelectedFilter("all")}
          style={{
            background: selectedFilter === "all" ? "#21262d" : "#0d1117",
            color: selectedFilter === "all" ? "#58a6ff" : "#8b949e",
            border: selectedFilter === "all" ? "1px solid #388bfd" : "1px solid #30363d",
            padding: "4px 10px",
            borderRadius: "4px",
            fontSize: "12px",
            cursor: "pointer",
          }}
        >
          All Accounts ({accounts.length})
        </button>
        {verifiedCount > 0 && (
          <button
            type="button"
            onClick={() => setSelectedFilter("verified")}
            style={{
              background: selectedFilter === "verified" ? "#1f3a2b" : "#0d1117",
              color: selectedFilter === "verified" ? "#3fb950" : "#8b949e",
              border: selectedFilter === "verified" ? "1px solid #2ea043" : "1px solid #30363d",
              padding: "4px 10px",
              borderRadius: "4px",
              fontSize: "12px",
              cursor: "pointer",
            }}
          >
            Verified ({verifiedCount})
          </button>
        )}
        {candidateCount > 0 && (
          <button
            type="button"
            onClick={() => setSelectedFilter("candidate")}
            style={{
              background: selectedFilter === "candidate" ? "#382400" : "#0d1117",
              color: selectedFilter === "candidate" ? "#f1b343" : "#8b949e",
              border: selectedFilter === "candidate" ? "1px solid #795400" : "1px solid #30363d",
              padding: "4px 10px",
              borderRadius: "4px",
              fontSize: "12px",
              cursor: "pointer",
            }}
          >
            Candidate Accounts ({candidateCount})
          </button>
        )}
        {unverifiedCount > 0 && (
          <button
            type="button"
            onClick={() => setSelectedFilter("unverified")}
            style={{
              background: selectedFilter === "unverified" ? "#21262d" : "#0d1117",
              color: selectedFilter === "unverified" ? "#c9d1d9" : "#8b949e",
              border: selectedFilter === "unverified" ? "1px solid #8b949e" : "1px solid #30363d",
              padding: "4px 10px",
              borderRadius: "4px",
              fontSize: "12px",
              cursor: "pointer",
            }}
          >
            Unverified ({unverifiedCount})
          </button>
        )}
      </div>

      <div className="account-matrix-grid">
        {filteredAccounts.map((acc, idx) => {
          const createdDate = acc.created_at ? new Date(acc.created_at).toLocaleDateString() : null;
          const hasEnrichment = !!(
            (acc.public_emails && acc.public_emails.length > 0) ||
            acc.developer_activity ||
            (acc.cryptographic_keys && acc.cryptographic_keys.length > 0)
          );
          const isExpanded = expandedIndex === idx;
          const vState = acc.verification_state || "verified";

          return (
            <div key={idx} className="platform-account-card">
              <div className="card-top-row">
                <div className="platform-brand">
                  {acc.avatar_url ? (
                    <img src={acc.avatar_url} alt="" className="platform-avatar-thumb" />
                  ) : (
                    <div className="platform-avatar-placeholder">
                      {acc.platform.charAt(0).toUpperCase()}
                    </div>
                  )}
                  <div>
                    <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                      <h4 className="platform-name">{acc.platform}</h4>
                      <span
                        style={{
                          fontSize: "9px",
                          padding: "1px 5px",
                          borderRadius: "10px",
                          border: vState === "verified" ? "1px solid #2ea043" : vState === "candidate" ? "1px solid #795400" : "1px solid #484f58",
                          color: vState === "verified" ? "#3fb950" : vState === "candidate" ? "#f1b343" : "#8b949e",
                          background: vState === "verified" ? "#1f3a2b" : vState === "candidate" ? "#382400" : "#21262d",
                          textTransform: "uppercase",
                          fontWeight: 600,
                        }}
                      >
                        {vState}
                      </span>
                    </div>
                    <span className="platform-handle mono">@{acc.username || "profile"}</span>
                  </div>
                </div>

                {acc.profile_url && (
                  <a 
                    href={acc.profile_url} 
                    target="_blank" 
                    rel="noopener noreferrer" 
                    className="external-profile-btn"
                    title="Open public profile"
                  >
                    <ExternalLink size={14} />
                  </a>
                )}
              </div>

            {acc.display_name && acc.display_name !== acc.username && (
              <div className="account-realname">
                <CheckCircle2 size={12} className="text-emerald" />
                <span>{acc.display_name}</span>
              </div>
            )}

            {acc.bio && (
              <p className="account-bio-snippet">{acc.bio}</p>
            )}

            {/* Public Statistics Row */}
            <div className="account-stats-row">
              {acc.followers_count !== undefined && acc.followers_count !== null && (
                <span className="stat-pill" title="Public Followers">
                  <Users size={12} />
                  <span>{acc.followers_count.toLocaleString()} followers</span>
                </span>
              )}
              {acc.public_repos_count !== undefined && acc.public_repos_count !== null && (
                <span className="stat-pill" title="Public Repositories">
                  <FolderGit2 size={12} />
                  <span>{acc.public_repos_count} repos</span>
                </span>
              )}
              {acc.location && (
                <span className="stat-pill" title="Declared Location">
                  <MapPin size={12} />
                  <span>{acc.location}</span>
                </span>
              )}
              {acc.website && (
                <span className="stat-pill" title="Website Link">
                  <Globe size={12} />
                  <span>{acc.website.replace(/^https?:\/\//, "")}</span>
                </span>
              )}
            </div>

            {/* Developer Intelligence Summary Pill & Toggle */}
            {hasEnrichment && (
              <div style={{ marginTop: "10px", borderTop: "1px solid #21262d", paddingTop: "8px" }}>
                <button
                  type="button"
                  onClick={() => toggleExpand(idx)}
                  style={{
                    background: "#0d1117",
                    border: "1px solid #30363d",
                    color: "#58a6ff",
                    borderRadius: "4px",
                    padding: "4px 8px",
                    fontSize: "11px",
                    cursor: "pointer",
                    display: "flex",
                    alignItems: "center",
                    gap: "6px",
                    width: "100%",
                    justifyContent: "space-between",
                  }}
                >
                  <span style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                    <Activity size={12} />
                    <span>
                      Git Intelligence: {acc.developer_activity?.total_commits_processed || 0} commits, {acc.public_emails?.length || 0} emails
                    </span>
                  </span>
                  {isExpanded ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                </button>

                {isExpanded && (
                  <div style={{ marginTop: "8px", display: "flex", flexDirection: "column", gap: "8px", fontSize: "11px" }}>
                    {/* Developer Activity & Heatmap / Timezone */}
                    {acc.developer_activity && (
                      <div style={{ background: "#161b22", padding: "8px", borderRadius: "4px", border: "1px solid #30363d" }}>
                        <div style={{ fontWeight: 600, color: "#8b949e", marginBottom: "4px", display: "flex", alignItems: "center", gap: "4px" }}>
                          <Clock size={12} /> Developer Activity (via {acc.developer_activity.provider || "GitLeak"})
                        </div>
                        <div style={{ color: "#c9d1d9", display: "flex", flexWrap: "wrap", gap: "8px" }}>
                          <span>Commits Analyzed: <strong>{acc.developer_activity.total_commits_processed || 0}</strong></span>
                          {acc.developer_activity.estimated_timezone && (
                            <span style={{ color: "#79c0ff" }}>
                              {acc.developer_activity.estimated_timezone.summary}
                            </span>
                          )}
                        </div>
                      </div>
                    )}

                    {/* Discovered Public Commit Emails */}
                    {acc.public_emails && acc.public_emails.length > 0 && (
                      <div style={{ background: "#161b22", padding: "8px", borderRadius: "4px", border: "1px solid #30363d" }}>
                        <div style={{ fontWeight: 600, color: "#8b949e", marginBottom: "4px", display: "flex", alignItems: "center", gap: "4px" }}>
                          <Mail size={12} /> Public Commit Emails ({acc.public_emails.length})
                        </div>
                        <div style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
                          {acc.public_emails.map((pe, pIdx) => (
                            <div key={pIdx} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "4px", borderBottom: "1px dashed #21262d", paddingBottom: "2px" }}>
                              <span style={{ color: "#f0883e", fontFamily: "monospace" }}>{pe.email}</span>
                              <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
                                <span style={{
                                  background: pe.is_noreply ? "#21262d" : "#382400",
                                  color: pe.is_noreply ? "#8b949e" : "#f1b343",
                                  border: `1px solid ${pe.is_noreply ? "#30363d" : "#795400"}`,
                                  padding: "1px 6px",
                                  borderRadius: "10px",
                                  fontSize: "9px",
                                }}>
                                  {pe.is_noreply ? "GitHub Noreply" : "Candidate (Ownership Unverified)"}
                                </span>
                                {pe.commit_url && (
                                  <a href={pe.commit_url} target="_blank" rel="noopener noreferrer" style={{ color: "#58a6ff" }} title={`Commit by ${pe.committer || 'unknown'}`}>
                                    <GitCommit size={12} />
                                  </a>
                                )}
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Public Cryptographic Keys */}
                    {acc.cryptographic_keys && acc.cryptographic_keys.length > 0 && (
                      <div style={{ background: "#161b22", padding: "8px", borderRadius: "4px", border: "1px solid #30363d" }}>
                        <div style={{ fontWeight: 600, color: "#8b949e", marginBottom: "4px", display: "flex", alignItems: "center", gap: "4px" }}>
                          <Key size={12} /> Public Cryptographic Keys ({acc.cryptographic_keys.length})
                        </div>
                        <div style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
                          {acc.cryptographic_keys.map((ck, cIdx) => (
                            <div key={cIdx} style={{ color: "#8b949e", fontFamily: "monospace", fontSize: "10px" }}>
                              <span style={{ color: "#7ee787" }}>{ck.key_type || "SSH"}:</span> SHA256:{ck.fingerprint_sha256 || "..."}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {createdDate && (
              <div className="account-footer-row">
                <span className="created-stamp">
                  <Calendar size={11} /> Registered: {createdDate}
                </span>
                <span className="account-type-tag">{acc.account_type}</span>
              </div>
            )}
          </div>
        );
      })}
      </div>
    </div>
  );
};
