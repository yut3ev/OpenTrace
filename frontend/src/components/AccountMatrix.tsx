import React from "react";
import { 
  ExternalLink, 
  Users, 
  FolderGit2, 
  MapPin, 
  Globe, 
  Calendar,
  CheckCircle2
} from "lucide-react";
import type { AccountMetadata } from "../types";

interface AccountMatrixProps {
  accounts: AccountMetadata[];
}

export const AccountMatrix: React.FC<AccountMatrixProps> = ({ accounts }) => {
  if (!accounts || accounts.length === 0) {
    return (
      <div className="empty-state-card">
        <p>No verified public accounts discovered.</p>
      </div>
    );
  }

  return (
    <div className="account-matrix-grid">
      {accounts.map((acc, idx) => {
        const createdDate = acc.created_at ? new Date(acc.created_at).toLocaleDateString() : null;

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
                  <h4 className="platform-name">{acc.platform}</h4>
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
  );
};
