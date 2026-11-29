import React from "react";
import { 
  User, 
  MapPin, 
  Globe, 
  Calendar, 
  ShieldCheck, 
  Layers, 
  Image as ImageIcon,
  ExternalLink,
  AlertCircle
} from "lucide-react";
import type { UnifiedIntelligenceProfile } from "../types";

interface UnifiedProfileCardProps {
  profile: UnifiedIntelligenceProfile;
}

export const UnifiedProfileCard: React.FC<UnifiedProfileCardProps> = ({ profile }) => {
  const primaryBio = profile.biographies[0]?.value || "";
  const primaryLocation = profile.locations[0]?.value || "";
  const totalAccounts = profile.accounts.length;
  const totalMedia = profile.media.length;
  const earliestDate = profile.account_statistics?.earliest_known_account_date
    ? new Date(profile.account_statistics.earliest_known_account_date).toLocaleDateString()
    : null;

  return (
    <div className="unified-profile-card">
      <div className="profile-header-banner">
        <div className="profile-avatar-container">
          {profile.canonical_avatar_url ? (
            <img 
              src={profile.canonical_avatar_url} 
              alt={profile.primary_display_name || profile.target_query} 
              className="profile-canonical-avatar"
              onError={(e) => {
                // Fallback to placeholder if external image fails to load
                (e.target as HTMLElement).style.display = "none";
              }}
            />
          ) : (
            <div className="profile-avatar-fallback">
              <User size={36} className="text-cyan-400" />
            </div>
          )}
          <span className="profile-status-indicator" title="Active Discovered Entity"></span>
        </div>

        <div className="profile-identity-meta">
          <div className="profile-title-row">
            <h2 className="profile-display-name">
              {profile.primary_display_name || profile.target_query}
            </h2>
            <span className="profile-query-badge mono">@{profile.target_query}</span>
            <span className="profile-type-pill">{profile.target_type}</span>
          </div>

          <div className="profile-sub-meta">
            {primaryLocation && (
              <span className="meta-item">
                <MapPin size={14} className="text-emerald" />
                <span>{primaryLocation}</span>
              </span>
            )}
            {earliestDate && (
              <span className="meta-item">
                <Calendar size={14} className="text-amber" />
                <span>Est. {earliestDate}</span>
              </span>
            )}
            <span className="meta-item">
              <Layers size={14} className="text-cyan" />
              <span>{totalAccounts} Verified Accounts</span>
            </span>
            {totalMedia > 0 && (
              <span className="meta-item">
                <ImageIcon size={14} className="text-indigo" />
                <span>{totalMedia} Public Media</span>
              </span>
            )}
          </div>
        </div>
      </div>

      {primaryBio && (
        <div className="profile-bio-box">
          <p className="profile-bio-text">"{primaryBio}"</p>
          <span className="profile-bio-source">
            Source: {profile.biographies[0].source_platform}
          </span>
        </div>
      )}

      {/* Discovered External Websites & Social Anchors */}
      {profile.websites_and_social.length > 0 && (
        <div className="profile-websites-row">
          <span className="row-label">Public Anchors:</span>
          {profile.websites_and_social.map((site, idx) => (
            <a 
              key={idx}
              href={site.value.startsWith("http") ? site.value : `https://${site.value}`}
              target="_blank" 
              rel="noopener noreferrer" 
              className="public-anchor-pill"
            >
              <Globe size={12} />
              <span>{site.value.replace(/^https?:\/\//, "")}</span>
              <ExternalLink size={10} />
            </a>
          ))}
        </div>
      )}

      {/* Cross-Platform Correlations Banner */}
      {profile.cross_platform_correlations.length > 0 && (
        <div className="profile-correlations-box">
          <div className="correlations-header">
            <ShieldCheck size={14} className="text-emerald" />
            <span>High-Confidence Identity Correlations:</span>
          </div>
          <div className="correlations-tags">
            {profile.cross_platform_correlations.map((c, i) => (
              <span key={i} className="correlation-pill">
                <strong>{c.platform}</strong> ({c.tier.replace("_", " ")}: {c.score.toFixed(0)}%)
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Missing or Restricted Fields Notice */}
      {profile.missing_or_restricted_fields.length > 0 && (
        <div className="missing-fields-notice">
          <AlertCircle size={13} className="text-slate-400" />
          <span>Non-exposed attributes on public endpoints: {profile.missing_or_restricted_fields.join(", ")}</span>
        </div>
      )}
    </div>
  );
};
