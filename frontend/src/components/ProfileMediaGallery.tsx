import React from "react";
import { 
  ExternalLink, 
  ShieldCheck, 
  Calendar 
} from "lucide-react";
import type { ProfileMediaItem } from "../types";

interface ProfileMediaGalleryProps {
  media: ProfileMediaItem[];
}

export const ProfileMediaGallery: React.FC<ProfileMediaGalleryProps> = ({ media }) => {
  if (!media || media.length === 0) {
    return (
      <div className="empty-state-card">
        <p>No public media or avatar images discovered for this entity.</p>
      </div>
    );
  }

  return (
    <div className="profile-media-gallery">
      <div className="gallery-header-meta">
        <span className="gallery-count">{media.length} Public Profile Media Assets</span>
        <span className="gallery-guidance">
          Publicly exposed avatars and imagery. Cryptographic SHA-256 integrity hash preserves provenance.
        </span>
      </div>

      <div className="media-grid">
        {media.map((item, idx) => {
          const obsDate = new Date(item.observed_at).toLocaleDateString();

          return (
            <div key={idx} className="media-asset-card">
              <div className="media-preview-container">
                <img 
                  src={item.url} 
                  alt={`${item.platform} avatar`} 
                  className="media-image" 
                  loading="lazy"
                  onError={(e) => {
                    (e.target as HTMLElement).style.display = "none";
                  }}
                />
                <span className="media-type-badge">{item.media_type.toUpperCase()}</span>
              </div>

              <div className="media-card-info">
                <div className="media-platform-row">
                  <strong className="platform-title">{item.platform}</strong>
                  <a 
                    href={item.url} 
                    target="_blank" 
                    rel="noopener noreferrer" 
                    className="media-direct-link"
                    title="Open original asset URL"
                  >
                    <ExternalLink size={12} />
                  </a>
                </div>

                {item.content_hash && (
                  <div className="media-hash-snippet mono" title={`SHA-256: ${item.content_hash}`}>
                    <ShieldCheck size={11} className="text-emerald" />
                    <span>{item.content_hash.slice(0, 16)}...</span>
                  </div>
                )}

                <div className="media-date-row">
                  <Calendar size={11} />
                  <span>Observed: {obsDate}</span>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
