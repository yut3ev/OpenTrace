import React from "react";
import { 
  Calendar, 
  ExternalLink, 
  Sparkles, 
  Clock, 
  CheckCircle2 
} from "lucide-react";
import type { PublicActivityEvent } from "../types";

interface ProfileTimelineProps {
  timeline: PublicActivityEvent[];
}

export const ProfileTimeline: React.FC<ProfileTimelineProps> = ({ timeline }) => {
  if (!timeline || timeline.length === 0) {
    return (
      <div className="empty-state-card">
        <p>No chronological public events observed for this target.</p>
      </div>
    );
  }

  return (
    <div className="profile-timeline-container">
      <div className="timeline-header-meta">
        <span className="timeline-count">{timeline.length} Chronological Public Events</span>
        <span className="timeline-guidance">
          Events distinguish platform registration dates from OpenTrace observation timestamps.
        </span>
      </div>

      <div className="timeline-spine">
        {timeline.map((ev, idx) => {
          const dt = new Date(ev.timestamp);
          const formattedDate = dt.toLocaleDateString("en-US", {
            year: "numeric",
            month: "short",
            day: "numeric",
          });
          const formattedTime = dt.toLocaleTimeString("en-US", {
            hour: "2-digit",
            minute: "2-digit",
          });

          const isCreation = ev.timestamp_kind === "actual_creation";

          return (
            <div key={idx} className={`timeline-entry ${isCreation ? "milestone" : ""}`}>
              <div className="timeline-marker">
                {isCreation ? (
                  <Sparkles size={14} className="marker-icon text-amber" />
                ) : (
                  <Clock size={12} className="marker-icon text-cyan" />
                )}
              </div>

              <div className="timeline-card">
                <div className="card-meta-line">
                  <span className="event-date">
                    <Calendar size={12} /> {formattedDate} at {formattedTime}
                  </span>
                  <span className={`kind-tag ${isCreation ? "tag-created" : "tag-observed"}`}>
                    {ev.timestamp_kind.replace("_", " ").toUpperCase()}
                  </span>
                  <span className="platform-tag">{ev.platform}</span>
                </div>

                <p className="event-description">{ev.description}</p>

                <div className="card-footer-line">
                  {ev.evidence_hash && (
                    <span className="evidence-hash-snippet mono" title={`Evidence hash: ${ev.evidence_hash}`}>
                      <CheckCircle2 size={11} className="text-emerald" /> {ev.evidence_hash.slice(0, 18)}...
                    </span>
                  )}
                  {ev.source_url && (
                    <a 
                      href={ev.source_url} 
                      target="_blank" 
                      rel="noopener noreferrer" 
                      className="timeline-source-link"
                    >
                      <span>View Source</span>
                      <ExternalLink size={11} />
                    </a>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
