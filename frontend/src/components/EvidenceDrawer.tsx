import { useEffect } from "react";
import { Icon } from "./Icons";
import { SourceFavicon } from "./SourceFavicon";
import type { Finding } from "../types";
import {
  CATEGORY_COLOR_MAP,
  formatUtcTimestamp,
  mapToReferenceCategory,
  normalizeFindingStatus,
} from "../utils/reference";

export interface DrawerEvidenceItem {
  title: string;
  subtitle?: string;
  finding?: Finding;
  customHtml?: React.ReactNode;
}

interface EvidenceDrawerProps {
  item: DrawerEvidenceItem | null;
  onClose: () => void;
  onToast: (msg: string) => void;
}

export function EvidenceDrawer({ item, onClose, onToast }: EvidenceDrawerProps) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && item) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [item, onClose]);

  const f = item?.finding;
  const st = f ? normalizeFindingStatus(f) : null;
  const cat = f ? mapToReferenceCategory(undefined, f.target_type) : "Registries & Identity";
  const url = f ? f.profile_url || f.public_evidence_url || f.source_url || "" : "";
  const httpStatus =
    f && typeof f.data?.http_status === "number"
      ? f.data.http_status
      : f && typeof f.data?.status_code === "number"
      ? f.data.status_code
      : f?.status === "found"
      ? 200
      : f?.status === "not_found"
      ? 404
      : f?.source_status === "blocked"
      ? 403
      : f?.source_status === "rate_limited"
      ? 429
      : null;

  const jsonPayload = f
    ? JSON.stringify(
        {
          id: f.id,
          module_id: f.module_id,
          source: f.source_name,
          status: f.status,
          source_status: f.source_status || null,
          http_status: httpStatus,
          matched_identifier: f.matched_identifier || null,
          confidence: f.confidence,
          observed_at: f.observed_at,
          url: url || null,
          data: f.data,
        },
        null,
        2
      )
    : "";

  return (
    <div className={`dr ${item ? "on" : ""}`} id="dr" aria-hidden={!item}>
      <div className="dr-b" onClick={onClose} />
      <div className="dr-p" role="dialog" aria-modal="true" aria-labelledby="drt">
        <div className="dr-h">
          <div className="row" style={{ gap: 10, alignItems: "center", minWidth: 0 }}>
            {f && (
              <SourceFavicon
                url={f.profile_url || f.public_evidence_url}
                fallbackUrl={f.source_url}
                name={f.source_name}
                color={CATEGORY_COLOR_MAP[cat] || "#2dd4bf"}
                size={24}
              />
            )}
            <b id="drt" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {item?.title || "Evidence"}
            </b>
          </div>
          <button className="btn sm ghost" id="drx" onClick={onClose} aria-label="Close drawer">
            <Icon name="x" />
          </button>
        </div>
        <div className="dr-c" id="drc">
          {f && st ? (
            <>
              <div className="row" style={{ marginBottom: 18 }}>
                <span className={`st ${st.cssClass}`}>{st.label}</span>
                <span className="tag">
                  <span
                    className="cdot"
                    style={{ background: CATEGORY_COLOR_MAP[cat] || "var(--ac)", marginRight: 6 }}
                  />
                  {cat}
                </span>
              </div>
              <h3 style={{ fontSize: 20, marginBottom: 6 }}>{f.title}</h3>
              <p className="mut" style={{ marginBottom: 22 }}>
                {f.evidence}
              </p>
              <dl className="kv" style={{ marginBottom: 22 }}>
                <dt>Module</dt>
                <dd className="m">{f.module_id}</dd>
                <dt>Confidence</dt>
                <dd>{f.confidence}</dd>
                <dt>HTTP</dt>
                <dd className="m">{httpStatus ?? "—"}</dd>
                <dt>Observed</dt>
                <dd className="m">{formatUtcTimestamp(f.observed_at)}</dd>
                {url && (
                  <>
                    <dt>URL</dt>
                    <dd className="m" style={{ wordBreak: "break-all", fontSize: 12.5 }}>
                      <a href={url} target="_blank" rel="noopener noreferrer">
                        {url}
                      </a>
                    </dd>
                  </>
                )}
              </dl>
              {f.limitations && f.limitations.length > 0 && (
                <div style={{ marginBottom: 18 }}>
                  <span className="lbl">Limitations</span>
                  <ul style={{ margin: "8px 0 0 18px", color: "var(--mut)", fontSize: 13 }}>
                    {f.limitations.map((lim, i) => (
                      <li key={i}>{lim}</li>
                    ))}
                  </ul>
                </div>
              )}
              <span className="lbl">Evidence data</span>
              <pre
                className="code mt"
                style={{ marginTop: 10, whiteSpace: "pre-wrap", wordBreak: "break-all" }}
              >
                {jsonPayload}
              </pre>
              <div className="row mt">
                <button
                  className="btn sm"
                  id="dcp"
                  onClick={() => {
                    void navigator.clipboard?.writeText(jsonPayload);
                    onToast("Evidence JSON copied");
                  }}
                >
                  <Icon name="copy" /> Copy JSON
                </button>
                {url && (
                  <button
                    className="btn sm"
                    id="dcu"
                    onClick={() => {
                      void navigator.clipboard?.writeText(url);
                      onToast("URL copied");
                    }}
                  >
                    Copy URL
                  </button>
                )}
              </div>
            </>
          ) : (
            item?.customHtml
          )}
        </div>
      </div>
    </div>
  );
}
