import React, { useEffect, useState } from "react";
import { ExternalLink, Globe } from "lucide-react";
import { api } from "../api/client";
import type { DirectSearchLink } from "../types";

interface DirectSearchLinksCardProps {
  target: string;
  targetType: string;
}

export const DirectSearchLinksCard: React.FC<DirectSearchLinksCardProps> = ({ target, targetType }) => {
  const [links, setLinks] = useState<DirectSearchLink[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [filter, setFilter] = useState<string>("all");

  useEffect(() => {
    let isMounted = true;
    setLoading(true);
    api.directSearch
      .links(target, targetType, 24)
      .then((data) => {
        if (isMounted) {
          setLinks(data);
          setLoading(false);
        }
      })
      .catch(() => {
        if (isMounted) setLoading(false);
      });
    return () => {
      isMounted = false;
    };
  }, [target, targetType]);

  if (!target || links.length === 0) {
    return null;
  }

  const categories = ["all", ...Array.from(new Set(links.map((l) => l.category)))];
  const filteredLinks = filter === "all" ? links : links.filter((l) => l.category === filter);

  return (
    <div
      style={{
        background: "#0d1117",
        border: "1px solid #30363d",
        borderRadius: "8px",
        padding: "16px",
        marginBottom: "20px",
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
          <Globe size={18} style={{ color: "#58a6ff" }} />
          <h3 style={{ margin: 0, fontSize: "15px", color: "#f0f6fc", fontWeight: 600 }}>
            Curated Direct Search & Provider Quick Links ({links.length})
          </h3>
        </div>
        <span
          style={{
            fontSize: "11px",
            background: "#21262d",
            color: "#8b949e",
            padding: "2px 8px",
            borderRadius: "12px",
            border: "1px solid #30363d",
          }}
        >
          Manual Operator Lookups
        </span>
      </div>

      <p style={{ margin: "0 0 12px 0", fontSize: "12px", color: "#8b949e", lineHeight: 1.5 }}>
        Open official provider portals directly with pre-formatted queries for <strong>{target}</strong>.
        These external links launch provider search pages in a new tab without automated execution or proxy evasion.
      </p>

      {/* Category filter pills */}
      {categories.length > 2 && (
        <div style={{ display: "flex", gap: "6px", marginBottom: "12px", flexWrap: "wrap" }}>
          {categories.map((c) => (
            <button
              key={c}
              type="button"
              onClick={() => setFilter(c)}
              style={{
                background: filter === c ? "#1f3a2b" : "#161b22",
                color: filter === c ? "#3fb950" : "#8b949e",
                border: filter === c ? "1px solid #2ea043" : "1px solid #30363d",
                padding: "3px 8px",
                borderRadius: "4px",
                fontSize: "11px",
                cursor: "pointer",
              }}
            >
              {c === "all" ? `All Sources (${links.length})` : c}
            </button>
          ))}
        </div>
      )}

      {loading ? (
        <div style={{ padding: "12px", textAlign: "center", color: "#8b949e", fontSize: "12px" }}>
          Generating safe search links...
        </div>
      ) : (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))",
            gap: "8px",
          }}
        >
          {filteredLinks.map((link) => (
            <a
              key={link.id}
              href={link.direct_url}
              target="_blank"
              rel="noopener noreferrer"
              style={{
                display: "flex",
                flexDirection: "column",
                justifyContent: "space-between",
                padding: "10px",
                background: "#161b22",
                border: "1px solid #30363d",
                borderRadius: "6px",
                textDecoration: "none",
                color: "inherit",
                transition: "border-color 0.2s, background 0.2s",
              }}
              onMouseEnter={(e) => {
                e.currentTarget.style.borderColor = "#58a6ff";
                e.currentTarget.style.background = "#21262d";
              }}
              onMouseLeave={(e) => {
                e.currentTarget.style.borderColor = "#30363d";
                e.currentTarget.style.background = "#161b22";
              }}
            >
              <div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "4px" }}>
                  <span style={{ fontSize: "13px", fontWeight: 600, color: "#58a6ff" }}>{link.title}</span>
                  <ExternalLink size={13} style={{ color: "#8b949e", flexShrink: 0 }} />
                </div>
                <div style={{ fontSize: "11px", color: "#8b949e", marginBottom: "6px" }}>{link.category}</div>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: "10px", color: "#8b949e" }}>
                <span>{link.login_requirement}</span>
                <span
                  style={{
                    color: link.priority === "P0" ? "#3fb950" : link.priority === "P1" ? "#f1b343" : "#8b949e",
                    fontWeight: 600,
                  }}
                >
                  {link.priority}
                </span>
              </div>
            </a>
          ))}
        </div>
      )}
    </div>
  );
};
