import React, { useState, useEffect, useRef } from "react";
import { 
  Network, 
  ZoomIn, 
  ZoomOut, 
  RotateCcw, 
  Filter, 
  Share2,
  Download,
  Clock,
  CheckCircle2,
  AlertCircle
} from "lucide-react";
import type { EntityNode, EntityEdge, Finding } from "../types";

interface InteractiveLinkGraphProps {
  entities: EntityNode[];
  edges: EntityEdge[];
  findings?: Finding[];
}

interface GraphPosition {
  x: number;
  y: number;
  vx: number;
  vy: number;
}

const TYPE_COLORS: Record<string, string> = {
  username: "#38bdf8",
  email: "#10b981",
  phone: "#f59e0b",
  name: "#ec4899",
  platform: "#818cf8",
  domain: "#14b8a6",
  web: "#06b6d4",
  commit_email: "#f97316",
  public_key: "#a855f7",
};

export const InteractiveLinkGraph: React.FC<InteractiveLinkGraphProps> = ({
  entities,
  edges,
}) => {
  const [selectedEntityId, setSelectedEntityId] = useState<string | null>(null);
  const [activeTypes, setActiveTypes] = useState<Set<string>>(
    new Set(["username", "email", "commit_email", "public_key", "phone", "name", "platform", "domain", "web"])
  );
  const [zoom, setZoom] = useState<number>(1);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [isDraggingCanvas, setIsDraggingCanvas] = useState(false);
  const [dragStart, setDragStart] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [showTimeline, setShowTimeline] = useState<boolean>(false);

  const containerRef = useRef<HTMLDivElement>(null);
  const [positions, setPositions] = useState<Record<string, GraphPosition>>({});

  const handleExportJSON = () => {
    const data = {
      format: "OpenTrace Relationship Graph v1.0",
      nodes: entities,
      edges: edges,
    };
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `opentrace-graph-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportGraphML = () => {
    let xml = '<?xml version="1.0" encoding="UTF-8"?>\n';
    xml += '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">\n';
    xml += '  <key id="type" for="node" attr.name="type" attr.type="string"/>\n';
    xml += '  <key id="label" for="node" attr.name="label" attr.type="string"/>\n';
    xml += '  <key id="relation" for="edge" attr.name="relation" attr.type="string"/>\n';
    xml += '  <key id="provenance" for="edge" attr.name="provenance" attr.type="string"/>\n';
    xml += '  <graph id="G" edgedefault="undirected">\n';

    entities.forEach((n) => {
      xml += `    <node id="${n.id}"><data key="type">${n.type}</data><data key="label">${n.display_label}</data></node>\n`;
    });

    edges.forEach((e, idx) => {
      xml += `    <edge id="e${idx}" source="${e.source_entity_id}" target="${e.dest_entity_id}">\n`;
      xml += `      <data key="relation">${e.relation}</data>\n`;
      xml += `      <data key="provenance">${e.provenance_source || "OSINT Finding"}</data>\n`;
      xml += `    </edge>\n`;
    });

    xml += '  </graph>\n</graphml>';
    const blob = new Blob([xml], { type: "application/xml" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `opentrace-graph-${Date.now()}.graphml`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Initialize node layout positions on a circle with slight jitter
  useEffect(() => {
    if (!entities || entities.length === 0) return;

    const width = 800;
    const height = 500;
    const centerX = width / 2;
    const centerY = height / 2;
    const radius = Math.min(centerX, centerY) * 0.7;

    const newPositions: Record<string, GraphPosition> = {};
    const total = entities.length;

    entities.forEach((ent, idx) => {
      // Put target username in center if possible
      if (idx === 0) {
        newPositions[ent.id] = { x: centerX, y: centerY, vx: 0, vy: 0 };
      } else {
        const angle = ((idx - 1) / (total - 1)) * 2 * Math.PI;
        newPositions[ent.id] = {
          x: centerX + radius * Math.cos(angle),
          y: centerY + radius * Math.sin(angle),
          vx: 0,
          vy: 0,
        };
      }
    });

    setPositions(newPositions);
  }, [entities]);

  // Filtered nodes and edges
  const visibleEntities = entities.filter((e) => activeTypes.has(e.type));
  const visibleEntityIds = new Set(visibleEntities.map((e) => e.id));
  const visibleEdges = edges.filter(
    (ed) => visibleEntityIds.has(ed.source_entity_id) && visibleEntityIds.has(ed.dest_entity_id)
  );

  const selectedEntity = entities.find((e) => e.id === selectedEntityId);
  const connectedEdges = selectedEntity
    ? edges.filter(
        (ed) => ed.source_entity_id === selectedEntity.id || ed.dest_entity_id === selectedEntity.id
      )
    : [];

  // Toggle filter
  const toggleType = (t: string) => {
    const next = new Set(activeTypes);
    if (next.has(t)) {
      if (next.size > 1) next.delete(t);
    } else {
      next.add(t);
    }
    setActiveTypes(next);
  };

  const allTypes = Array.from(new Set(entities.map((e) => e.type)));

  if (!entities || entities.length === 0) {
    return (
      <div className="empty-state-card">
        <p>No entity correlation graph data available for this investigation.</p>
      </div>
    );
  }

  return (
    <div className="interactive-graph-wrapper">
      {/* Top Toolbar */}
      <div className="graph-toolbar">
        <div className="toolbar-left">
          <Network size={16} className="text-cyan" />
          <span className="toolbar-title">INTERACTIVE ENTITY LINK ANALYSIS</span>
          <span className="toolbar-badge mono">{visibleEntities.length} NODES · {visibleEdges.length} LINKS</span>
        </div>

        <div className="toolbar-controls">
          <button 
            className={`control-btn ${showTimeline ? "active-tool" : ""}`}
            onClick={() => setShowTimeline(!showTimeline)} 
            title="Relationship Timeline"
          >
            <Clock size={14} />
            <span>Timeline</span>
          </button>
          <button className="control-btn" onClick={handleExportJSON} title="Export JSON">
            <Download size={14} />
            <span>JSON</span>
          </button>
          <button className="control-btn" onClick={handleExportGraphML} title="Export GraphML">
            <Download size={14} />
            <span>GraphML</span>
          </button>
          <button className="control-btn" onClick={() => setZoom((z) => Math.min(2.5, z + 0.2))} title="Zoom In">
            <ZoomIn size={14} />
          </button>
          <button className="control-btn" onClick={() => setZoom((z) => Math.max(0.4, z - 0.2))} title="Zoom Out">
            <ZoomOut size={14} />
          </button>
          <button className="control-btn" onClick={() => { setZoom(1); setPan({ x: 0, y: 0 }); }} title="Reset View">
            <RotateCcw size={14} />
          </button>
        </div>
      </div>

      {/* Filter Chips Bar */}
      <div className="graph-filters-bar">
        <span className="filter-label"><Filter size={12} /> Entity Types:</span>
        {allTypes.map((type) => {
          const active = activeTypes.has(type);
          const color = TYPE_COLORS[type] || "#94a3b8";

          return (
            <button
              key={type}
              className={`type-chip ${active ? "active" : "inactive"}`}
              onClick={() => toggleType(type)}
              style={{
                borderColor: active ? color : "rgba(255,255,255,0.1)",
                color: active ? color : "#64748b",
              }}
            >
              <span className="dot" style={{ background: color }}></span>
              <span>{type.toUpperCase()}</span>
            </button>
          );
        })}
      </div>

      {/* Main Canvas & Inspector Area */}
      <div className="graph-stage-layout">
        <div 
          className="graph-canvas-container"
          ref={containerRef}
          onMouseDown={(e) => {
            if (e.target === containerRef.current || (e.target as HTMLElement).tagName === "svg") {
              setIsDraggingCanvas(true);
              setDragStart({ x: e.clientX - pan.x, y: e.clientY - pan.y });
            }
          }}
          onMouseMove={(e) => {
            if (isDraggingCanvas) {
              setPan({ x: e.clientX - dragStart.x, y: e.clientY - dragStart.y });
            }
          }}
          onMouseUp={() => setIsDraggingCanvas(false)}
          onMouseLeave={() => setIsDraggingCanvas(false)}
        >
          <svg 
            className="graph-svg" 
            viewBox="0 0 800 500" 
            style={{
              transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
              transformOrigin: "center center",
            }}
          >
            <defs>
              <linearGradient id="edgeGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.6" />
                <stop offset="100%" stopColor="#818cf8" stopOpacity="0.3" />
              </linearGradient>
            </defs>

            {/* Render Links / Edges */}
            {visibleEdges.map((ed, idx) => {
              const src = positions[ed.source_entity_id];
              const dst = positions[ed.dest_entity_id];
              if (!src || !dst) return null;

              const isHighlighted =
                selectedEntity &&
                (ed.source_entity_id === selectedEntity.id || ed.dest_entity_id === selectedEntity.id);

              return (
                <g key={`edge-${idx}`}>
                  <line
                    x1={src.x}
                    y1={src.y}
                    x2={dst.x}
                    y2={dst.y}
                    stroke={isHighlighted ? "#38bdf8" : "rgba(255,255,255,0.15)"}
                    strokeWidth={isHighlighted ? 2.5 : 1.2}
                    strokeDasharray={ed.label === "candidate" ? "3,3" : "none"}
                  />
                  {/* Midpoint relation text */}
                  {isHighlighted && (
                    <text
                      x={(src.x + dst.x) / 2}
                      y={(src.y + dst.y) / 2 - 4}
                      fill="#38bdf8"
                      fontSize="9"
                      fontFamily="monospace"
                      textAnchor="middle"
                    >
                      {ed.relation}
                    </text>
                  )}
                </g>
              );
            })}

            {/* Render Entity Nodes */}
            {visibleEntities.map((ent) => {
              const pos = positions[ent.id];
              if (!pos) return null;

              const isSelected = selectedEntityId === ent.id;
              const color = TYPE_COLORS[ent.type] || "#94a3b8";

              return (
                <g 
                  key={ent.id} 
                  transform={`translate(${pos.x}, ${pos.y})`}
                  onClick={() => setSelectedEntityId(ent.id)}
                  style={{ cursor: "pointer" }}
                >
                  {/* Outer glow ring if selected */}
                  {isSelected && (
                    <circle r="22" fill="none" stroke={color} strokeWidth="2" opacity="0.6" strokeDasharray="2,2" />
                  )}
                  {/* Main Node Circle */}
                  <circle
                    r={isSelected ? 16 : 12}
                    fill="#0f172a"
                    stroke={color}
                    strokeWidth={isSelected ? 3 : 2}
                  />
                  <circle r={isSelected ? 5 : 4} fill={color} />
                  {/* Node Label */}
                  <text
                    y="24"
                    fill={isSelected ? "#f8fafc" : "#cbd5e1"}
                    fontSize="10"
                    fontFamily="sans-serif"
                    fontWeight={isSelected ? "bold" : "normal"}
                    textAnchor="middle"
                  >
                    {ent.display_label.length > 18 ? ent.display_label.slice(0, 16) + "…" : ent.display_label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {/* Relationship Timeline Drawer */}
        {showTimeline && (
          <div className="graph-inspector-panel graph-timeline-panel">
            <div className="inspector-header">
              <Clock size={16} className="text-cyan" />
              <span className="inspector-type">RELATIONSHIP TIMELINE</span>
            </div>
            <p className="timeline-subtitle">Chronological progression of discovered entity associations.</p>
            <div className="connected-links-list">
              {visibleEdges.map((ed, idx) => {
                const src = entities.find((e) => e.id === ed.source_entity_id);
                const dst = entities.find((e) => e.id === ed.dest_entity_id);
                const isVerified = ed.is_verified || ed.label === "verified" || ed.label === "confirmed";

                return (
                  <div key={idx} className="timeline-relation-card">
                    <div className="card-top">
                      <span className="rel-tag mono">{ed.relation}</span>
                      <span className={`status-pill ${isVerified ? "verified" : "probable"}`}>
                        {isVerified ? <CheckCircle2 size={11} /> : <AlertCircle size={11} />}
                        {isVerified ? "VERIFIED" : "PROBABLE"}
                      </span>
                    </div>
                    <div className="relation-entities mono">
                      <span>{src?.display_label || ed.source_entity_id}</span>
                      <span className="arrow">→</span>
                      <span>{dst?.display_label || ed.dest_entity_id}</span>
                    </div>
                    <div className="card-meta">
                      <span className="prov">Source: {ed.provenance_source || "OSINT Finding"}</span>
                      {ed.timestamp && <span className="time">{ed.timestamp.slice(0, 10)}</span>}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Selected Entity Inspector Sidebar */}
        {!showTimeline && selectedEntity && (
          <div className="graph-inspector-panel">
            <div className="inspector-header">
              <span className="dot" style={{ background: TYPE_COLORS[selectedEntity.type] || "#38bdf8" }}></span>
              <span className="inspector-type">{selectedEntity.type.toUpperCase()} ENTITY</span>
            </div>

            <h3 className="inspector-value mono">{selectedEntity.value}</h3>

            <div className="inspector-stat-grid">
              <div className="stat-card">
                <span className="label">Node ID</span>
                <span className="val mono">{selectedEntity.id}</span>
              </div>
              <div className="stat-card">
                <span className="label">Connections</span>
                <span className="val">{connectedEdges.length} links</span>
              </div>
            </div>

            <h4 className="inspector-subhead">Connected Relations ({connectedEdges.length})</h4>
            <div className="connected-links-list">
              {connectedEdges.map((ed, idx) => {
                const otherId = ed.source_entity_id === selectedEntity.id ? ed.dest_entity_id : ed.source_entity_id;
                const other = entities.find((e) => e.id === otherId);

                return (
                  <div key={idx} className="link-item" onClick={() => setSelectedEntityId(otherId)}>
                    <Share2 size={12} className="text-cyan" />
                    <div>
                      <span className="rel-text">{ed.relation}</span>
                      <strong className="target-name mono">
                        {other ? other.display_label : otherId}
                      </strong>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
