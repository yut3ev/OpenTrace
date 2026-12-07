import React, { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api/client";
import type { Investigation } from "../types";

export interface CanvasNode {
  id: string;
  type: string;
  value: string;
  label: string;
  x: number;
  y: number;
  note?: string;
}

export interface CanvasEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
}

interface TransformCatalogItem {
  module_id: string;
  name: string;
  category: string;
  description: string;
}

interface PivotCanvasWhiteboardProps {
  investigation: Investigation;
  onToast: (msg: string) => void;
}

const NODE_COLORS: Record<string, string> = {
  username: "#38bdf8",
  email: "#34d399",
  phone: "#f59e0b",
  domain: "#a78bfa",
  web: "#a78bfa",
  ip: "#fb7185",
  name: "#60a5fa",
  external_id: "#2dd4bf",
  profile_url: "#94a3b8",
  note: "#fde047",
};

export function PivotCanvasWhiteboard({
  investigation,
  onToast,
}: PivotCanvasWhiteboardProps) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [nodes, setNodes] = useState<CanvasNode[]>([]);
  const [edges, setEdges] = useState<CanvasEdge[]>([]);
  const [catalog, setCatalog] = useState<Record<string, TransformCatalogItem[]>>({});
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [dragState, setDragState] = useState<{
    id: string;
    offsetX: number;
    offsetY: number;
  } | null>(null);
  const [ctxMenu, setCtxMenu] = useState<{
    nodeId: string;
    x: number;
    y: number;
  } | null>(null);
  const [runningTransform, setRunningTransform] = useState<string | null>(null);

  // Manual toolbar states
  const [newType, setNewType] = useState("username");
  const [newValue, setNewValue] = useState("");
  const [noteText, setNoteText] = useState("");
  const [connectSourceId, setConnectSourceId] = useState<string | null>(null);
  const [connectLabel, setConnectLabel] = useState("related_to");

  // Seed canvas from investigation entities & edges
  useEffect(() => {
    const ents = (investigation.entities || []).slice(0, 24);
    const cx = 440;
    const cy = 260;
    const seededNodes: CanvasNode[] = ents.map((e, idx) => {
      if (idx === 0) {
        return {
          id: e.id,
          type: e.type === "web" ? "domain" : e.type,
          value: e.value,
          label: e.display_label || e.value,
          x: cx,
          y: cy,
        };
      }
      const angle = ((idx - 1) / Math.max(1, ents.length - 1)) * Math.PI * 2;
      const radius = 175 + (idx % 2) * 55;
      return {
        id: e.id,
        type: e.type === "web" ? "domain" : e.type,
        value: e.value,
        label: e.display_label || e.value,
        x: Math.round(cx + Math.cos(angle) * radius),
        y: Math.round(cy + Math.sin(angle) * radius),
      };
    });
    const nodeIds = new Set(seededNodes.map((n) => n.id));
    const seededEdges: CanvasEdge[] = (investigation.edges || [])
      .filter((ed) => nodeIds.has(ed.source_entity_id) && nodeIds.has(ed.dest_entity_id))
      .slice(0, 40)
      .map((ed, idx) => ({
        id: `seed-e-${idx}`,
        source: ed.source_entity_id,
        target: ed.dest_entity_id,
        relation: ed.relation || "linked",
      }));
    setNodes(seededNodes);
    setEdges(seededEdges);
    setSelectedId(seededNodes[0]?.id ?? null);
  }, [investigation.id]);

  useEffect(() => {
    api.transforms
      .catalog()
      .then((res) => setCatalog(res.catalog || {}))
      .catch(() => setCatalog({}));
  }, []);

  const nodeMap = useMemo(() => {
    const m = new Map<string, CanvasNode>();
    nodes.forEach((n) => m.set(n.id, n));
    return m;
  }, [nodes]);

  const selectedNode = selectedId ? nodeMap.get(selectedId) || null : null;

  const getSvgPoint = (e: React.PointerEvent<SVGSVGElement | SVGGElement>) => {
    const svg = svgRef.current;
    if (!svg) return { x: 0, y: 0 };
    const rect = svg.getBoundingClientRect();
    return {
      x: e.clientX - rect.left,
      y: e.clientY - rect.top,
    };
  };

  const handleRunTransform = async (node: CanvasNode, mod: TransformCatalogItem) => {
    setCtxMenu(null);
    setRunningTransform(`${mod.name} → ${node.value}`);
    try {
      const res = await api.transforms.run(node.type, node.value, mod.module_id);
      const discovered = res.discovered_nodes || [];
      if (discovered.length === 0) {
        onToast(`${mod.name} finished in ${res.elapsed_ms}ms — no new child nodes found.`);
        return;
      }

      setNodes((prevNodes) => {
        const existingByKey = new Map<string, CanvasNode>();
        prevNodes.forEach((pn) =>
          existingByKey.set(`${pn.type}:${pn.value.toLowerCase()}`, pn),
        );
        const addedNodes: CanvasNode[] = [];
        const newEdges: CanvasEdge[] = [];

        discovered.forEach((dn, idx) => {
          const key = `${dn.type}:${dn.value.toLowerCase()}`;
          let targetNode = existingByKey.get(key);
          if (!targetNode) {
            const angle = (idx / Math.max(1, discovered.length)) * Math.PI * 2;
            const r = 140;
            targetNode = {
              id: `tr-${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 6)}`,
              type: dn.type,
              value: dn.value,
              label: dn.label || dn.value,
              x: Math.max(60, Math.min(820, Math.round(node.x + Math.cos(angle) * r))),
              y: Math.max(45, Math.min(475, Math.round(node.y + Math.sin(angle) * r))),
            };
            existingByKey.set(key, targetNode);
            addedNodes.push(targetNode);
          }
          newEdges.push({
            id: `te-${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 6)}`,
            source: node.id,
            target: targetNode.id,
            relation: dn.relation || mod.name,
          });
        });

        setEdges((prevEdges) => [...prevEdges, ...newEdges]);
        return [...prevNodes, ...addedNodes];
      });
      onToast(
        `${mod.name} spawned ${discovered.length} node(s) in ${res.elapsed_ms}ms.`,
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Transform failed");
    } finally {
      setRunningTransform(null);
    }
  };

  const handleAddNode = () => {
    const val = newValue.trim();
    if (!val) return;
    const id = `manual-${Date.now()}`;
    const n: CanvasNode = {
      id,
      type: newType,
      value: val,
      label: val,
      x: 160 + Math.round(Math.random() * 520),
      y: 110 + Math.round(Math.random() * 280),
    };
    setNodes((prev) => [...prev, n]);
    setSelectedId(id);
    setNewValue("");
  };

  const handleAttachNote = () => {
    const txt = noteText.trim();
    if (!txt) return;
    const id = `note-${Date.now()}`;
    const anchor = selectedNode;
    const noteNode: CanvasNode = {
      id,
      type: "note",
      value: txt,
      label: txt.slice(0, 32),
      note: txt,
      x: anchor ? Math.min(800, anchor.x + 120) : 220,
      y: anchor ? Math.max(50, anchor.y - 70) : 140,
    };
    setNodes((prev) => [...prev, noteNode]);
    if (anchor) {
      setEdges((prev) => [
        ...prev,
        { id: `ne-${Date.now()}`, source: anchor.id, target: id, relation: "analyst_note" },
      ]);
    }
    setNoteText("");
  };

  const handleExportCanvas = () => {
    const blob = new Blob(
      [JSON.stringify({ investigation_id: investigation.id, nodes, edges }, null, 2)],
      { type: "application/json" },
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `opentrace-pivot-canvas-${investigation.id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    onToast("Exported Pivot-Canvas Whiteboard JSON");
  };

  const ctxNode = ctxMenu ? nodeMap.get(ctxMenu.nodeId) || null : null;
  const ctxTransforms = ctxNode ? catalog[ctxNode.type] || [] : [];

  return (
    <div className="pan" style={{ position: "relative" }}>
      <div className="ph">
        <div>
          <h3>Interactive Pivot-Canvas Whiteboard (Maltego Transforms)</h3>
          <span className="mut" style={{ fontSize: 12 }}>
            Drag any node · Right-click a node to run a live OSINT Transform · Add analyst notes &amp; manual links
          </span>
        </div>
        <div className="row" style={{ gap: 8 }}>
          {runningTransform && <span className="tag ac">Running: {runningTransform}</span>}
          <span className="tag">
            {nodes.length} nodes · {edges.length} links
          </span>
          <button type="button" className="btn sm" onClick={handleExportCanvas}>
            Export Canvas JSON
          </button>
        </div>
      </div>

      <div
        className="pb"
        style={{ display: "grid", gap: 12 }}
        onClick={() => setCtxMenu(null)}
      >
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <select
            className="in"
            style={{ width: 120 }}
            value={newType}
            onChange={(e) => setNewType(e.target.value)}
          >
            <option value="username">username</option>
            <option value="email">email</option>
            <option value="phone">phone</option>
            <option value="domain">domain</option>
            <option value="ip">ip</option>
            <option value="name">name</option>
          </select>
          <input
            className="in"
            style={{ width: 190 }}
            placeholder="Add seed entity..."
            value={newValue}
            onChange={(e) => setNewValue(e.target.value)}
          />
          <button type="button" className="btn sm pri" onClick={handleAddNode}>
            + Add Node
          </button>

          <input
            className="in"
            style={{ width: 190 }}
            placeholder="Analyst note..."
            value={noteText}
            onChange={(e) => setNoteText(e.target.value)}
          />
          <button type="button" className="btn sm" onClick={handleAttachNote}>
            + Attach Note
          </button>

          <input
            className="in"
            style={{ width: 120 }}
            placeholder="Edge label"
            value={connectLabel}
            onChange={(e) => setConnectLabel(e.target.value)}
          />
          <button
            type="button"
            className={`btn sm ${connectSourceId ? "pri" : ""}`}
            onClick={() => {
              if (connectSourceId) {
                setConnectSourceId(null);
              } else if (selectedId) {
                setConnectSourceId(selectedId);
                onToast("Now click a target node to link manually");
              } else {
                onToast("Select a source node first");
              }
            }}
          >
            {connectSourceId ? "Cancel Link Mode" : "Link Selected →"}
          </button>

          {selectedNode && (
            <button
              type="button"
              className="btn sm"
              onClick={() => {
                setNodes((prev) => prev.filter((n) => n.id !== selectedNode.id));
                setEdges((prev) =>
                  prev.filter(
                    (ed) => ed.source !== selectedNode.id && ed.target !== selectedNode.id,
                  ),
                );
                setSelectedId(null);
              }}
            >
              Delete Node
            </button>
          )}
        </div>

        <div
          style={{
            position: "relative",
            border: "1px solid var(--line)",
            borderRadius: 10,
            overflow: "hidden",
            background: "radial-gradient(circle at 20% 20%, rgba(56,189,248,0.06), rgba(15,23,42,0.88))",
          }}
        >
          <svg
            ref={svgRef}
            width="100%"
            height={520}
            viewBox="0 0 880 520"
            style={{ display: "block", userSelect: "none" }}
            onPointerMove={(e) => {
              if (!dragState) return;
              const pt = getSvgPoint(e);
              setNodes((prev) =>
                prev.map((n) =>
                  n.id === dragState.id
                    ? {
                        ...n,
                        x: Math.max(40, Math.min(840, pt.x - dragState.offsetX)),
                        y: Math.max(30, Math.min(490, pt.y - dragState.offsetY)),
                      }
                    : n,
                ),
              );
            }}
            onPointerUp={() => setDragState(null)}
          >
            {edges.map((ed) => {
              const s = nodeMap.get(ed.source);
              const t = nodeMap.get(ed.target);
              if (!s || !t) return null;
              const mx = (s.x + t.x) / 2;
              const my = (s.y + t.y) / 2;
              return (
                <g key={ed.id}>
                  <line
                    x1={s.x}
                    y1={s.y}
                    x2={t.x}
                    y2={t.y}
                    stroke="rgba(148,163,184,0.45)"
                    strokeWidth={1.6}
                  />
                  <text
                    x={mx}
                    y={my - 4}
                    fill="#94a3b8"
                    fontSize={9.5}
                    textAnchor="middle"
                  >
                    {ed.relation.slice(0, 26)}
                  </text>
                </g>
              );
            })}

            {nodes.map((n) => {
              const color = NODE_COLORS[n.type] || "#94a3b8";
              const isSel = n.id === selectedId;
              const isNote = n.type === "note";
              return (
                <g
                  key={n.id}
                  transform={`translate(${n.x},${n.y})`}
                  style={{ cursor: "grab" }}
                  onPointerDown={(e) => {
                    e.stopPropagation();
                    if (e.button === 2) return;
                    if (connectSourceId && connectSourceId !== n.id) {
                      setEdges((prev) => [
                        ...prev,
                        {
                          id: `man-e-${Date.now()}`,
                          source: connectSourceId,
                          target: n.id,
                          relation: connectLabel.trim() || "related_to",
                        },
                      ]);
                      setConnectSourceId(null);
                      onToast(`Linked nodes (${connectLabel})`);
                      return;
                    }
                    setSelectedId(n.id);
                    const pt = getSvgPoint(e);
                    setDragState({ id: n.id, offsetX: pt.x - n.x, offsetY: pt.y - n.y });
                  }}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    setSelectedId(n.id);
                    const rect = svgRef.current?.getBoundingClientRect();
                    setCtxMenu({
                      nodeId: n.id,
                      x: rect ? e.clientX - rect.left : n.x,
                      y: rect ? e.clientY - rect.top : n.y,
                    });
                  }}
                >
                  {isNote ? (
                    <rect
                      x={-72}
                      y={-20}
                      width={144}
                      height={40}
                      rx={6}
                      fill="rgba(253,224,71,0.18)"
                      stroke={isSel ? "#ffffff" : color}
                      strokeWidth={isSel ? 2.2 : 1.4}
                    />
                  ) : (
                    <circle
                      r={isSel ? 22 : 18}
                      fill="rgba(15,23,42,0.92)"
                      stroke={isSel ? "#ffffff" : color}
                      strokeWidth={isSel ? 2.8 : 2}
                    />
                  )}
                  <text
                    y={isNote ? -3 : 4}
                    fill={color}
                    fontSize={9}
                    fontWeight={700}
                    textAnchor="middle"
                  >
                    {n.type.slice(0, 6).toUpperCase()}
                  </text>
                  <text
                    y={isNote ? 11 : 32}
                    fill="#e2e8f0"
                    fontSize={11}
                    textAnchor="middle"
                  >
                    {n.label.length > 26 ? `${n.label.slice(0, 24)}…` : n.label}
                  </text>
                </g>
              );
            })}
          </svg>

          {ctxMenu && ctxNode && (
            <div
              className="pan"
              style={{
                position: "absolute",
                left: Math.min(ctxMenu.x, 600),
                top: Math.min(ctxMenu.y, 260),
                width: 260,
                zIndex: 30,
                padding: 8,
                boxShadow: "0 12px 32px rgba(0,0,0,0.45)",
              }}
              onClick={(e) => e.stopPropagation()}
            >
              <div style={{ fontSize: 11.5, fontWeight: 700, marginBottom: 6 }}>
                Run Transform on {ctxNode.type}: {ctxNode.value.slice(0, 22)}
              </div>
              {ctxTransforms.length === 0 ? (
                <div className="mut" style={{ fontSize: 11.5 }}>
                  No automated transforms registered for type "{ctxNode.type}".
                </div>
              ) : (
                <div style={{ display: "grid", gap: 4, maxHeight: 220, overflow: "auto" }}>
                  {ctxTransforms.map((tr) => (
                    <button
                      key={tr.module_id}
                      type="button"
                      className="btn sm"
                      style={{ justifyContent: "flex-start", textAlign: "left", fontSize: 11.5 }}
                      onClick={() => void handleRunTransform(ctxNode, tr)}
                    >
                      ⚡ {tr.name}
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {selectedNode && (
          <div className="row" style={{ justifyContent: "space-between", fontSize: 12 }}>
            <div>
              Selected: <span className="tag">{selectedNode.type}</span>{" "}
              <b>{selectedNode.value}</b>
            </div>
            {(catalog[selectedNode.type] || []).length > 0 && (
              <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                {(catalog[selectedNode.type] || []).slice(0, 4).map((tr) => (
                  <button
                    key={tr.module_id}
                    type="button"
                    className="btn sm"
                    disabled={Boolean(runningTransform)}
                    onClick={() => void handleRunTransform(selectedNode, tr)}
                  >
                    ⚡ {tr.name}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
