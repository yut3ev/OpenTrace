import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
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
  onInvestigationUpdated?: (next: Investigation) => void;
}

const IMAGE_EXT_RE = /\.(png|jpe?g|gif|webp|svg|ico|bmp|avif)(\?|$)/i;
const IMAGE_HOST_RE = /(avatars\.githubusercontent\.com|gravatar\.com\/avatar|oglogo|\/favicon\.|\/preview\/facebook)/i;

function isImageArtifact(type: string, value: string, label: string): boolean {
  const t = (type || "").toLowerCase();
  if (t.includes("image") || t.includes("avatar") || t.includes("media") || t.includes("photo") || t.includes("favicon")) {
    return true;
  }
  const v = (value || "").trim();
  const l = (label || "").trim();
  return IMAGE_EXT_RE.test(v) || IMAGE_EXT_RE.test(l) || IMAGE_HOST_RE.test(v) || IMAGE_HOST_RE.test(l);
}

function extractCleanPivotTarget(node: CanvasNode): { value: string; targetType?: string } {
  const raw = (node.value || node.label || "").trim();
  const emailMatch = raw.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
  if (emailMatch) return { value: emailMatch[0], targetType: "email" };
  const ipMatch = raw.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
  if (ipMatch) return { value: ipMatch[0], targetType: "ip" };
  const phoneMatch = raw.match(/\+?\d[\d\s\-()]{7,18}\d/);
  if (phoneMatch && (node.type === "phone" || raw.startsWith("+"))) {
    return { value: phoneMatch[0].replace(/[\s\-()]/g, ""), targetType: "phone" };
  }
  if (raw.startsWith("http://") || raw.startsWith("https://")) {
    try {
      const u = new URL(raw);
      return { value: u.hostname.replace(/^www\./, ""), targetType: "web" };
    } catch {
      return { value: raw, targetType: "web" };
    }
  }
  const cleaned = raw.replace(/\s*\([^)]*\)\s*$/, "").trim();
  const t = node.type === "domain" ? "web" : node.type;
  const validTypes = new Set(["username", "email", "phone", "web", "name", "ip"]);
  return { value: cleaned || raw, targetType: validTypes.has(t) ? t : undefined };
}

const NODE_COLORS: Record<string, string> = {
  username: "#38bdf8",
  email: "#2dd4bf",
  phone: "#f59e0b",
  domain: "#a78bfa",
  web: "#a78bfa",
  ip: "#fb7185",
  name: "#60a5fa",
  external_id: "#34d399",
  profile_url: "#94a3b8",
  note: "#fde047",
};

const CANVAS_W = 1040;
const CANVAS_H = 580;

/** Collision-free concentric ring layout that prevents node/label overlap. */
function computeAutoLayout(inputNodes: CanvasNode[]): CanvasNode[] {
  if (inputNodes.length === 0) return [];
  const cx = CANVAS_W / 2;
  const cy = CANVAS_H / 2;
  const laidOut: CanvasNode[] = [];
  laidOut.push({ ...inputNodes[0], x: cx, y: cy });

  let idx = 1;
  let ring = 1;
  while (idx < inputNodes.length) {
    const radius = ring * 165;
    const capacity = Math.max(6, Math.floor((2 * Math.PI * radius) / 145));
    const count = Math.min(capacity, inputNodes.length - idx);
    const phase = (ring % 2) * (Math.PI / Math.max(1, count));
    for (let i = 0; i < count; i++) {
      const angle = phase + (i / count) * Math.PI * 2 - Math.PI / 2;
      laidOut.push({
        ...inputNodes[idx],
        x: Math.round(cx + Math.cos(angle) * radius),
        y: Math.round(cy + Math.sin(angle) * radius),
      });
      idx++;
    }
    ring++;
  }
  return laidOut;
}

export function PivotCanvasWhiteboard({
  investigation,
  onToast,
  onInvestigationUpdated,
}: PivotCanvasWhiteboardProps) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [nodes, setNodes] = useState<CanvasNode[]>([]);
  const [edges, setEdges] = useState<CanvasEdge[]>([]);
  const [catalog, setCatalog] = useState<Record<string, TransformCatalogItem[]>>({});
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");

  // Camera pan & zoom state
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [panState, setPanState] = useState<{
    startClientX: number;
    startClientY: number;
    origPanX: number;
    origPanY: number;
  } | null>(null);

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
  const [pivotingNodeId, setPivotingNodeId] = useState<string | null>(null);

  // Manual toolbar states
  const [newType, setNewType] = useState("username");
  const [newValue, setNewValue] = useState("");
  const [noteText, setNoteText] = useState("");
  const [connectSourceId, setConnectSourceId] = useState<string | null>(null);
  const [connectLabel, setConnectLabel] = useState("related_to");

  const fitToView = useCallback((targetNodes: CanvasNode[]) => {
    if (targetNodes.length === 0) {
      setZoom(1);
      setPan({ x: 0, y: 0 });
      return;
    }
    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    for (const n of targetNodes) {
      minX = Math.min(minX, n.x - 95);
      maxX = Math.max(maxX, n.x + 95);
      minY = Math.min(minY, n.y - 60);
      maxY = Math.max(maxY, n.y + 65);
    }
    const bw = Math.max(260, maxX - minX);
    const bh = Math.max(200, maxY - minY);
    const nextZoom = Math.max(0.32, Math.min(1.25, Math.min(CANVAS_W / bw, CANVAS_H / bh) * 0.92));
    const midX = (minX + maxX) / 2;
    const midY = (minY + maxY) / 2;
    setZoom(nextZoom);
    setPan({
      x: CANVAS_W / 2 - midX * nextZoom,
      y: CANVAS_H / 2 - midY * nextZoom,
    });
  }, []);

  // Seed canvas from investigation entities & edges (strictly excluding image/avatar nodes)
  useEffect(() => {
    const ents = (investigation.entities || [])
      .filter((e) => !isImageArtifact(e.type, e.value, e.display_label || e.value))
      .slice(0, 72);
    const rawNodes: CanvasNode[] = ents.map((e) => ({
      id: e.id,
      type: e.type === "web" ? "domain" : e.type,
      value: e.value,
      label: e.display_label || e.value,
      x: CANVAS_W / 2,
      y: CANVAS_H / 2,
    }));
    const seededNodes = computeAutoLayout(rawNodes);
    const nodeIds = new Set(seededNodes.map((n) => n.id));
    const seededEdges: CanvasEdge[] = (investigation.edges || [])
      .filter((ed) => nodeIds.has(ed.source_entity_id) && nodeIds.has(ed.dest_entity_id))
      .slice(0, 140)
      .map((ed, idx) => ({
        id: `seed-e-${idx}`,
        source: ed.source_entity_id,
        target: ed.dest_entity_id,
        relation: ed.relation || "linked",
      }));
    setNodes(seededNodes);
    setEdges(seededEdges);
    setSelectedId((prev) => (prev && nodeIds.has(prev) ? prev : seededNodes[0]?.id ?? null));
    fitToView(seededNodes);
  }, [investigation.id, investigation.entities, investigation.edges, fitToView]);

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
  const focusId = hoveredId || selectedId;

  const connectedNodeIds = useMemo(() => {
    if (!focusId) return null;
    const set = new Set<string>([focusId]);
    for (const ed of edges) {
      if (ed.source === focusId) set.add(ed.target);
      if (ed.target === focusId) set.add(ed.source);
    }
    return set;
  }, [focusId, edges]);

  const matchedIds = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return null;
    const s = new Set<string>();
    for (const n of nodes) {
      if (
        n.label.toLowerCase().includes(q) ||
        n.value.toLowerCase().includes(q) ||
        n.type.toLowerCase().includes(q)
      ) {
        s.add(n.id);
      }
    }
    return s;
  }, [nodes, searchQuery]);

  /** Pixel-accurate conversion from client pointer coords to world SVG coords. */
  const getWorldPoint = (clientX: number, clientY: number) => {
    const svg = svgRef.current;
    if (!svg) return { x: 0, y: 0 };
    const rect = svg.getBoundingClientRect();
    const svgX = ((clientX - rect.left) / Math.max(1, rect.width)) * CANVAS_W;
    const svgY = ((clientY - rect.top) / Math.max(1, rect.height)) * CANVAS_H;
    return {
      x: (svgX - pan.x) / zoom,
      y: (svgY - pan.y) / zoom,
    };
  };

  const handleWheel = (e: React.WheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    const svg = svgRef.current;
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    const svgX = ((e.clientX - rect.left) / Math.max(1, rect.width)) * CANVAS_W;
    const svgY = ((e.clientY - rect.top) / Math.max(1, rect.height)) * CANVAS_H;
    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    const nextZoom = Math.max(0.25, Math.min(3.0, zoom * factor));
    const ratio = nextZoom / zoom;
    setPan({
      x: svgX - (svgX - pan.x) * ratio,
      y: svgY - (svgY - pan.y) * ratio,
    });
    setZoom(nextZoom);
  };

  const handlePivotExpand = async (node: CanvasNode) => {
    if (pivotingNodeId) return;
    const { value: pivotVal, targetType } = extractCleanPivotTarget(node);
    if (!pivotVal || pivotVal.length < 2) {
      onToast("Select a valid entity to search & expand");
      return;
    }
    setPivotingNodeId(node.id);
    setRunningTransform(`Searching & expanding "${pivotVal}"...`);
    try {
      const res = await api.pivotNode(investigation.id, pivotVal, targetType);
      const nextInv = res.investigation;
      if (onInvestigationUpdated && nextInv) {
        onInvestigationUpdated(nextInv);
      }

      // Merge any newly discovered non-image entities into an organized radial cluster around the clicked node
      const nextEnts = (nextInv?.entities || []).filter(
        (e) => !isImageArtifact(e.type, e.value, e.display_label || e.value),
      );
      let addedNodesCount = 0;
      setNodes((prevNodes) => {
        const existingIds = new Set(prevNodes.map((n) => n.id));
        const existingKeys = new Set(prevNodes.map((n) => `${n.type}:${n.value.toLowerCase()}`));
        const fresh = nextEnts.filter(
          (e) =>
            !existingIds.has(e.id) &&
            !existingKeys.has(`${e.type === "web" ? "domain" : e.type}:${e.value.toLowerCase()}`),
        );
        addedNodesCount = fresh.length;
        if (fresh.length === 0) return prevNodes;

        const spawned: CanvasNode[] = fresh.slice(0, 24).map((e, idx) => {
          const angle = (idx / Math.max(1, Math.min(fresh.length, 24))) * Math.PI * 2;
          const ring = Math.floor(idx / 10) + 1;
          const r = ring * 175;
          return {
            id: e.id,
            type: e.type === "web" ? "domain" : e.type,
            value: e.value,
            label: e.display_label || e.value,
            x: Math.round(node.x + Math.cos(angle) * r),
            y: Math.round(node.y + Math.sin(angle) * r),
          };
        });

        const merged = [...prevNodes, ...spawned];
        const allIds = new Set(merged.map((n) => n.id));
        setEdges((prevEdges) => {
          const seenEdge = new Set(prevEdges.map((ed) => `${ed.source}->${ed.target}`));
          const extraEdges: CanvasEdge[] = [];
          for (const ed of nextInv?.edges || []) {
            if (allIds.has(ed.source_entity_id) && allIds.has(ed.dest_entity_id)) {
              const ek = `${ed.source_entity_id}->${ed.dest_entity_id}`;
              if (!seenEdge.has(ek)) {
                seenEdge.add(ek);
                extraEdges.push({
                  id: `pv-${Date.now()}-${extraEdges.length}`,
                  source: ed.source_entity_id,
                  target: ed.dest_entity_id,
                  relation: ed.relation || "pivoted",
                });
              }
            }
          }
          // Ensure every newly spawned node is visibly linked back to the pivoted source node
          for (const sp of spawned) {
            const hasLink =
              extraEdges.some((ed) => ed.source === sp.id || ed.target === sp.id) ||
              prevEdges.some((ed) => ed.source === sp.id || ed.target === sp.id);
            if (!hasLink) {
              extraEdges.push({
                id: `pvl-${Date.now()}-${sp.id}`,
                source: node.id,
                target: sp.id,
                relation: `pivoted_${sp.type}`,
              });
            }
          }
          return [...prevEdges, ...extraEdges];
        });
        fitToView(merged);
        return merged;
      });

      onToast(
        res.added_count > 0 || addedNodesCount > 0
          ? `Expanded "${pivotVal}" — +${Math.max(addedNodesCount, res.added_count)} new linked item(s) added to graph`
          : `Pivot scan on "${pivotVal}" completed — no new external hits`,
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Pivot search failed");
    } finally {
      setPivotingNodeId(null);
      setRunningTransform(null);
    }
  };

  const handleRunTransform = async (node: CanvasNode, mod: TransformCatalogItem) => {
    setCtxMenu(null);
    setRunningTransform(`${mod.name} → ${node.value}`);
    try {
      const res = await api.transforms.run(node.type, node.value, mod.module_id);
      const discovered = (res.discovered_nodes || []).filter(
        (dn) => !isImageArtifact(dn.type, dn.value, dn.label || dn.value),
      );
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
            const r = 165 + (idx % 2) * 35;
            targetNode = {
              id: `tr-${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 6)}`,
              type: dn.type,
              value: dn.value,
              label: dn.label || dn.value,
              x: Math.round(node.x + Math.cos(angle) * r),
              y: Math.round(node.y + Math.sin(angle) * r),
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
      onToast(`${mod.name} spawned ${discovered.length} node(s) in ${res.elapsed_ms}ms.`);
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
    const centerWorld = {
      x: (CANVAS_W / 2 - pan.x) / zoom,
      y: (CANVAS_H / 2 - pan.y) / zoom,
    };
    const n: CanvasNode = {
      id,
      type: newType,
      value: val,
      label: val,
      x: Math.round(centerWorld.x + (Math.random() - 0.5) * 140),
      y: Math.round(centerWorld.y + (Math.random() - 0.5) * 110),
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
      label: txt.slice(0, 34),
      note: txt,
      x: anchor ? anchor.x + 150 : CANVAS_W / 2,
      y: anchor ? anchor.y - 80 : CANVAS_H / 2,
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
    onToast("Exported Pivot-Canvas JSON");
  };

  const handleExportSvg = () => {
    if (!svgRef.current) return;
    const xml = new XMLSerializer().serializeToString(svgRef.current);
    const blob = new Blob([xml], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `opentrace-graph-${investigation.id.slice(0, 8)}.svg`;
    a.click();
    URL.revokeObjectURL(url);
    onToast("Exported Graph SVG");
  };

  const ctxNode = ctxMenu ? nodeMap.get(ctxMenu.nodeId) || null : null;
  const ctxTransforms = ctxNode ? catalog[ctxNode.type] || [] : [];

  return (
    <div className="pan" style={{ position: "relative" }}>
      <div className="ph">
        <div>
          <h3>Interactive Pivot-Canvas Whiteboard</h3>
          <span className="mut" style={{ fontSize: 12 }}>
            Scroll to zoom · Drag canvas to pan · Drag any node · Right-click a node to run a live OSINT Transform
          </span>
        </div>
        <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
          {runningTransform && <span className="tag ac">Running: {runningTransform}</span>}
          <span className="tag">
            {nodes.length} nodes · {edges.length} links · {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            className="btn sm"
            onClick={() => {
              const laid = computeAutoLayout(nodes);
              setNodes(laid);
              fitToView(laid);
            }}
          >
            Auto-Layout
          </button>
          <button type="button" className="btn sm" onClick={() => fitToView(nodes)}>
            Fit View
          </button>
          <button type="button" className="btn sm" onClick={handleExportSvg}>
            Export SVG
          </button>
          <button type="button" className="btn sm" onClick={handleExportCanvas}>
            Export JSON
          </button>
        </div>
      </div>

      <div
        className="pb"
        style={{ display: "grid", gap: 10 }}
        onClick={() => setCtxMenu(null)}
      >
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <input
            className="in"
            style={{ width: 170 }}
            placeholder="Search graph nodes..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          <select
            className="in"
            style={{ width: 112 }}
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
            style={{ width: 170 }}
            placeholder="Add seed entity..."
            value={newValue}
            onChange={(e) => setNewValue(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") handleAddNode();
            }}
          />
          <button type="button" className="btn sm pri" onClick={handleAddNode}>
            + Node
          </button>

          <input
            className="in"
            style={{ width: 165 }}
            placeholder="Analyst note..."
            value={noteText}
            onChange={(e) => setNoteText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") handleAttachNote();
            }}
          />
          <button type="button" className="btn sm" onClick={handleAttachNote}>
            + Note
          </button>

          <input
            className="in"
            style={{ width: 110 }}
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
                onToast("Click a target node to link manually");
              } else {
                onToast("Select a source node first");
              }
            }}
          >
            {connectSourceId ? "Cancel Link" : "Link →"}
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
              Delete
            </button>
          )}
        </div>

        <div
          style={{
            position: "relative",
            border: "1px solid var(--line)",
            borderRadius: 12,
            overflow: "hidden",
            background:
              "radial-gradient(ellipse at 30% 18%, rgba(45,212,191,0.08), rgba(6,10,16,0.96) 72%)",
          }}
        >
          {/* Floating Selected-Node Search & Expand Action Bar */}
          {selectedNode && (
            <div
              style={{
                position: "absolute",
                left: 12,
                top: 12,
                zIndex: 12,
                display: "flex",
                alignItems: "center",
                gap: 10,
                flexWrap: "wrap",
                maxWidth: "calc(100% - 24px)",
                background: "rgba(11, 16, 24, 0.92)",
                border: "1px solid rgba(45, 212, 191, 0.35)",
                borderRadius: 10,
                padding: "8px 12px",
                backdropFilter: "blur(10px)",
                boxShadow: "0 10px 28px rgba(0, 0, 0, 0.45)",
              }}
            >
              <span
                className="tag"
                style={{
                  color: NODE_COLORS[selectedNode.type] || "#2dd4bf",
                  borderColor: "rgba(255,255,255,0.16)",
                  textTransform: "uppercase",
                  fontSize: 10,
                }}
              >
                {selectedNode.type}
              </span>
              <b
                className="m"
                style={{
                  fontSize: 12.5,
                  maxWidth: 260,
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
                title={selectedNode.value}
              >
                {selectedNode.label}
              </b>
              <button
                type="button"
                className="btn sm pri"
                disabled={Boolean(pivotingNodeId)}
                onClick={() => void handlePivotExpand(selectedNode)}
              >
                {pivotingNodeId === selectedNode.id
                  ? "Searching & Expanding..."
                  : "Search & Expand in Graph"}
              </button>
              <button
                type="button"
                className="btn sm"
                onClick={() => {
                  const organized = computeAutoLayout(nodes);
                  setNodes(organized);
                  fitToView(organized);
                  onToast("Graph organized into clean concentric rings");
                }}
              >
                Organize Layout
              </button>
              {selectedNode.value.startsWith("http") && (
                <a
                  href={selectedNode.value}
                  target="_blank"
                  rel="noreferrer"
                  className="btn sm ghost"
                  style={{ textDecoration: "none" }}
                >
                  Open ↗
                </a>
              )}
            </div>
          )}

          {/* Floating Zoom Controls */}
          <div
            style={{
              position: "absolute",
              right: 12,
              bottom: 12,
              zIndex: 10,
              display: "flex",
              gap: 4,
              background: "rgba(9,13,20,0.85)",
              border: "1px solid rgba(255,255,255,0.1)",
              borderRadius: 8,
              padding: 4,
              backdropFilter: "blur(6px)",
            }}
          >
            <button
              type="button"
              className="btn sm"
              style={{ minWidth: 28, padding: "2px 7px" }}
              onClick={() => setZoom((z) => Math.min(3, Number((z * 1.18).toFixed(2))))}
              title="Zoom in"
            >
              +
            </button>
            <button
              type="button"
              className="btn sm"
              style={{ minWidth: 28, padding: "2px 7px" }}
              onClick={() => setZoom((z) => Math.max(0.25, Number((z / 1.18).toFixed(2))))}
              title="Zoom out"
            >
              −
            </button>
            <button
              type="button"
              className="btn sm"
              style={{ padding: "2px 8px" }}
              onClick={() => fitToView(nodes)}
              title="Reset & Fit"
            >
              Fit
            </button>
          </div>

          <svg
            ref={svgRef}
            width="100%"
            height={560}
            viewBox={`0 0 ${CANVAS_W} ${CANVAS_H}`}
            style={{
              display: "block",
              userSelect: "none",
              cursor: panState ? "grabbing" : dragState ? "grabbing" : "grab",
            }}
            onWheel={handleWheel}
            onPointerDown={(e) => {
              if (e.button !== 0) return;
              setCtxMenu(null);
              setPanState({
                startClientX: e.clientX,
                startClientY: e.clientY,
                origPanX: pan.x,
                origPanY: pan.y,
              });
            }}
            onPointerMove={(e) => {
              if (dragState) {
                const pt = getWorldPoint(e.clientX, e.clientY);
                setNodes((prev) =>
                  prev.map((n) =>
                    n.id === dragState.id
                      ? {
                          ...n,
                          x: Math.round(pt.x - dragState.offsetX),
                          y: Math.round(pt.y - dragState.offsetY),
                        }
                      : n,
                  ),
                );
                return;
              }
              if (panState && svgRef.current) {
                const rect = svgRef.current.getBoundingClientRect();
                const dx = ((e.clientX - panState.startClientX) / Math.max(1, rect.width)) * CANVAS_W;
                const dy = ((e.clientY - panState.startClientY) / Math.max(1, rect.height)) * CANVAS_H;
                setPan({ x: panState.origPanX + dx, y: panState.origPanY + dy });
              }
            }}
            onPointerUp={() => {
              setDragState(null);
              setPanState(null);
            }}
            onPointerLeave={() => {
              setDragState(null);
              setPanState(null);
            }}
          >
            <defs>
              <pattern id="ot-grid" width="36" height="36" patternUnits="userSpaceOnUse">
                <circle cx="1.5" cy="1.5" r="1" fill="rgba(148,163,184,0.16)" />
              </pattern>
              <marker
                id="ot-arrow"
                viewBox="0 0 10 10"
                refX="26"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="rgba(148,163,184,0.55)" />
              </marker>
              <marker
                id="ot-arrow-hi"
                viewBox="0 0 10 10"
                refX="26"
                refY="5"
                markerWidth="6.5"
                markerHeight="6.5"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#2dd4bf" />
              </marker>
              <filter id="ot-glow" x="-40%" y="-40%" width="180%" height="180%">
                <feGaussianBlur stdDeviation="4" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>

            <rect width={CANVAS_W} height={CANVAS_H} fill="url(#ot-grid)" />

            <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
              {/* Curved Bezier Edges */}
              {edges.map((ed) => {
                const s = nodeMap.get(ed.source);
                const t = nodeMap.get(ed.target);
                if (!s || !t) return null;
                const isHighlighted =
                  focusId !== null && (ed.source === focusId || ed.target === focusId);
                const isDimmed = focusId !== null && !isHighlighted;
                const dx = t.x - s.x;
                const dy = t.y - s.y;
                const cx = (s.x + t.x) / 2 - dy * 0.1;
                const cy = (s.y + t.y) / 2 + dx * 0.1;
                const labelX = 0.25 * s.x + 0.5 * cx + 0.25 * t.x;
                const labelY = 0.25 * s.y + 0.5 * cy + 0.25 * t.y;
                return (
                  <g key={ed.id} opacity={isDimmed ? 0.16 : 1}>
                    <path
                      d={`M ${s.x} ${s.y} Q ${cx} ${cy} ${t.x} ${t.y}`}
                      fill="none"
                      stroke={isHighlighted ? "#2dd4bf" : "rgba(148,163,184,0.42)"}
                      strokeWidth={isHighlighted ? 2.2 : 1.4}
                      markerEnd={isHighlighted ? "url(#ot-arrow-hi)" : "url(#ot-arrow)"}
                    />
                    {ed.relation && (isHighlighted || edges.length <= 28) && (
                      <g transform={`translate(${labelX}, ${labelY})`}>
                        <rect
                          x={-Math.min(72, ed.relation.length * 3.1 + 8)}
                          y={-9}
                          width={Math.min(144, ed.relation.length * 6.2 + 16)}
                          height={16}
                          rx={8}
                          fill="rgba(9,13,20,0.88)"
                          stroke={isHighlighted ? "rgba(45,212,191,0.45)" : "rgba(148,163,184,0.2)"}
                          strokeWidth={0.8}
                        />
                        <text
                          y={2.5}
                          fill={isHighlighted ? "#5eead4" : "#94a3b8"}
                          fontSize={9}
                          fontFamily="JetBrains Mono, monospace"
                          textAnchor="middle"
                        >
                          {ed.relation.slice(0, 22)}
                        </text>
                      </g>
                    )}
                  </g>
                );
              })}

              {/* Interactive Nodes */}
              {nodes.map((n) => {
                const color = NODE_COLORS[n.type] || "#94a3b8";
                const isSel = n.id === selectedId;
                const isHov = n.id === hoveredId;
                const isNote = n.type === "note";
                const isMatch = matchedIds ? matchedIds.has(n.id) : false;
                const isDimmed =
                  (matchedIds !== null && !isMatch) ||
                  (connectedNodeIds !== null && !connectedNodeIds.has(n.id));
                const shortLabel =
                  n.label.length > 26 ? `${n.label.slice(0, 24)}…` : n.label;
                const pillW = Math.max(66, Math.min(176, shortLabel.length * 6.5 + 18));

                return (
                  <g
                    key={n.id}
                    transform={`translate(${n.x},${n.y})`}
                    opacity={isDimmed ? 0.22 : 1}
                    style={{ cursor: "grab" }}
                    onPointerEnter={() => setHoveredId(n.id)}
                    onPointerLeave={() => setHoveredId((prev) => (prev === n.id ? null : prev))}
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
                      const pt = getWorldPoint(e.clientX, e.clientY);
                      setDragState({ id: n.id, offsetX: pt.x - n.x, offsetY: pt.y - n.y });
                    }}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      setSelectedId(n.id);
                      const rect = svgRef.current?.getBoundingClientRect();
                      setCtxMenu({
                        nodeId: n.id,
                        x: rect ? e.clientX - rect.left : 200,
                        y: rect ? e.clientY - rect.top : 140,
                      });
                    }}
                  >
                    {isNote ? (
                      <rect
                        x={-80}
                        y={-22}
                        width={160}
                        height={44}
                        rx={8}
                        fill="rgba(253,224,71,0.14)"
                        stroke={isSel || isHov ? "#ffffff" : color}
                        strokeWidth={isSel ? 2.4 : 1.5}
                      />
                    ) : (
                      <>
                        {(isSel || isHov || isMatch) && (
                          <circle
                            r={29}
                            fill="none"
                            stroke={isMatch ? "#facc15" : color}
                            strokeWidth={1.6}
                            strokeDasharray="4 3"
                            opacity={0.8}
                          />
                        )}
                        <circle
                          r={isSel ? 23 : 20}
                          fill="#0b111a"
                          stroke={isSel ? "#ffffff" : color}
                          strokeWidth={isSel ? 2.8 : 2.1}
                          filter={isSel || isHov ? "url(#ot-glow)" : undefined}
                        />
                        <circle r={13} fill={color} opacity={0.14} />
                      </>
                    )}
                    <text
                      y={isNote ? -4 : 3.5}
                      fill={color}
                      fontSize={8.5}
                      fontWeight={700}
                      fontFamily="JetBrains Mono, monospace"
                      textAnchor="middle"
                    >
                      {n.type.slice(0, 6).toUpperCase()}
                    </text>

                    {isNote ? (
                      <text y={11} fill="#fef9c3" fontSize={10.5} textAnchor="middle">
                        {shortLabel}
                      </text>
                    ) : (
                      <g transform="translate(0, 32)">
                        <rect
                          x={-pillW / 2}
                          y={-11}
                          width={pillW}
                          height={18}
                          rx={5}
                          fill="rgba(8,12,18,0.88)"
                          stroke={isSel ? "rgba(255,255,255,0.35)" : "rgba(148,163,184,0.18)"}
                          strokeWidth={0.8}
                        />
                        <text
                          y={1.5}
                          fill="#e2e8f0"
                          fontSize={10.5}
                          fontWeight={isSel ? 600 : 400}
                          textAnchor="middle"
                        >
                          {shortLabel}
                        </text>
                      </g>
                    )}
                  </g>
                );
              })}
            </g>
          </svg>

          {ctxMenu && ctxNode && (
            <div
              className="pan"
              style={{
                position: "absolute",
                left: Math.min(ctxMenu.x, 660),
                top: Math.min(ctxMenu.y, 280),
                width: 265,
                zIndex: 30,
                padding: 8,
                boxShadow: "0 14px 36px rgba(0,0,0,0.55)",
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
          <div className="row" style={{ justifyContent: "space-between", fontSize: 12, flexWrap: "wrap", gap: 8 }}>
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
