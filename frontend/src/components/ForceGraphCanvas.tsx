import React, { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api/client";
import type { EntityEdge, Finding, Investigation } from "../types";
import {
  CATEGORY_COLOR_MAP,
  REFERENCE_CATEGORIES,
  mapToReferenceCategory,
  normalizeFindingStatus,
} from "../utils/reference";
import { Icon } from "./Icons";

type StatusBucket = "found" | "unknown" | "error" | "not_found";

interface GraphNode {
  id: string;
  type: "t" | "h" | "l" | "a" | "u" | "c";
  label: string;
  color: string;
  r: number;
  m: number;
  x: number;
  y: number;
  vx: number;
  vy: number;
  fx?: number;
  pin?: boolean;
  count?: number;
  finding?: Finding;
  bucket?: StatusBucket;
  cat?: string;
  notes?: string;
  customKind?: string;
  isCustom?: boolean;
}

interface GraphLink {
  a: GraphNode;
  b: GraphNode;
  len: number;
  str: number;
  w: number;
  color: string;
  al: number;
  relation?: string;
  isCustom?: boolean;
}

interface CustomNodeData {
  id: string;
  label: string;
  kind: string;
  notes: string;
  color: string;
}

interface CustomLinkData {
  id: string;
  sourceId: string;
  targetId: string;
  relation: string;
}

interface NodeOverrideData {
  label?: string;
  notes?: string;
  color?: string;
}

interface GraphEditsStore {
  customNodes: CustomNodeData[];
  customLinks: CustomLinkData[];
  overrides: Record<string, NodeOverrideData>;
}

interface CorrelationGroup {
  i: number;
  k: string;
  v: string;
  members: GraphNode[];
}

interface GraphStateConfig {
  st: Record<StatusBucket, boolean>;
  ent: { username: boolean; platform: boolean; url: boolean };
  corr: boolean;
  labels: boolean;
  terr: boolean;
  rep: number;
  dist: number;
  grav: number;
  cor: number;
}

const STATUS_COLORS: Record<StatusBucket, string> = {
  found: "#4ade80",
  unknown: "#f5a524",
  error: "#f87171",
  not_found: "#4a5565",
};

function getAccentColor(): string {
  if (typeof window === "undefined") return "#2dd4bf";
  return (
    getComputedStyle(document.documentElement).getPropertyValue("--ac").trim() ||
    "#2dd4bf"
  );
}

function getTargetDisplay(inv: Investigation): string {
  const req = inv.request || {};
  return (
    req.username ||
    req.email ||
    req.phone ||
    req.name ||
    req.web ||
    req.ip ||
    req.query ||
    inv.id
  );
}

function hostnameFromUrl(raw?: string): string {
  if (!raw) return "";
  try {
    return new URL(raw).hostname.replace(/^www\./, "");
  } catch {
    return raw.replace(/^https?:\/\//, "").split("/")[0] || raw;
  }
}

class ForceSimulation {
  cv: HTMLCanvasElement;
  ctx: CanvasRenderingContext2D;
  nodes: GraphNode[];
  links: GraphLink[];
  corr: CorrelationGroup[];
  cfgRef: React.MutableRefObject<GraphStateConfig>;
  onSelect: (n: GraphNode | null) => void;
  onToast: (msg: string) => void;
  onTooltip: (tip: { x: number; y: number; title: string; sub: string } | null) => void;

  k = 1;
  px = 0;
  py = 0;
  alpha = 1;
  hover: GraphNode | null = null;
  sel: GraphNode | null = null;
  searchQuery = "";
  revealRatio = 1;
  paused = false;
  alive = true;
  dirty = true;
  W = 800;
  H = 560;
  d = 1;
  nb = new Map<GraphNode, Set<GraphNode>>();
  raf = 0;
  ro: ResizeObserver | null = null;
  cleanupListeners: () => void = () => {};

  constructor(
    cv: HTMLCanvasElement,
    nodes: GraphNode[],
    links: GraphLink[],
    corr: CorrelationGroup[],
    cfgRef: React.MutableRefObject<GraphStateConfig>,
    onSelect: (n: GraphNode | null) => void,
    onToast: (msg: string) => void,
    onTooltip: (tip: { x: number; y: number; title: string; sub: string } | null) => void
  ) {
    this.cv = cv;
    const ctx = cv.getContext("2d");
    if (!ctx) throw new Error("2D context unavailable");
    this.ctx = ctx;
    this.nodes = nodes;
    this.links = links;
    this.corr = corr;
    this.cfgRef = cfgRef;
    this.onSelect = onSelect;
    this.onToast = onToast;
    this.onTooltip = onTooltip;

    this.nodes.forEach((n) => this.nb.set(n, new Set()));
    this.links.forEach((l) => {
      this.nb.get(l.a)?.add(l.b);
      this.nb.get(l.b)?.add(l.a);
    });

    this.resize();
    for (let i = 0; i < 160; i++) this.tick();
    this.fit();
    this.alpha = 0.35;
    this.cleanupListeners = this.bind();

    if (typeof ResizeObserver !== "undefined" && cv.parentElement) {
      this.ro = new ResizeObserver(() => {
        const prevW = this.W;
        const prevH = this.H;
        this.resize();
        if (Math.abs(prevW - this.W) > 20 || Math.abs(prevH - this.H) > 20) {
          this.fit();
        }
        this.dirty = true;
      });
      this.ro.observe(cv.parentElement);
    }

    this.loop();
  }

  resize() {
    const p = this.cv.parentElement;
    if (!p) return;
    const rect = p.getBoundingClientRect();
    const d = Math.min(2, window.devicePixelRatio || 1);
    this.W = Math.max(300, p.clientWidth || Math.round(rect.width) || 800);
    this.H = Math.max(300, p.clientHeight || Math.round(rect.height) || 560);
    this.cv.width = Math.floor(this.W * d);
    this.cv.height = Math.floor(this.H * d);
    this.d = d;
  }

  tick() {
    const N = this.nodes;
    const a = this.alpha;
    const cfg = this.cfgRef.current;
    const R = 700 * cfg.rep;

    for (let i = 0; i < N.length; i++) {
      const p = N[i];
      for (let j = i + 1; j < N.length; j++) {
        const q = N[j];
        let dx = p.x - q.x;
        let dy = p.y - q.y;
        let d2 = dx * dx + dy * dy;
        if (d2 > 300000) continue;
        if (d2 < 4) {
          dx = (Math.random() - 0.5) * 4;
          dy = (Math.random() - 0.5) * 4;
          d2 = Math.max(4, dx * dx + dy * dy);
        }
        const d = Math.sqrt(d2);
        const f = Math.min(((R * p.m * q.m) / d2) * a, 48);
        const fx = (dx / d) * f;
        const fy = (dy / d) * f;
        p.vx += fx;
        p.vy += fy;
        q.vx -= fx;
        q.vy -= fy;

        const mn = p.r + q.r + 64;
        if (d < mn) {
          const pu = Math.min((mn - d) * 0.24, 26);
          p.vx += (dx / d) * pu;
          p.vy += (dy / d) * pu;
          q.vx -= (dx / d) * pu;
          q.vy -= (dy / d) * pu;
        }
      }
    }

    this.links.forEach((l) => {
      const dx = l.b.x - l.a.x;
      const dy = l.b.y - l.a.y;
      const d = Math.sqrt(dx * dx + dy * dy) || 1;
      const f = Math.max(-45, Math.min(45, (d - l.len * cfg.dist) * l.str * a));
      const fx = (dx / d) * f;
      const fy = (dy / d) * f;
      l.a.vx += fx;
      l.a.vy += fy;
      l.b.vx -= fx;
      l.b.vy -= fy;
    });

    N.forEach((p) => {
      p.vx -= p.x * 0.0035 * cfg.grav * a;
      p.vy -= p.y * 0.0035 * cfg.grav * a;
      if (p.fx) {
        p.vx = 0;
        p.vy = 0;
        return;
      }
      p.vx = Math.max(-35, Math.min(35, p.vx * 0.78));
      p.vy = Math.max(-35, Math.min(35, p.vy * 0.78));
      p.x += p.vx;
      p.y += p.vy;
      if (!Number.isFinite(p.x) || !Number.isFinite(p.y)) {
        p.x = (Math.random() - 0.5) * 120;
        p.y = (Math.random() - 0.5) * 120;
        p.vx = 0;
        p.vy = 0;
      }
    });

    this.alpha *= 0.992;
    if (this.alpha < 0.012) this.alpha = 0;
  }

  fit() {
    const N = this.nodes;
    if (N.length === 0) return;
    let x0 = 1e9;
    let y0 = 1e9;
    let x1 = -1e9;
    let y1 = -1e9;
    N.forEach((n) => {
      if (!Number.isFinite(n.x) || !Number.isFinite(n.y)) return;
      x0 = Math.min(x0, n.x);
      y0 = Math.min(y0, n.y);
      x1 = Math.max(x1, n.x);
      y1 = Math.max(y1, n.y);
    });
    if (x0 > x1 || y0 > y1) {
      this.k = 1;
      this.px = this.W / 2;
      this.py = this.H / 2;
      this.dirty = true;
      return;
    }
    const bw = Math.max(180, x1 - x0 + 140);
    const bh = Math.max(180, y1 - y0 + 140);
    const nextK = Math.max(0.12, Math.min(this.W / bw, this.H / bh, 1.8));
    this.k = Number.isFinite(nextK) ? nextK : 1;
    this.px = this.W / 2 - ((x0 + x1) / 2) * this.k;
    this.py = this.H / 2 - ((y0 + y1) / 2) * this.k;
    this.dirty = true;
  }

  applyRadialLayout() {
    const N = this.nodes;
    if (N.length === 0) return;
    const target = N.find((n) => n.type === "t") || N[0];
    target.x = 0;
    target.y = 0;
    target.vx = 0;
    target.vy = 0;

    const hubs = N.filter((n) => n.type === "h");
    const hubRadius = Math.max(240, hubs.length * 46);
    hubs.forEach((h, i) => {
      const ang = (i / Math.max(1, hubs.length)) * Math.PI * 2 - Math.PI / 2;
      h.x = Math.cos(ang) * hubRadius;
      h.y = Math.sin(ang) * hubRadius;
      h.vx = 0;
      h.vy = 0;
    });

    // Position leaves cleanly around their connected hub or outer ring
    const others = N.filter((n) => n !== target && n.type !== "h");
    const byHub = new Map<GraphNode, GraphNode[]>();
    const unattached: GraphNode[] = [];
    others.forEach((nd) => {
      const nbs = this.nb.get(nd);
      const parentHub = nbs ? Array.from(nbs).find((x) => x.type === "h") : undefined;
      if (parentHub) {
        const list = byHub.get(parentHub) || [];
        list.push(nd);
        byHub.set(parentHub, list);
      } else {
        unattached.push(nd);
      }
    });

    byHub.forEach((children, hub) => {
      const baseAngle = Math.atan2(hub.y, hub.x);
      const spread = Math.min(Math.PI * 1.45, children.length * 0.34);
      children.forEach((ch, idx) => {
        const offset =
          children.length === 1
            ? 0
            : (idx / (children.length - 1) - 0.5) * spread;
        const r = 160 + (idx % 4) * 58;
        ch.x = hub.x + Math.cos(baseAngle + offset) * r;
        ch.y = hub.y + Math.sin(baseAngle + offset) * r;
        ch.vx = 0;
        ch.vy = 0;
      });
    });

    const outerR = hubRadius + 240;
    unattached.forEach((nd, i) => {
      const ang = (i / Math.max(1, unattached.length)) * Math.PI * 2;
      nd.x = Math.cos(ang) * outerR;
      nd.y = Math.sin(ang) * outerR;
      nd.vx = 0;
      nd.vy = 0;
    });

    // Hard 14-pass pairwise collision separation so NO two nodes or labels overlap
    for (let pass = 0; pass < 14; pass++) {
      for (let i = 0; i < N.length; i++) {
        for (let j = i + 1; j < N.length; j++) {
          const a = N[i];
          const b = N[j];
          const dx = b.x - a.x || 0.5;
          const dy = b.y - a.y || 0.5;
          const dist = Math.sqrt(dx * dx + dy * dy) || 1;
          const minDist = a.r + b.r + 68;
          if (dist < minDist) {
            const push = (minDist - dist) * 0.52;
            const nx = dx / dist;
            const ny = dy / dist;
            if (a !== target) {
              a.x -= nx * push;
              a.y -= ny * push;
            }
            if (b !== target) {
              b.x += nx * push;
              b.y += ny * push;
            }
          }
        }
      }
    }

    this.alpha = 0;
    this.fit();
  }

  setSearch(q: string) {
    this.searchQuery = q.trim().toLowerCase();
    this.dirty = true;
  }

  focusSearchMatch() {
    if (!this.searchQuery) return;
    const hit = this.nodes.find((n) =>
      n.label.toLowerCase().includes(this.searchQuery)
    );
    if (!hit) return;
    this.k = Math.max(this.k, 1.35);
    this.px = this.W / 2 - hit.x * this.k;
    this.py = this.H / 2 - hit.y * this.k;
    this.select(hit);
    this.dirty = true;
  }

  reheat(a = 0.6) {
    this.alpha = Math.max(this.alpha, a);
    this.dirty = true;
  }

  world(e: PointerEvent | WheelEvent | MouseEvent): [number, number] {
    const r = this.cv.getBoundingClientRect();
    return [(e.clientX - r.left - this.px) / this.k, (e.clientY - r.top - this.py) / this.k];
  }

  at(wx: number, wy: number): GraphNode | null {
    const N = this.nodes;
    for (let i = N.length - 1; i >= 0; i--) {
      const n = N[i];
      const dx = n.x - wx;
      const dy = n.y - wy;
      const rr = n.r + (n.type === "u" ? 6 : 4) / this.k;
      if (dx * dx + dy * dy <= rr * rr) return n;
    }
    return null;
  }

  zoom(f: number, sx: number, sy: number) {
    const k = Math.min(5, Math.max(0.25, this.k * f));
    const ratio = k / this.k;
    this.px = sx - (sx - this.px) * ratio;
    this.py = sy - (sy - this.py) * ratio;
    this.k = k;
    this.dirty = true;
  }

  select(n: GraphNode | null) {
    this.sel = n;
    this.dirty = true;
    this.onSelect(n);
  }

  bind(): () => void {
    const cv = this.cv;
    let down: {
      x: number;
      y: number;
      n: GraphNode | null;
      px: number;
      py: number;
    } | null = null;
    let moved = 0;

    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const r = cv.getBoundingClientRect();
      this.zoom(e.deltaY < 0 ? 1.14 : 1 / 1.14, e.clientX - r.left, e.clientY - r.top);
    };

    const onPointerDown = (e: PointerEvent) => {
      try {
        cv.setPointerCapture(e.pointerId);
      } catch {
        // ignore
      }
      const [wx, wy] = this.world(e);
      const n = this.at(wx, wy);
      moved = 0;
      down = { x: e.clientX, y: e.clientY, n, px: this.px, py: this.py };
      if (n) {
        n.fx = 1;
      } else {
        cv.parentElement?.classList.add("drag");
      }
    };

    const onPointerMove = (e: PointerEvent) => {
      if (down) {
        moved = Math.max(
          moved,
          Math.abs(e.clientX - down.x) + Math.abs(e.clientY - down.y)
        );
        if (down.n && moved > 3) {
          const [wx, wy] = this.world(e);
          down.n.x = wx;
          down.n.y = wy;
          this.alpha = Math.max(this.alpha, 0.16);
        } else if (!down.n) {
          this.px = down.px + e.clientX - down.x;
          this.py = down.py + e.clientY - down.y;
        }
        this.dirty = true;
        return;
      }
      const [wx, wy] = this.world(e);
      const n = this.at(wx, wy);
      if (n !== this.hover) {
        this.hover = n;
        this.dirty = true;
        cv.parentElement?.classList.toggle("hov", !!n);
      }
      this.emitTooltip(e, n);
    };

    const onPointerUp = () => {
      if (!down) return;
      const n = down.n;
      if (n && !n.pin) n.fx = 0;
      if (moved < 4) this.select(n);
      down = null;
      cv.parentElement?.classList.remove("drag");
    };

    const onPointerLeave = () => {
      this.hover = null;
      this.dirty = true;
      this.onTooltip(null);
    };

    const onDblClick = (e: MouseEvent) => {
      const [wx, wy] = this.world(e);
      const n = this.at(wx, wy);
      if (n) {
        n.pin = !n.pin;
        n.fx = n.pin ? 1 : 0;
        this.dirty = true;
        this.onToast(n.pin ? `Pinned ${n.label}` : `Unpinned ${n.label}`);
      } else {
        this.fit();
      }
    };

    cv.addEventListener("wheel", onWheel, { passive: false });
    cv.addEventListener("pointerdown", onPointerDown);
    cv.addEventListener("pointermove", onPointerMove);
    cv.addEventListener("pointerup", onPointerUp);
    cv.addEventListener("pointercancel", onPointerUp);
    cv.addEventListener("pointerleave", onPointerLeave);
    cv.addEventListener("dblclick", onDblClick);

    return () => {
      cv.removeEventListener("wheel", onWheel);
      cv.removeEventListener("pointerdown", onPointerDown);
      cv.removeEventListener("pointermove", onPointerMove);
      cv.removeEventListener("pointerup", onPointerUp);
      cv.removeEventListener("pointercancel", onPointerUp);
      cv.removeEventListener("pointerleave", onPointerLeave);
      cv.removeEventListener("dblclick", onDblClick);
    };
  }

  emitTooltip(e: PointerEvent, n: GraphNode | null) {
    if (!n || !this.cv.parentElement) {
      this.onTooltip(null);
      return;
    }
    const r = this.cv.parentElement.getBoundingClientRect();
    let sub = "target";
    if (n.type === "l" && n.finding) {
      const st = normalizeFindingStatus(n.finding);
      sub = `${st.label} · ${n.cat || "General"}`;
    } else if (n.type === "h") {
      sub = `${n.count || 0} sources`;
    } else if (n.type === "u") {
      sub = "profile url";
    } else if (n.type === "a") {
      sub = "username variant";
    } else if (n.type === "c") {
      sub = n.customKind || "custom entity";
    }
    const rawX = e.clientX - r.left;
    const rawY = e.clientY - r.top;
    this.onTooltip({
      x: Math.max(10, Math.min(this.W - 210, rawX)),
      y: Math.max(10, Math.min(this.H - 64, rawY)),
      title: n.label,
      sub,
    });
  }

  loop() {
    if (!this.alive) return;
    if (!this.paused && this.alpha > 0) {
      this.tick();
      this.dirty = true;
    }
    if (this.dirty) {
      this.draw();
      this.dirty = false;
    }
    this.raf = requestAnimationFrame(() => this.loop());
  }

  territories(c: CanvasRenderingContext2D) {
    const g: Record<string, { h: GraphNode; m: GraphNode[] }> = {};
    this.links.forEach((l) => {
      if (l.a.type === "h") {
        if (!g[l.a.id]) g[l.a.id] = { h: l.a, m: [l.a] };
        g[l.a.id].m.push(l.b);
      }
    });
    this.links.forEach((l) => {
      if (l.a.type === "l") {
        const q = Object.values(g).find((x) => x.m.includes(l.a));
        if (q) q.m.push(l.b);
      }
    });
    Object.values(g).forEach((q) => {
      if (q.m.length < 3) return;
      const cx = q.m.reduce((s, n) => s + n.x, 0) / q.m.length;
      const cy = q.m.reduce((s, n) => s + n.y, 0) / q.m.length;
      const r =
        Math.max(...q.m.map((n) => Math.hypot(n.x - cx, n.y - cy))) + 26;
      c.globalAlpha = 0.06;
      c.fillStyle = q.h.color;
      c.beginPath();
      c.arc(cx, cy, r, 0, Math.PI * 2);
      c.fill();
      c.globalAlpha = 0.22;
      c.strokeStyle = q.h.color;
      c.lineWidth = 1 / this.k;
      c.setLineDash([3, 6]);
      c.stroke();
      c.setLineDash([]);
    });
  }

  curve(
    c: CanvasRenderingContext2D,
    a: GraphNode,
    b: GraphNode,
    bend: number
  ) {
    const mx = (a.x + b.x) / 2;
    const my = (a.y + b.y) / 2;
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    c.beginPath();
    c.moveTo(a.x, a.y);
    c.quadraticCurveTo(mx - dy * bend, my + dx * bend, b.x, b.y);
    c.stroke();
  }

  draw() {
    const c = this.ctx;
    const d = this.d;
    const cfg = this.cfgRef.current;

    c.setTransform(d, 0, 0, d, 0, 0);
    c.clearRect(0, 0, this.W, this.H);

    // Subtle tactical dot grid in screen space tied to pan/zoom
    const gridStep = Math.max(18, Math.min(72, 42 * this.k));
    const ox = ((this.px % gridStep) + gridStep) % gridStep;
    const oy = ((this.py % gridStep) + gridStep) % gridStep;
    c.fillStyle = "rgba(148, 163, 184, 0.11)";
    for (let gx = ox; gx < this.W; gx += gridStep) {
      for (let gy = oy; gy < this.H; gy += gridStep) {
        c.fillRect(gx - 0.75, gy - 0.75, 1.5, 1.5);
      }
    }

    c.translate(this.px, this.py);
    c.scale(this.k, this.k);

    const f = this.hover || this.sel;
    const nbs = f ? this.nb.get(f) : null;
    const sc = cfg.cor >= 0 ? this.corr.find((q) => q.i === cfg.cor) || null : null;
    const inC = (n: GraphNode) => Boolean(sc && sc.members.includes(n));
    const inF = (n: GraphNode) =>
      sc
        ? inC(n) || n.type === "t" || n.type === "h"
        : !f || n === f || Boolean(nbs?.has(n));

    if (cfg.terr) {
      c.globalAlpha = 1;
      this.territories(c);
    }

    const maxVisibleCount = Math.max(1, Math.ceil(this.nodes.length * this.revealRatio));
    const visibleSet = new Set<GraphNode>(
      this.revealRatio >= 0.999 ? this.nodes : this.nodes.slice(0, maxVisibleCount)
    );

    this.links.forEach((l) => {
      if (!visibleSet.has(l.a) || !visibleSet.has(l.b)) return;
      const on = sc
        ? inC(l.b) || inC(l.a)
        : !f || l.a === f || l.b === f;
      const focusedEdge = Boolean(f && (l.a === f || l.b === f));
      c.globalAlpha = focusedEdge ? Math.min(0.95, l.al + 0.35) : on ? l.al : 0.05;
      c.strokeStyle = focusedEdge ? "#2dd4bf" : l.color;
      c.lineWidth = (l.w + (focusedEdge ? 0.9 : 0)) / Math.max(0.6, this.k * 0.7);
      if (l.isCustom) c.setLineDash([5, 3]);
      const mx = (l.a.x + l.b.x) / 2;
      const my = (l.a.y + l.b.y) / 2;
      const dx = l.b.x - l.a.x;
      const dy = l.b.y - l.a.y;
      const bend = l.isCustom ? 0.14 : 0.06;
      const cx = mx - dy * bend;
      const cy = my + dx * bend;
      c.beginPath();
      c.moveTo(l.a.x, l.a.y);
      c.quadraticCurveTo(cx, cy, l.b.x, l.b.y);
      c.stroke();
      if (l.isCustom) c.setLineDash([]);
      if (l.relation && on && cfg.labels) {
        c.globalAlpha = 0.9;
        c.fillStyle = "#c4b5fd";
        c.font = `500 ${10 / Math.max(0.7, this.k)}px Inter,sans-serif`;
        c.textAlign = "center";
        c.fillText(l.relation, cx, cy - 3 / Math.max(0.7, this.k));
      }
    });

    this.corr.forEach((q) => {
      const on = sc === q;
      c.globalAlpha = on ? 0.95 : sc ? 0.04 : 0.2;
      c.strokeStyle = "#a78bfa";
      c.lineWidth = (on ? 2 : 1.1) / Math.max(0.6, this.k * 0.7);
      c.setLineDash(on ? [] : [4, 5]);
      for (let i = 1; i < q.members.length; i++) {
        this.curve(c, q.members[i - 1], q.members[i], 0.18);
      }
      if (q.members.length > 2) {
        this.curve(c, q.members[q.members.length - 1], q.members[0], 0.18);
      }
      c.setLineDash([]);
    });

    const rank: Record<GraphNode["type"], number> = {
      l: 0,
      u: 0,
      a: 1,
      c: 2,
      h: 2,
      t: 3,
    };
    const ord = [...this.nodes]
      .filter((n) => visibleSet.has(n))
      .sort((a, b) => rank[a.type] - rank[b.type]);

    const q = this.searchQuery;
    const isSearchHit = (n: GraphNode) =>
      Boolean(q && n.label.toLowerCase().includes(q));

    ord.forEach((n) => {
      const on = q ? isSearchHit(n) || n.type === "t" : inF(n);
      c.globalAlpha = on ? 1 : 0.14;

      if (n.type === "t") {
        // Tactical dual radar halo rings around primary target
        c.save();
        c.strokeStyle = n.color;
        c.globalAlpha = on ? 0.16 : 0.05;
        c.lineWidth = 1.2;
        c.beginPath();
        c.arc(n.x, n.y, n.r + 18, 0, Math.PI * 2);
        c.stroke();
        c.globalAlpha = on ? 0.28 : 0.08;
        c.setLineDash([4, 4]);
        c.beginPath();
        c.arc(n.x, n.y, n.r + 9, 0, Math.PI * 2);
        c.stroke();
        c.setLineDash([]);
        c.restore();

        c.shadowColor = n.color;
        c.shadowBlur = 28;
        c.fillStyle = "#091119";
        c.beginPath();
        c.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        c.fill();
        c.shadowBlur = 0;
        c.lineWidth = 3;
        c.strokeStyle = n.color;
        c.stroke();
        c.fillStyle = n.color;
        c.globalAlpha = on ? 0.22 : 0.08;
        c.beginPath();
        c.arc(n.x, n.y, n.r - 5, 0, Math.PI * 2);
        c.fill();
        c.globalAlpha = on ? 1 : 0.14;
        c.beginPath();
        c.arc(n.x, n.y, 7.5, 0, Math.PI * 2);
        c.fill();
      } else if (n.type === "h") {
        c.fillStyle = "#0a1018";
        c.beginPath();
        c.arc(n.x, n.y, n.r + 2, 0, Math.PI * 2);
        c.fill();
        c.lineWidth = 2.4;
        c.strokeStyle = n.color;
        c.stroke();
        c.fillStyle = n.color;
        c.globalAlpha = on ? 0.18 : 0.06;
        c.beginPath();
        c.arc(n.x, n.y, n.r - 2, 0, Math.PI * 2);
        c.fill();
        c.globalAlpha = on ? 1 : 0.14;
        if (n.count) {
          c.fillStyle = "#eef2f6";
          c.font = `700 ${9.5}px 'JetBrains Mono', monospace`;
          c.textAlign = "center";
          c.textBaseline = "middle";
          c.fillText(String(n.count), n.x, n.y + 0.5);
          c.textBaseline = "alphabetic";
        } else {
          c.beginPath();
          c.arc(n.x, n.y, 4, 0, Math.PI * 2);
          c.fill();
        }
      } else if (n.type === "a") {
        c.fillStyle = "#0b1018";
        c.strokeStyle = n.color;
        c.lineWidth = 2;
        c.beginPath();
        c.arc(n.x, n.y, n.r + 1, 0, Math.PI * 2);
        c.fill();
        c.stroke();
      } else if (n.type === "u") {
        c.fillStyle = n.color;
        c.fillRect(n.x - n.r, n.y - n.r, n.r * 2, n.r * 2);
      } else if (n.type === "c") {
        c.shadowColor = n.color;
        c.shadowBlur = 16;
        c.fillStyle = "#0b1018";
        c.beginPath();
        c.moveTo(n.x, n.y - n.r);
        c.lineTo(n.x + n.r, n.y);
        c.lineTo(n.x, n.y + n.r);
        c.lineTo(n.x - n.r, n.y);
        c.closePath();
        c.fill();
        c.shadowBlur = 0;
        c.lineWidth = 2.4;
        c.strokeStyle = n.color;
        c.stroke();
      } else {
        const rr = n.bucket === "found" ? n.r + 1.5 : n.r;
        if (n.bucket === "found") {
          c.globalAlpha *= 0.24;
          c.fillStyle = n.color;
          c.beginPath();
          c.arc(n.x, n.y, rr + 5, 0, Math.PI * 2);
          c.fill();
          c.globalAlpha = on ? 1 : 0.14;
        }
        c.fillStyle = n.color;
        c.beginPath();
        c.arc(n.x, n.y, rr, 0, Math.PI * 2);
        c.fill();
        c.lineWidth = 1.6;
        c.strokeStyle = "#080c12";
        c.stroke();
      }

      if (isSearchHit(n)) {
        c.strokeStyle = "#facc15";
        c.lineWidth = 2.4;
        c.beginPath();
        c.arc(n.x, n.y, n.r + 7, 0, Math.PI * 2);
        c.stroke();
      }

      if (inC(n)) {
        c.strokeStyle = "#a78bfa";
        c.lineWidth = 2;
        c.beginPath();
        c.arc(n.x, n.y, n.r + 5, 0, Math.PI * 2);
        c.stroke();
      }
      if (n.pin) {
        c.strokeStyle = "#fff";
        c.lineWidth = 1.2;
        c.beginPath();
        c.arc(n.x, n.y, n.r + 4, 0, Math.PI * 2);
        c.stroke();
      }
      if (n === this.sel) {
        c.strokeStyle = "#fff";
        c.lineWidth = 2;
        c.beginPath();
        c.arc(n.x, n.y, n.r + 5, 0, Math.PI * 2);
        c.stroke();
      }
    });

    c.globalAlpha = 1;
    const fs = 1 / Math.max(0.7, this.k);
    c.textAlign = "center";
    c.textBaseline = "alphabetic";
    const placed: Array<[number, number, number, number]> = [];

    const pri = (n: GraphNode) =>
      n.type === "t"
        ? 0
        : n === this.sel || n === this.hover
          ? 1
          : n.type === "h"
            ? 2
            : inC(n)
              ? 3
              : n.type === "a"
                ? 4
                : f && nbs?.has(n)
                  ? 5
                  : n.type === "l" && n.bucket === "found"
                    ? 6
                    : n.type === "u"
                      ? 7
                      : 9;

    [...this.nodes]
      .sort((a, b) => pri(a) - pri(b))
      .forEach((n) => {
        const p = pri(n);
        if (p === 9) return;
        if (n.type === "l" && p === 6 && !(cfg.labels && this.k > 0.5)) return;
        if (n.type === "u" && p === 7 && !(cfg.labels && this.k > 1.1)) return;
        if (p === 5 && this.k < 1) return;
        if (!inF(n) && p > 2) return;

        let txt = n.label;
        let font = `500 ${11 * fs}px Inter`;
        let col = "#eef2f6";
        let dy = -(n.r + 6 * fs);

        if (n.type === "h") {
          txt = `${n.label.split(" ")[0]} · ${n.count || 0}`.toUpperCase();
          font = `500 ${10 * fs}px 'JetBrains Mono'`;
          col = n.color;
          dy = n.r + 14 * fs;
        } else if (n.type === "t") {
          font = `700 ${14 * fs}px Inter`;
          col = "#eef2f6";
          dy = n.r + 18 * fs;
        } else if (n.type === "u") {
          font = `400 ${9.5 * fs}px 'JetBrains Mono'`;
          col = "#aab4c3";
          dy = n.r + 12 * fs;
        }

        c.font = font;
        const w = c.measureText(txt).width + 8 * fs;
        const h = 14 * fs;
        const y = n.y + dy;
        const x0 = n.x - w / 2;
        const y0 = y - h + 3 * fs;

        if (
          p > 1 &&
          placed.some(
            (q) => x0 < q[2] && x0 + w > q[0] && y0 < q[3] && y0 + h > q[1]
          )
        ) {
          return;
        }
        placed.push([x0, y0, x0 + w, y0 + h]);
        const rad = 4 * fs;
        c.fillStyle = "rgba(8,12,18,0.88)";
        c.strokeStyle =
          n === this.sel || n === this.hover || isSearchHit(n)
            ? n.color
            : "rgba(148,163,184,0.22)";
        c.lineWidth = 0.9 * fs;
        c.beginPath();
        if (typeof c.roundRect === "function") {
          c.roundRect(x0, y0, w, h, rad);
        } else {
          c.rect(x0, y0, w, h);
        }
        c.fill();
        c.stroke();
        c.fillStyle = col;
        c.fillText(txt, n.x, y);
      });

    if (sc && sc.members.length > 0) {
      const cx =
        sc.members.reduce((s, n) => s + n.x, 0) / sc.members.length;
      const cy =
        sc.members.reduce((s, n) => s + n.y, 0) / sc.members.length;
      const t = `${sc.k.toUpperCase()} · ${sc.v}`;
      c.font = `600 ${10.5 * fs}px 'JetBrains Mono'`;
      const w = c.measureText(t).width + 16 * fs;
      c.fillStyle = "#a78bfa";
      c.fillRect(cx - w / 2, cy - 10 * fs, w, 20 * fs);
      c.fillStyle = "#10101a";
      c.fillText(t, cx, cy + 4 * fs);
    }
  }

  setRevealRatio(ratio: number) {
    this.revealRatio = Math.max(0.05, Math.min(1, ratio));
    this.dirty = true;
  }

  applyClusterLayout() {
    const groups = new Map<string, GraphNode[]>();
    let targetNode: GraphNode | null = null;
    for (const n of this.nodes) {
      if (n.type === "t") {
        targetNode = n;
        continue;
      }
      const key = n.cat || (n.isCustom ? "Custom" : "Other");
      const list = groups.get(key) || [];
      list.push(n);
      groups.set(key, list);
    }
    if (targetNode) {
      targetNode.x = 0;
      targetNode.y = 0;
      targetNode.vx = 0;
      targetNode.vy = 0;
    }
    const keys = Array.from(groups.keys());
    const ringR = Math.max(260, keys.length * 42);
    keys.forEach((k, idx) => {
      const angle = (idx / Math.max(1, keys.length)) * Math.PI * 2 - Math.PI / 2;
      const cx = Math.cos(angle) * ringR;
      const cy = Math.sin(angle) * ringR;
      const members = groups.get(k) || [];
      const subR = Math.max(54, members.length * 11);
      members.forEach((m, mi) => {
        const a = (mi / Math.max(1, members.length)) * Math.PI * 2;
        m.x = cx + Math.cos(a) * (members.length === 1 ? 0 : subR);
        m.y = cy + Math.sin(a) * (members.length === 1 ? 0 : subR);
        m.vx = 0;
        m.vy = 0;
      });
    });
    this.alpha = 0.04;
    this.fit();
    this.dirty = true;
  }

  exportPng() {
    const a = document.createElement("a");
    a.href = this.cv.toDataURL("image/png");
    a.download = "opentrace-graph.png";
    a.click();
  }

  exportSvg() {
    if (!this.nodes.length) return;
    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    for (const n of this.nodes) {
      minX = Math.min(minX, n.x - 80);
      maxX = Math.max(maxX, n.x + 80);
      minY = Math.min(minY, n.y - 60);
      maxY = Math.max(maxY, n.y + 60);
    }
    const w = Math.max(800, Math.round(maxX - minX));
    const h = Math.max(560, Math.round(maxY - minY));
    const esc = (s: string) =>
      s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    const edgeParts = this.links
      .map(
        (l) =>
          `<line x1="${(l.a.x - minX).toFixed(1)}" y1="${(l.a.y - minY).toFixed(1)}" x2="${(l.b.x - minX).toFixed(1)}" y2="${(l.b.y - minY).toFixed(1)}" stroke="${esc(l.color)}" stroke-opacity="0.45" stroke-width="1.3" />`
      )
      .join("");
    const nodeParts = this.nodes
      .map(
        (n) =>
          `<g><circle cx="${(n.x - minX).toFixed(1)}" cy="${(n.y - minY).toFixed(1)}" r="${Math.max(5, n.r)}" fill="${esc(n.color)}" stroke="#0b1120" stroke-width="2" /><text x="${(n.x - minX).toFixed(1)}" y="${(n.y - minY + n.r + 14).toFixed(1)}" fill="#e2e8f0" font-family="Inter,sans-serif" font-size="11" text-anchor="middle">${esc(n.label.slice(0, 28))}</text></g>`
      )
      .join("");
    const svg = `<?xml version="1.0" encoding="UTF-8"?><svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"><rect width="100%" height="100%" fill="#070b10" />${edgeParts}${nodeParts}</svg>`;
    const blob = new Blob([svg], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "opentrace-graph.svg";
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  destroy() {
    this.alive = false;
    cancelAnimationFrame(this.raf);
    this.ro?.disconnect();
    this.cleanupListeners();
  }
}

export interface ForceGraphCanvasProps {
  investigation: Investigation;
  onSelectFinding: (f: Finding) => void;
  onExport: (format: "graph_json" | "graphml") => void;
  onToast: (msg: string) => void;
  onInvestigationUpdated?: (next: Investigation) => void;
}

export function ForceGraphCanvas({
  investigation,
  onSelectFinding,
  onExport,
  onToast,
  onInvestigationUpdated,
}: ForceGraphCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const simRef = useRef<ForceSimulation | null>(null);
  const storageKey = `opentrace_graph_edits_${investigation.id}`;

  const [edits, setEdits] = useState<GraphEditsStore>(() => {
    try {
      const raw = localStorage.getItem(`opentrace_graph_edits_${investigation.id}`);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<GraphEditsStore>;
        return {
          customNodes: Array.isArray(parsed.customNodes) ? parsed.customNodes : [],
          customLinks: Array.isArray(parsed.customLinks) ? parsed.customLinks : [],
          overrides: parsed.overrides && typeof parsed.overrides === "object" ? parsed.overrides : {},
        };
      }
    } catch {
      // ignore invalid localStorage JSON
    }
    return { customNodes: [], customLinks: [], overrides: {} };
  });

  const hydratedRef = useRef(false);
  const [replayPct, setReplayPct] = useState(100);
  const [replaying, setReplaying] = useState(false);

  useEffect(() => {
    simRef.current?.setRevealRatio(replayPct / 100);
  }, [replayPct]);

  useEffect(() => {
    if (!replaying) return;
    const timer = window.setInterval(() => {
      setReplayPct((prev) => {
        if (prev >= 100) {
          setReplaying(false);
          return 100;
        }
        return Math.min(100, prev + 4);
      });
    }, 180);
    return () => window.clearInterval(timer);
  }, [replaying]);

  useEffect(() => {
    let active = true;
    hydratedRef.current = false;
    api
      .getGraphEdits(investigation.id)
      .then((remote) => {
        if (!active || !remote) return;
        const hasRemote =
          (remote.customNodes?.length || 0) > 0 ||
          (remote.customLinks?.length || 0) > 0 ||
          Object.keys(remote.overrides || {}).length > 0;
        if (hasRemote) {
          setEdits({
            customNodes: remote.customNodes || [],
            customLinks: remote.customLinks || [],
            overrides: remote.overrides || {},
          });
        }
      })
      .catch(() => {})
      .finally(() => {
        if (active) hydratedRef.current = true;
      });
    return () => {
      active = false;
    };
  }, [investigation.id]);

  useEffect(() => {
    try {
      localStorage.setItem(storageKey, JSON.stringify(edits));
    } catch {
      // ignore storage quota errors
    }
    if (!hydratedRef.current) return;
    api.saveGraphEdits(investigation.id, edits).catch(() => {});
  }, [edits, storageKey, investigation.id]);

  const [showAddNode, setShowAddNode] = useState(false);
  const [newLabel, setNewLabel] = useState("");
  const [newKind, setNewKind] = useState("Person");
  const [newNotes, setNewNotes] = useState("");
  const [newColor, setNewColor] = useState("#38bdf8");
  const [newLinkTarget, setNewLinkTarget] = useState("t");
  const [newLinkRel, setNewLinkRel] = useState("related_to");

  const [editLabel, setEditLabel] = useState("");
  const [editNotes, setEditNotes] = useState("");
  const [editColor, setEditColor] = useState("#38bdf8");
  const [connectTarget, setConnectTarget] = useState("");
  const [connectRel, setConnectRel] = useState("linked_to");
  const [pivoting, setPivoting] = useState(false);

  const handlePivotNode = async () => {
    if (!selectedNode || pivoting) return;
    const rawVal =
      selectedNode.finding?.matched_identifier || selectedNode.label || "";
    const emailMatch = rawVal.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
    const pivotVal = (emailMatch ? emailMatch[0] : rawVal.replace(/\s*\([^)]*\)\s*$/, "")).trim();
    const targetType = emailMatch ? "email" : undefined;
    if (!pivotVal || pivotVal.length < 2) return;
    setPivoting(true);
    try {
      const res = await api.pivotNode(investigation.id, pivotVal, targetType);
      if (res.added_count > 0 && onInvestigationUpdated) {
        onInvestigationUpdated(res.investigation);
      }
      onToast(
        res.added_count > 0
          ? `Expanded graph with ${res.added_count} new finding(s) for "${pivotVal}"`
          : `No new findings from pivot scan on "${pivotVal}"`
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Pivot scan failed");
    } finally {
      setPivoting(false);
    }
  };

  const [cfg, setCfg] = useState<GraphStateConfig>({
    st: { found: true, unknown: true, error: true, not_found: false },
    ent: { username: true, platform: true, url: false },
    corr: true,
    labels: true,
    terr: true,
    rep: 1,
    dist: 1,
    grav: 1,
    cor: -1,
  });

  const cfgRef = useRef(cfg);
  cfgRef.current = cfg;

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [paused, setPaused] = useState(false);
  const [tooltip, setTooltip] = useState<{
    x: number;
    y: number;
    title: string;
    sub: string;
  } | null>(null);

  const targetLabel = getTargetDisplay(investigation);

  const graphBuilt = useMemo(() => {
    const accent = getAccentColor();
    const nodes: GraphNode[] = [];
    const links: GraphLink[] = [];
    const corr: CorrelationGroup[] = [];

    const root: GraphNode = {
      id: "t",
      type: "t",
      label: targetLabel,
      color: accent,
      r: 24,
      m: 8,
      x: 0,
      y: 0,
      vx: 0,
      vy: 0,
    };
    nodes.push(root);

    if (cfg.ent.username) {
      const variants = new Set<string>();
      const profileAccounts = investigation.unified_profile?.accounts || [];
      profileAccounts.forEach((acc) => {
        const u = acc.username;
        if (u && u.toLowerCase() !== targetLabel.toLowerCase()) {
          variants.add(u);
        }
      });
      investigation.findings.forEach((f) => {
        if (
          f.matched_identifier &&
          f.matched_identifier.toLowerCase() !== targetLabel.toLowerCase()
        ) {
          variants.add(f.matched_identifier);
        }
      });
      const variantList = Array.from(variants).slice(0, 6);
      variantList.forEach((val, idx) => {
        const an = idx * 2.1 + 0.6;
        const x: GraphNode = {
          id: `a:${idx}:${val}`,
          type: "a",
          label: val,
          color: accent,
          r: 7,
          m: 1.6,
          x: Math.cos(an) * 60,
          y: Math.sin(an) * 60,
          vx: 0,
          vy: 0,
        };
        nodes.push(x);
        links.push({
          a: root,
          b: x,
          len: 62,
          str: 0.08,
          w: 1.2,
          color: accent,
          al: 0.5,
        });
      });
    }

    const byCat: Record<string, Array<{ f: Finding; bucket: StatusBucket; cat: string }>> = {};
    investigation.findings.forEach((f) => {
      const st = normalizeFindingStatus(f);
      if (!cfg.st[st.bucket]) return;
      const rawCat =
        typeof f.data?.category === "string" ? f.data.category : undefined;
      const cat = mapToReferenceCategory(rawCat, f.target_type);
      if (!byCat[cat]) byCat[cat] = [];
      byCat[cat].push({ f, bucket: st.bucket, cat });
    });

    const cats = REFERENCE_CATEGORIES.map((c) => c.id).filter((c) => byCat[c]);
    const bySourceName: Record<string, GraphNode> = {};
    const byFindingId: Record<string, GraphNode> = {};

    cats.forEach((cat, ci) => {
      const an = (ci / cats.length) * Math.PI * 2 - Math.PI / 2;
      const list = byCat[cat];
      const n = list.length;
      const catColor = CATEGORY_COLOR_MAP[cat] || "#60a5fa";
      const hub: GraphNode = {
        id: `h:${cat}`,
        type: "h",
        label: cat,
        count: n,
        color: catColor,
        r: 14,
        m: 4,
        x: Math.cos(an) * 210,
        y: Math.sin(an) * 210,
        vx: 0,
        vy: 0,
        cat,
      };
      nodes.push(hub);
      links.push({
        a: root,
        b: hub,
        len: 120 + Math.sqrt(n) * 14,
        str: 0.08,
        w: 2.2,
        color: catColor,
        al: 0.7,
      });

      list.forEach(({ f, bucket }, k) => {
        const a2 = an + (k / Math.max(1, n) - 0.5) * 2.4;
        const rr = 80 + Math.sqrt(n) * 12;
        let parent: GraphNode = hub;
        const nodeLabel = f.source_name || f.module_id;

        if (cfg.ent.platform) {
          const leaf: GraphNode = {
            id: `l:${f.id}`,
            type: "l",
            finding: f,
            bucket,
            cat,
            label: nodeLabel,
            color: STATUS_COLORS[bucket],
            r: bucket === "found" ? 6.5 : 4.6,
            m: 1,
            x: hub.x + Math.cos(a2) * rr,
            y: hub.y + Math.sin(a2) * rr,
            vx: 0,
            vy: 0,
          };
          nodes.push(leaf);
          bySourceName[nodeLabel.toLowerCase()] = leaf;
          byFindingId[f.id] = leaf;
          links.push({
            a: hub,
            b: leaf,
            len: 42 + Math.sqrt(n) * 7,
            str: 0.07,
            w: 1,
            color: STATUS_COLORS[bucket],
            al: bucket === "not_found" ? 0.2 : 0.42,
          });
          parent = leaf;
        }

        const profileUrl = f.profile_url || f.public_evidence_url || f.source_url;
        if (cfg.ent.url && bucket === "found" && profileUrl) {
          const host = hostnameFromUrl(profileUrl);
          const urlNode: GraphNode = {
            id: `u:${f.id}`,
            type: "u",
            finding: f,
            bucket,
            cat,
            label: host || nodeLabel,
            color: "#8d98a8",
            r: 4.4,
            m: 0.6,
            x: parent.x + Math.cos(a2) * 34,
            y: parent.y + Math.sin(a2) * 34,
            vx: 0,
            vy: 0,
          };
          nodes.push(urlNode);
          if (!cfg.ent.platform) {
            bySourceName[nodeLabel.toLowerCase()] = urlNode;
            byFindingId[f.id] = urlNode;
          }
          links.push({
            a: parent,
            b: urlNode,
            len: 30,
            str: 0.09,
            w: 1,
            color: "#8d98a8",
            al: 0.5,
          });
        }
      });
    });

    if (cfg.corr) {
      const grouped = new Map<string, { k: string; v: string; members: Set<GraphNode> }>();
      const entityMap = new Map(
        (investigation.entities || []).map((e) => [e.id, e])
      );

      (investigation.edges || []).forEach((edge: EntityEdge) => {
        const key = `${edge.relation}:${edge.basis || edge.label}`;
        const members = new Set<GraphNode>();
        edge.evidence_ids.forEach((eid) => {
          const nd = byFindingId[eid];
          if (nd) members.add(nd);
        });
        const srcEnt = entityMap.get(edge.source_entity_id);
        const dstEnt = entityMap.get(edge.dest_entity_id);
        if (srcEnt && bySourceName[srcEnt.value.toLowerCase()]) {
          members.add(bySourceName[srcEnt.value.toLowerCase()]);
        }
        if (dstEnt && bySourceName[dstEnt.value.toLowerCase()]) {
          members.add(bySourceName[dstEnt.value.toLowerCase()]);
        }
        if (members.size >= 2) {
          const existing = grouped.get(key) || {
            k: edge.relation.replace(/_/g, " "),
            v: edge.label || edge.basis || "Shared evidence",
            members: new Set<GraphNode>(),
          };
          members.forEach((m) => existing.members.add(m));
          grouped.set(key, existing);
        }
      });

      const rels =
        investigation.unified_profile?.cross_platform_correlations || [];
      rels.forEach((rel) => {
        const sourceA = String(rel.source_a || rel.platform_a || "");
        const sourceB = String(rel.source_b || rel.platform_b || "");
        const a = bySourceName[sourceA.toLowerCase()];
        const b = bySourceName[sourceB.toLowerCase()];
        if (a && b && a !== b) {
          const rType = String(rel.relationship_type || rel.type || "correlation");
          const basis = String(rel.basis || "Profile correlation");
          const key = `${rType}:${basis}`;
          const existing = grouped.get(key) || {
            k: rType.replace(/_/g, " "),
            v: basis,
            members: new Set<GraphNode>(),
          };
          existing.members.add(a);
          existing.members.add(b);
          grouped.set(key, existing);
        }
      });

      // Auto-correlate discovered accounts by shared attributes (email, name, avatar, location, website)
      const attrBuckets = new Map<string, { k: string; v: string; members: Set<GraphNode> }>();
      const addAttr = (kind: string, rawVal: unknown, nd: GraphNode) => {
        if (!rawVal || typeof rawVal !== "string") return;
        const clean = rawVal.trim();
        if (clean.length < 3) return;
        const norm = clean.toLowerCase();
        if (norm === targetLabel.toLowerCase() && kind === "shared username") return;
        const key = `${kind}:${norm}`;
        const bucket = attrBuckets.get(key) || { k: kind, v: clean.slice(0, 48), members: new Set<GraphNode>() };
        bucket.members.add(nd);
        attrBuckets.set(key, bucket);
      };

      nodes.forEach((nd) => {
        if (nd.type !== "l" || !nd.finding || nd.bucket !== "found") return;
        const d = (nd.finding.data || {}) as Record<string, unknown>;
        addAttr("shared name", d.display_name || d.name, nd);
        // Do not add image/avatar URLs as graph nodes (keep graph focused on identities & links)
        addAttr("shared location", d.location, nd);
        addAttr("shared website", d.website || d.blog, nd);
        addAttr("shared email", d.email, nd);
        if (Array.isArray(d.commit_emails)) {
          d.commit_emails.forEach((em) => {
            if (typeof em === "string") addAttr("shared email", em, nd);
            else if (em && typeof em === "object" && "email" in em) {
              addAttr("shared email", (em as { email?: unknown }).email, nd);
            }
          });
        }
      });

      attrBuckets.forEach((b, key) => {
        if (b.members.size >= 2 && !grouped.has(key)) {
          grouped.set(key, b);
        }
      });

      let idx = 0;
      grouped.forEach((g) => {
        const list = Array.from(g.members);
        if (list.length >= 2) {
          corr.push({ i: idx++, k: g.k, v: g.v, members: list });
          for (let i = 1; i < list.length; i++) {
            links.push({
              a: list[0],
              b: list[i],
              len: 95,
              str: 0.03,
              w: 1.1,
              color: "#a78bfa",
              al: 0.38,
              relation: g.k,
            });
          }
        }
      });
    }

    // Apply node overrides (analyst edits)
    nodes.forEach((n) => {
      const ov = edits.overrides[n.id];
      if (!ov) return;
      if (ov.label) n.label = ov.label;
      if (ov.notes !== undefined) n.notes = ov.notes;
      if (ov.color) n.color = ov.color;
    });

    // Append analyst-created custom nodes
    const nodeById = new Map<string, GraphNode>(nodes.map((n) => [n.id, n]));
    edits.customNodes.forEach((cn, idx) => {
      const ang = idx * 1.3 + 0.4;
      const node: GraphNode = {
        id: cn.id,
        type: "c",
        label: cn.label,
        color: cn.color || "#38bdf8",
        r: 13,
        m: 2.2,
        x: Math.cos(ang) * 140,
        y: Math.sin(ang) * 140,
        vx: 0,
        vy: 0,
        notes: cn.notes,
        customKind: cn.kind,
        isCustom: true,
      };
      nodes.push(node);
      nodeById.set(node.id, node);
    });

    // Append analyst-created custom links
    edits.customLinks.forEach((cl) => {
      const a = nodeById.get(cl.sourceId);
      const b = nodeById.get(cl.targetId);
      if (a && b && a !== b) {
        links.push({
          a,
          b,
          len: 90,
          str: 0.08,
          w: 1.8,
          color: "#38bdf8",
          al: 0.85,
          relation: cl.relation || "linked_to",
          isCustom: true,
        });
      }
    });

    return { nodes, links, corr };
  }, [investigation, targetLabel, cfg.st, cfg.ent, cfg.corr, edits]);

  const onToastRef = useRef(onToast);
  onToastRef.current = onToast;
  const [graphSearch, setGraphSearch] = useState("");

  useEffect(() => {
    simRef.current?.setSearch(graphSearch);
  }, [graphSearch]);

  useEffect(() => {
    const cv = canvasRef.current;
    if (!cv) return;
    if (simRef.current) {
      simRef.current.destroy();
      simRef.current = null;
    }
    const sim = new ForceSimulation(
      cv,
      graphBuilt.nodes,
      graphBuilt.links,
      graphBuilt.corr,
      cfgRef,
      (n) => setSelectedNodeId(n ? n.id : null),
      (msg) => onToastRef.current(msg),
      setTooltip
    );
    simRef.current = sim;
    setSelectedNodeId(null);
    setPaused(false);
    return () => {
      sim.destroy();
      simRef.current = null;
    };
  }, [graphBuilt]);

  const selectedNode = useMemo(
    () => graphBuilt.nodes.find((n) => n.id === selectedNodeId) || null,
    [graphBuilt.nodes, selectedNodeId]
  );

  useEffect(() => {
    if (!selectedNode) return;
    setEditLabel(selectedNode.label);
    setEditNotes(selectedNode.notes || "");
    setEditColor(selectedNode.color);
    const other = graphBuilt.nodes.find((n) => n.id !== selectedNode.id);
    setConnectTarget(other ? other.id : "");
  }, [selectedNode, graphBuilt.nodes]);

  const handleAddNode = (e: React.FormEvent) => {
    e.preventDefault();
    const label = newLabel.trim();
    if (!label) {
      onToast("Enter a node label");
      return;
    }
    const id = `c:${Date.now().toString(36)}`;
    const newNode: CustomNodeData = {
      id,
      label,
      kind: newKind,
      notes: newNotes.trim(),
      color: newColor,
    };
    const nextLinks = [...edits.customLinks];
    if (newLinkTarget) {
      nextLinks.push({
        id: `cl:${Date.now().toString(36)}`,
        sourceId: id,
        targetId: newLinkTarget,
        relation: newLinkRel.trim() || "related_to",
      });
    }
    setEdits((prev) => ({
      ...prev,
      customNodes: [...prev.customNodes, newNode],
      customLinks: nextLinks,
    }));
    setNewLabel("");
    setNewNotes("");
    setShowAddNode(false);
    onToast(`Added "${label}" to graph`);
  };

  const handleSaveNodeEdit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedNode) return;
    const label = editLabel.trim() || selectedNode.label;
    if (selectedNode.isCustom) {
      setEdits((prev) => ({
        ...prev,
        customNodes: prev.customNodes.map((cn) =>
          cn.id === selectedNode.id
            ? { ...cn, label, notes: editNotes, color: editColor }
            : cn
        ),
      }));
    } else {
      setEdits((prev) => ({
        ...prev,
        overrides: {
          ...prev.overrides,
          [selectedNode.id]: { label, notes: editNotes, color: editColor },
        },
      }));
    }
    onToast(`Updated "${label}"`);
  };

  const handleDeleteCustomNode = (nodeId: string) => {
    setEdits((prev) => ({
      ...prev,
      customNodes: prev.customNodes.filter((cn) => cn.id !== nodeId),
      customLinks: prev.customLinks.filter(
        (cl) => cl.sourceId !== nodeId && cl.targetId !== nodeId
      ),
    }));
    setSelectedNodeId(null);
    onToast("Removed custom node");
  };

  const handleAddCustomLink = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedNode || !connectTarget || connectTarget === selectedNode.id) return;
    const cl: CustomLinkData = {
      id: `cl:${Date.now().toString(36)}`,
      sourceId: selectedNode.id,
      targetId: connectTarget,
      relation: connectRel.trim() || "linked_to",
    };
    setEdits((prev) => ({ ...prev, customLinks: [...prev.customLinks, cl] }));
    onToast(`Linked "${selectedNode.label}" (${cl.relation})`);
  };

  const handleDeleteCustomLink = (linkId: string) => {
    setEdits((prev) => ({
      ...prev,
      customLinks: prev.customLinks.filter((cl) => cl.id !== linkId),
    }));
  };

  const selectedNeighbors = useMemo(() => {
    if (!selectedNode) return [];
    const set = new Set<GraphNode>();
    graphBuilt.links.forEach((l) => {
      if (l.a === selectedNode) set.add(l.b);
      if (l.b === selectedNode) set.add(l.a);
    });
    return Array.from(set).filter(
      (x) => x.type !== "h" || selectedNode.type === "t"
    );
  }, [selectedNode, graphBuilt.links]);

  const summaryCounts = useMemo(() => {
    let found = 0;
    let unknown = 0;
    let notFound = 0;
    investigation.findings.forEach((f) => {
      const b = normalizeFindingStatus(f).bucket;
      if (b === "found") found++;
      else if (b === "unknown") unknown++;
      else if (b === "not_found") notFound++;
    });
    return {
      total: investigation.findings.length,
      found,
      unknown,
      notFound,
    };
  }, [investigation.findings]);

  const toggleStatus = (b: StatusBucket) =>
    setCfg((prev) => ({
      ...prev,
      cor: -1,
      st: { ...prev.st, [b]: !prev.st[b] },
    }));

  const toggleEntity = (k: "username" | "platform" | "url") =>
    setCfg((prev) => ({
      ...prev,
      cor: -1,
      ent: { ...prev.ent, [k]: !prev.ent[k] },
    }));

  const toggleLayer = (k: "corr" | "labels" | "terr") => {
    setCfg((prev) => {
      const next = { ...prev, [k]: !prev[k] };
      if (k === "corr") next.cor = -1;
      return next;
    });
    if (k !== "corr" && simRef.current) {
      setTimeout(() => {
        if (simRef.current) simRef.current.dirty = true;
      }, 0);
    }
  };

  const selectCorrelation = (idx: number) => {
    setCfg((prev) => ({ ...prev, cor: prev.cor === idx ? -1 : idx }));
    setTimeout(() => {
      if (simRef.current) simRef.current.dirty = true;
    }, 0);
  };

  const updatePhysics = (k: "rep" | "dist" | "grav", raw: number) => {
    const val = raw / 10;
    setCfg((prev) => ({ ...prev, [k]: val }));
    simRef.current?.reheat(0.5);
  };

  return (
    <div className="pan">
      <div className="ph">
        <div className="row">
          <h3>Interactive Entity Link Analysis</h3>
          <span className="tag info">
            {graphBuilt.nodes.length} NODES · {graphBuilt.links.length} LINKS
          </span>
        </div>
        <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
          <input
            className="in"
            style={{ width: 175, padding: "5px 10px", fontSize: 12 }}
            placeholder="Search node & press Enter..."
            value={graphSearch}
            onChange={(e) => setGraphSearch(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") simRef.current?.focusSearchMatch();
            }}
          />
          <button
            className="btn sm"
            onClick={() => {
              simRef.current?.applyRadialLayout();
              onToastRef.current("Applied clean radial constellation layout");
            }}
            type="button"
            title="Organize into clean radial rings"
          >
            Radial Layout
          </button>
          <button
            className="btn sm"
            onClick={() => {
              simRef.current?.applyClusterLayout();
              onToast("Applied category cluster layout");
            }}
            type="button"
            title="Group nodes into separated category clusters"
          >
            Cluster Mode
          </button>
          <button
            className={`btn sm ${showAddNode ? "pri" : ""}`}
            onClick={() => setShowAddNode((v) => !v)}
            type="button"
          >
            <Icon name="plus" /> Add Node
          </button>
          <button
            className="btn sm"
            onClick={() => simRef.current?.exportPng()}
            type="button"
          >
            <Icon name="image" /> PNG
          </button>
          <button
            className="btn sm"
            onClick={() => {
              simRef.current?.exportSvg();
              onToast("Exported vector SVG graph");
            }}
            type="button"
          >
            <Icon name="download" /> SVG
          </button>
          <button
            className="btn sm"
            onClick={() => onExport("graph_json")}
            type="button"
          >
            <Icon name="download" /> JSON
          </button>
          <button
            className="btn sm"
            onClick={() => onExport("graphml")}
            type="button"
          >
            <Icon name="download" /> GraphML
          </button>
        </div>
      </div>

      <div className="fb">
        <button
          type="button"
          className={`btn sm ${replaying ? "pri" : ""}`}
          onClick={() => {
            if (replayPct >= 100 && !replaying) setReplayPct(8);
            setReplaying((v) => !v);
          }}
          style={{ fontSize: 11, padding: "4px 9px" }}
          title="Replay discovery timeline progressively"
        >
          {replaying ? "❚❚ Pause" : "▶ Replay"}
        </button>
        <input
          type="range"
          min={8}
          max={100}
          value={replayPct}
          onChange={(e) => {
            setReplaying(false);
            setReplayPct(Number(e.target.value));
          }}
          style={{ width: 92, accentColor: "#2dd4bf" }}
          aria-label="Timeline replay scrubber"
        />
        <span className="m mut" style={{ fontSize: 10.5, marginRight: 8 }}>
          {replayPct}%
        </span>
        <span className="lbl">Status</span>
        <div className="chips">
          {(["found", "unknown", "error", "not_found"] as StatusBucket[]).map(
            (s) => (
              <button
                key={s}
                type="button"
                className={`chip ${cfg.st[s] ? "on" : ""}`}
                onClick={() => toggleStatus(s)}
              >
                {s.replace("_", " ")}
              </button>
            )
          )}
        </div>
        <span className="lbl" style={{ marginLeft: 8 }}>
          Entity types
        </span>
        <div className="chips">
          {(
            [
              ["username", "Username"],
              ["platform", "Platform"],
              ["url", "Profile URL"],
            ] as const
          ).map(([k, label]) => (
            <button
              key={k}
              type="button"
              className={`chip ${cfg.ent[k] ? "on" : ""}`}
              onClick={() => toggleEntity(k)}
            >
              {label}
            </button>
          ))}
        </div>
        <span className="lbl" style={{ marginLeft: 8 }}>
          Layers
        </span>
        <div className="chips">
          {(
            [
              ["corr", "Correlations"],
              ["labels", "Labels"],
              ["terr", "Clusters"],
            ] as const
          ).map(([k, label]) => (
            <button
              key={k}
              type="button"
              className={`chip ${cfg[k] ? "on" : ""}`}
              onClick={() => toggleLayer(k)}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      <div className="pb">
        <div className="gwrap">
          <div>
            <div className="gcv">
              <canvas ref={canvasRef} />
              <div
                className={`gtip ${tooltip ? "on" : ""}`}
                style={
                  tooltip ? { left: tooltip.x, top: tooltip.y } : undefined
                }
              >
                {tooltip && (
                  <>
                    <b>{tooltip.title}</b>
                    <small>{tooltip.sub}</small>
                  </>
                )}
              </div>
              <div className="gtools">
                <button
                  type="button"
                  title="Zoom in"
                  onClick={() =>
                    simRef.current?.zoom(
                      1.3,
                      simRef.current.W / 2,
                      simRef.current.H / 2
                    )
                  }
                >
                  <Icon name="zin" />
                </button>
                <button
                  type="button"
                  title="Zoom out"
                  onClick={() =>
                    simRef.current?.zoom(
                      1 / 1.3,
                      simRef.current.W / 2,
                      simRef.current.H / 2
                    )
                  }
                >
                  <Icon name="zout" />
                </button>
                <button
                  type="button"
                  title="Fit view"
                  onClick={() => simRef.current?.fit()}
                >
                  <Icon name="fit" />
                </button>
                <button
                  type="button"
                  title="Radial constellation layout"
                  onClick={() => simRef.current?.applyRadialLayout()}
                >
                  ◎
                </button>
              </div>
            </div>
            <div className="leg">
              <span>
                <i style={{ background: "var(--ac)" }} />
                Target
              </span>
              <span>
                <i style={{ background: "#4ade80" }} />
                Found
              </span>
              <span>
                <i style={{ background: "#f5a524" }} />
                Needs review
              </span>
              <span>
                <i style={{ background: "#f87171" }} />
                Error
              </span>
              <span>
                <i
                  style={{
                    background: "#a78bfa",
                    borderRadius: 0,
                    transform: "rotate(45deg)",
                  }}
                />
                Correlation
              </span>
              <span className="dim">
                Drag nodes · scroll to zoom · double-click to pin
              </span>
            </div>
          </div>

          <div style={{ display: "grid", gap: 22, alignContent: "start" }}>
            {showAddNode && (
              <div className="pan">
                <div className="ph">
                  <h3>Add Entity to Graph</h3>
                  <button
                    type="button"
                    className="btn sm"
                    onClick={() => setShowAddNode(false)}
                  >
                    Close
                  </button>
                </div>
                <form className="pb" onSubmit={handleAddNode} style={{ display: "grid", gap: 10 }}>
                  <input
                    className="in"
                    placeholder="Label (e.g. John Doe, mail@domain.com)"
                    value={newLabel}
                    onChange={(e) => setNewLabel(e.target.value)}
                    required
                  />
                  <div style={{ display: "grid", gridTemplateColumns: "1fr auto", gap: 8 }}>
                    <select
                      className="in"
                      value={newKind}
                      onChange={(e) => setNewKind(e.target.value)}
                    >
                      <option value="Person">Person</option>
                      <option value="Email">Email</option>
                      <option value="Username">Username</option>
                      <option value="Phone">Phone</option>
                      <option value="Domain">Domain / IP</option>
                      <option value="Note">Intel Note</option>
                    </select>
                    <input
                      type="color"
                      value={newColor}
                      onChange={(e) => setNewColor(e.target.value)}
                      title="Node color"
                      style={{ width: 40, height: 36, padding: 2, background: "transparent", border: "1px solid var(--line)", borderRadius: 6 }}
                    />
                  </div>
                  <textarea
                    className="in"
                    rows={2}
                    placeholder="Notes / details (optional)"
                    value={newNotes}
                    onChange={(e) => setNewNotes(e.target.value)}
                  />
                  <select
                    className="in"
                    value={newLinkTarget}
                    onChange={(e) => setNewLinkTarget(e.target.value)}
                  >
                    <option value="">No initial link</option>
                    {graphBuilt.nodes.slice(0, 120).map((nd) => (
                      <option key={nd.id} value={nd.id}>
                        Link to: {nd.label}
                      </option>
                    ))}
                  </select>
                  {newLinkTarget && (
                    <input
                      className="in"
                      placeholder="Relation (e.g. owns, uses, alias_of)"
                      value={newLinkRel}
                      onChange={(e) => setNewLinkRel(e.target.value)}
                    />
                  )}
                  <button type="submit" className="btn pri sm">
                    Add &amp; Link Node
                  </button>
                </form>
              </div>
            )}
            <div className="pan">
              {!selectedNode ? (
                <>
                  <div className="ph">
                    <h3>Graph summary</h3>
                  </div>
                  <div className="pb">
                    <dl className="kv">
                      <dt>Target</dt>
                      <dd className="m">{targetLabel}</dd>
                      <dt>Sources</dt>
                      <dd>{summaryCounts.total}</dd>
                      <dt>Found</dt>
                      <dd style={{ color: "var(--ok)" }}>
                        {summaryCounts.found}
                      </dd>
                      <dt>Review</dt>
                      <dd style={{ color: "var(--warn)" }}>
                        {summaryCounts.unknown}
                      </dd>
                      <dt>Not found</dt>
                      <dd className="mut">{summaryCounts.notFound}</dd>
                    </dl>
                    <p
                      className="mut"
                      style={{ fontSize: 12.5, marginTop: 14 }}
                    >
                      Select a node to inspect it. Violet links mark
                      correlations that tie accounts together (shared avatar,
                      name, domain). Pick one in the Correlations list.
                    </p>
                  </div>
                </>
              ) : (
                <>
                  <div className="ph">
                    {selectedNode.type === "l" && selectedNode.finding ? (
                      <>
                        <h3>{selectedNode.finding.source_name}</h3>
                        <span
                          className={`st ${
                            normalizeFindingStatus(selectedNode.finding).cssClass
                          }`}
                        >
                          {normalizeFindingStatus(selectedNode.finding).label}
                        </span>
                      </>
                    ) : selectedNode.type === "h" ? (
                      <>
                        <h3>{selectedNode.label}</h3>
                        <span className="tag">
                          {selectedNode.count || 0} sources
                        </span>
                      </>
                    ) : selectedNode.type === "u" ? (
                      <>
                        <h3>{selectedNode.label}</h3>
                        <span className="tag">profile url</span>
                      </>
                    ) : selectedNode.type === "a" ? (
                      <>
                        <h3>{selectedNode.label}</h3>
                        <span className="tag ac">username variant</span>
                      </>
                    ) : (
                      <>
                        <h3>{selectedNode.label}</h3>
                        <span className="tag ac">target</span>
                      </>
                    )}
                  </div>
                  <div className="pb">
                    <dl className="kv">
                      {selectedNode.type === "l" && selectedNode.finding && (
                        <>
                          <dt>Category</dt>
                          <dd>{selectedNode.cat || "General"}</dd>
                          <dt>Module</dt>
                          <dd className="m" style={{ fontSize: 12 }}>
                            {selectedNode.finding.module_id}
                          </dd>
                          <dt>Confidence</dt>
                          <dd>{selectedNode.finding.confidence}</dd>
                          <dt>Status</dt>
                          <dd className="m">
                            {selectedNode.finding.source_status ||
                              selectedNode.finding.status}
                          </dd>
                        </>
                      )}
                      {selectedNode.type === "h" && (
                        <>
                          <dt>Sources</dt>
                          <dd>{selectedNode.count || 0}</dd>
                          <dt>Category</dt>
                          <dd>{selectedNode.label}</dd>
                        </>
                      )}
                      {selectedNode.type === "u" && selectedNode.finding && (
                        <>
                          <dt>Account</dt>
                          <dd>{selectedNode.finding.source_name}</dd>
                          <dt>URL</dt>
                          <dd
                            className="m"
                            style={{ fontSize: 12, wordBreak: "break-all" }}
                          >
                            {selectedNode.finding.profile_url ||
                              selectedNode.finding.public_evidence_url ||
                              selectedNode.finding.source_url ||
                              "—"}
                          </dd>
                        </>
                      )}
                      {selectedNode.type === "a" && (
                        <>
                          <dt>Basis</dt>
                          <dd className="mut">
                            Observed username variant from investigation findings
                          </dd>
                        </>
                      )}
                      {selectedNode.type === "t" && (
                        <>
                          <dt>Sources</dt>
                          <dd>{summaryCounts.total}</dd>
                          <dt>Found</dt>
                          <dd style={{ color: "var(--ok)" }}>
                            {summaryCounts.found}
                          </dd>
                        </>
                      )}
                      {selectedNode.type === "c" && (
                        <>
                          <dt>Entity Type</dt>
                          <dd>{selectedNode.customKind || "Custom"}</dd>
                          {selectedNode.notes && (
                            <>
                              <dt>Notes</dt>
                              <dd>{selectedNode.notes}</dd>
                            </>
                          )}
                        </>
                      )}
                    </dl>
                    <form
                      onSubmit={handleSaveNodeEdit}
                      style={{
                        display: "grid",
                        gap: 8,
                        marginTop: 14,
                        paddingTop: 12,
                        borderTop: "1px solid var(--line2)",
                      }}
                    >
                      <span className="lbl">Edit Node</span>
                      <div style={{ display: "grid", gridTemplateColumns: "1fr auto", gap: 8 }}>
                        <input
                          className="in"
                          value={editLabel}
                          onChange={(e) => setEditLabel(e.target.value)}
                          placeholder="Node label"
                        />
                        <input
                          type="color"
                          value={editColor}
                          onChange={(e) => setEditColor(e.target.value)}
                          title="Node color"
                          style={{ width: 38, height: 34, padding: 2, background: "transparent", border: "1px solid var(--line)", borderRadius: 6 }}
                        />
                      </div>
                      <textarea
                        className="in"
                        rows={2}
                        value={editNotes}
                        onChange={(e) => setEditNotes(e.target.value)}
                        placeholder="Analyst notes..."
                      />
                      <div className="row">
                        <button type="submit" className="btn sm pri">
                          Save Edit
                        </button>
                        {selectedNode.type !== "h" && (
                          <button
                            type="button"
                            className="btn sm"
                            disabled={pivoting}
                            onClick={() => void handlePivotNode()}
                          >
                            <Icon name="search" />
                            {pivoting ? "Scanning..." : "Scan & Expand"}
                          </button>
                        )}
                        {selectedNode.isCustom && (
                          <button
                            type="button"
                            className="btn sm"
                            onClick={() => handleDeleteCustomNode(selectedNode.id)}
                          >
                            Delete Node
                          </button>
                        )}
                      </div>
                    </form>
                    <form
                      onSubmit={handleAddCustomLink}
                      style={{
                        display: "grid",
                        gap: 8,
                        marginTop: 12,
                        paddingTop: 12,
                        borderTop: "1px solid var(--line2)",
                      }}
                    >
                      <span className="lbl">Connect to Node</span>
                      <select
                        className="in"
                        value={connectTarget}
                        onChange={(e) => setConnectTarget(e.target.value)}
                      >
                        {graphBuilt.nodes
                          .filter((n) => n.id !== selectedNode.id)
                          .slice(0, 120)
                          .map((n) => (
                            <option key={n.id} value={n.id}>
                              {n.label}
                            </option>
                          ))}
                      </select>
                      <div style={{ display: "grid", gridTemplateColumns: "1fr auto", gap: 8 }}>
                        <input
                          className="in"
                          value={connectRel}
                          onChange={(e) => setConnectRel(e.target.value)}
                          placeholder="Relation (owns, uses...)"
                        />
                        <button type="submit" className="btn sm">
                          Link
                        </button>
                      </div>
                    </form>
                    {edits.customLinks.some(
                      (cl) => cl.sourceId === selectedNode.id || cl.targetId === selectedNode.id
                    ) && (
                      <div style={{ marginTop: 10, display: "grid", gap: 6 }}>
                        <span className="lbl">Custom Links</span>
                        {edits.customLinks
                          .filter(
                            (cl) =>
                              cl.sourceId === selectedNode.id || cl.targetId === selectedNode.id
                          )
                          .map((cl) => {
                            const otherId =
                              cl.sourceId === selectedNode.id ? cl.targetId : cl.sourceId;
                            const other = graphBuilt.nodes.find((n) => n.id === otherId);
                            return (
                              <div
                                key={cl.id}
                                className="row"
                                style={{ justifyContent: "space-between", fontSize: 12 }}
                              >
                                <span className="mut">
                                  {cl.relation} → <b style={{ color: "var(--ink)" }}>{other?.label || otherId}</b>
                                </span>
                                <button
                                  type="button"
                                  className="btn sm"
                                  onClick={() => handleDeleteCustomLink(cl.id)}
                                >
                                  ×
                                </button>
                              </div>
                            );
                          })}
                      </div>
                    )}
                    {selectedNeighbors.length > 0 && (
                      <>
                        <div className="lbl" style={{ marginTop: 16 }}>
                          Connected to
                        </div>
                        <div className="nbs">
                          {selectedNeighbors.slice(0, 18).map((nb) => (
                            <button
                              key={nb.id}
                              type="button"
                              onClick={() => simRef.current?.select(nb)}
                            >
                              {nb.label}
                            </button>
                          ))}
                          {selectedNeighbors.length > 18 && (
                            <span
                              className="dim m"
                              style={{ fontSize: 11, alignSelf: "center" }}
                            >
                              +{selectedNeighbors.length - 18}
                            </span>
                          )}
                        </div>
                      </>
                    )}
                    {selectedNode.type === "l" && selectedNode.finding && (
                      <button
                        type="button"
                        className="btn sm mt"
                        onClick={() => onSelectFinding(selectedNode.finding!)}
                      >
                        Open evidence
                      </button>
                    )}
                  </div>
                </>
              )}
            </div>

            <div className="pan">
              <div className="ph">
                <h3>Correlations</h3>
                <span
                  className="tag"
                  style={{
                    color: "var(--vi)",
                    borderColor: "rgba(167,139,250,.4)",
                  }}
                >
                  {graphBuilt.corr.length} FOUND
                </span>
              </div>
              <div className="pb" style={{ padding: "6px 0" }}>
                {graphBuilt.corr.length === 0 ? (
                  <p
                    className="mut"
                    style={{ padding: "14px 22px", fontSize: 13 }}
                  >
                    No correlations in the current view.
                  </p>
                ) : (
                  graphBuilt.corr.map((c) => (
                    <button
                      key={c.i}
                      type="button"
                      className={`cor ${cfg.cor === c.i ? "on" : ""}`}
                      onClick={() => selectCorrelation(c.i)}
                    >
                      <i />
                      <span>
                        <b>{c.k}</b>
                        <small>
                          {c.v} · {c.members.length} accounts
                        </small>
                      </span>
                    </button>
                  ))
                )}
              </div>
            </div>

            <div className="pan">
              <div className="ph">
                <h3>Physics</h3>
                <div className="row">
                  <button
                    type="button"
                    className="btn sm"
                    onClick={() => {
                      if (!simRef.current) return;
                      simRef.current.paused = !simRef.current.paused;
                      setPaused(simRef.current.paused);
                    }}
                  >
                    <Icon name="pause" />
                    <span>{paused ? "Resume" : "Pause"}</span>
                  </button>
                  <button
                    type="button"
                    className="btn sm"
                    onClick={() => {
                      if (!simRef.current) return;
                      simRef.current.paused = false;
                      setPaused(false);
                      simRef.current.reheat(1);
                    }}
                  >
                    <Icon name="refresh" />
                    Reheat
                  </button>
                </div>
              </div>
              <div className="pb phys">
                <div>
                  <span className="lbl">
                    Repulsion{" "}
                    <b style={{ color: "var(--ink)" }}>{cfg.rep.toFixed(1)}</b>
                  </span>
                  <input
                    type="range"
                    min={2}
                    max={30}
                    value={Math.round(cfg.rep * 10)}
                    onChange={(e) =>
                      updatePhysics("rep", Number(e.target.value))
                    }
                    style={{ marginTop: 12 }}
                  />
                </div>
                <div>
                  <span className="lbl">
                    Link distance{" "}
                    <b style={{ color: "var(--ink)" }}>{cfg.dist.toFixed(1)}</b>
                  </span>
                  <input
                    type="range"
                    min={5}
                    max={25}
                    value={Math.round(cfg.dist * 10)}
                    onChange={(e) =>
                      updatePhysics("dist", Number(e.target.value))
                    }
                    style={{ marginTop: 12 }}
                  />
                </div>
                <div>
                  <span className="lbl">
                    Gravity{" "}
                    <b style={{ color: "var(--ink)" }}>{cfg.grav.toFixed(1)}</b>
                  </span>
                  <input
                    type="range"
                    min={0}
                    max={30}
                    value={Math.round(cfg.grav * 10)}
                    onChange={(e) =>
                      updatePhysics("grav", Number(e.target.value))
                    }
                    style={{ marginTop: 12 }}
                  />
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
