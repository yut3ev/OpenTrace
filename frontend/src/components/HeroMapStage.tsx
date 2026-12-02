import { useEffect, useMemo, useRef, useState } from "react";
import type { User } from "../types";
import { BORDERS_PATH, LAND_PATH } from "./heroMapData";

interface HeroMapStageProps {
  user: User | null;
  activeModules: number;
  onNavigate: (route: string) => void;
}

const DESIGN_W = 1872;
const DESIGN_H = 840;

const CITIES: Array<[number, number, number]> = [
  [51.5, -0.1, 1], [48.8, 2.3, 1], [52.5, 13.4, 0.9], [40.4, -3.7, 0.9],
  [41.9, 12.5, 0.8], [55.7, 37.6, 1], [59.9, 30.3, 0.7], [50.4, 30.5, 0.7],
  [52.2, 21.0, 0.7], [44.4, 26.1, 0.6], [47.5, 19.0, 0.6], [45.4, 9.2, 0.8],
  [50.1, 8.7, 0.8], [53.5, 10.0, 0.7], [48.2, 16.4, 0.7], [59.3, 18.1, 0.6],
  [60.1, 24.9, 0.6], [38.7, -9.1, 0.6], [38.0, 23.7, 0.7], [41.0, 29.0, 1],
  [30.0, 31.2, 1], [31.2, 29.9, 0.7], [24.7, 46.7, 1], [25.2, 55.3, 1],
  [21.5, 39.2, 0.8], [33.3, 44.4, 0.8], [35.7, 51.4, 0.9], [32.0, 34.8, 0.8],
  [33.9, 35.5, 0.6], [36.8, 10.2, 0.6], [36.7, 3.0, 0.7], [33.6, -7.6, 0.8],
  [14.7, -17.4, 0.6], [6.5, 3.4, 0.9], [5.6, -0.2, 0.6], [-4.3, 15.3, 0.7],
  [-1.3, 36.8, 0.8], [9.0, 38.7, 0.7], [15.6, 32.5, 0.7], [-26.2, 28.0, 0.9],
  [-33.9, 18.4, 0.7], [-6.8, 39.3, 0.6], [28.6, 77.2, 1], [19.1, 72.9, 1],
  [13.0, 80.3, 0.8], [12.9, 77.6, 0.9], [22.6, 88.4, 0.9], [24.9, 67.0, 0.9],
  [31.5, 74.3, 0.9], [23.8, 90.4, 0.9], [39.9, 116.4, 1], [31.2, 121.5, 1],
  [22.3, 114.2, 1], [23.1, 113.3, 1], [30.7, 104.1, 0.9], [34.3, 108.9, 0.8],
  [30.6, 114.3, 0.9], [39.1, 117.2, 0.8], [41.8, 123.4, 0.8], [29.6, 106.5, 0.8],
  [35.7, 139.7, 1], [34.7, 135.5, 0.9], [37.6, 127.0, 1], [35.2, 129.1, 0.7],
  [25.0, 121.5, 0.9], [14.6, 121.0, 0.9], [13.8, 100.5, 0.9], [10.8, 106.7, 0.8],
  [21.0, 105.8, 0.7], [3.1, 101.7, 0.8], [1.3, 103.8, 0.9], [-6.2, 106.8, 1],
  [-7.3, 112.7, 0.7], [-33.9, 151.2, 0.9], [-37.8, 145.0, 0.9], [-27.5, 153.0, 0.7],
  [-31.9, 115.9, 0.6], [-36.8, 174.8, 0.6], [40.7, -74.0, 1], [41.9, -87.6, 0.9],
  [34.1, -118.2, 1], [37.8, -122.4, 0.9], [47.6, -122.3, 0.7], [29.8, -95.4, 0.9],
  [32.8, -96.8, 0.9], [25.8, -80.2, 0.8], [33.7, -84.4, 0.8], [38.9, -77.0, 0.8],
  [42.4, -71.1, 0.8], [43.7, -79.4, 0.9], [45.5, -73.6, 0.8], [49.3, -123.1, 0.7],
  [33.4, -112.1, 0.7], [39.7, -105.0, 0.7], [19.4, -99.1, 1], [20.7, -103.3, 0.7],
  [25.7, -100.3, 0.7], [4.7, -74.1, 0.9], [-12.0, -77.0, 0.8], [-23.5, -46.6, 1],
  [-22.9, -43.2, 0.9], [-34.6, -58.4, 0.9], [-33.4, -70.7, 0.8], [10.5, -66.9, 0.7],
  [-15.8, -47.9, 0.7], [-3.7, -38.5, 0.6], [-12.9, -38.5, 0.7],
  [55.0, 82.9, 0.6], [56.8, 60.6, 0.6], [43.2, 76.9, 0.6], [41.3, 69.3, 0.7],
];

const NODES: Record<string, [number, number]> = {
  hub: [1295, 294],
  sf: [850, 265],
  ny: [932, 232],
  bog: [965, 365],
  lim: [942, 430],
  scl: [1012, 442],
  rio: [1052, 462],
  bue: [1048, 522],
  lon: [1106, 165],
  par: [1128, 175],
  ber: [1192, 160],
  cai: [1232, 272],
  nig: [1132, 336],
  jnb: [1235, 505],
  msk: [1285, 130],
  sib: [1448, 88],
  kam: [1482, 82],
  ind: [1422, 340],
  bkk: [1478, 338],
  sin: [1522, 388],
  pek: [1526, 232],
  tok: [1606, 278],
  syd: [1686, 448],
  ak: [1626, 514],
  nzl: [1732, 440],
};

const ARCS: Array<[string, string, number]> = [
  ["sf", "ny", 0.25], ["ny", "lon", -0.35], ["lon", "par", -0.2], ["par", "ber", -0.25],
  ["par", "cai", 0.15], ["cai", "hub", -0.25], ["hub", "ind", -0.15], ["ind", "bkk", -0.2],
  ["bkk", "sin", 0.1], ["sin", "tok", -0.25], ["tok", "pek", -0.2], ["pek", "sib", -0.15],
  ["sib", "msk", 0.15], ["msk", "lon", -0.25], ["ny", "bog", 0.2], ["bog", "lim", 0.25],
  ["lim", "scl", 0.3], ["scl", "rio", 0.2], ["rio", "bue", -0.2], ["nig", "rio", 0.35],
  ["nig", "cai", -0.2], ["cairo_hub", "hub", 0], ["hub", "jnb", 0.25], ["jnb", "ind", 0.3],
  ["ind", "syd", 0.2], ["syd", "nzl", -0.2], ["syd", "ak", 0.25], ["ak", "tok", 0.35],
  ["hub", "pek", -0.3], ["hub", "msk", -0.15], ["hub", "par", -0.22], ["hub", "sib", -0.18],
  ["hub", "kam", -0.25], ["sf", "bog", 0.35], ["ny", "nig", 0.32], ["par", "nig", 0.15],
  ["sin", "syd", -0.25], ["ind", "tok", -0.32], ["bue", "jnb", 0.28], ["scl", "ind", 0.45],
];

const PULSE_KEYS = [
  "sf", "ny", "bog", "lim", "scl", "rio", "bue", "lon", "par", "ber",
  "cai", "nig", "jnb", "msk", "sib", "ind", "sin", "pek", "tok", "syd", "ak", "nzl",
];

function proj(lat: number, lon: number): [number, number] {
  const x = (lon + 180) * (1330 / 360) + 563;
  const y = 307 - (lat * 635) / 180;
  return [x, y];
}

function seededRand(seed: number): () => number {
  let s = seed | 0;
  return () => {
    s = (s * 1664525 + 1013904223) | 0;
    return (s >>> 0) / 4294967296;
  };
}

export default function HeroMapStage({ user, activeModules, onNavigate }: HeroMapStageProps) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const [scale, setScale] = useState(1);
  const [confPct, setConfPct] = useState("98.7%");

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const update = () => {
      const w = el.clientWidth;
      if (w > 0) setScale(w / DESIGN_W);
    };
    update();
    if (typeof ResizeObserver !== "undefined") {
      const ro = new ResizeObserver(update);
      ro.observe(el);
      return () => ro.disconnect();
    }
    window.addEventListener("resize", update);
    return () => window.removeEventListener("resize", update);
  }, []);

  useEffect(() => {
    if (typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      return;
    }
    let idx = 0;
    const vals = ["98.7%", "98.9%", "99.1%", "98.8%", "99.2%", "98.7%"];
    const timer = window.setInterval(() => {
      idx = (idx + 1) % vals.length;
      setConfPct(vals[idx]);
    }, 2400);
    return () => window.clearInterval(timer);
  }, []);

  const cityDots = useMemo(() => {
    const rand = seededRand(42);
    const items: Array<{ key: string; cx: number; cy: number; r: number; kind: "halo" | "bright" | "scatter"; op?: number }> = [];
    CITIES.forEach(([lat, lon, w], i) => {
      const [x, y] = proj(lat, lon);
      if (w >= 0.85) {
        items.push({ key: `h-${i}`, cx: x, cy: y, r: 9 + w * 7, kind: "halo" });
      }
      items.push({ key: `b-${i}`, cx: x, cy: y, r: 1.4 + w * 1.4, kind: "bright" });
      const n = Math.round(w * 28);
      for (let k = 0; k < n; k++) {
        const ang = rand() * Math.PI * 2;
        const dist = Math.pow(rand(), 0.7) * (14 + w * 24);
        const dx = Math.cos(ang) * dist * 1.3;
        const dy = Math.sin(ang) * dist * 0.75;
        items.push({
          key: `s-${i}-${k}`,
          cx: x + dx,
          cy: y + dy,
          r: 0.7 + rand() * 1.3,
          kind: "scatter",
          op: 0.25 + rand() * 0.65,
        });
      }
    });
    return items;
  }, []);

  const arcPaths = useMemo(() => {
    return ARCS.map(([a, b, bend], idx) => {
      const p1 = NODES[a];
      const p2 = NODES[b];
      if (!p1 || !p2) return null;
      const mx = (p1[0] + p2[0]) / 2;
      const my = (p1[1] + p2[1]) / 2;
      const dx = p2[0] - p1[0];
      const dy = p2[1] - p1[1];
      const cx = mx - dy * bend;
      const cy = my + dx * bend;
      return {
        key: `${a}-${b}-${idx}`,
        d: `M${p1[0]},${p1[1]} Q${cx.toFixed(1)},${cy.toFixed(1)} ${p2[0]},${p2[1]}`,
        bright: a === "hub" || b === "hub" || a === "ny" || b === "tok",
      };
    }).filter((x): x is { key: string; d: string; bright: boolean } => x !== null);
  }, []);

  const [hubX, hubY] = NODES.hub;

  return (
    <div
      className="hero6-wrap"
      ref={wrapRef}
      style={{ height: `${Math.round(DESIGN_H * scale)}px` }}
    >
      <div
        className="hero6-stage"
        style={{ transform: `scale(${scale})` }}
      >
        <div className="hero6-abs hero6-top-rule" />

        {/* Decorative circuit traces */}
        <svg className="hero6-deco" viewBox="0 0 1872 840" fill="none" aria-hidden="true">
          <path d="M510 0 L526 16 L678 16 L690 4" stroke="rgba(46,232,213,.45)" strokeWidth="1.2" />
          <path d="M685 16 H780" stroke="rgba(46,232,213,.2)" strokeWidth="1" />
          <path d="M1805 0 L1790 16 H1720" stroke="rgba(46,232,213,.3)" strokeWidth="1" />
          <path d="M54 316 V258 L62 250 V180" stroke="rgba(255,255,255,.06)" strokeWidth="1" />
          <path d="M352 490 H458 L470 478 V410" stroke="rgba(46,232,213,.08)" strokeWidth="1" />
        </svg>

        {/* World map */}
        <svg className="hero6-map" viewBox="0 0 1872 840" aria-hidden="true">
          <defs>
            <path id="hero6-land" d={LAND_PATH} />
            <radialGradient id="hero6-landGlow" gradientUnits="userSpaceOnUse" cx="1230" cy="235" r="430">
              <stop offset="0" stopColor="#3cbfe6" stopOpacity=".38" />
              <stop offset=".6" stopColor="#2a8fb8" stopOpacity=".14" />
              <stop offset="1" stopColor="#2a8fb8" stopOpacity="0" />
            </radialGradient>
            <radialGradient id="hero6-cityGlow">
              <stop offset="0" stopColor="#7ff6ff" stopOpacity=".55" />
              <stop offset="1" stopColor="#7ff6ff" stopOpacity="0" />
            </radialGradient>
            <filter id="hero6-soft">
              <feGaussianBlur stdDeviation="1.6" />
            </filter>
          </defs>
          <use href="#hero6-land" fill="#0b2b3b" />
          <use href="#hero6-land" fill="url(#hero6-landGlow)" />
          <path d={BORDERS_PATH} fill="none" stroke="rgba(110,210,235,.13)" strokeWidth=".7" />
          <use href="#hero6-land" fill="none" stroke="rgba(100,225,248,.55)" strokeWidth="1.1" />
          <g>
            {cityDots.map((dot) => {
              if (dot.kind === "halo") {
                return <circle key={dot.key} cx={dot.cx} cy={dot.cy} r={dot.r} fill="url(#hero6-cityGlow)" />;
              }
              if (dot.kind === "bright") {
                return <circle key={dot.key} cx={dot.cx} cy={dot.cy} r={dot.r} fill="#a8fbff" opacity="0.9" />;
              }
              return (
                <circle
                  key={dot.key}
                  cx={dot.cx}
                  cy={dot.cy}
                  r={dot.r}
                  fill="#6eeeff"
                  opacity={dot.op}
                />
              );
            })}
          </g>
        </svg>

        {/* Network arcs, nodes, radar */}
        <svg className="hero6-net" viewBox="0 0 1872 840" aria-hidden="true">
          <defs>
            <radialGradient id="hero6-hubGlow">
              <stop offset="0" stopColor="#2df5e6" stopOpacity=".95" />
              <stop offset=".25" stopColor="#1ed8d4" stopOpacity=".45" />
              <stop offset=".6" stopColor="#1498a6" stopOpacity=".14" />
              <stop offset="1" stopColor="#1498a6" stopOpacity="0" />
            </radialGradient>
            <filter id="hero6-glow" x="-50%" y="-50%" width="200%" height="200%">
              <feGaussianBlur stdDeviation="3" result="b" />
              <feMerge>
                <feMergeNode in="b" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          <g>
            {arcPaths.map((arc) => (
              <path
                key={arc.key}
                d={arc.d}
                fill="none"
                stroke={arc.bright ? "rgba(72,240,232,.48)" : "rgba(64,205,220,.26)"}
                strokeWidth={arc.bright ? "1.35" : "1"}
              />
            ))}
          </g>

          <g>
            <circle cx={hubX} cy={hubY} r="108" fill="url(#hero6-hubGlow)" />
            <circle cx={hubX} cy={hubY} r="94" fill="none" stroke="rgba(46,238,225,.2)" strokeWidth="1" />
            <circle cx={hubX} cy={hubY} r="68" fill="none" stroke="rgba(46,238,225,.35)" strokeWidth="1.2" />
            <circle className="hero6-pulse-ring" cx={hubX} cy={hubY} r="44" fill="none" stroke="#2ff0e0" strokeWidth="1.8" />
            <circle cx={hubX} cy={hubY} r="44" fill="rgba(16,130,145,.25)" stroke="#3cf5e4" strokeWidth="2.2" />
            <circle cx={hubX} cy={hubY} r="16" fill="#2af3e2" filter="url(#hero6-glow)" />
          </g>

          <g>
            {PULSE_KEYS.map((k, idx) => {
              const pt = NODES[k];
              if (!pt) return null;
              return (
                <g key={k} className="hero6-node" style={{ animationDelay: `${(idx * 0.37).toFixed(2)}s` }}>
                  <circle cx={pt[0]} cy={pt[1]} r="14" fill="rgba(55,245,235,.14)" stroke="rgba(110,250,240,.45)" strokeWidth="1.1" />
                  <circle cx={pt[0]} cy={pt[1]} r="5" fill="#7cfcf2" filter="url(#hero6-glow)" />
                </g>
              );
            })}
          </g>
        </svg>

        <div className="hero6-abs hero6-mini" aria-hidden="true">
          <svg width="49" height="47" viewBox="0 0 49 47" fill="none" stroke="#18e8ee" strokeWidth="1.6">
            <rect x="8" y="8" width="12" height="7" rx="1" />
            <rect x="26" y="8" width="14" height="5" rx="1" />
            <path d="M8 22h11M25 22h15M8 30h6M18 30h22" />
            <circle cx="14" cy="37" r="3" />
            <rect x="24" y="34" width="14" height="6" rx="1" />
          </svg>
        </div>

        {/* Hero brand & copy */}
        <div className="hero6-abs hero6-logo">
          <svg width="66" height="70" viewBox="0 0 62 66" fill="none" strokeLinecap="round" strokeLinejoin="round">
            <path d="M62 3H3V63H62" stroke="#3ad8bf" strokeWidth="3.4" />
            <circle cx="14" cy="50" r="4.2" stroke="#f1f5f6" strokeWidth="2.8" />
            <path d="M14 46V33H31V46H50V24" stroke="#f1f5f6" strokeWidth="2.8" />
            <circle cx="50" cy="17" r="4.6" fill="#3ad8bf" />
          </svg>
          <span>
            OpenTrace <em>OSINT</em>
          </span>
        </div>

        <p className="hero6-abs hero6-sub">
          Your all-in-one intelligence platform
          <br />
          for advanced open-source investigations.
        </p>

        <button
          type="button"
          className="hero6-abs hero6-btn1"
          onClick={() => onNavigate(user ? "app/console" : "login")}
        >
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
            <circle cx="11" cy="11" r="7" />
            <path d="M21 21l-4.35-4.35" />
          </svg>
          <span>Start Investigation</span>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
            <path d="M5 12h14M13 6l6 6-6 6" />
          </svg>
        </button>

        <button
          type="button"
          className="hero6-abs hero6-btn2"
          onClick={() => onNavigate(user ? "app/sources" : "features")}
        >
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#1fe3d7" strokeWidth="1.9">
            <rect x="3" y="3" width="7" height="7" rx="1.5" />
            <rect x="14" y="3" width="7" height="7" rx="1.5" />
            <rect x="3" y="14" width="7" height="7" rx="1.5" />
            <rect x="14" y="14" width="7" height="7" rx="1.5" />
          </svg>
          <span>View Sources</span>
          <svg width="24" height="22" viewBox="0 0 26 24" fill="none" stroke="#1fe3d7" strokeWidth="1.8">
            <circle cx="9" cy="8" r="3.2" />
            <path d="M3 19c0-3.3 2.7-5.5 6-5.5s6 2.2 6 5.5" />
            <circle cx="17.5" cy="9" r="2.6" />
            <path d="M16 14c2.8.3 5 2.2 5 5" />
          </svg>
        </button>

        {/* 3 Badges */}
        <div className="hero6-abs hero6-stat hero6-s1">
          <div className="hero6-ico">
            <svg width="36" height="36" viewBox="0 0 36 36" fill="none" stroke="#22ebd8" strokeWidth="1.8">
              <circle cx="16" cy="18" r="11" />
              <ellipse cx="16" cy="18" rx="5.2" ry="11" />
              <path d="M5 18h22M7.5 12.5h17M7.5 23.5h17" />
              <circle cx="27" cy="25" r="5" fill="#06141a" stroke="#22ebd8" />
              <path d="M25 25l1.4 1.5 2.8-3" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>
          <div>
            <b>100% Free</b>
            <span>Public Sources</span>
          </div>
        </div>

        <div className="hero6-abs hero6-stat hero6-s2">
          <div className="hero6-ico">
            <svg width="34" height="36" viewBox="0 0 34 36" fill="none" stroke="#22ebd8" strokeWidth="1.8">
              <path d="M17 4L5 9v8.5c0 7.6 5.1 13.3 12 15.5 6.9-2.2 12-7.9 12-15.5V9L17 4z" />
              <path d="M12 18.5l3.5 3.5 6.8-7.2" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>
          <div>
            <b>Strict Anti-SSRF</b>
            <span>Safe</span>
          </div>
        </div>

        <div className="hero6-abs hero6-stat hero6-s3">
          <div className="hero6-ico">
            <svg width="36" height="36" viewBox="0 0 36 36" fill="none" stroke="#22ebd8" strokeWidth="1.8">
              <ellipse cx="14" cy="10" rx="9" ry="3.8" />
              <path d="M5 10v14c0 2.1 4 3.8 9 3.8" />
              <path d="M5 17c0 2.1 4 3.8 9 3.8M23 10v6" />
              <rect x="20" y="21" width="11" height="9" rx="1.8" fill="#06141a" stroke="#22ebd8" />
              <path d="M22.5 21v-2.5a3 3 0 0 1 6 0V21" />
              <circle cx="25.5" cy="25.5" r="1.2" fill="#22ebd8" />
            </svg>
          </div>
          <div>
            <b>Isolated</b>
            <span>Tenant Storage</span>
          </div>
        </div>

        {/* Target Located Card */}
        <div className="hero6-abs hero6-panel hero6-target">
          <div className="hero6-top">
            <div className="hero6-tbox">
              <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#42f7e4" strokeWidth="1.9">
                <circle cx="12" cy="12" r="8" />
                <circle cx="12" cy="12" r="4" />
                <circle cx="12" cy="12" r="1.3" fill="#42f7e4" />
                <path d="M12 2v3M12 19v3M2 12h3M19 12h3" />
              </svg>
            </div>
            <div>
              <h3>Target Located</h3>
              <p>
                Confidence: <span>{confPct}</span>
              </p>
            </div>
          </div>
          <svg className="hero6-spark" viewBox="0 0 280 42" preserveAspectRatio="none">
            <defs>
              <linearGradient id="hero6-spFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0" stopColor="#2af5e4" stopOpacity=".38" />
                <stop offset="1" stopColor="#2af5e4" stopOpacity="0" />
              </linearGradient>
            </defs>
            <path
              d="M0 36 L22 33 L36 35 L58 29 L76 32 L102 25 L122 28 L148 21 L168 25 L196 16 L224 19 L250 11 L280 5 L280 42 L0 42 Z"
              fill="url(#hero6-spFill)"
            />
            <path
              d="M0 36 L22 33 L36 35 L58 29 L76 32 L102 25 L122 28 L148 21 L168 25 L196 16 L224 19 L250 11 L280 5"
              fill="none"
              stroke="#32f5e6"
              strokeWidth="2.2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
        </div>

        {/* Intelligence Modules */}
        <div className="hero6-abs hero6-panel hero6-mods">
          <div className="hero6-title">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#22ebd8" strokeWidth="1.9">
              <path d="M12 3L3 8l9 5 9-5-9-5z" />
              <path d="M3 13l9 5 9-5M3 18l9 5 9-5" />
            </svg>
            <span>Intelligence Modules</span>
          </div>
          <div className="hero6-grid">
            <button
              type="button"
              className="hero6-row"
              onClick={() => onNavigate(user ? "app/console" : "features")}
            >
              <span className="hero6-chip">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9">
                  <circle cx="12" cy="8.5" r="3.4" />
                  <path d="M5.5 19.5c0-3.2 2.9-5.2 6.5-5.2s6.5 2 6.5 5.2" />
                </svg>
              </span>
              <b>Social &amp; Dev Footprint</b>
              <span className="hero6-chev">›</span>
            </button>
            <button
              type="button"
              className="hero6-row"
              onClick={() => onNavigate(user ? "app/console" : "features")}
            >
              <span className="hero6-chip">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9">
                  <circle cx="12" cy="12" r="8.5" />
                  <ellipse cx="12" cy="12" rx="4" ry="8.5" />
                  <path d="M3.8 12h16.4" />
                </svg>
              </span>
              <b>Domain &amp; IP Intelligence</b>
              <span className="hero6-chev">›</span>
            </button>
            <button
              type="button"
              className="hero6-row"
              onClick={() => onNavigate(user ? "app/console" : "features")}
            >
              <span className="hero6-chip">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9">
                  <rect x="3.5" y="5.5" width="17" height="13" rx="2" />
                  <path d="M4.5 7l7.5 6 7.5-6" />
                </svg>
              </span>
              <b>Email &amp; DNS Telemetry</b>
              <span className="hero6-chev">›</span>
            </button>
            <button
              type="button"
              className="hero6-row"
              onClick={() => onNavigate(user ? "app/leaks" : "features")}
            >
              <span className="hero6-chip">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9">
                  <ellipse cx="12" cy="6.5" rx="7" ry="2.6" />
                  <path d="M5 6.5v11c0 1.4 3.1 2.6 7 2.6s7-1.2 7-2.6v-11" />
                  <path d="M5 12c0 1.4 3.1 2.6 7 2.6s7-1.2 7-2.6" />
                </svg>
              </span>
              <b>Breach Data &amp; Leaks</b>
              <span className="hero6-chev">›</span>
            </button>
          </div>
        </div>

        {/* Investigation Progress */}
        <div className="hero6-abs hero6-panel hero6-chart">
          <div className="hero6-head">
            <svg width="30" height="18" viewBox="0 0 32 18" fill="none" stroke="#22ebd8" strokeWidth="1.8">
              <circle cx="5" cy="9" r="3" />
              <circle cx="16" cy="9" r="3" />
              <circle cx="27" cy="9" r="3" />
              <path d="M8 9h5M19 9h5" />
            </svg>
            <span>Investigation Progress</span>
            <span className="hero6-live">
              <i />
              ACTIVE
            </span>
          </div>

          <div className="hero6-track">
            <div className="hero6-tline">
              <div className="hero6-tfill" />
            </div>

            <div className="hero6-tstep hero6-done">
              <div className="hero6-tdot">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#06282a" strokeWidth="3.2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M5 13l4 4L19 7" />
                </svg>
              </div>
              <b>Collect</b>
              <span>94 sources</span>
            </div>

            <div className="hero6-tstep hero6-done">
              <div className="hero6-tdot">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#06282a" strokeWidth="3.2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M5 13l4 4L19 7" />
                </svg>
              </div>
              <b>Correlate</b>
              <span>312 links</span>
            </div>

            <div className="hero6-tstep hero6-now">
              <div className="hero6-tdot">
                <span className="hero6-ring" />
                <span className="hero6-core" />
              </div>
              <b>Analyze</b>
              <span>In progress</span>
            </div>

            <div className="hero6-tstep">
              <div className="hero6-tdot">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#628490" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M7 3h7l5 5v13H7z" />
                  <path d="M14 3v5h5M10 13h6M10 17h4" />
                </svg>
              </div>
              <b>Report</b>
              <span>Pending</span>
            </div>
          </div>

          <div className="hero6-tfoot">
            <span>
              Scanning <strong>94</strong> of {activeModules > 0 ? `${activeModules.toLocaleString()}` : "100+"} sources
            </span>
            <div className="hero6-tbar">
              <div className="hero6-tbar-fill">
                <i className="hero6-tbar-dot" />
              </div>
            </div>
            <b className="hero6-tpct">76%</b>
          </div>
        </div>
      </div>
    </div>
  );
}
