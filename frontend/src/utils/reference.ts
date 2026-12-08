import type { Finding } from "../types";

export interface CategoryMeta {
  id: string;
  label: string;
  color: string;
  rawKeys: string[];
}

export const REFERENCE_CATEGORIES: CategoryMeta[] = [
  {
    id: "Social",
    label: "Social",
    color: "#60a5fa",
    rawKeys: ["social", "community", "messaging"],
  },
  {
    id: "Developer",
    label: "Developer",
    color: "#2dd4bf",
    rawKeys: ["developer", "github intelligence"],
  },
  {
    id: "Gaming & Creative",
    label: "Gaming & Creative",
    color: "#a78bfa",
    rawKeys: ["gaming", "creative", "audio", "media"],
  },
  {
    id: "Knowledge & Learning",
    label: "Knowledge & Learning",
    color: "#f5a524",
    rawKeys: ["academic", "people", "knowledge"],
  },
  {
    id: "Forums & Blogging",
    label: "Forums & Blogging",
    color: "#f472b6",
    rawKeys: ["blogging", "creator", "forums"],
  },
  {
    id: "Registries & Identity",
    label: "Registries & Identity",
    color: "#4ade80",
    rawKeys: [
      "email",
      "phone",
      "web",
      "domain",
      "dns",
      "certificates",
      "corporate",
      "infrastructure",
      "threat_intel",
      "email / breach / cti",
      "security",
      "multi_platform",
      "general",
    ],
  },
];

export const CATEGORY_COLOR_MAP: Record<string, string> = Object.fromEntries(
  REFERENCE_CATEGORIES.map((c) => [c.id, c.color])
);

export function mapToReferenceCategory(rawCategory?: string, targetType?: string): string {
  const norm = (rawCategory || "").trim().toLowerCase();
  if (norm) {
    for (const cat of REFERENCE_CATEGORIES) {
      if (cat.id.toLowerCase() === norm || cat.rawKeys.includes(norm)) {
        return cat.id;
      }
    }
  }
  const t = (targetType || "").toLowerCase();
  if (t === "email" || t === "phone" || t === "web" || t === "ip") {
    return "Registries & Identity";
  }
  if (t === "name") {
    return "Knowledge & Learning";
  }
  if (t === "telegram") {
    return "Social";
  }
  return "Registries & Identity";
}

export function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || !window.matchMedia) return false;
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function getPageButtons(currentPage: number, totalPages: number): Array<number | "..."> {
  const result: Array<number | "..."> = [];
  const set = new Set(
    [1, totalPages, currentPage, currentPage - 1, currentPage + 1, 2, totalPages - 1].filter(
      (x) => x >= 1 && x <= totalPages
    )
  );
  const sorted = [...set].sort((a, b) => a - b);
  let last = 0;
  for (const x of sorted) {
    if (x - last > 1) result.push("...");
    result.push(x);
    last = x;
  }
  return result;
}

export function normalizeFindingStatus(f: Finding): {
  bucket: "found" | "not_found" | "unknown" | "error";
  label: string;
  cssClass: string;
} {
  const srcStatus = (f.source_status || "").toLowerCase();
  if (f.status === "found" || f.status === "info") {
    return { bucket: "found", label: f.status === "info" ? "info" : "found", cssClass: "st-found" };
  }
  if (f.status === "error" || srcStatus === "error") {
    return { bucket: "error", label: "error", cssClass: "st-error" };
  }
  if (
    f.status === "unknown" ||
    srcStatus === "blocked" ||
    srcStatus === "rate_limited" ||
    srcStatus === "unavailable"
  ) {
    const label =
      srcStatus && srcStatus !== "unknown" ? srcStatus.replace(/_/g, " ") : "needs review";
    return { bucket: "unknown", label, cssClass: "st-unknown" };
  }
  return { bucket: "not_found", label: "not found", cssClass: "st-not_found" };
}

export function formatUtcTimestamp(raw?: string): string {
  if (!raw) return "—";
  try {
    const d = new Date(raw);
    if (Number.isNaN(d.getTime())) return raw;
    return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
  } catch {
    return raw;
  }
}

export function formatTimeShort(raw?: string): string {
  if (!raw) return "—";
  try {
    const d = new Date(raw);
    if (Number.isNaN(d.getTime())) return raw;
    return d.toLocaleTimeString("en-GB");
  } catch {
    return raw;
  }
}

export function downloadTextFile(filename: string, mime: string, content: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(url);
    a.remove();
  }, 500);
}

export function escapeHtml(s: string): string {
  return String(s).replace(/[&<>"']/g, (c) => {
    const map: Record<string, string> = {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    };
    return map[c] || c;
  });
}

export function buildStandaloneHtmlReport(title: string, subtitle: string, bodyHtml: string): string {
  const isoDate = new Date().toISOString().slice(0, 19).replace("T", " ") + " UTC";
  return `<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
  :root{--bg:#070b10;--panel:#0e141d;--panel2:#121a26;--line:rgba(148,163,184,.16);--ink:#eef2f7;--mut:#94a3b8;--ac:#2dd4bf}
  [data-theme="light"]{--bg:#f1f5f9;--panel:#ffffff;--panel2:#f8fafc;--line:rgba(15,23,42,.12);--ink:#0f172a;--mut:#475569;--ac:#0d9488}
  *{box-sizing:border-box}
  body{font:14px/1.6 Inter,"Segoe UI",system-ui,sans-serif;color:var(--ink);background:radial-gradient(ellipse 80% 50% at 50% 0%,rgba(45,212,191,.08),transparent 60%),var(--bg);margin:0;padding:0 18px 36px}
  .toolbar{position:sticky;top:0;z-index:20;max-width:1040px;margin:0 auto 18px;background:var(--panel);border:1px solid var(--line);border-top:0;border-radius:0 0 12px 12px;padding:10px 16px;display:flex;flex-wrap:wrap;gap:10px;align-items:center}
  .search-wrap{flex:1;min-width:220px;position:relative;display:flex;align-items:center}
  .search-in{width:100%;background:var(--panel2);border:1px solid var(--line);color:var(--ink);border-radius:8px;padding:8px 90px 8px 12px;font:13px inherit;outline:none}
  .search-in:focus{border-color:var(--ac)}
  .search-stat{position:absolute;right:10px;font:600 11px "JetBrains Mono",monospace;color:var(--ac)}
  .tb-btn{background:var(--panel2);border:1px solid var(--line);color:var(--ink);padding:7px 12px;border-radius:8px;cursor:pointer;font:600 12px inherit}
  .tb-btn:hover{border-color:var(--ac);color:var(--ac)}
  .tb-btn.pri{background:var(--ac);color:#041014;border-color:var(--ac)}
  main{max-width:1040px;margin:auto;background:var(--panel);border:1px solid rgba(45,212,191,.24);border-radius:14px;padding:28px 34px}
  .brand{display:flex;align-items:center;gap:14px;padding-bottom:18px;border-bottom:1px solid var(--line);margin-bottom:20px}
  .brand-k{font:700 11px/1.2 "JetBrains Mono",monospace;letter-spacing:.16em;color:var(--ac);text-transform:uppercase}
  h1{font-size:23px;margin:4px 0 2px;letter-spacing:-.02em}
  h2{font:700 12px/1.3 "JetBrains Mono",monospace;letter-spacing:.14em;text-transform:uppercase;color:var(--ac);border-bottom:1px solid var(--line);padding-bottom:6px;margin:24px 0 12px}
  .m{font:12px "JetBrains Mono",monospace;color:var(--mut)}
  table{border-collapse:collapse;width:100%;font-size:13px}
  td,th{border-bottom:1px solid var(--line);padding:9px 10px;text-align:left;vertical-align:top}
  th{font:600 11px "JetBrains Mono",monospace;color:var(--mut);text-transform:uppercase;background:var(--panel2)}
  .k{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:16px 0}
  .k div{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:12px}
  .k b{display:block;font-size:22px;color:var(--ac)}
  .t{display:inline-block;border:1px solid var(--line);border-radius:99px;padding:2px 8px;font:11px "JetBrains Mono",monospace;margin:2px}
  .is-hidden{display:none!important}
  a{color:var(--ac);text-decoration:none}
  footer{margin-top:28px;padding-top:14px;border-top:1px solid var(--line);font-size:12px;color:var(--mut);text-align:center}
  @media print{.toolbar{display:none!important}body{background:#fff;color:#111;padding:0}main,.k div{background:#fff;border-color:#d1d5db;color:#111}.m,th,footer{color:#4b5563}}
</style>
</head>
<body>
<div class="toolbar">
  <div class="search-wrap">
    <input id="rSearch" class="search-in" type="search" placeholder="Search report rows & findings... (Press /)" autocomplete="off">
    <span id="rStat" class="search-stat"></span>
  </div>
  <button type="button" id="rTheme" class="tb-btn">Light Mode</button>
  <button type="button" class="tb-btn pri" onclick="window.print()">Print / Save PDF</button>
</div>
<main>
  <div class="brand">
    <svg width="42" height="42" viewBox="0 0 512 512" fill="none">
      <rect width="512" height="512" rx="112" fill="#0B0E13"/>
      <rect x="104" y="104" width="304" height="304" rx="10" fill="none" stroke="#2DD4BF" stroke-width="16"/>
      <path d="M150 340 V282 H208 V322 H338 V210" fill="none" stroke="#F4F6FA" stroke-width="13" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="150" cy="362" r="17" fill="none" stroke="#F4F6FA" stroke-width="10"/>
      <path d="M338 178 L370 219 A52 52 0 1 0 306 219 Z" fill="#2DD4BF" stroke="#2DD4BF" stroke-width="8" stroke-linejoin="round"/>
      <circle cx="354" cy="158" r="6.5" fill="#0B0E13"/>
    </svg>
    <div>
      <div class="brand-k">OPENTRACE OSINT · INTELLIGENCE REPORT · ${isoDate}</div>
      <h1>${escapeHtml(title)}</h1>
      <div class="m">${escapeHtml(subtitle)}</div>
    </div>
  </div>
  ${bodyHtml}
  <footer>Generated by OpenTrace OSINT from public sources only. Findings are investigation leads, not proof of identity. Secrets and credentials are never included.</footer>
</main>
<script>
(function(){
  var inp=document.getElementById("rSearch"),stat=document.getElementById("rStat"),th=document.getElementById("rTheme");
  function run(){
    var q=(inp.value||"").trim().toLowerCase(),rows=Array.from(document.querySelectorAll("tbody tr, table tr:not(:first-child)")),m=0;
    rows.forEach(function(r){var ok=!q||(r.textContent||"").toLowerCase().indexOf(q)!==-1;r.classList.toggle("is-hidden",!ok);if(ok)m++;});
    stat.textContent=q?(m+" match"+(m===1?"":"es")):"";
  }
  if(inp){inp.addEventListener("input",run);window.addEventListener("keydown",function(e){if(e.key==="/"&&document.activeElement!==inp){e.preventDefault();inp.focus();}});}
  if(th){th.addEventListener("click",function(){var c=document.documentElement.getAttribute("data-theme")||"dark",n=c==="dark"?"light":"dark";document.documentElement.setAttribute("data-theme",n);th.textContent=n==="dark"?"Light Mode":"Dark Mode";});}
})();
</script>
</body>
</html>`;
}
