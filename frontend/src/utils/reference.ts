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
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
  :root{--bg:#070b10;--panel:#0e141d;--panel2:#121a26;--line:rgba(148,163,184,.16);--ink:#eef2f7;--mut:#94a3b8;--ac:#2dd4bf}
  *{box-sizing:border-box}
  body{font:14px/1.6 Inter,"Segoe UI",system-ui,sans-serif;color:var(--ink);background:radial-gradient(ellipse 80% 50% at 50% 0%,rgba(45,212,191,.08),transparent 60%),var(--bg);margin:0;padding:32px 18px}
  main{max-width:980px;margin:auto;background:var(--panel);border:1px solid rgba(45,212,191,.24);border-radius:14px;padding:34px 38px}
  .brand{display:flex;align-items:center;gap:14px;padding-bottom:18px;border-bottom:1px solid var(--line);margin-bottom:20px}
  .brand-k{font:700 11px/1.2 "JetBrains Mono",monospace;letter-spacing:.16em;color:var(--ac);text-transform:uppercase}
  h1{font-size:24px;margin:4px 0 2px;letter-spacing:-.02em}
  h2{font:700 12px/1.3 "JetBrains Mono",monospace;letter-spacing:.14em;text-transform:uppercase;color:var(--ac);border-bottom:1px solid var(--line);padding-bottom:6px;margin:28px 0 12px}
  .m{font:12px "JetBrains Mono",monospace;color:var(--mut)}
  table{border-collapse:collapse;width:100%;font-size:13px}
  td,th{border-bottom:1px solid var(--line);padding:9px 10px;text-align:left;vertical-align:top}
  th{font:600 11px "JetBrains Mono",monospace;color:var(--mut);text-transform:uppercase;background:rgba(255,255,255,.02)}
  .k{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:16px 0}
  .k div{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:12px}
  .k b{display:block;font-size:22px;color:var(--ac)}
  .t{display:inline-block;border:1px solid var(--line);border-radius:99px;padding:2px 8px;font:11px "JetBrains Mono",monospace;margin:2px}
  a{color:var(--ac);text-decoration:none}
  footer{margin-top:32px;padding-top:14px;border-top:1px solid var(--line);font-size:12px;color:var(--mut);text-align:center}
  @media print{body{background:#fff;color:#111;padding:0}main,.k div{background:#fff;border-color:#d1d5db;color:#111}.m,th,footer{color:#4b5563}}
</style>
</head>
<body>
<main>
  <div class="brand">
    <svg width="40" height="42" viewBox="0 0 62 66" fill="none" stroke-linecap="round" stroke-linejoin="round">
      <path d="M62 3H3V63H62" stroke="#2dd4bf" stroke-width="3.6"/>
      <circle cx="14" cy="50" r="4.2" stroke="#eef2f7" stroke-width="2.8"/>
      <path d="M14 46V33H31V46H50V24" stroke="#eef2f7" stroke-width="2.8"/>
      <circle cx="50" cy="17" r="4.6" fill="#2dd4bf"/>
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
</body>
</html>`;
}
