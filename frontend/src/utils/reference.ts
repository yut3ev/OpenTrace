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
  return `<!doctype html><html><head><meta charset="utf-8"><title>${escapeHtml(
    title
  )}</title><style>body{font:14px/1.6 Inter,Arial,sans-serif;color:#1a1d24;background:#f7f5f0;margin:0;padding:40px}main{max-width:900px;margin:auto;background:#fff;border:1px solid #d9d6cd;padding:44px}h1{font-size:26px;margin:0 0 4px}h2{font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:#0f766e;border-bottom:1px solid #e4e1d8;padding-bottom:6px;margin:30px 0 12px}.m{font:12px monospace;color:#6b7280}table{border-collapse:collapse;width:100%;font-size:13px}td,th{border-bottom:1px solid #e4e1d8;padding:7px 8px;text-align:left}th{font:600 11px monospace;color:#6b7280;text-transform:uppercase}.k{display:flex;gap:10px}.k div{flex:1;border:1px solid #d9d6cd;padding:10px}.k b{display:block;font-size:22px}.t{display:inline-block;border:1px solid #cfcbbf;padding:1px 6px;font:11px monospace;margin:1px}footer{margin-top:30px;font-size:12px;color:#6b7280}</style></head><body><main><div class="m">OPENTRACE OSINT · REPORT · ${new Date()
    .toISOString()
    .slice(0, 10)}</div><h1>${escapeHtml(title)}</h1><div class="m">${escapeHtml(
    subtitle
  )}</div>${bodyHtml}<footer>Generated from public sources only. Findings are investigation leads, not proof of identity. Secrets and credentials are never included.</footer></main></body></html>`;
}
