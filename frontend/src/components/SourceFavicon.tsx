import { useMemo, useState } from "react";

const LOCAL_HOSTS = new Set(["opentrace.local", "localhost", "127.0.0.1", "0.0.0.0"]);

export function extractCanonicalDomain(url?: string | null): string | null {
  if (!url) return null;
  const trimmed = url.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed.startsWith("http") ? trimmed : `https://${trimmed}`);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
    if (!host || !host.includes(".") || LOCAL_HOSTS.has(host)) return null;
    return host;
  } catch {
    return null;
  }
}

export interface SourceFaviconProps {
  url?: string | null;
  fallbackUrl?: string | null;
  name: string;
  color?: string;
  size?: number;
  showDomain?: boolean;
}

/**
 * Renders the authentic favicon of the source's canonical domain with automatic
 * fallback (Google S2 -> DuckDuckGo Icons -> crisp monogram badge) plus an
 * optional verified domain label to help analysts spot lookalike sites.
 */
export function SourceFavicon({
  url,
  fallbackUrl,
  name,
  color = "#2dd4bf",
  size = 20,
  showDomain = false,
}: SourceFaviconProps) {
  const domain = useMemo(
    () => extractCanonicalDomain(url) || extractCanonicalDomain(fallbackUrl),
    [url, fallbackUrl]
  );
  const [stage, setStage] = useState<0 | 1 | 2>(domain ? 0 : 2);

  const initials = useMemo(() => {
    const clean = (name || "OS").replace(/[^A-Za-z0-9\u0600-\u06FF ]/g, "").trim();
    const parts = clean.split(/\s+/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
    return (clean.slice(0, 2) || "OS").toUpperCase();
  }, [name]);

  const imgSrc =
    domain && stage === 0
      ? `https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=64`
      : domain && stage === 1
        ? `https://icons.duckduckgo.com/ip3/${encodeURIComponent(domain)}.ico`
        : null;

  const iconEl = imgSrc ? (
    <img
      src={imgSrc}
      alt={domain || name}
      width={size}
      height={size}
      loading="lazy"
      referrerPolicy="no-referrer"
      onError={() => setStage((s) => (s === 0 ? 1 : 2))}
      style={{
        width: size,
        height: size,
        borderRadius: Math.max(4, Math.round(size * 0.24)),
        objectFit: "contain",
        background: "rgba(255,255,255,0.06)",
        border: "1px solid rgba(255,255,255,0.1)",
        padding: 2,
        flexShrink: 0,
      }}
    />
  ) : (
    <span
      aria-hidden="true"
      style={{
        width: size,
        height: size,
        borderRadius: Math.max(4, Math.round(size * 0.24)),
        display: "inline-flex",
        alignItems: "center",
        justifyContent: "center",
        fontSize: Math.max(8, Math.round(size * 0.42)),
        fontWeight: 700,
        fontFamily: "'JetBrains Mono', monospace",
        color,
        background: "rgba(255,255,255,0.05)",
        border: `1px solid ${color}44`,
        flexShrink: 0,
      }}
    >
      {initials}
    </span>
  );

  if (!showDomain) return iconEl;

  return (
    <span
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: 8,
        minWidth: 0,
      }}
    >
      {iconEl}
      <span style={{ display: "grid", gap: 1, minWidth: 0 }}>
        <span
          style={{
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
            fontWeight: 600,
          }}
        >
          {name}
        </span>
        {domain && (
          <span
            className="m"
            style={{
              fontSize: 10.5,
              color: "var(--dim)",
              overflow: "hidden",
              textOverflow: "ellipsis",
              whiteSpace: "nowrap",
            }}
            title={`Verified domain: ${domain}`}
          >
            {domain}
          </span>
        )}
      </span>
    </span>
  );
}
