import React from "react";

export type IconName =
  | "user"
  | "mail"
  | "phone"
  | "cap"
  | "shield"
  | "bolt"
  | "search"
  | "graph"
  | "map"
  | "file"
  | "db"
  | "lock"
  | "check"
  | "download"
  | "refresh"
  | "logout"
  | "chev"
  | "clock"
  | "image"
  | "zin"
  | "zout"
  | "fit"
  | "cog"
  | "list"
  | "copy"
  | "x"
  | "eye"
  | "ext"
  | "play"
  | "stop"
  | "term"
  | "grid"
  | "cube"
  | "bell"
  | "key"
  | "chart"
  | "pause"
  | "plus"
  | "trash"
  | "sliders"
  | "pin"
  | "cmd"
  | "home"
  | "warn"
  | "send"
  | "unlock";

export function SvgSprite() {
  return (
    <>
      <svg width="0" height="0" style={{ position: "absolute" }} aria-hidden="true">
        <defs>
          <symbol id="i-user" viewBox="0 0 24 24">
            <circle cx="12" cy="8" r="4" />
            <path d="M4 21c0-4.4 3.6-7 8-7s8 2.6 8 7" />
          </symbol>
          <symbol id="i-mail" viewBox="0 0 24 24">
            <rect x="3" y="5" width="18" height="14" />
            <path d="M3 7l9 7 9-7" />
          </symbol>
          <symbol id="i-phone" viewBox="0 0 24 24">
            <path d="M5 4h4l2 5-2.5 1.5a11 11 0 005 5L15 13l5 2v4a2 2 0 01-2 2A16 16 0 013 6a2 2 0 012-2z" />
          </symbol>
          <symbol id="i-cap" viewBox="0 0 24 24">
            <path d="M2 9l10-5 10 5-10 5z" />
            <path d="M6 11v5c0 1.5 3 3 6 3s6-1.5 6-3v-5" />
          </symbol>
          <symbol id="i-shield" viewBox="0 0 24 24">
            <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" />
            <path d="M9 12l2 2 4-4" />
          </symbol>
          <symbol id="i-bolt" viewBox="0 0 24 24">
            <path d="M13 3L5 14h6l-1 7 8-11h-6z" />
          </symbol>
          <symbol id="i-search" viewBox="0 0 24 24">
            <circle cx="11" cy="11" r="6" />
            <path d="M16 16l5 5" />
          </symbol>
          <symbol id="i-graph" viewBox="0 0 24 24">
            <circle cx="12" cy="5" r="2.5" />
            <circle cx="5" cy="19" r="2.5" />
            <circle cx="19" cy="19" r="2.5" />
            <path d="M12 7.5v4M12 11.5L6 17M12 11.5l6 5.5" />
          </symbol>
          <symbol id="i-map" viewBox="0 0 24 24">
            <path d="M12 21s7-6 7-11a7 7 0 10-14 0c0 5 7 11 7 11z" />
            <circle cx="12" cy="10" r="2.5" />
          </symbol>
          <symbol id="i-file" viewBox="0 0 24 24">
            <path d="M6 3h8l4 4v14H6z" />
            <path d="M14 3v4h4" />
          </symbol>
          <symbol id="i-db" viewBox="0 0 24 24">
            <ellipse cx="12" cy="6" rx="7" ry="3" />
            <path d="M5 6v6c0 1.7 3.1 3 7 3s7-1.3 7-3V6M5 12v6c0 1.7 3.1 3 7 3s7-1.3 7-3v-6" />
          </symbol>
          <symbol id="i-lock" viewBox="0 0 24 24">
            <rect x="5" y="11" width="14" height="10" />
            <path d="M8 11V8a4 4 0 018 0v3" />
          </symbol>
          <symbol id="i-check" viewBox="0 0 24 24">
            <path d="M4 12l5 5 11-11" />
          </symbol>
          <symbol id="i-download" viewBox="0 0 24 24">
            <path d="M12 4v11M7 11l5 5 5-5M5 20h14" />
          </symbol>
          <symbol id="i-refresh" viewBox="0 0 24 24">
            <path d="M20 11a8 8 0 10-2.3 5.7M20 4v7h-7" />
          </symbol>
          <symbol id="i-logout" viewBox="0 0 24 24">
            <path d="M10 4H5v16h5M15 8l5 4-5 4M20 12H9" />
          </symbol>
          <symbol id="i-chev" viewBox="0 0 24 24">
            <path d="M9 6l6 6-6 6" />
          </symbol>
          <symbol id="i-clock" viewBox="0 0 24 24">
            <circle cx="12" cy="12" r="9" />
            <path d="M12 7v5l3 2" />
          </symbol>
          <symbol id="i-image" viewBox="0 0 24 24">
            <rect x="3" y="4" width="18" height="16" />
            <circle cx="9" cy="10" r="2" />
            <path d="M3 18l6-5 5 4 3-3 4 4" />
          </symbol>
          <symbol id="i-zin" viewBox="0 0 24 24">
            <circle cx="11" cy="11" r="6" />
            <path d="M16 16l5 5M11 8v6M8 11h6" />
          </symbol>
          <symbol id="i-zout" viewBox="0 0 24 24">
            <circle cx="11" cy="11" r="6" />
            <path d="M16 16l5 5M8 11h6" />
          </symbol>
          <symbol id="i-fit" viewBox="0 0 24 24">
            <path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5" />
          </symbol>
          <symbol id="i-cog" viewBox="0 0 24 24">
            <circle cx="12" cy="12" r="3" />
            <path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2" />
          </symbol>
          <symbol id="i-list" viewBox="0 0 24 24">
            <path d="M4 6h16M4 12h16M4 18h16" />
          </symbol>
          <symbol id="i-copy" viewBox="0 0 24 24">
            <rect x="8" y="8" width="12" height="12" />
            <path d="M4 16V4h12" />
          </symbol>
          <symbol id="i-x" viewBox="0 0 24 24">
            <path d="M6 6l12 12M18 6L6 18" />
          </symbol>
          <symbol id="i-eye" viewBox="0 0 24 24">
            <path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z" />
            <circle cx="12" cy="12" r="3" />
          </symbol>
          <symbol id="i-ext" viewBox="0 0 24 24">
            <path d="M14 4h6v6M20 4l-9 9M18 14v6H4V6h6" />
          </symbol>
          <symbol id="i-play" viewBox="0 0 24 24">
            <path d="M7 4l13 8-13 8z" />
          </symbol>
          <symbol id="i-stop" viewBox="0 0 24 24">
            <rect x="6" y="6" width="12" height="12" />
          </symbol>
          <symbol id="i-term" viewBox="0 0 24 24">
            <rect x="3" y="4" width="18" height="16" />
            <path d="M7 10l3 2-3 2M12 15h5" />
          </symbol>
          <symbol id="i-grid" viewBox="0 0 24 24">
            <rect x="4" y="4" width="7" height="7" />
            <rect x="13" y="4" width="7" height="7" />
            <rect x="4" y="13" width="7" height="7" />
            <rect x="13" y="13" width="7" height="7" />
          </symbol>
          <symbol id="i-cube" viewBox="0 0 24 24">
            <path d="M12 3l8 4.5v9L12 21l-8-4.5v-9z" />
            <path d="M4 7.5l8 4.5 8-4.5M12 12v9" />
          </symbol>
          <symbol id="i-bell" viewBox="0 0 24 24">
            <path d="M6 17V11a6 6 0 1112 0v6l2 2H4z" />
            <path d="M10 21h4" />
          </symbol>
          <symbol id="i-key" viewBox="0 0 24 24">
            <circle cx="8" cy="15" r="4" />
            <path d="M11 12l9-9M16 7l3 3M14 9l2 2" />
          </symbol>
          <symbol id="i-chart" viewBox="0 0 24 24">
            <path d="M4 20V4M4 20h16" />
            <path d="M8 16v-5M12 16V8M16 16v-8" />
          </symbol>
          <symbol id="i-pause" viewBox="0 0 24 24">
            <path d="M8 5v14M16 5v14" />
          </symbol>
          <symbol id="i-plus" viewBox="0 0 24 24">
            <path d="M12 5v14M5 12h14" />
          </symbol>
          <symbol id="i-trash" viewBox="0 0 24 24">
            <path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6" />
          </symbol>
          <symbol id="i-sliders" viewBox="0 0 24 24">
            <path d="M4 7h10M18 7h2M4 17h2M10 17h10" />
            <circle cx="16" cy="7" r="2" />
            <circle cx="8" cy="17" r="2" />
          </symbol>
          <symbol id="i-pin" viewBox="0 0 24 24">
            <path d="M9 3h6l-1 6 4 4H6l4-4zM12 13v8" />
          </symbol>
          <symbol id="i-cmd" viewBox="0 0 24 24">
            <path d="M9 9h6v6H9zM9 9V6a3 3 0 10-3 3h3M15 9h3a3 3 0 10-3-3v3M9 15H6a3 3 0 103 3v-3M15 15v3a3 3 0 103-3h-3" />
          </symbol>
          <symbol id="i-home" viewBox="0 0 24 24">
            <path d="M4 11l8-7 8 7v9H4z" />
          </symbol>
          <symbol id="i-warn" viewBox="0 0 24 24">
            <path d="M12 3l10 18H2z" />
            <path d="M12 10v5M12 18v.5" />
          </symbol>
          <symbol id="i-send" viewBox="0 0 24 24">
            <path d="M21 3 3 10.5l6.5 2.5L12 20l2.5-5.5L21 3Z" />
            <path d="m9.5 13 5-4.5" />
          </symbol>
          <symbol id="i-unlock" viewBox="0 0 24 24">
            <rect x="4" y="11" width="16" height="10" />
            <path d="M8 11V7a4 4 0 0 1 7.5-2" />
          </symbol>
        </defs>
      </svg>
      <svg width="0" height="0" style={{ position: "absolute" }} aria-hidden="true">
        <defs>
          <symbol id="mk" viewBox="0 0 104 104">
            <rect x="3" y="3" width="98" height="98" fill="none" stroke="var(--ac)" strokeWidth="5" />
            <path
              d="M22 76 L22 40 L52 40 L52 64 L82 64 L82 28"
              fill="none"
              stroke="#eef2f6"
              strokeWidth="7"
            />
            <circle cx="22" cy="76" r="9" fill="#0a0d11" stroke="#eef2f6" strokeWidth="5" />
            <circle cx="82" cy="28" r="10" fill="var(--ac)" />
          </symbol>
        </defs>
      </svg>
    </>
  );
}

export function Icon({
  name,
  className = "",
  style,
}: {
  name: IconName;
  className?: string;
  style?: React.CSSProperties;
}) {
  return (
    <svg className={`ic ${className}`.trim()} style={style} aria-hidden="true">
      <use href={`#i-${name}`} />
    </svg>
  );
}

export function LogoMark({
  width = 44,
  height = 44,
  viewBox,
}: {
  width?: number;
  height?: number;
  viewBox?: string;
}) {
  return (
    <svg width={width} height={height} viewBox={viewBox} aria-hidden="true">
      <use href="#mk" />
    </svg>
  );
}
