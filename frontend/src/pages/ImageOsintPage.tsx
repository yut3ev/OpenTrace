import React, { useMemo, useRef, useState } from "react";
import { api } from "../api/client";
import { useLocale } from "../i18n/LocaleContext";

type VisualMatchItem = {
  title: string;
  url: string;
  domain?: string;
  thumbnail?: string | null;
  image_url?: string | null;
  width?: number | null;
  height?: number | null;
  date_published?: string | null;
  source: string;
  match_type: "exact" | "similar";
};

type UploadResult = Awaited<ReturnType<typeof api.analytics.reverseImageUpload>>;
type UrlResult = Awaited<ReturnType<typeof api.analytics.reverseImageSearch>>;
type DocResult = Awaited<ReturnType<typeof api.analytics.documentMetadata>>;

type EngineGroup = "web_social" | "face_identity" | "art_archives";

const ENGINE_CATALOG: Record<
  string,
  { label: string; desc: string; accent: string; group: EngineGroup }
> = {
  google_lens: {
    label: "Google Lens",
    desc: "Web pages, social profiles, products & exact visual matches",
    accent: "#38bdf8",
    group: "web_social",
  },
  yandex_images: {
    label: "Yandex Images",
    desc: "Strongest face, avatar & cross-web social matching engine",
    accent: "#f87171",
    group: "web_social",
  },
  bing_visual: {
    label: "Bing Visual",
    desc: "Microsoft web index, news & visually similar pages",
    accent: "#2dd4bf",
    group: "web_social",
  },
  google_images: {
    label: "Google Images",
    desc: "Classic Google reverse image search & indexed copies",
    accent: "#60a5fa",
    group: "web_social",
  },
  tineye: {
    label: "TinEye",
    desc: "Oldest indexed occurrence & image modification history",
    accent: "#a78bfa",
    group: "web_social",
  },
  yahoo_images: {
    label: "Yahoo Images",
    desc: "Yahoo web visual discovery & image index",
    accent: "#c084fc",
    group: "web_social",
  },
  imgops_20_engines: {
    label: "ImgOps (20+ Engines)",
    desc: "One-click meta-aggregator launching 20+ reverse engines",
    accent: "#34d399",
    group: "web_social",
  },
  copyseeker: {
    label: "CopySeeker",
    desc: "Fast duplicate image finder across websites & social posts",
    accent: "#38bdf8",
    group: "web_social",
  },
  lenso_ai: {
    label: "Lenso.ai",
    desc: "AI reverse search for people, places & duplicates",
    accent: "#f472b6",
    group: "face_identity",
  },
  pimeyes: {
    label: "PimEyes",
    desc: "Public face search across open web pages & articles",
    accent: "#fb7185",
    group: "face_identity",
  },
  facecheck_id: {
    label: "FaceCheck.ID",
    desc: "Public face lookup across social & news directories",
    accent: "#fda4af",
    group: "face_identity",
  },
  saucenao: {
    label: "SauceNAO",
    desc: "Artwork, anime, avatars, Pixiv & social uploads",
    accent: "#fbbf24",
    group: "art_archives",
  },
  iqdb: {
    label: "IQDB",
    desc: "Multi-service illustration, avatar & booru image index",
    accent: "#f59e0b",
    group: "art_archives",
  },
  karmadecay_reddit: {
    label: "KarmaDecay (Reddit)",
    desc: "Find previous Reddit posts containing this photo",
    accent: "#fb923c",
    group: "art_archives",
  },
  baidu_visual: {
    label: "Baidu Visual",
    desc: "Asia-Pacific & global web image index",
    accent: "#818cf8",
    group: "art_archives",
  },
  sogou_visual: {
    label: "Sogou Visual",
    desc: "Chinese & international social media photo index",
    accent: "#94a3b8",
    group: "art_archives",
  },
};

export function ImageOsintPage({ onToast }: { onToast?: (msg: string) => void }) {
  const { t } = useLocale();
  const [mode, setMode] = useState<"upload" | "url" | "document">("upload");
  const [activeTab, setActiveTab] = useState<"matches" | "engines" | "forensics">("matches");
  const [matchFilter, setMatchFilter] = useState<"all" | "exact" | "similar">("all");
  const [imageUrl, setImageUrl] = useState("");
  const [previewSrc, setPreviewSrc] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [uploadRes, setUploadRes] = useState<UploadResult | null>(null);
  const [urlRes, setUrlRes] = useState<UrlResult | null>(null);
  const [docRes, setDocRes] = useState<DocResult | null>(null);
  const [enableRelay, setEnableRelay] = useState(true);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const docInputRef = useRef<HTMLInputElement | null>(null);

  const hasResult = Boolean(uploadRes || urlRes);

  const handleDocFile = async (file: File) => {
    setError(null);
    setLoading(true);
    setDocRes(null);
    try {
      const r = await api.analytics.documentMetadata(file);
      setDocRes(r);
      onToast?.(`Extracted ${Object.keys(r.metadata).length} forensic metadata fields`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to inspect document.");
    } finally {
      setLoading(false);
    }
  };

  const copyText = (key: string, val: string) => {
    navigator.clipboard?.writeText(val).catch(() => {});
    setCopiedKey(key);
    onToast?.(`Copied ${key} to clipboard`);
    window.setTimeout(() => setCopiedKey(null), 1600);
  };

  const handleFile = async (file: File) => {
    setError(null);
    setLoading(true);
    setUrlRes(null);
    setActiveTab("matches");
    setMatchFilter("all");
    const localUrl = URL.createObjectURL(file);
    setPreviewSrc(localUrl);
    try {
      const res = await api.analytics.reverseImageUpload(file, enableRelay);
      setUploadRes(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to analyze image.");
    } finally {
      setLoading(false);
    }
  };

  const handleUrlSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = imageUrl.trim();
    if (!trimmed) return;
    setError(null);
    setLoading(true);
    setUploadRes(null);
    setActiveTab("matches");
    setMatchFilter("all");
    setPreviewSrc(trimmed);
    try {
      const res = await api.analytics.reverseImageSearch(trimmed, true);
      setUrlRes(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Reverse image lookup failed.");
    } finally {
      setLoading(false);
    }
  };

  const resetWorkspace = () => {
    setUploadRes(null);
    setUrlRes(null);
    setPreviewSrc(null);
    setError(null);
    setImageUrl("");
  };

  const engines = useMemo<Record<string, string>>(
    () => uploadRes?.upload_engines || urlRes?.reverse_search_links || {},
    [uploadRes, urlRes]
  );

  const allVisualMatches = useMemo<VisualMatchItem[]>(() => {
    const bingList = uploadRes?.visual_matches || urlRes?.visual_matches || [];
    const lensRaw = uploadRes?.serpapi?.visual_matches || urlRes?.serpapi?.visual_matches || [];
    const lensItems: VisualMatchItem[] = lensRaw
      .filter((m) => Boolean(m.link))
      .map((m) => ({
        title: m.title || m.source || "Google Lens Match",
        url: m.link || "",
        domain: m.source || undefined,
        thumbnail: m.thumbnail || null,
        source: "Google Lens",
        match_type: "exact",
      }));
    const wmItems: VisualMatchItem[] = (uploadRes?.wikimedia_matches || []).map((w) => ({
      title: w.title || "Wikimedia Commons File",
      url: w.url,
      domain: "commons.wikimedia.org",
      thumbnail: w.image_url || null,
      date_published: w.timestamp ? w.timestamp.slice(0, 10) : null,
      source: "Wikimedia SHA-1",
      match_type: "exact",
    }));
    return [...wmItems, ...lensItems, ...bingList];
  }, [uploadRes, urlRes]);

  const filteredMatches = useMemo(() => {
    if (matchFilter === "exact") return allVisualMatches.filter((m) => m.match_type === "exact");
    if (matchFilter === "similar")
      return allVisualMatches.filter((m) => m.match_type === "similar");
    return allVisualMatches;
  }, [allVisualMatches, matchFilter]);

  const exactCount = useMemo(
    () => allVisualMatches.filter((m) => m.match_type === "exact").length,
    [allVisualMatches]
  );
  const similarCount = useMemo(
    () => allVisualMatches.filter((m) => m.match_type === "similar").length,
    [allVisualMatches]
  );

  const detectedSubject = uploadRes?.detected_subject || urlRes?.detected_subject || null;
  const meta = (uploadRes?.metadata || {}) as Record<string, unknown>;
  const exif = (meta.exif || {}) as Record<string, unknown>;
  const gps = (meta.gps || null) as { lat?: number; lon?: number } | null;
  const tampering = (meta.tampering || null) as {
    risk_level?: string;
    signals?: string[];
  } | null;

  const isPreFilled = Boolean(uploadRes?.ephemeral_public_url || urlRes?.image_url);

  const launchTopEngines = () => {
    const topKeys = ["google_lens", "yandex_images", "bing_visual", "tineye"];
    topKeys.forEach((k) => {
      if (engines[k]) window.open(engines[k], "_blank", "noopener,noreferrer");
    });
  };

  return (
    <div style={{ maxWidth: 1320, margin: "0 auto", padding: "0 4px 36px" }}>
      {/* Sleek Studio Header Bar */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 12,
          marginBottom: 16,
          padding: "14px 18px",
          borderRadius: 12,
          background: "linear-gradient(135deg, rgba(15,23,42,0.92), rgba(17,24,39,0.82))",
          border: "1px solid rgba(148,163,184,0.16)",
        }}
      >
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span
              style={{
                fontSize: 10,
                fontWeight: 700,
                letterSpacing: "0.08em",
                textTransform: "uppercase",
                padding: "2px 8px",
                borderRadius: 999,
                background: "rgba(45,212,191,0.14)",
                color: "#2dd4bf",
                border: "1px solid rgba(45,212,191,0.3)",
              }}
            >
              Visual OSINT Lab
            </span>
            <span style={{ fontSize: 11, color: "#94a3b8" }}>
              Live Bing Visual Search · EXIF Forensics · 16+ Reverse Engines
            </span>
          </div>
          <h1 style={{ margin: "6px 0 0", fontSize: 20, fontWeight: 700, color: "#f8fafc" }}>
            {t("Reverse Image Intelligence")}
          </h1>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <div
            style={{
              display: "inline-flex",
              padding: 3,
              borderRadius: 9,
              background: "rgba(15,23,42,0.85)",
              border: "1px solid rgba(148,163,184,0.18)",
            }}
          >
            <button
              type="button"
              onClick={() => setMode("upload")}
              style={{
                padding: "6px 12px",
                borderRadius: 6,
                border: "none",
                cursor: "pointer",
                fontSize: 12,
                fontWeight: 600,
                background: mode === "upload" ? "rgba(45,212,191,0.18)" : "transparent",
                color: mode === "upload" ? "#2dd4bf" : "#94a3b8",
              }}
            >
              {t("Upload Photo")}
            </button>
            <button
              type="button"
              onClick={() => setMode("url")}
              style={{
                padding: "6px 12px",
                borderRadius: 6,
                border: "none",
                cursor: "pointer",
                fontSize: 12,
                fontWeight: 600,
                background: mode === "url" ? "rgba(45,212,191,0.18)" : "transparent",
                color: mode === "url" ? "#2dd4bf" : "#94a3b8",
              }}
            >
              {t("Image URL")}
            </button>
            <button
              type="button"
              onClick={() => setMode("document")}
              style={{
                padding: "6px 12px",
                borderRadius: 6,
                border: "none",
                cursor: "pointer",
                fontSize: 12,
                fontWeight: 600,
                background: mode === "document" ? "rgba(56,189,248,0.18)" : "transparent",
                color: mode === "document" ? "#38bdf8" : "#94a3b8",
              }}
            >
              {t("Document (PDF/Office)")}
            </button>
          </div>

          {hasResult && (
            <>
              <button
                type="button"
                onClick={() => {
                  setMode("upload");
                  fileInputRef.current?.click();
                }}
                style={{
                  padding: "7px 12px",
                  borderRadius: 8,
                  border: "1px solid rgba(45,212,191,0.35)",
                  background: "rgba(45,212,191,0.12)",
                  color: "#5eead4",
                  fontSize: 12,
                  fontWeight: 600,
                  cursor: "pointer",
                }}
              >
                + New Photo
              </button>
              <button
                type="button"
                onClick={resetWorkspace}
                style={{
                  padding: "7px 10px",
                  borderRadius: 8,
                  border: "1px solid rgba(148,163,184,0.2)",
                  background: "transparent",
                  color: "#94a3b8",
                  fontSize: 12,
                  cursor: "pointer",
                }}
              >
                Clear
              </button>
            </>
          )}
        </div>
      </div>

      {/* Hidden file input always available for "+ New Photo" */}
      <input
        ref={fileInputRef}
        type="file"
        accept="image/*"
        style={{ display: "none" }}
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) void handleFile(f);
          e.target.value = "";
        }}
      />

      <input
        ref={docInputRef}
        type="file"
        accept=".pdf,.docx,.xlsx,.pptx"
        style={{ display: "none" }}
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) void handleDocFile(f);
          e.target.value = "";
        }}
      />

      {/* Document Forensics Mode (PDF / DOCX / XLSX / PPTX) */}
      {mode === "document" && (
        <div
          style={{
            marginBottom: 18,
            padding: 20,
            borderRadius: 12,
            background: "rgba(15,23,42,0.82)",
            border: "1px solid rgba(56,189,248,0.22)",
          }}
        >
          <div
            onClick={() => docInputRef.current?.click()}
            style={{
              border: "1.5px dashed rgba(56,189,248,0.38)",
              background: "rgba(2,6,23,0.5)",
              borderRadius: 10,
              padding: "26px 20px",
              textAlign: "center",
              cursor: "pointer",
            }}
          >
            <div style={{ fontSize: 15, fontWeight: 700, color: "#f8fafc" }}>
              {loading
                ? "Extracting document forensic metadata..."
                : t("Drop a PDF, DOCX, XLSX or PPTX file here or click to inspect")}
            </div>
            <div style={{ fontSize: 12, color: "#94a3b8", marginTop: 6 }}>
              Extracts Author, Last Modified By, Software/Producer, Creation &amp; Edit Timestamps,
              SHA-256/MD5 hashes, and embedded Emails &amp; URLs
            </div>
          </div>

          {docRes && (
            <div style={{ marginTop: 18 }}>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: 8,
                  marginBottom: 12,
                }}
              >
                <div>
                  <span
                    style={{
                      fontSize: 10.5,
                      fontWeight: 700,
                      padding: "2px 8px",
                      borderRadius: 999,
                      background: "rgba(56,189,248,0.16)",
                      color: "#38bdf8",
                      marginRight: 8,
                    }}
                  >
                    {docRes.document_type}
                  </span>
                  <b style={{ color: "#f8fafc", fontSize: 14 }}>{docRes.filename}</b>
                  <span style={{ color: "#94a3b8", fontSize: 12, marginLeft: 8 }}>
                    ({(docRes.size_bytes / 1024).toFixed(1)} KB)
                  </span>
                </div>
                <span style={{ fontFamily: "var(--mono)", fontSize: 11, color: "#5eead4" }}>
                  SHA-256: {docRes.hashes.sha256.slice(0, 24)}…
                </span>
              </div>

              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fill, minmax(230px, 1fr))",
                  gap: 9,
                  marginBottom: 14,
                }}
              >
                {Object.entries(docRes.metadata).map(([k, v]) => (
                  <div
                    key={k}
                    style={{
                      padding: "9px 11px",
                      borderRadius: 8,
                      background: "rgba(2,6,23,0.6)",
                      border: "1px solid rgba(148,163,184,0.15)",
                    }}
                  >
                    <div style={{ fontSize: 10, color: "#64748b", fontWeight: 700 }}>
                      {k.toUpperCase()}
                    </div>
                    <div
                      style={{
                        fontSize: 12.5,
                        color: "#e2e8f0",
                        marginTop: 3,
                        wordBreak: "break-word",
                      }}
                    >
                      {String(v)}
                    </div>
                  </div>
                ))}
              </div>

              {(docRes.extracted_emails.length > 0 || docRes.extracted_urls.length > 0) && (
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))",
                    gap: 12,
                  }}
                >
                  {docRes.extracted_emails.length > 0 && (
                    <div
                      style={{
                        padding: 12,
                        borderRadius: 8,
                        background: "rgba(2,6,23,0.55)",
                        border: "1px solid rgba(45,212,191,0.22)",
                      }}
                    >
                      <div style={{ fontSize: 10.5, fontWeight: 700, color: "#5eead4", marginBottom: 6 }}>
                        EMBEDDED EMAILS ({docRes.extracted_emails.length})
                      </div>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        {docRes.extracted_emails.map((em) => (
                          <span
                            key={em}
                            style={{
                              fontSize: 11.5,
                              fontFamily: "var(--mono)",
                              padding: "3px 8px",
                              borderRadius: 5,
                              background: "rgba(45,212,191,0.12)",
                              color: "#cbd5e1",
                            }}
                          >
                            {em}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                  {docRes.extracted_urls.length > 0 && (
                    <div
                      style={{
                        padding: 12,
                        borderRadius: 8,
                        background: "rgba(2,6,23,0.55)",
                        border: "1px solid rgba(56,189,248,0.22)",
                      }}
                    >
                      <div style={{ fontSize: 10.5, fontWeight: 700, color: "#7dd3fc", marginBottom: 6 }}>
                        EMBEDDED URLS ({docRes.extracted_urls.length})
                      </div>
                      <div style={{ display: "grid", gap: 4 }}>
                        {docRes.extracted_urls.map((u) => (
                          <a
                            key={u}
                            href={u}
                            target="_blank"
                            rel="noreferrer"
                            style={{
                              fontSize: 11,
                              fontFamily: "var(--mono)",
                              color: "#38bdf8",
                              wordBreak: "break-all",
                            }}
                          >
                            {u}
                          </a>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Input Area: Expanded when empty, collapsed to compact URL bar if URL mode */}
      {mode !== "document" && (!hasResult || mode === "url") && (
        <div
          style={{
            marginBottom: 18,
            padding: hasResult ? "12px 16px" : "22px 24px",
            borderRadius: 12,
            background: "rgba(15,23,42,0.72)",
            border: "1px solid rgba(148,163,184,0.15)",
          }}
        >
          {mode === "upload" ? (
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragActive(false);
                const f = e.dataTransfer.files?.[0];
                if (f) void handleFile(f);
              }}
              onClick={() => fileInputRef.current?.click()}
              style={{
                border: `1.5px dashed ${dragActive ? "#2dd4bf" : "rgba(148,163,184,0.28)"}`,
                background: dragActive ? "rgba(45,212,191,0.06)" : "rgba(2,6,23,0.45)",
                borderRadius: 10,
                padding: "30px 20px",
                textAlign: "center",
                cursor: "pointer",
                transition: "all 0.15s ease",
              }}
            >
              <div
                style={{
                  width: 44,
                  height: 44,
                  borderRadius: 12,
                  margin: "0 auto 12px",
                  display: "grid",
                  placeItems: "center",
                  background: "rgba(45,212,191,0.12)",
                  border: "1px solid rgba(45,212,191,0.28)",
                  color: "#2dd4bf",
                  fontSize: 20,
                }}
              >
                ⇪
              </div>
              <div style={{ fontSize: 15, fontWeight: 600, color: "#f8fafc" }}>
                {loading
                  ? "Scanning live visual indexes & extracting forensics..."
                  : "Drop an image here or click to upload"}
              </div>
              <div style={{ fontSize: 12, color: "#94a3b8", marginTop: 6 }}>
                JPG, PNG, WebP, GIF (up to 25 MB) · Automatic live Bing Visual Search + CDN Photo ID
                + EXIF/GPS + 16+ pre-filled engines
              </div>
              <label
                onClick={(e) => e.stopPropagation()}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 7,
                  marginTop: 14,
                  padding: "5px 12px",
                  borderRadius: 999,
                  background: "rgba(15,23,42,0.9)",
                  border: "1px solid rgba(148,163,184,0.2)",
                  fontSize: 11.5,
                  color: "#cbd5e1",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  checked={enableRelay}
                  onChange={(e) => setEnableRelay(e.target.checked)}
                />
                <span>
                  Auto-prepare 60-min link so Google Lens, Yandex, TinEye &amp; ImgOps pre-fill in 1
                  click
                </span>
              </label>
            </div>
          ) : (
            <form
              onSubmit={handleUrlSearch}
              style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}
            >
              <input
                type="url"
                placeholder="Paste direct public image URL (https://.../photo.jpg)"
                value={imageUrl}
                onChange={(e) => setImageUrl(e.target.value)}
                style={{
                  flex: 1,
                  minWidth: 260,
                  padding: "10px 14px",
                  borderRadius: 8,
                  border: "1px solid rgba(148,163,184,0.25)",
                  background: "rgba(2,6,23,0.7)",
                  color: "#f8fafc",
                  fontSize: 13,
                }}
                required
              />
              <button
                type="submit"
                disabled={loading}
                style={{
                  padding: "10px 18px",
                  borderRadius: 8,
                  border: "none",
                  background: "linear-gradient(135deg, #14b8a6, #0d9488)",
                  color: "#042f2e",
                  fontWeight: 700,
                  fontSize: 13,
                  cursor: "pointer",
                }}
              >
                {loading ? "Searching..." : "Run Visual Search"}
              </button>
            </form>
          )}
        </div>
      )}

      {error && (
        <div
          style={{
            marginBottom: 16,
            padding: "10px 14px",
            borderRadius: 9,
            background: "rgba(239,68,68,0.12)",
            border: "1px solid rgba(239,68,68,0.35)",
            color: "#fca5a5",
            fontSize: 12.5,
          }}
        >
          {error}
        </div>
      )}

      {/* Loading Indicator when replacing an existing image */}
      {loading && hasResult && (
        <div
          style={{
            marginBottom: 16,
            padding: "12px 16px",
            borderRadius: 10,
            background: "rgba(45,212,191,0.08)",
            border: "1px solid rgba(45,212,191,0.28)",
            color: "#5eead4",
            fontSize: 13,
            fontWeight: 600,
          }}
        >
          Running live visual reverse-image search &amp; forensic analysis...
        </div>
      )}

      {/* 2-Column Forensic Studio Workspace */}
      {hasResult && (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "minmax(280px, 320px) minmax(0, 1fr)",
            gap: 18,
            alignItems: "start",
          }}
        >
          {/* LEFT RAIL: Target Preview + Provenance + Forensics Verdict + Hashes */}
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            {/* Target Image Card */}
            <div
              style={{
                borderRadius: 12,
                overflow: "hidden",
                background: "rgba(15,23,42,0.85)",
                border: "1px solid rgba(148,163,184,0.16)",
              }}
            >
              <div
                style={{
                  background: "rgba(2,6,23,0.85)",
                  padding: 14,
                  display: "flex",
                  justifyContent: "center",
                  alignItems: "center",
                  minHeight: 190,
                }}
              >
                {previewSrc && (
                  <img
                    src={previewSrc}
                    alt="Target"
                    style={{
                      maxWidth: "100%",
                      maxHeight: 240,
                      borderRadius: 8,
                      objectFit: "contain",
                      boxShadow: "0 8px 24px rgba(0,0,0,0.45)",
                    }}
                  />
                )}
              </div>

              <div style={{ padding: "12px 14px", borderTop: "1px solid rgba(148,163,184,0.12)" }}>
                <div
                  style={{
                    fontSize: 12,
                    fontWeight: 600,
                    color: "#e2e8f0",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                  title={uploadRes?.filename || urlRes?.image_url || ""}
                >
                  {uploadRes?.filename || "Remote Image URL"}
                </div>

                <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 8 }}>
                  {Boolean(meta.width && meta.height) && (
                    <span
                      style={{
                        fontSize: 10.5,
                        padding: "2px 7px",
                        borderRadius: 5,
                        background: "rgba(148,163,184,0.12)",
                        color: "#cbd5e1",
                        fontFamily: "var(--mono)",
                      }}
                    >
                      {String(meta.width)}×{String(meta.height)}
                    </span>
                  )}
                  {uploadRes && (
                    <span
                      style={{
                        fontSize: 10.5,
                        padding: "2px 7px",
                        borderRadius: 5,
                        background: "rgba(148,163,184,0.12)",
                        color: "#cbd5e1",
                        fontFamily: "var(--mono)",
                      }}
                    >
                      {(uploadRes.size_bytes / 1024).toFixed(1)} KB
                    </span>
                  )}
                  {Boolean(meta.format) && (
                    <span
                      style={{
                        fontSize: 10.5,
                        padding: "2px 7px",
                        borderRadius: 5,
                        background: "rgba(45,212,191,0.12)",
                        color: "#5eead4",
                        fontFamily: "var(--mono)",
                      }}
                    >
                      {String(meta.format)}
                    </span>
                  )}
                </div>

                {detectedSubject && (
                  <div
                    style={{
                      marginTop: 10,
                      padding: "7px 10px",
                      borderRadius: 7,
                      background: "rgba(56,189,248,0.1)",
                      border: "1px solid rgba(56,189,248,0.28)",
                      fontSize: 11.5,
                      color: "#bae6fd",
                    }}
                  >
                    <span style={{ color: "#38bdf8", fontWeight: 700 }}>Detected Subject: </span>
                    {detectedSubject}
                  </div>
                )}
              </div>
            </div>

            {/* Platform Provenance Card (e.g. Facebook Photo ID) */}
            {uploadRes?.provenance?.platform && (
              <div
                style={{
                  padding: 14,
                  borderRadius: 12,
                  background: "rgba(45,212,191,0.08)",
                  border: "1px solid rgba(45,212,191,0.32)",
                }}
              >
                <div
                  style={{
                    fontSize: 10,
                    fontWeight: 700,
                    textTransform: "uppercase",
                    letterSpacing: "0.06em",
                    color: "#2dd4bf",
                  }}
                >
                  Platform Origin Detected
                </div>
                <div style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", marginTop: 4 }}>
                  {uploadRes.provenance.platform}
                </div>
                {uploadRes.provenance.photo_id && (
                  <div
                    style={{
                      fontSize: 11.5,
                      color: "#cbd5e1",
                      marginTop: 4,
                      fontFamily: "var(--mono)",
                    }}
                  >
                    ID: {uploadRes.provenance.photo_id}
                  </div>
                )}
                {uploadRes.provenance.detail && (
                  <div style={{ fontSize: 11.5, color: "#94a3b8", marginTop: 4, lineHeight: 1.45 }}>
                    {uploadRes.provenance.detail}
                  </div>
                )}
                {uploadRes.provenance.direct_url && (
                  <a
                    href={uploadRes.provenance.direct_url}
                    target="_blank"
                    rel="noreferrer"
                    style={{
                      display: "inline-block",
                      marginTop: 10,
                      padding: "6px 12px",
                      borderRadius: 7,
                      background: "#14b8a6",
                      color: "#042f2e",
                      fontSize: 12,
                      fontWeight: 700,
                      textDecoration: "none",
                    }}
                  >
                    Open Original Post / Photo ↗
                  </a>
                )}
              </div>
            )}

            {/* Quick Forensic Summary + Hashes */}
            {uploadRes && (
              <div
                style={{
                  padding: 14,
                  borderRadius: 12,
                  background: "rgba(15,23,42,0.85)",
                  border: "1px solid rgba(148,163,184,0.16)",
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    marginBottom: 10,
                  }}
                >
                  <span style={{ fontSize: 11.5, fontWeight: 700, color: "#e2e8f0" }}>
                    Forensic Fingerprints
                  </span>
                  <span
                    style={{
                      fontSize: 10,
                      fontWeight: 700,
                      padding: "2px 7px",
                      borderRadius: 999,
                      background:
                        tampering?.risk_level && tampering.risk_level !== "low"
                          ? "rgba(245,158,11,0.16)"
                          : "rgba(16,185,129,0.14)",
                      color:
                        tampering?.risk_level && tampering.risk_level !== "low"
                          ? "#fbbf24"
                          : "#34d399",
                    }}
                  >
                    {tampering?.risk_level ? `RISK: ${tampering.risk_level.toUpperCase()}` : "CLEAN"}
                  </span>
                </div>

                {[
                  { k: "dHash", v: uploadRes.hashes.dhash || "N/A" },
                  { k: "SHA-256", v: uploadRes.hashes.sha256 },
                  { k: "SHA-1", v: uploadRes.hashes.sha1 },
                ].map((row) => (
                  <div
                    key={row.k}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      padding: "6px 0",
                      borderTop: "1px solid rgba(148,163,184,0.1)",
                    }}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontSize: 10, color: "#64748b", fontWeight: 600 }}>
                        {row.k}
                      </div>
                      <div
                        style={{
                          fontSize: 11,
                          fontFamily: "var(--mono)",
                          color: "#cbd5e1",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {row.v}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => copyText(row.k, row.v)}
                      style={{
                        flexShrink: 0,
                        padding: "3px 8px",
                        borderRadius: 5,
                        border: "1px solid rgba(148,163,184,0.22)",
                        background: "rgba(2,6,23,0.6)",
                        color: copiedKey === row.k ? "#34d399" : "#94a3b8",
                        fontSize: 10.5,
                        cursor: "pointer",
                      }}
                    >
                      {copiedKey === row.k ? "Copied" : "Copy"}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* RIGHT MAIN STAGE: Tabbed Results */}
          <div
            style={{
              borderRadius: 12,
              background: "rgba(15,23,42,0.82)",
              border: "1px solid rgba(148,163,184,0.16)",
              overflow: "hidden",
            }}
          >
            {/* Stage Tab Bar */}
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                gap: 10,
                padding: "10px 16px",
                background: "rgba(2,6,23,0.55)",
                borderBottom: "1px solid rgba(148,163,184,0.14)",
              }}
            >
              <div style={{ display: "flex", gap: 6 }}>
                {[
                  {
                    id: "matches" as const,
                    label: "Live Visual Matches",
                    badge: allVisualMatches.length,
                  },
                  {
                    id: "engines" as const,
                    label: "Reverse Engines",
                    badge: Object.keys(engines).length,
                  },
                  ...(uploadRes
                    ? [
                        {
                          id: "forensics" as const,
                          label: "EXIF & Forensics",
                          badge: Object.keys(exif).length,
                        },
                      ]
                    : []),
                ].map((t) => {
                  const active = activeTab === t.id;
                  return (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => setActiveTab(t.id)}
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 7,
                        padding: "7px 13px",
                        borderRadius: 8,
                        border: active
                          ? "1px solid rgba(45,212,191,0.38)"
                          : "1px solid transparent",
                        background: active ? "rgba(45,212,191,0.14)" : "transparent",
                        color: active ? "#5eead4" : "#94a3b8",
                        fontSize: 12.5,
                        fontWeight: 600,
                        cursor: "pointer",
                      }}
                    >
                      <span>{t.label}</span>
                      <span
                        style={{
                          fontSize: 10.5,
                          padding: "1px 6px",
                          borderRadius: 999,
                          background: active ? "rgba(45,212,191,0.22)" : "rgba(148,163,184,0.14)",
                          color: active ? "#2dd4bf" : "#cbd5e1",
                          fontFamily: "var(--mono)",
                        }}
                      >
                        {t.badge}
                      </span>
                    </button>
                  );
                })}
              </div>

              <button
                type="button"
                onClick={launchTopEngines}
                style={{
                  padding: "6px 12px",
                  borderRadius: 7,
                  border: "1px solid rgba(56,189,248,0.35)",
                  background: "rgba(56,189,248,0.12)",
                  color: "#7dd3fc",
                  fontSize: 11.5,
                  fontWeight: 600,
                  cursor: "pointer",
                }}
              >
                Open Top 4 Engines ↗
              </button>
            </div>

            {/* TAB 1: LIVE VISUAL MATCHES */}
            {activeTab === "matches" && (
              <div style={{ padding: 16 }}>
                {/* Filter Strip */}
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    flexWrap: "wrap",
                    gap: 8,
                    marginBottom: 14,
                  }}
                >
                  <div style={{ display: "flex", gap: 6 }}>
                    {[
                      { id: "all" as const, label: `All (${allVisualMatches.length})` },
                      { id: "exact" as const, label: `Exact Pages (${exactCount})` },
                      { id: "similar" as const, label: `Visually Similar (${similarCount})` },
                    ].map((pill) => (
                      <button
                        key={pill.id}
                        type="button"
                        onClick={() => setMatchFilter(pill.id)}
                        style={{
                          padding: "4px 10px",
                          borderRadius: 999,
                          border:
                            matchFilter === pill.id
                              ? "1px solid rgba(45,212,191,0.4)"
                              : "1px solid rgba(148,163,184,0.2)",
                          background:
                            matchFilter === pill.id
                              ? "rgba(45,212,191,0.14)"
                              : "rgba(2,6,23,0.4)",
                          color: matchFilter === pill.id ? "#5eead4" : "#94a3b8",
                          fontSize: 11.5,
                          fontWeight: 600,
                          cursor: "pointer",
                        }}
                      >
                        {pill.label}
                      </button>
                    ))}
                  </div>
                  <span style={{ fontSize: 11, color: "#64748b" }}>
                    Powered by Live Bing Visual Index · Wikimedia SHA-1 · BYOK Google Lens
                  </span>
                </div>

                {filteredMatches.length === 0 ? (
                  <div
                    style={{
                      padding: "36px 20px",
                      textAlign: "center",
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.45)",
                      border: "1px dashed rgba(148,163,184,0.2)",
                    }}
                  >
                    <div style={{ fontSize: 14, fontWeight: 600, color: "#e2e8f0" }}>
                      No direct public web copies indexed on Bing Visual for this photo
                    </div>
                    <div style={{ fontSize: 12, color: "#94a3b8", marginTop: 6 }}>
                      Social platforms (Instagram, Facebook, TikTok) often restrict crawlers. Click
                      below to run this exact photo on{" "}
                      <strong style={{ color: "#5eead4" }}>Yandex Images</strong>,{" "}
                      <strong style={{ color: "#38bdf8" }}>Google Lens</strong>, or{" "}
                      <strong style={{ color: "#f472b6" }}>FaceCheck / PimEyes</strong>.
                    </div>
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "center",
                        gap: 8,
                        marginTop: 14,
                        flexWrap: "wrap",
                      }}
                    >
                      {["yandex_images", "google_lens", "tineye", "imgops_20_engines"].map(
                        (k) =>
                          engines[k] && (
                            <a
                              key={k}
                              href={engines[k]}
                              target="_blank"
                              rel="noreferrer"
                              style={{
                                padding: "7px 14px",
                                borderRadius: 8,
                                background: "rgba(45,212,191,0.14)",
                                border: "1px solid rgba(45,212,191,0.35)",
                                color: "#5eead4",
                                fontSize: 12,
                                fontWeight: 600,
                                textDecoration: "none",
                              }}
                            >
                              Search on {ENGINE_CATALOG[k]?.label || k} ↗
                            </a>
                          )
                      )}
                    </div>
                  </div>
                ) : (
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(auto-fill, minmax(290px, 1fr))",
                      gap: 12,
                    }}
                  >
                    {filteredMatches.map((m, idx) => (
                      <a
                        key={`${m.url}-${idx}`}
                        href={m.url}
                        target="_blank"
                        rel="noreferrer"
                        style={{
                          display: "flex",
                          gap: 12,
                          padding: 11,
                          borderRadius: 10,
                          background: "rgba(2,6,23,0.6)",
                          border: "1px solid rgba(148,163,184,0.15)",
                          textDecoration: "none",
                          color: "inherit",
                          transition: "border-color 0.15s ease",
                        }}
                      >
                        <div
                          style={{
                            width: 68,
                            height: 68,
                            borderRadius: 8,
                            overflow: "hidden",
                            flexShrink: 0,
                            background: "rgba(15,23,42,0.9)",
                            border: "1px solid rgba(148,163,184,0.14)",
                            display: "grid",
                            placeItems: "center",
                          }}
                        >
                          {m.thumbnail ? (
                            <img
                              src={m.thumbnail}
                              alt=""
                              loading="lazy"
                              style={{ width: "100%", height: "100%", objectFit: "cover" }}
                            />
                          ) : (
                            <span style={{ fontSize: 18, color: "#475569" }}>⌕</span>
                          )}
                        </div>

                        <div
                          style={{
                            minWidth: 0,
                            flex: 1,
                            display: "flex",
                            flexDirection: "column",
                            justifyContent: "space-between",
                          }}
                        >
                          <div>
                            <div
                              style={{
                                display: "flex",
                                alignItems: "center",
                                gap: 6,
                                marginBottom: 4,
                              }}
                            >
                              <span
                                style={{
                                  fontSize: 9.5,
                                  fontWeight: 700,
                                  textTransform: "uppercase",
                                  padding: "1px 6px",
                                  borderRadius: 4,
                                  background:
                                    m.match_type === "exact"
                                      ? "rgba(16,185,129,0.16)"
                                      : "rgba(56,189,248,0.14)",
                                  color: m.match_type === "exact" ? "#34d399" : "#38bdf8",
                                }}
                              >
                                {m.match_type === "exact" ? "Exact Page" : "Similar"}
                              </span>
                              <span
                                style={{
                                  fontSize: 10.5,
                                  color: "#94a3b8",
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                {m.domain || m.source}
                              </span>
                            </div>
                            <div
                              style={{
                                fontSize: 12.5,
                                fontWeight: 600,
                                color: "#f1f5f9",
                                lineHeight: 1.35,
                                display: "-webkit-box",
                                WebkitLineClamp: 2,
                                WebkitBoxOrient: "vertical",
                                overflow: "hidden",
                              }}
                            >
                              {m.title}
                            </div>
                          </div>

                          <div
                            style={{
                              display: "flex",
                              justifyContent: "space-between",
                              alignItems: "center",
                              marginTop: 6,
                              fontSize: 10.5,
                              color: "#64748b",
                            }}
                          >
                            <span>{m.date_published || m.source}</span>
                            <span style={{ color: "#2dd4bf", fontWeight: 600 }}>Open ↗</span>
                          </div>
                        </div>
                      </a>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* TAB 2: 16+ REVERSE ENGINES */}
            {activeTab === "engines" && (
              <div style={{ padding: 16 }}>
                <div
                  style={{
                    marginBottom: 14,
                    padding: "9px 12px",
                    borderRadius: 8,
                    background: isPreFilled
                      ? "rgba(16,185,129,0.08)"
                      : "rgba(148,163,184,0.08)",
                    border: `1px solid ${isPreFilled ? "rgba(16,185,129,0.28)" : "rgba(148,163,184,0.18)"}`,
                    fontSize: 12,
                    color: isPreFilled ? "#6ee7b7" : "#cbd5e1",
                  }}
                >
                  {isPreFilled
                    ? "Ready: Every engine below is pre-filled with this exact image — click any card to view matches immediately."
                    : "Manual mode: Public relay is disabled, so engine links open their upload pages."}
                </div>

                {(
                  [
                    { key: "web_social", title: "Web, Social Media & Meta-Aggregators" },
                    { key: "face_identity", title: "Face & Identity Recognition" },
                    { key: "art_archives", title: "Artwork, Anime, Reddit & Regional Indexes" },
                  ] as const
                ).map((section) => {
                  const items = Object.entries(engines).filter(
                    ([k]) => (ENGINE_CATALOG[k]?.group || "web_social") === section.key
                  );
                  if (items.length === 0) return null;
                  return (
                    <div key={section.key} style={{ marginBottom: 18 }}>
                      <div
                        style={{
                          fontSize: 11,
                          fontWeight: 700,
                          textTransform: "uppercase",
                          letterSpacing: "0.06em",
                          color: "#94a3b8",
                          marginBottom: 8,
                        }}
                      >
                        {section.title}
                      </div>
                      <div
                        style={{
                          display: "grid",
                          gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))",
                          gap: 10,
                        }}
                      >
                        {items.map(([key, url]) => {
                          const info = ENGINE_CATALOG[key] || {
                            label: key.replace(/_/g, " "),
                            desc: "Reverse visual search engine",
                            accent: "#38bdf8",
                          };
                          return (
                            <a
                              key={key}
                              href={url}
                              target="_blank"
                              rel="noreferrer"
                              style={{
                                display: "block",
                                padding: "11px 13px",
                                borderRadius: 9,
                                background: "rgba(2,6,23,0.58)",
                                border: "1px solid rgba(148,163,184,0.16)",
                                textDecoration: "none",
                              }}
                            >
                              <div
                                style={{
                                  display: "flex",
                                  justifyContent: "space-between",
                                  alignItems: "center",
                                }}
                              >
                                <span style={{ fontSize: 13, fontWeight: 700, color: "#f8fafc" }}>
                                  {info.label}
                                </span>
                                <span style={{ fontSize: 11, fontWeight: 700, color: info.accent }}>
                                  Search ↗
                                </span>
                              </div>
                              <div
                                style={{
                                  fontSize: 11,
                                  color: "#94a3b8",
                                  marginTop: 4,
                                  lineHeight: 1.4,
                                }}
                              >
                                {info.desc}
                              </div>
                            </a>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* TAB 3: EXIF & FORENSICS */}
            {activeTab === "forensics" && uploadRes && (
              <div style={{ padding: 16 }}>
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                    gap: 12,
                    marginBottom: 16,
                  }}
                >
                  <div
                    style={{
                      padding: 12,
                      borderRadius: 9,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.15)",
                    }}
                  >
                    <div style={{ fontSize: 10.5, color: "#64748b", fontWeight: 700 }}>
                      TAMPERING / EDITING CHECK
                    </div>
                    <div style={{ fontSize: 14, fontWeight: 700, color: "#f8fafc", marginTop: 4 }}>
                      {tampering?.risk_level
                        ? `${tampering.risk_level.toUpperCase()} Risk`
                        : "No tampering indicators"}
                    </div>
                    {tampering?.signals && tampering.signals.length > 0 && (
                      <ul
                        style={{
                          margin: "6px 0 0",
                          paddingLeft: 16,
                          fontSize: 11.5,
                          color: "#fbbf24",
                        }}
                      >
                        {tampering.signals.map((s, i) => (
                          <li key={i}>{s}</li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div
                    style={{
                      padding: 12,
                      borderRadius: 9,
                      background: "rgba(2,6,23,0.55)",
                      border: "1px solid rgba(148,163,184,0.15)",
                    }}
                  >
                    <div style={{ fontSize: 10.5, color: "#64748b", fontWeight: 700 }}>
                      GPS GEOLOCATION
                    </div>
                    {gps && typeof gps.lat === "number" && typeof gps.lon === "number" ? (
                      <>
                        <div
                          style={{
                            fontSize: 13,
                            fontFamily: "var(--mono)",
                            color: "#5eead4",
                            marginTop: 4,
                          }}
                        >
                          {gps.lat.toFixed(6)}, {gps.lon.toFixed(6)}
                        </div>
                        <a
                          href={`https://www.google.com/maps?q=${gps.lat},${gps.lon}`}
                          target="_blank"
                          rel="noreferrer"
                          style={{
                            display: "inline-block",
                            marginTop: 6,
                            fontSize: 11.5,
                            color: "#38bdf8",
                          }}
                        >
                          Open on Google Maps ↗
                        </a>
                      </>
                    ) : (
                      <div style={{ fontSize: 12.5, color: "#94a3b8", marginTop: 4 }}>
                        No GPS coordinates embedded (stripped by social platforms)
                      </div>
                    )}
                  </div>
                </div>

                {/* Embedded Interactive OpenStreetMap GPS Map when GPS coordinates exist */}
                {gps && typeof gps.lat === "number" && typeof gps.lon === "number" && (
                  <div
                    style={{
                      marginBottom: 16,
                      borderRadius: 10,
                      overflow: "hidden",
                      border: "1px solid rgba(45,212,191,0.32)",
                      background: "rgba(2,6,23,0.7)",
                    }}
                  >
                    <div
                      style={{
                        padding: "8px 12px",
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        fontSize: 11,
                        fontWeight: 700,
                        color: "#5eead4",
                        borderBottom: "1px solid rgba(148,163,184,0.14)",
                      }}
                    >
                      <span>INTERACTIVE EXIF GPS LOCATION MAP</span>
                      <span style={{ fontFamily: "var(--mono)" }}>
                        {gps.lat.toFixed(5)}, {gps.lon.toFixed(5)}
                      </span>
                    </div>
                    <iframe
                      title="EXIF GPS Map"
                      src={`https://www.openstreetmap.org/export/embed.html?bbox=${gps.lon - 0.012},${gps.lat - 0.012},${gps.lon + 0.012},${gps.lat + 0.012}&layer=mapnik&marker=${gps.lat},${gps.lon}`}
                      style={{ width: "100%", height: 240, border: "none", display: "block" }}
                      loading="lazy"
                    />
                  </div>
                )}

                {/* ELA Tampering Heatmap Side-by-Side Viewer */}
                {uploadRes.ela_heatmap?.data_url && (
                  <div
                    style={{
                      marginBottom: 16,
                      padding: 14,
                      borderRadius: 10,
                      background: "rgba(2,6,23,0.62)",
                      border: "1px solid rgba(148,163,184,0.18)",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        flexWrap: "wrap",
                        gap: 8,
                        marginBottom: 10,
                      }}
                    >
                      <div>
                        <div style={{ fontSize: 11, fontWeight: 700, color: "#38bdf8" }}>
                          ERROR LEVEL ANALYSIS (ELA) TAMPERING HEATMAP
                        </div>
                        <div style={{ fontSize: 11.5, color: "#94a3b8", marginTop: 2 }}>
                          {uploadRes.ela_heatmap.note}
                        </div>
                      </div>
                      <div style={{ display: "flex", gap: 6 }}>
                        <span
                          style={{
                            fontSize: 10.5,
                            fontFamily: "var(--mono)",
                            padding: "3px 8px",
                            borderRadius: 999,
                            background: "rgba(56,189,248,0.12)",
                            color: "#7dd3fc",
                          }}
                        >
                          Mean Diff: {uploadRes.ela_heatmap.mean_diff}
                        </span>
                        <span
                          style={{
                            fontSize: 10.5,
                            fontFamily: "var(--mono)",
                            padding: "3px 8px",
                            borderRadius: 999,
                            background:
                              uploadRes.ela_heatmap.verdict === "elevated_variance"
                                ? "rgba(245,158,11,0.18)"
                                : "rgba(16,185,129,0.14)",
                            color:
                              uploadRes.ela_heatmap.verdict === "elevated_variance"
                                ? "#fbbf24"
                                : "#34d399",
                          }}
                        >
                          Max Diff: {uploadRes.ela_heatmap.max_diff}
                        </span>
                      </div>
                    </div>

                    <div
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                        gap: 12,
                      }}
                    >
                      <div style={{ textAlign: "center" }}>
                        <div style={{ fontSize: 10.5, color: "#64748b", marginBottom: 6 }}>
                          ORIGINAL IMAGE
                        </div>
                        {previewSrc && (
                          <img
                            src={previewSrc}
                            alt="Original"
                            style={{
                              maxWidth: "100%",
                              maxHeight: 220,
                              borderRadius: 8,
                              objectFit: "contain",
                              border: "1px solid rgba(148,163,184,0.16)",
                            }}
                          />
                        )}
                      </div>
                      <div style={{ textAlign: "center" }}>
                        <div style={{ fontSize: 10.5, color: "#38bdf8", marginBottom: 6 }}>
                          ELA 90% RE-COMPRESSION HEATMAP (BRIGHT = HIGHER VARIANCE)
                        </div>
                        <img
                          src={uploadRes.ela_heatmap.data_url}
                          alt="ELA Heatmap"
                          style={{
                            maxWidth: "100%",
                            maxHeight: 220,
                            borderRadius: 8,
                            objectFit: "contain",
                            border: "1px solid rgba(56,189,248,0.32)",
                            background: "#000",
                          }}
                        />
                      </div>
                    </div>
                  </div>
                )}

                <div
                  style={{
                    fontSize: 11,
                    fontWeight: 700,
                    textTransform: "uppercase",
                    letterSpacing: "0.06em",
                    color: "#94a3b8",
                    marginBottom: 8,
                  }}
                >
                  Embedded EXIF Metadata ({Object.keys(exif).length} fields)
                </div>

                {Object.keys(exif).length === 0 ? (
                  <div
                    style={{
                      padding: 16,
                      borderRadius: 8,
                      background: "rgba(2,6,23,0.45)",
                      fontSize: 12,
                      color: "#94a3b8",
                    }}
                  >
                    No EXIF metadata found. Social media networks (Facebook, Instagram, WhatsApp,
                    Pinterest) automatically strip camera EXIF headers on upload.
                  </div>
                ) : (
                  <div
                    style={{
                      display: "grid",
                      gridTemplateColumns: "repeat(auto-fill, minmax(240px, 1fr))",
                      gap: 8,
                    }}
                  >
                    {Object.entries(exif).map(([k, v]) => (
                      <div
                        key={k}
                        style={{
                          padding: "8px 10px",
                          borderRadius: 7,
                          background: "rgba(2,6,23,0.55)",
                          border: "1px solid rgba(148,163,184,0.12)",
                        }}
                      >
                        <div style={{ fontSize: 10, color: "#64748b", fontWeight: 600 }}>{k}</div>
                        <div
                          style={{
                            fontSize: 12,
                            color: "#e2e8f0",
                            marginTop: 2,
                            wordBreak: "break-word",
                          }}
                        >
                          {String(v)}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
