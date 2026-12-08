import React, { useRef, useState } from "react";
import { api } from "../api/client";
import { Icon } from "../components/Icons";

interface ImageOsintPageProps {
  onToast: (msg: string) => void;
}

const ENGINE_META: Record<string, { label: string; desc: string; color: string }> = {
  google_lens: {
    label: "Google Lens",
    desc: "Web pages, social profiles, landmarks & exact visual matches",
    color: "#38bdf8",
  },
  yandex: {
    label: "Yandex Images",
    desc: "Strongest face, avatar & cross-web visual matching engine",
    color: "#f87171",
  },
  yandex_images: {
    label: "Yandex Images",
    desc: "Strongest face, avatar & cross-web visual matching engine",
    color: "#f87171",
  },
  bing: {
    label: "Bing Visual Search",
    desc: "Microsoft web index & visually similar pages",
    color: "#2dd4bf",
  },
  bing_visual: {
    label: "Bing Visual Search",
    desc: "Microsoft web index & visually similar pages",
    color: "#2dd4bf",
  },
  tineye: {
    label: "TinEye",
    desc: "Oldest indexed occurrence & image modification history",
    color: "#a78bfa",
  },
  saucenao: {
    label: "SauceNAO",
    desc: "Artwork, avatars, illustrations & social media uploads",
    color: "#f59e0b",
  },
  baidu_image: {
    label: "Baidu Visual",
    desc: "Asia-Pacific & global web image index",
    color: "#60a5fa",
  },
};

export function ImageOsintPage({ onToast }: ImageOsintPageProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [mode, setMode] = useState<"upload" | "url">("upload");
  const [imageUrl, setImageUrl] = useState("");
  const [runSerpApi, setRunSerpApi] = useState(true);
  const [previewSrc, setPreviewSrc] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [dragOver, setDragOver] = useState(false);

  const [uploadRes, setUploadRes] = useState<{
    filename: string;
    size_bytes: number;
    hashes: { sha256: string; sha1: string; md5: string; dhash?: string | null };
    metadata: Record<string, unknown>;
    wikimedia_matches: Array<{ title: string; url: string; image_url: string; timestamp: string }>;
    upload_engines: Record<string, string>;
  } | null>(null);

  const [forensicsRes, setForensicsRes] = useState<Record<string, unknown> | null>(null);

  const [urlRes, setUrlRes] = useState<{
    image_url: string;
    reverse_search_links: Record<string, string>;
    serpapi?: {
      configured?: boolean;
      reason?: string;
      visual_matches?: Array<{ title?: string; source?: string; link?: string; thumbnail?: string }>;
      matches?: Array<{ title?: string; source?: string; link?: string; thumbnail?: string }>;
    } | null;
  } | null>(null);

  const handleFileSelected = async (file: File) => {
    if (!file.type.startsWith("image/")) {
      onToast("Please select a valid image file (JPG, PNG, WebP, GIF)");
      return;
    }
    setPreviewSrc(URL.createObjectURL(file));
    setUploadRes(null);
    setForensicsRes(null);
    setUrlRes(null);
    setBusy(true);
    try {
      const [up, foren] = await Promise.all([
        api.analytics.reverseImageUpload(file),
        api.geoint.mediaForensics(file).catch(() => null),
      ]);
      setUploadRes(up);
      if (foren) setForensicsRes(foren as Record<string, unknown>);
      onToast(
        up.wikimedia_matches.length > 0
          ? `Image analyzed — ${up.wikimedia_matches.length} exact Wikimedia match(es) found!`
          : "Image analyzed — EXIF, GPS, hashes & reverse search engines ready"
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Image analysis failed");
    } finally {
      setBusy(false);
    }
  };

  const handleUrlSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = imageUrl.trim();
    if (!clean.startsWith("http://") && !clean.startsWith("https://")) {
      onToast("Enter a valid public image URL starting with https://");
      return;
    }
    setPreviewSrc(clean);
    setUploadRes(null);
    setForensicsRes(null);
    setUrlRes(null);
    setBusy(true);
    try {
      const res = await api.analytics.reverseImageSearch(clean, runSerpApi);
      setUrlRes(res);
      const count = res.serpapi?.visual_matches?.length || 0;
      onToast(
        count > 0
          ? `Reverse search found ${count} live visual match(es)!`
          : "Reverse image search links generated across all visual engines"
      );
    } catch (err) {
      onToast(err instanceof Error ? err.message : "Reverse image search failed");
    } finally {
      setBusy(false);
    }
  };

  const exifObj = (uploadRes?.metadata?.exif || forensicsRes?.exif || {}) as Record<string, unknown>;
  const gpsLat =
    typeof uploadRes?.metadata?.gps_lat === "number"
      ? uploadRes.metadata.gps_lat
      : typeof (forensicsRes?.gps as Record<string, unknown> | undefined)?.lat === "number"
        ? ((forensicsRes?.gps as Record<string, unknown>).lat as number)
        : null;
  const gpsLon =
    typeof uploadRes?.metadata?.gps_lon === "number"
      ? uploadRes.metadata.gps_lon
      : typeof (forensicsRes?.gps as Record<string, unknown> | undefined)?.lon === "number"
        ? ((forensicsRes?.gps as Record<string, unknown>).lon as number)
        : null;

  const activeEngines = urlRes?.reverse_search_links || uploadRes?.upload_engines || null;

  return (
    <section className="view on" id="v-images">
      <div className="ph2">
        <div>
          <span className="lbl" style={{ color: "var(--ac)" }}>
            VISUAL OSINT · REVERSE IMAGE SEARCH &amp; MEDIA FORENSICS
          </span>
          <h1 style={{ marginTop: 8 }}>
            Trace any image.{" "}
            <span style={{ color: "var(--ac)" }}>Find every appearance.</span>
          </h1>
          <p>
            Upload a photo from your device or paste an image URL to extract EXIF camera metadata,
            GPS coordinates, perceptual dHash/SHA-256 fingerprints, live Wikimedia/Google Lens
            matches, and 1-click reverse search across Google Lens, Yandex, Bing, TinEye &amp; SauceNAO.
          </p>
        </div>
      </div>

      {/* Mode Switcher & Input Card */}
      <div className="pan" style={{ marginBottom: 22 }}>
        <div className="ph">
          <h3>Image Input</h3>
          <div className="seg" style={{ width: "auto" }}>
            <button
              type="button"
              className={mode === "upload" ? "on" : ""}
              onClick={() => setMode("upload")}
            >
              Upload Photo
            </button>
            <button
              type="button"
              className={mode === "url" ? "on" : ""}
              onClick={() => setMode("url")}
            >
              Image URL
            </button>
          </div>
        </div>

        <div className="pb">
          {mode === "upload" ? (
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragOver(true);
              }}
              onDragLeave={() => setDragOver(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragOver(false);
                const f = e.dataTransfer.files?.[0];
                if (f) void handleFileSelected(f);
              }}
              onClick={() => fileInputRef.current?.click()}
              style={{
                border: `2px dashed ${dragOver ? "var(--ac)" : "var(--line2)"}`,
                borderRadius: 12,
                padding: "36px 24px",
                textAlign: "center",
                cursor: "pointer",
                background: dragOver ? "rgba(45,212,191,0.06)" : "var(--pan2)",
                transition: "all 0.15s",
              }}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept="image/*"
                style={{ display: "none" }}
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void handleFileSelected(f);
                }}
              />
              <div style={{ display: "inline-grid", placeItems: "center", width: 52, height: 52, borderRadius: "50%", background: "rgba(45,212,191,0.12)", color: "var(--ac)", marginBottom: 12 }}>
                <Icon name="image" />
              </div>
              <h3 style={{ fontSize: 17, marginBottom: 6 }}>
                {busy ? "Analyzing image & scanning visual fingerprints..." : "Drop an image here or click to upload"}
              </h3>
              <p className="mut" style={{ fontSize: 13 }}>
                Supports JPG, PNG, WebP, GIF (up to 25 MB) · Extracts EXIF, GPS, dHash, SHA-256, tampering checks &amp; reverse search
              </p>
            </div>
          ) : (
            <form onSubmit={handleUrlSearch} style={{ display: "grid", gap: 12 }}>
              <div className="row" style={{ gap: 10 }}>
                <input
                  className="in"
                  style={{ flex: 1 }}
                  type="url"
                  placeholder="https://example.com/photo.jpg"
                  value={imageUrl}
                  onChange={(e) => setImageUrl(e.target.value)}
                  required
                />
                <button type="submit" className="btn pri" disabled={busy}>
                  {busy ? "Searching..." : "Reverse Search Image"}
                </button>
              </div>
              <label className="row mut" style={{ gap: 8, fontSize: 12.5, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={runSerpApi}
                  onChange={(e) => setRunSerpApi(e.target.checked)}
                />
                Query live Google Lens API automatically when SERPAPI_API_KEY is configured in Vault
              </label>
            </form>
          )}
        </div>
      </div>

      {/* Results Area */}
      {(previewSrc || uploadRes || urlRes) && (
        <div className="g2" style={{ alignItems: "start", gap: 20 }}>
          {/* Left Column: Preview + Forensics */}
          <div style={{ display: "grid", gap: 18 }}>
            {previewSrc && (
              <div className="pan">
                <div className="ph">
                  <h3>Target Image Preview</h3>
                  {uploadRes && (
                    <span className="tag m">
                      {(uploadRes.size_bytes / 1024).toFixed(1)} KB
                    </span>
                  )}
                </div>
                <div className="pb" style={{ textAlign: "center" }}>
                  <img
                    src={previewSrc}
                    alt="Target"
                    style={{
                      maxWidth: "100%",
                      maxHeight: 320,
                      borderRadius: 8,
                      border: "1px solid var(--line)",
                      objectFit: "contain",
                    }}
                  />
                </div>
              </div>
            )}

            {uploadRes && (
              <div className="pan">
                <div className="ph">
                  <h3>Cryptographic &amp; Perceptual Hashes</h3>
                  <span className="tag ok">Forensic ID</span>
                </div>
                <div className="pb">
                  <dl className="kv">
                    <dt>File</dt>
                    <dd className="m">{uploadRes.filename}</dd>
                    {uploadRes.hashes.dhash && (
                      <>
                        <dt>dHash (Visual)</dt>
                        <dd className="m">{uploadRes.hashes.dhash}</dd>
                      </>
                    )}
                    <dt>SHA-256</dt>
                    <dd className="m" style={{ wordBreak: "break-all", fontSize: 11.5 }}>
                      {uploadRes.hashes.sha256}
                    </dd>
                    <dt>SHA-1</dt>
                    <dd className="m" style={{ wordBreak: "break-all", fontSize: 11.5 }}>
                      {uploadRes.hashes.sha1}
                    </dd>
                    <dt>MD5</dt>
                    <dd className="m" style={{ fontSize: 11.5 }}>{uploadRes.hashes.md5}</dd>
                  </dl>
                </div>
              </div>
            )}

            {(gpsLat !== null && gpsLon !== null) && (
              <div className="pan">
                <div className="ph">
                  <h3>Embedded GPS Coordinates Found</h3>
                  <span className="tag warn">Geolocation</span>
                </div>
                <div className="pb" style={{ display: "grid", gap: 10 }}>
                  <div className="m" style={{ fontSize: 14 }}>
                    {gpsLat.toFixed(6)}, {gpsLon.toFixed(6)}
                  </div>
                  <div className="row" style={{ gap: 8 }}>
                    <a
                      href={`https://www.openstreetmap.org/?mlat=${gpsLat}&mlon=${gpsLon}#map=15/${gpsLat}/${gpsLon}`}
                      target="_blank"
                      rel="noreferrer"
                      className="btn sm pri"
                      style={{ textDecoration: "none" }}
                    >
                      OpenStreetMap ↗
                    </a>
                    <a
                      href={`https://www.google.com/maps?q=${gpsLat},${gpsLon}`}
                      target="_blank"
                      rel="noreferrer"
                      className="btn sm"
                      style={{ textDecoration: "none" }}
                    >
                      Google Maps ↗
                    </a>
                  </div>
                </div>
              </div>
            )}

            {Object.keys(exifObj).length > 0 && (
              <div className="pan">
                <div className="ph">
                  <h3>EXIF &amp; Device Metadata</h3>
                  <span className="tag">{Object.keys(exifObj).length} tags</span>
                </div>
                <div className="pb">
                  <dl className="kv">
                    {Object.entries(exifObj)
                      .slice(0, 18)
                      .map(([k, v]) => (
                        <React.Fragment key={k}>
                          <dt>{k}</dt>
                          <dd className="m" style={{ wordBreak: "break-word", fontSize: 12 }}>
                            {typeof v === "object" ? JSON.stringify(v) : String(v)}
                          </dd>
                        </React.Fragment>
                      ))}
                  </dl>
                </div>
              </div>
            )}
          </div>

          {/* Right Column: Reverse Image Search Engines & Live Matches */}
          <div style={{ display: "grid", gap: 18 }}>
            {/* Live SerpAPI Google Lens Matches */}
            {urlRes?.serpapi && (() => {
              const lensMatches = urlRes.serpapi.visual_matches || urlRes.serpapi.matches || [];
              return (
              <div className="pan">
                <div className="ph">
                  <h3>Live Google Lens Matches</h3>
                  <span className={`tag ${lensMatches.length ? "ok" : ""}`}>
                    {lensMatches.length} found
                  </span>
                </div>
                <div className="pb" style={{ display: "grid", gap: 10 }}>
                  {lensMatches.length > 0 ? (
                    lensMatches.map((m, i) => (
                      <a
                        key={i}
                        href={m.link || "#"}
                        target="_blank"
                        rel="noreferrer"
                        style={{
                          display: "flex",
                          gap: 12,
                          alignItems: "center",
                          padding: 10,
                          borderRadius: 8,
                          border: "1px solid var(--line)",
                          background: "var(--pan2)",
                          textDecoration: "none",
                          color: "inherit",
                        }}
                      >
                        {m.thumbnail && (
                          <img
                            src={m.thumbnail}
                            alt=""
                            style={{ width: 52, height: 52, borderRadius: 6, objectFit: "cover", flexShrink: 0 }}
                          />
                        )}
                        <div style={{ minWidth: 0 }}>
                          <b style={{ display: "block", fontSize: 13 }}>{m.title || m.source || "Visual Match"}</b>
                          <div className="m mut" style={{ fontSize: 11.5, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {m.link}
                          </div>
                        </div>
                      </a>
                    ))
                  ) : (
                    <div className="mut" style={{ fontSize: 13 }}>
                      {urlRes.serpapi.reason || "Add SERPAPI_API_KEY in Vault for live inline Google Lens results, or use the direct visual search engines below."}
                    </div>
                  )}
                </div>
              </div>
              );
            })()}

            {/* Live Wikimedia Exact SHA-1 Matches */}
            {uploadRes && uploadRes.wikimedia_matches.length > 0 && (
              <div className="pan">
                <div className="ph">
                  <h3>Exact Wikimedia / Wikipedia Matches</h3>
                  <span className="tag ok">{uploadRes.wikimedia_matches.length} exact</span>
                </div>
                <div className="pb" style={{ display: "grid", gap: 10 }}>
                  {uploadRes.wikimedia_matches.map((wm, idx) => (
                    <a
                      key={idx}
                      href={wm.url}
                      target="_blank"
                      rel="noreferrer"
                      style={{
                        display: "block",
                        padding: 10,
                        borderRadius: 8,
                        border: "1px solid rgba(74,222,128,0.3)",
                        background: "var(--pan2)",
                        textDecoration: "none",
                        color: "inherit",
                      }}
                    >
                      <b style={{ display: "block", fontSize: 13 }}>{wm.title}</b>
                      <div className="m mut" style={{ fontSize: 11.5 }}>{wm.url}</div>
                    </a>
                  ))}
                </div>
              </div>
            )}

            {/* Multi-Engine Reverse Image Launchers */}
            {activeEngines && (
              <div className="pan">
                <div className="ph">
                  <h3>Reverse Image Search Engines</h3>
                  <span className="tag ac">
                    {mode === "url" ? "Direct URL Deep-Links" : "Upload & Match Engines"}
                  </span>
                </div>
                <div className="pb" style={{ display: "grid", gap: 10 }}>
                  {mode === "upload" && (
                    <div className="mut" style={{ fontSize: 12.5, marginBottom: 4 }}>
                      For local files, click any visual search engine below to drop/search the photo across billions of indexed web pages (or switch to the <b>Image URL</b> tab for instant pre-filled deep-links):
                    </div>
                  )}
                  <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))", gap: 10 }}>
                    {Object.entries(activeEngines).map(([key, href]) => {
                      const info = ENGINE_META[key] || {
                        label: key.replace(/_/g, " ").toUpperCase(),
                        desc: "Reverse visual search engine",
                        color: "#2dd4bf",
                      };
                      return (
                        <a
                          key={key}
                          href={href}
                          target="_blank"
                          rel="noreferrer"
                          style={{
                            display: "grid",
                            gap: 6,
                            padding: 12,
                            borderRadius: 10,
                            border: "1px solid var(--line)",
                            borderLeft: `3px solid ${info.color}`,
                            background: "var(--pan2)",
                            textDecoration: "none",
                            color: "inherit",
                          }}
                        >
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                            <b style={{ fontSize: 13.5 }}>{info.label}</b>
                            <span style={{ color: info.color, fontSize: 12 }}>Search ↗</span>
                          </div>
                          <span className="mut" style={{ fontSize: 11.5, lineHeight: 1.4 }}>
                            {info.desc}
                          </span>
                        </a>
                      );
                    })}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
