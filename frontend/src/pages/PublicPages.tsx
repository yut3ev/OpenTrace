import { useEffect, useMemo, useRef, useState } from "react";
import { Icon, LogoMark } from "../components/Icons";
import { RadarSvg, type RadarNode } from "../components/RadarSvg";
import type { PlatformStats, User } from "../types";
import {
  mapToReferenceCategory,
  prefersReducedMotion,
  REFERENCE_CATEGORIES,
} from "../utils/reference";

const CLUSTERS: Array<[string, string]> = [
  ["Social & Dev Footprint", "GitHub, Reddit, GitLab, Mastodon, Medium"],
  ["Email & DNS Telemetry", "Gravatar, OpenPGP, Mail.ru, MX / SPF / DMARC"],
  ["Scholarly & Academia", "ORCID, arXiv, CrossRef, Semantic Scholar"],
  ["Telephony & Carrier", "E.164 parsing, carrier prefixes, national numbering"],
  ["Passive Keyrings & Certs", "OpenPGP keyservers, certificate transparency logs"],
];

export function HomePage({
  user,
  stats,
  onNavigate,
}: {
  user: User | null;
  stats: PlatformStats | null;
  onNavigate: (route: string) => void;
}) {
  const rm = prefersReducedMotion();
  const [clusterIdx, setClusterIdx] = useState(0);
  const [typedText, setTypedText] = useState(rm ? CLUSTERS[0][1] : "");
  const [kpiCount, setKpiCount] = useState(0);
  const [pctCount, setPctCount] = useState(0);
  const rootRef = useRef<HTMLDivElement>(null);

  const activeModules = stats?.total_active_modules ?? 0;
  const manifestSources = stats?.total_manifest_sources ?? 0;

  // Compute live coverage across reference categories from real backend stats
  const coverage = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const c of REFERENCE_CATEGORIES) counts[c.id] = 0;

    const catSource =
      stats?.adapters_by_category && Object.keys(stats.adapters_by_category).length > 0
        ? stats.adapters_by_category
        : stats?.sources_by_category;

    if (catSource && Object.keys(catSource).length > 0) {
      for (const [rawCat, cnt] of Object.entries(catSource)) {
        const mapped = mapToReferenceCategory(rawCat);
        counts[mapped] = (counts[mapped] || 0) + cnt;
      }
    }
    return REFERENCE_CATEGORIES.map((c) => ({
      ...c,
      count: counts[c.id] || 0,
    }));
  }, [stats]);

  const totalCoverage = coverage.reduce((sum, c) => sum + c.count, 0) || activeModules;

  // Typing cluster effect
  useEffect(() => {
    const text = CLUSTERS[clusterIdx][1];
    if (rm) {
      setTypedText(text);
      return;
    }
    let pos = 0;
    setTypedText("");
    const timer = window.setInterval(() => {
      pos += 1;
      setTypedText(text.slice(0, pos));
      if (pos >= text.length) window.clearInterval(timer);
    }, 28);
    return () => window.clearInterval(timer);
  }, [clusterIdx, rm]);

  useEffect(() => {
    if (rm) return;
    const rot = window.setInterval(() => {
      setClusterIdx((prev) => (prev + 1) % CLUSTERS.length);
    }, 4200);
    return () => window.clearInterval(rot);
  }, [rm]);

  // Scroll reveal + KPI count-up
  useEffect(() => {
    const root = rootRef.current;
    if (!root) return;
    const nodes = [...root.querySelectorAll(".rv")];
    if (rm) {
      nodes.forEach((n) => n.classList.add("vis"));
      setKpiCount(activeModules);
      setPctCount(100);
      return;
    }

    const animateKpi = () => {
      const start = performance.now();
      const targetMods = activeModules;
      const step = (now: number) => {
        const p = Math.min(1, (now - start) / 1100);
        const eased = 1 - Math.pow(1 - p, 3);
        setKpiCount(Math.round(targetMods * eased));
        setPctCount(Math.round(100 * eased));
        if (p < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    };

    const obs = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (!e.isIntersecting) continue;
          obs.unobserve(e.target);
          e.target.classList.add("vis");
          if (e.target.classList.contains("kp")) {
            animateKpi();
          }
        }
      },
      { threshold: 0.15 }
    );
    nodes.forEach((n) => obs.observe(n));
    return () => obs.disconnect();
  }, [activeModules, rm]);

  const radarNodes: RadarNode[] = [
    { x: 110, y: 105, c: "#2dd4bf", t: "Social & Dev Footprint", u: "Social & Code" },
    { x: 530, y: 105, c: "#60a5fa", t: "Email & DNS Telemetry", u: "Mail & Records" },
    { x: 100, y: 370, c: "#a78bfa", t: "Scholarly & Academia", u: "Publications" },
    { x: 540, y: 370, c: "#f5a524", t: "Telephony & Carrier", u: "E.164 Specs" },
    { x: 320, y: 440, c: "#4ade80", t: "Passive Keyrings & Certs", u: "Public Crypto" },
  ];

  const userName = user ? user.name || user.email.split("@")[0] : "";

  return (
    <section className="page on" id="p-home" ref={rootRef}>
      <div className="cw">
        <div className="h2">
          <div>
            <div className="herologo">
              <LogoMark width={84} height={84} viewBox="0 0 104 104" />
              <b>
                OpenTrace <em>OSINT</em>
              </b>
            </div>
            <p>
              Interrogate {activeModules > 0 ? `${activeModules.toLocaleString()}` : "1,180+"} public
              intelligence adapters simultaneously. Discover digital footprints across social
              networks, developer hubs, telephony registries, and scholarly archives—with strictly
              zero paid API keys or recurring subscriptions.
            </p>
            <div className="row" style={{ marginTop: 32 }}>
              <button
                type="button"
                className="btn pri"
                style={{ padding: "15px 24px", fontSize: 15 }}
                onClick={() => onNavigate(user ? "app/console" : "login")}
              >
                <Icon name="search" /> Launch Search Console
              </button>
              <span className={`tag ${user ? "ok" : ""}`} id="sess">
                {user ? `Active session: ${userName}` : "Not signed in"}
              </span>
            </div>
            <div className="trust">
              <span>
                <Icon name="check" /> 100% Free Public Sources
              </span>
              <span>
                <Icon name="shield" /> Strict Anti-SSRF Safe
              </span>
              <span>
                <Icon name="lock" /> Isolated Tenant Storage
              </span>
            </div>
          </div>

          <div className="pn-pan">
            <div className="hd2">
              <span>OSINT RECONNAISSANCE GRID</span>
              <span className="tg">
                <span className="tag ok">● LIVE</span>
                <span className="tag">
                  {manifestSources > 0 ? `${manifestSources} MANIFEST` : "LIVE SOURCES"}
                </span>
                <span className="tag ac">0 PAID KEYS</span>
              </span>
            </div>
            <RadarSvg
              id="hradar"
              cx={320}
              cy={250}
              R={170}
              nodes={radarNodes}
              label
              packets
              viewBox="0 0 640 525"
              style={{ display: "block", width: "100%" }}
              activeNodeIndex={clusterIdx}
            />
            <div className="cluster">
              <span className="dim">&gt; ACTIVE ADAPTER CLUSTER:</span>{" "}
              <b id="cl-n">{CLUSTERS[clusterIdx][0]}</b>
              <span className="caret" />
              <div id="cl-t" className="mut">
                {typedText}
              </div>
              <div className="row">
                <span className="tag ok">Anti-FP Verified</span>
                <span className="tag info">&lt; 1.2s Bounded Concurrency</span>
              </div>
            </div>
          </div>
        </div>

        <div className="kp rv">
          <div>
            <b>{rm ? activeModules.toLocaleString() : kpiCount.toLocaleString()}</b>
            <strong>Active Source Adapters</strong>
            <span>Registered &amp; verified</span>
          </div>
          <div>
            <b>{rm ? 100 : pctCount}%</b>
            <strong>Free-Tier Ready</strong>
            <span>512MB RAM bounded execution</span>
          </div>
          <div>
            <b>$0</b>
            <strong>API Cost / Subscriptions</strong>
            <span>Zero mandatory paid keys</span>
          </div>
          <div>
            <b>Isolated</b>
            <strong>Privacy &amp; Tenancy</strong>
            <span>Owner cryptographic protection</span>
          </div>
        </div>

        <div className="secT rv">
          <span className="lbl">HOW IT WORKS</span>
          <h2>From one identifier to an evidence-backed dossier</h2>
        </div>

        <div className="steps rv" style={{ position: "relative" }}>
          <svg
            className="trc"
            style={{ left: 0, top: -34, width: "100%", height: 34 }}
            viewBox="0 0 1000 34"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            <path
              d="M0 28 L120 28 L120 8 L370 8 L370 28 L620 28 L620 8 L880 8 L880 28 L1000 28"
              pathLength={1}
            />
          </svg>
          <div style={{ "--c": "#2dd4bf" } as React.CSSProperties}>
            <span className="n">01 · QUERY</span>
            <h3>Enter a public identifier</h3>
            <p>Username, email, phone, name, domain or IP. Pick categories and a preset.</p>
          </div>
          <div style={{ "--c": "#f5a524" } as React.CSSProperties}>
            <span className="n">02 · INTERROGATE</span>
            <h3>{activeModules || "1,185"} adapters, in parallel</h3>
            <p>A bounded scheduler talks to each source independently and streams results live.</p>
          </div>
          <div style={{ "--c": "#a78bfa" } as React.CSSProperties}>
            <span className="n">03 · CORRELATE</span>
            <h3>Link the findings</h3>
            <p>Shared entities, profiles and domains connect accounts into one evidence graph.</p>
          </div>
          <div style={{ "--c": "#fb7185" } as React.CSSProperties}>
            <span className="n">04 · EXPORT</span>
            <h3>Hand over a clean report</h3>
            <p>JSON, CSV, GraphML, STIX, WARC or standalone HTML report with SHA-256 provenance.</p>
          </div>
        </div>

        <div className="secT rv">
          <span className="lbl">COVERAGE</span>
          <h2>
            {totalCoverage > 0 ? `${totalCoverage.toLocaleString()} sources` : "Multi-source"}{" "}
            across {REFERENCE_CATEGORIES.length} categories
          </h2>
        </div>
        <div className="pan rv" style={{ padding: 28 }}>
          <div className="cov vis" id="cov">
            {coverage.map((c, i) => (
              <i
                key={c.id}
                style={
                  {
                    "--c": c.color,
                    "--i": i,
                    flex: Math.max(1, c.count),
                  } as React.CSSProperties
                }
              />
            ))}
          </div>
          <div className="covl" id="covl">
            {coverage.map((c) => (
              <span key={c.id}>
                <i style={{ "--c": c.color } as React.CSSProperties} />
                {c.label} <b>{c.count}</b>
              </span>
            ))}
          </div>
        </div>

        <div className="secT rv">
          <span className="lbl">INTELLIGENCE SUITE</span>
          <h2>Multi-Vector Intelligence Capabilities</h2>
        </div>
        <p className="mut rv" style={{ margin: "-10px 0 28px", maxWidth: 720 }}>
          Evidence-first intelligence designed for security analysts, incident responders, and OSINT
          researchers.
        </p>

        <div className="cap6 rv">
          <div>
            <div className="ib">
              <Icon name="user" />
            </div>
            <span className="tag tg">
              {stats?.sources_by_target?.username ?? 855} Networks
            </span>
            <h3>Multi-Source Username Discovery</h3>
            <p>
              Simultaneously interrogates GitHub, Reddit, Steam, Mastodon, GitLab, WhatsMyName,
              Sherlock, and Maigret adapters using bounded async concurrency and anti-FP checks.
            </p>
          </div>
          <div>
            <div className="ib">
              <Icon name="mail" />
            </div>
            <span className="tag tg">DNS &amp; Keyrings</span>
            <h3>Email Intelligence &amp; DNS Records</h3>
            <p>
              Inspects Gravatar avatars, OpenPGP public keyrings, disposable provider lists,
              certificate transparency, and DNS MX/SPF/DMARC records without sending spam.
            </p>
          </div>
          <div>
            <div className="ib">
              <Icon name="phone" />
            </div>
            <span className="tag tg">E.164 Telephony</span>
            <h3>Phone &amp; Carrier Metadata</h3>
            <p>
              Validates numbers against international E.164 specifications, detects geographic
              regions, formats carrier data, and queries public national numbering registries.
            </p>
          </div>
          <div>
            <div className="ib">
              <Icon name="cap" />
            </div>
            <span className="tag tg">Academic &amp; Registries</span>
            <h3>Scholarly &amp; People Lookup</h3>
            <p>
              Cross-references academic citations, ORCID identifiers, arXiv preprints, CrossRef,
              Semantic Scholar, and corporate public officer registries.
            </p>
          </div>
          <div>
            <div className="ib">
              <Icon name="shield" />
            </div>
            <span className="tag tg">Zero Leakage</span>
            <h3>Strict Privacy &amp; Isolation</h3>
            <p>
              Every investigation is strictly isolated to its owner. Zero cross-user data leakage,
              anti-enumeration 404 responses, and immediate account deletion upon request.
            </p>
          </div>
          <div>
            <div className="ib">
              <Icon name="bolt" />
            </div>
            <span className="tag tg">Streaming Telemetry</span>
            <h3>Live SSE Streaming &amp; Retries</h3>
            <p>
              Streams finding events directly to your browser via Server-Sent Events. Failed or
              rate-limited sources can be retried with one click.
            </p>
          </div>
        </div>

        <div className="secT rv">
          <span className="lbl">DEPLOYMENT</span>
          <h2>Built for free-tier cloud</h2>
        </div>
        <div className="eng rv">
          <div>
            <span className="tag ok">
              <Icon name="check" style={{ width: 13, height: 13 }} /> PRODUCTION VERIFIED
              SPECIFICATION
            </span>
            <h2>Engineered Exclusively for Free-Tier Cloud Deployment</h2>
            <p>
              OpenTrace is architected from the ground up to operate reliably on free cloud tiers
              (Render, Railway, Fly.io, Vercel) within strict memory and timeout constraints.
            </p>
            <ul>
              <li>
                <b>
                  <Icon name="check" /> Zero Paid Dependencies
                </b>
                <span>Operates 100% on public endpoints and authorized free registries.</span>
              </li>
              <li>
                <b>
                  <Icon name="check" /> Bounded Concurrency
                </b>
                <span>Guards against memory spikes, remaining strictly below 512MB RAM.</span>
              </li>
              <li>
                <b>
                  <Icon name="check" /> Embedded Persistence
                </b>
                <span>Zero external DB server requirements: SQLite by default with Postgres support.</span>
              </li>
              <li>
                <b>
                  <Icon name="check" /> Anti-SSRF Protection
                </b>
                <span>Blocks any internal private network requests or cloud metadata probing.</span>
              </li>
            </ul>
          </div>
          <div style={{ textAlign: "center" }}>
            <button
              type="button"
              className="btn pri"
              style={{ padding: "16px 26px", fontSize: 15 }}
              onClick={() => onNavigate(user ? "app/console" : "login")}
            >
              Start Investigating Now <Icon name="chev" />
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}

export function FeaturesPage({ stats }: { stats: PlatformStats | null }) {
  const [activeSec, setActiveSec] = useState("d1");
  const rm = prefersReducedMotion();

  useEffect(() => {
    const onScroll = () => {
      const ids = ["d1", "d2", "d3", "d4", "d5"];
      let cur = ids[0];
      for (const id of ids) {
        const el = document.getElementById(id);
        if (el && el.getBoundingClientRect().top < 150) cur = id;
      }
      setActiveSec(cur);
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  const scrollTo = (id: string) => {
    document.getElementById(id)?.scrollIntoView({ behavior: rm ? "auto" : "smooth" });
  };

  const cov = stats?.category_coverage;
  const totalAdapters = stats?.total_active_modules ?? 1185;

  return (
    <section className="page on" id="p-features">
      <div className="cw">
        <div className="doc">
          <nav className="toc" id="toc" aria-label="Features table of contents">
            {[
              ["d1", "1. Source Coverage"],
              ["d2", "2. Concurrency"],
              ["d3", "3. Evidence Provenance"],
              ["d4", "4. Entity Graph"],
              ["d5", "5. Export Engine"],
            ].map(([id, label]) => (
              <a
                key={id}
                className={activeSec === id ? "on" : ""}
                onClick={() => scrollTo(id)}
              >
                {label}
              </a>
            ))}
          </nav>

          <div>
            <h1>Platform Architecture &amp; Technical Specifications</h1>
            <p className="lead">
              In-depth overview of the OpenTrace multi-source intelligence pipeline, correlation
              engine, and public deployment safeguards.
            </p>

            <div className="dsec" id="d1">
              <h2>1. Massive Public Source Coverage ({totalAdapters.toLocaleString()} Adapters)</h2>
              <p>
                Unlike tools limited to a handful of social networks or those that depend on paid
                API keys, OpenTrace incorporates {totalAdapters.toLocaleString()} active adapters
                covering diverse public registries:
              </p>
              <div className="pan tw">
                <table>
                  <thead>
                    <tr>
                      <th>Target / Domain</th>
                      <th>Canonical Sources</th>
                      <th>Adapters</th>
                      <th>Key Implementations</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td>Username Intelligence</td>
                      <td className="m">{cov?.username?.unique_sources ?? "—"}</td>
                      <td className="m">{cov?.username?.executable_modules ?? "—"}</td>
                      <td className="mut">
                        GitHub, Reddit, WhatsMyName, Sherlock, Maigret, Blackbird, GoSearch
                      </td>
                    </tr>
                    <tr>
                      <td>Email Intelligence</td>
                      <td className="m">{cov?.email?.unique_sources ?? "—"}</td>
                      <td className="m">{cov?.email?.executable_modules ?? "—"}</td>
                      <td className="mut">
                        Gravatar, OpenPGP, XposedOrNot, DNS MX/SPF/DMARC, Disposable checks
                      </td>
                    </tr>
                    <tr>
                      <td>Phone &amp; Carrier</td>
                      <td className="m">{cov?.phone?.unique_sources ?? "—"}</td>
                      <td className="m">{cov?.phone?.executable_modules ?? "—"}</td>
                      <td className="mut">
                        E.164 parsing, carrier prefix registries, national numbering plans
                      </td>
                    </tr>
                    <tr>
                      <td>Name &amp; Scholar</td>
                      <td className="m">{cov?.name?.unique_sources ?? "—"}</td>
                      <td className="m">{cov?.name?.executable_modules ?? "—"}</td>
                      <td className="mut">
                        CrossRef, arXiv, Semantic Scholar, ORCID, OpenAlex, Corporate Officers
                      </td>
                    </tr>
                    <tr>
                      <td>Web &amp; Domain Intel</td>
                      <td className="m">{cov?.web?.unique_sources ?? "—"}</td>
                      <td className="m">{cov?.web?.executable_modules ?? "—"}</td>
                      <td className="mut">
                        RDAP, crt.sh CT logs, Wayback CDX, DNSSEC, TLS audit, DuckDuckGo
                      </td>
                    </tr>
                    <tr>
                      <td>IP &amp; Infrastructure</td>
                      <td className="m">{cov?.ip?.unique_sources ?? "—"}</td>
                      <td className="m">{cov?.ip?.executable_modules ?? "—"}</td>
                      <td className="mut">
                        RDAP ASN, Reverse DNS, Shodan InternetDB, GreyNoise, Tor Exit check
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            <div className="dsec" id="d2">
              <h2>2. Non-Blocking Concurrency &amp; Bounded Scheduling</h2>
              <p>
                Queries execute through an asynchronous <code>BoundedScheduler</code> configured with
                global and per-host semaphore locks. This guarantees:
              </p>
              <ul>
                <li>Zero server socket exhaustion on high-concurrency investigations</li>
                <li>Protection against accidental Denial-of-Service targeting external websites</li>
                <li>Immediate cancellation propagating through active coroutines upon user request</li>
                <li>Independent per-source execution: slow sources never block fast sources</li>
              </ul>
            </div>

            <div className="dsec" id="d3">
              <h2>3. Evidence Provenance &amp; Conservative Classification</h2>
              <p>
                Every finding is accompanied by structured evidence metadata including observed
                timestamps, exact matching identifiers, HTTP status codes, and confidence ratings.
              </p>
              <p>
                If a website responds with a 403 Cloudflare challenge, 429 rate limit, or DNS
                timeout, OpenTrace honestly reports the source as <code>blocked</code>,{" "}
                <code>rate_limited</code>, or <code>unavailable</code>—never fabricating a
                false-negative &ldquo;not found&rdquo; or false-positive result.
              </p>
            </div>

            <div className="dsec" id="d4">
              <h2>4. Automatic Entity Graph &amp; Recursive Pivoting</h2>
              <p>
                Findings automatically extract typed entities (usernames, emails, domains, phone
                numbers) and connect them via evidence-backed relationship edges. When enabled, the
                recursive pivot engine explores candidate identities across discovery layers with
                strict budget controls.
              </p>
            </div>

            <div className="dsec" id="d5">
              <h2>5. Export &amp; Integration Engine</h2>
              <p>All investigation records can be exported in one click:</p>
              <ul>
                <li>
                  <b>JSON / STIX 2.1 / MISP:</b> Structured machine-readable payloads for SIEM and
                  threat-intel ingestion
                </li>
                <li>
                  <b>CSV:</b> Tabular breakdown compatible with spreadsheets and data tools
                </li>
                <li>
                  <b>GraphML / Graph JSON:</b> Standard graph exports for Gephi or Maltego
                </li>
                <li>
                  <b>HTML / WARC / Custody:</b> Standalone, air-gapped forensic reports with
                  cryptographic chain-of-custody certificates
                </li>
              </ul>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

export function EthicsPage() {
  const [activeSec, setActiveSec] = useState("e1");
  const rm = prefersReducedMotion();

  useEffect(() => {
    const onScroll = () => {
      const ids = ["e1", "e2", "e3", "e4"];
      let cur = ids[0];
      for (const id of ids) {
        const el = document.getElementById(id);
        if (el && el.getBoundingClientRect().top < 150) cur = id;
      }
      setActiveSec(cur);
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  const scrollTo = (id: string) => {
    document.getElementById(id)?.scrollIntoView({ behavior: rm ? "auto" : "smooth" });
  };

  return (
    <section className="page on" id="p-ethics">
      <div className="cw">
        <div className="doc">
          <nav className="toc" id="toc2" aria-label="Ethics table of contents">
            {[
              ["e1", "1. Ethical OSINT Scope"],
              ["e2", "2. Prohibited Use"],
              ["e3", "3. Interpreting Results"],
              ["e4", "4. Privacy & Retention"],
            ].map(([id, label]) => (
              <a
                key={id}
                className={activeSec === id ? "on" : ""}
                onClick={() => scrollTo(id)}
              >
                {label}
              </a>
            ))}
          </nav>

          <div>
            <h1>Safe Harbor &amp; Ethics Policy</h1>
            <p className="lead">
              Guidelines, legal protections, and responsible disclosure standards for the OpenTrace
              OSINT platform.
            </p>

            <div className="dsec" id="e1">
              <h2>1. Ethical OSINT Framework &amp; Scope</h2>
              <p>
                OpenTrace is built strictly for legitimate security analysis, defensive threat
                intelligence, fraud prevention, and identity verification:
              </p>
              <ul>
                <li>
                  <b>Public Sources Only:</b> The platform only queries publicly accessible
                  endpoints, open registries, and public search engines. Zero paid APIs are
                  required.
                </li>
                <li>
                  <b>Rate Limiting &amp; Politeness:</b> Requests respect target server load
                  through bounded concurrency and polite user-agent identification.
                </li>
              </ul>
            </div>

            <div className="dsec" id="e2">
              <h2>2. Prohibited Use</h2>
              <p>By accessing OpenTrace, users agree not to use the platform for unlawful or abusive purposes:</p>
              <ul>
                <li>No password dumps, stealer logs, or raw breached credential lookups</li>
                <li>No private mailbox probing or account recovery enumeration</li>
                <li>No credential stuffing, CAPTCHA bypass, or access-control circumvention</li>
                <li>No stalking, harassment, malicious doxxing, or violation of GDPR/CCPA/HIPAA</li>
              </ul>
            </div>

            <div className="dsec" id="e3">
              <h2>3. Interpreting Results</h2>
              <p>
                Matches are investigative candidates, not proof of personal identity. Every finding
                carries its evidence URL, HTTP status, observed timestamp, limitations, and
                confidence rating so conclusions can be verified independently.
              </p>
            </div>

            <div className="dsec" id="e4">
              <h2>4. Privacy, Isolation &amp; Retention</h2>
              <ul>
                <li>
                  <b>Strict Ownership Isolation:</b> User investigations are relationally isolated;
                  no user can discover, enumerate, or inspect another user&rsquo;s research.
                </li>
                <li>
                  <b>Anti-Enumeration Safeguards:</b> Unauthorized lookups return a generic{" "}
                  <code>404 Not Found</code> to prevent ID probing.
                </li>
                <li>
                  <b>Right to Erasure:</b> Deleting an investigation or account immediately removes
                  all associated findings, logs, and reset tokens from storage.
                </li>
                <li>
                  <b>License &amp; Liability:</b> Provided as open-source software under the Apache
                  2.0 license. Users are solely responsible for compliance with applicable laws.
                </li>
              </ul>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

export function NotFoundPage({ onNavigate }: { onNavigate: (route: string) => void }) {
  return (
    <section className="page on" id="p-404">
      <div className="cw">
        <div className="nf">
          <svg
            width="260"
            height="70"
            viewBox="0 0 260 70"
            style={{ marginBottom: 26 }}
            aria-hidden="true"
          >
            <path d="M4 50 L60 50 L60 20 L120 20" fill="none" stroke="var(--ac)" strokeWidth="3" />
            <path
              d="M150 20 L190 20 L190 50 L256 50"
              fill="none"
              stroke="var(--line2)"
              strokeWidth="3"
              strokeDasharray="4 6"
            />
            <circle cx="135" cy="20" r="7" fill="none" stroke="var(--am)" strokeWidth="2.5">
              <animate attributeName="opacity" values="1;.2;1" dur="1.6s" repeatCount="indefinite" />
            </circle>
          </svg>
          <h1>404</h1>
          <h2 style={{ fontSize: 24, letterSpacing: "-.02em" }}>Trace lost</h2>
          <p>The page you are looking for does not exist or was moved. The trail goes cold here.</p>
          <div className="row">
            <button type="button" className="btn pri" onClick={() => onNavigate("home")}>
              Back to Home
            </button>
            <button type="button" className="btn" onClick={() => onNavigate("app/console")}>
              Open console
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
