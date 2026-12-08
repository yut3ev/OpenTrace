import React, { useState } from "react";
import { api, authStorage } from "../api/client";
import { Icon, LogoMark } from "../components/Icons";
import { RadarSvg } from "../components/RadarSvg";
import type { User } from "../types";

const AUTH_RADAR_NODES = [
  { x: 188, y: 115, c: "#2dd4bf", t: "Social & Dev", u: "868 NETWORKS" },
  { x: 332, y: 115, c: "#60a5fa", t: "Email & DNS", u: "44 SOURCES" },
  { x: 378, y: 254, c: "#f5a524", t: "Telephony", u: "20 ADAPTERS" },
  { x: 260, y: 340, c: "#a78bfa", t: "Threat Intel", u: "148 SOURCES" },
  { x: 142, y: 254, c: "#4ade80", t: "Research", u: "34 SOURCES" },
];

const AUTH_RADAR_POINTS = [324, 36, 108, 180, 252].flatMap((bearing, cluster) =>
  Array.from({ length: cluster === 0 ? 48 : 22 }, (_, index) => {
    const random = (offset: number) => {
      const value = Math.sin((cluster + 1) * 91.73 + (index + 1) * 17.17 + offset * 13.37) * 43758.5453;
      return value - Math.floor(value);
    };
    const angle = (bearing - 31 + random(1) * 62) * (Math.PI / 180);
    const radius = 12 + Math.sqrt(random(2)) * 104;
    return {
      x: 260 + Math.sin(angle) * radius,
      y: 215 - Math.cos(angle) * radius,
      color: AUTH_RADAR_NODES[cluster].c,
      cluster,
      discarded: random(3) < 0.13,
      size: 1 + random(4) * 1.1,
    };
  })
);

const AUTH_CLUSTERS = [
  {
    name: "Social & Dev Footprint",
    summary: "868 Networks",
    description: "1,134 username adapters across GitHub, X, Instagram, LinkedIn, Discord, TikTok, Codewars, Modrinth, Speedrun, Sherlock, Maigret & WhatsMyName.",
    color: "#2dd4bf",
    chips: ["github", "gitlab", "npm", "pypi", "reddit", "telegram"],
  },
  {
    name: "Email & DNS Telemetry",
    summary: "44 Sources",
    description: "Avatar waterfall, activity hours, Gmail/Yahoo/Yandex/Microsoft profiling, PGP keys & BIMI/DMARC.",
    color: "#60a5fa",
    chips: ["avatar", "activity", "pgp", "bimi", "saas-txt", "calendar"],
  },
  {
    name: "Telephony & Carrier",
    summary: "20 Adapters",
    description: "E.164 normalization, carrier prefixes, timezone inference, messaging bridge & exposure timeline.",
    color: "#f5a524",
    chips: ["e164", "carrier", "hlr", "timezone", "timeline"],
  },
  {
    name: "Threat-Intel Directory",
    summary: "148 Sources",
    description: "56 ransomware groups, 92 breach channels & 8 infostealer families (strictly metadata-only).",
    color: "#a78bfa",
    chips: ["ransomware", "breaches", "stealers", "crt.sh", "stix-2.1"],
  },
  {
    name: "Scholarly & Academia",
    summary: "34 Sources",
    description: "ORCID researchers, CrossRef citations, arXiv preprints, OpenAlex & corporate officer registries.",
    color: "#4ade80",
    chips: ["orcid", "crossref", "openalex", "arxiv", "wayback"],
  },
];

export function LoginPage({
  onSuccess,
  onNavigate,
}: {
  onSuccess: (user: User) => void;
  onNavigate: (route: string) => void;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [keepSignedIn, setKeepSignedIn] = useState(true);
  const [busy, setBusy] = useState(false);
  const [errEmail, setErrEmail] = useState("");
  const [errPw, setErrPw] = useState("");
  const [serverErr, setServerErr] = useState("");
  const [activeCluster, setActiveCluster] = useState(1);
  const [capsLock, setCapsLock] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setServerErr("");
    const trimmed = email.trim();
    const badEmail = !trimmed || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(trimmed);
    const badPw = password.length < 1;
    setErrEmail(badEmail ? "Enter a valid account email address" : "");
    setErrPw(badPw ? "Enter your password" : "");
    if (badEmail || badPw) return;

    setBusy(true);
    try {
      const res = await api.auth.login({ email: trimmed, password });
      authStorage.setToken(res.access_token, keepSignedIn);
      onSuccess(res.user);
    } catch (err) {
      setServerErr(err instanceof Error ? err.message : "Invalid email or password");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="page on signin-page" id="p-login">
      <div className="signin-shell">
        <div className="signin-story">
          <div className="signin-brand" aria-label="OpenTrace OSINT">
            <LogoMark width={30} height={30} />
            <span>
              OpenTrace <em>OSINT</em>
            </span>
          </div>

          <div className="signin-intro">
            <div className="signin-tag">
              <Icon name="lock" />
              Secure analyst access
            </div>
            <h2 className="signin-headline">
              Investigate signals.
              <br />
              <span>Preserve the evidence.</span>
            </h2>
            <p className="signin-lead">
              Sign in to your isolated workspace to run investigations, review evidence and export
              reports.
            </p>
          </div>

          <div className="signin-radar-card">
            <div className="signin-radar-stage" style={{ position: "relative" }}>
              <svg
                className="signin-radar-point-cloud"
                viewBox="0 0 520 430"
                aria-hidden="true"
                style={{ position: "absolute", inset: 0, width: "100%", height: "100%", pointerEvents: "none", zIndex: 0 }}
              >
                <circle cx="260" cy="215" r="134" fill="#0f0f12" />
                {Array.from({ length: 72 }, (_, index) => {
                  const angle = (index * 5 * Math.PI) / 180;
                  const outer = 134;
                  const inner = outer - (index % 6 === 0 ? 9 : index % 2 === 0 ? 6 : 3);
                  return (
                    <line
                      key={`tick-${index}`}
                      x1={260 + Math.sin(angle) * inner}
                      y1={215 - Math.cos(angle) * inner}
                      x2={260 + Math.sin(angle) * outer}
                      y2={215 - Math.cos(angle) * outer}
                      stroke="#ffffff40"
                      strokeWidth={index % 6 === 0 ? 1 : 0.7}
                    />
                  );
                })}
                {AUTH_RADAR_POINTS.map((point, index) => (
                  point.discarded ? (
                    <path
                      key={`point-${index}`}
                      d={`M${point.x - point.size},${point.y - point.size}l${point.size * 2},${point.size * 2}m0,-${point.size * 2}l-${point.size * 2},${point.size * 2}`}
                      stroke="#f87171"
                      strokeWidth="1"
                      opacity={point.cluster === activeCluster ? 0.8 : 0.33}
                    />
                  ) : (
                    <circle
                      key={`point-${index}`}
                      cx={point.x}
                      cy={point.y}
                      r={point.size}
                      fill={point.color}
                      opacity={point.cluster === activeCluster ? 0.78 : 0.32}
                    />
                  )
                ))}
              </svg>
              <RadarSvg
                id="signin-radar"
                cx={260}
                cy={215}
                R={124}
                nodes={AUTH_RADAR_NODES}
                packets
                label
                viewBox="0 0 520 430"
                activeNodeIndex={activeCluster}
                style={{ width: "100%", maxWidth: 580, display: "block", margin: "0 auto", position: "relative", zIndex: 1 }}
              />
            </div>
            <div className="signin-radar-legend" aria-hidden="true">
              <span><i className="signin-legend-dot" /> Verified</span>
              <span><i className="signin-legend-cross">×</i> Discarded</span>
              <span>Rings = confidence</span>
            </div>
            <div className="signin-adapter-detail" aria-live="polite">
              <div className="signin-adapter-heading">
                <span>Active adapter cluster</span>
                <strong style={{ color: AUTH_CLUSTERS[activeCluster].color }}>
                  {AUTH_CLUSTERS[activeCluster].name}
                </strong>
              </div>
              <p>{AUTH_CLUSTERS[activeCluster].description}</p>
              <div className="signin-adapter-chips">
                {AUTH_CLUSTERS[activeCluster].chips.map((chip) => (
                  <span key={chip}>{chip}</span>
                ))}
              </div>
            </div>
            <div className="signin-cluster-switcher" aria-label="Explore signal clusters">
              {AUTH_CLUSTERS.map((cluster, index) => (
                <button
                  key={cluster.name}
                  type="button"
                  aria-pressed={activeCluster === index}
                  className={activeCluster === index ? "active" : ""}
                  onClick={() => setActiveCluster(index)}
                >
                  {cluster.summary}
                </button>
              ))}
            </div>
          </div>

          <ul className="signin-feature-list">
            <li>
              <Icon name="lock" /> Per-user tenant isolation with anti-enumeration responses
            </li>
            <li>
              <Icon name="db" /> Evidence kept with timestamps, status codes and confidence
            </li>
            <li>
              <Icon name="shield" /> Public sources only. No password dumps, no CAPTCHA bypass
            </li>
          </ul>
        </div>

        <div className="signin-form-side">
          <form className="signin-form" id="lform" onSubmit={handleSubmit} noValidate>
            <h1>Sign in</h1>
            <p className="signin-form-subtitle">Welcome back. Enter your credentials to continue.</p>

            {serverErr && (
              <div className="signin-server-error" role="alert">
                {serverErr}
              </div>
            )}

            <div className="signin-field">
              <label htmlFor="lu">Email</label>
              <input
                className={`signin-input ${errEmail ? "is-invalid" : ""}`}
                id="lu"
                type="email"
                autoComplete="email"
                spellCheck={false}
                placeholder="analyst@example.org"
                value={email}
                aria-invalid={Boolean(errEmail)}
                aria-describedby={errEmail ? "login-email-error" : undefined}
                onChange={(e) => {
                  setEmail(e.target.value);
                  if (errEmail) setErrEmail("");
                }}
              />
              {errEmail && <span className="signin-field-error" id="login-email-error">{errEmail}</span>}
            </div>

            <div className="signin-field">
              <label htmlFor="lp">Password</label>
              <div className="signin-password-wrap">
                <input
                  className={`signin-input signin-password-input ${errPw ? "is-invalid" : ""}`}
                  id="lp"
                  type={showPw ? "text" : "password"}
                  autoComplete="current-password"
                  placeholder="••••••••••"
                  value={password}
                  aria-invalid={Boolean(errPw)}
                  aria-describedby={errPw ? "login-password-error" : undefined}
                  onKeyUp={(e) => setCapsLock(e.getModifierState("CapsLock"))}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (errPw) setErrPw("");
                  }}
                />
                <button
                  className="signin-eye-button"
                  type="button"
                  aria-label={showPw ? "Hide password" : "Show password"}
                  aria-pressed={showPw}
                  onClick={() => setShowPw((v) => !v)}
                >
                  <Icon name="eye" />
                </button>
              </div>
              {capsLock && <span className="signin-caps-warning">Caps Lock is on.</span>}
              {errPw && <span className="signin-field-error" id="login-password-error">{errPw}</span>}
            </div>

            <div className="signin-options">
              <label className="signin-remember">
                <input
                  type="checkbox"
                  checked={keepSignedIn}
                  onChange={(e) => setKeepSignedIn(e.target.checked)}
                />
                Keep me signed in
              </label>
              <button className="signin-text-link" type="button" onClick={() => onNavigate("forgot")}>
                Forgot password?
              </button>
            </div>

            <button className="signin-submit" id="lbtn" type="submit" disabled={busy}>
              {busy ? (
                <>
                  <span className="signin-spinner" aria-hidden="true" /> Signing in…
                </>
              ) : (
                "Sign in"
              )}
            </button>

            <p className="signin-alt">
              New to OpenTrace?{" "}
              <button className="signin-text-link" type="button" onClick={() => onNavigate("register")}>
                Create an account
              </button>
            </p>
          </form>
        </div>
      </div>
    </section>
  );
}

export function RegisterPage({
  onSuccess,
  onNavigate,
}: {
  onSuccess: (user: User) => void;
  onNavigate: (route: string) => void;
}) {
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [accepted, setAccepted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errs, setErrs] = useState<Record<string, string>>({});
  const [serverErr, setServerErr] = useState("");
  const [focusedField, setFocusedField] = useState<
    "name" | "email" | "password" | "confirm" | "policy" | null
  >(null);

  const nameValid = /^[A-Za-z0-9_.\- ]{2,48}$/.test(name.trim());
  const emailValid = /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email.trim());
  const strength =
    (password.length >= 8 ? 1 : 0) +
    (/[A-Z]/.test(password) ? 1 : 0) +
    (/\d/.test(password) ? 1 : 0) +
    (/[^A-Za-z0-9]/.test(password) ? 1 : 0);
  const pwValid = password.length >= 8 && confirm === password && confirm.length > 0;

  const detectedProvider = (() => {
    const dom = email.trim().toLowerCase().split("@")[1] || "";
    if (!dom) return "";
    if (dom === "gmail.com" || dom === "googlemail.com") return "Google / Gmail";
    if (dom.includes("yahoo") || dom === "ymail.com" || dom === "rocketmail.com") return "Yahoo Mail";
    if (dom.includes("yandex") || dom === "ya.ru") return "Yandex Mail";
    if (dom.includes("outlook") || dom.includes("hotmail") || dom.includes("live.") || dom === "msn.com")
      return "Microsoft";
    if (dom.includes("proton") || dom === "pm.me") return "Proton Mail";
    if (dom === "icloud.com" || dom === "me.com") return "Apple iCloud";
    return dom;
  })();

  const readinessSteps = [
    {
      num: "01",
      label: "Analyst Identity",
      done: nameValid,
      active: focusedField === "name",
      detail: name.trim() ? `@${name.trim().replace(/\s+/g, "_").toLowerCase()}` : "Awaiting analyst handle",
    },
    {
      num: "02",
      label: "Account Routing",
      done: emailValid,
      active: focusedField === "email",
      detail: emailValid ? `${detectedProvider || "Verified domain"}` : "Enter workspace email",
    },
    {
      num: "03",
      label: "Vault Passphrase",
      done: pwValid,
      active: focusedField === "password" || focusedField === "confirm",
      detail: pwValid
        ? strength >= 4
          ? "Hardened key matched"
          : strength >= 3
            ? "Strong key matched"
            : "Passphrase matched"
        : password.length > 0
          ? confirm.length > 0 && confirm !== password
            ? "Confirmation mismatch"
            : "Confirm passphrase to lock"
          : "Min. 8 characters",
    },
    {
      num: "04",
      label: "Safe Harbor Clearance",
      done: accepted,
      active: focusedField === "policy",
      detail: accepted ? "Lawful public-source scope confirmed" : "Confirm ethics & scope",
    },
  ];

  const completedCount = readinessSteps.filter((s) => s.done).length;
  const readinessPct = Math.round((completedCount / readinessSteps.length) * 100);
  const strengthLabels = ["", "Weak", "Fair", "Strong", "Hardened"];

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setServerErr("");
    const nextErrs: Record<string, string> = {};
    if (!nameValid) {
      nextErrs.name = "2–48 characters (letters, numbers, spaces or underscores)";
    }
    if (!emailValid) {
      nextErrs.email = "Enter a valid email address";
    }
    if (password.length < 8) {
      nextErrs.password = "Use at least 8 characters";
    }
    if (!confirm || confirm !== password) {
      nextErrs.confirm = "Passwords do not match";
    }
    if (!accepted) {
      nextErrs.accepted = "You must accept the policy";
    }
    setErrs(nextErrs);
    if (Object.keys(nextErrs).length > 0) return;

    setBusy(true);
    try {
      const res = await api.auth.register({
        name: name.trim(),
        email: email.trim(),
        password,
      });
      authStorage.setToken(res.access_token, true);
      onSuccess(res.user);
    } catch (err) {
      setServerErr(err instanceof Error ? err.message : "Registration failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="page on signin-page reg-page" id="p-register">
      <div className="signin-shell">
        <div className="signin-story">
          <div
            className="signin-brand"
            aria-label="OpenTrace OSINT"
            style={{ cursor: "pointer" }}
            onClick={() => onNavigate("home")}
          >
            <LogoMark width={30} height={30} />
            <span>
              OpenTrace <em>OSINT</em>
            </span>
          </div>

          <div className="signin-intro">
            <h2 className="signin-headline">
              Provision your
              <br />
              <span>isolated workspace.</span>
            </h2>
            <p className="signin-lead">
              Dedicated single-tenant storage for multi-source investigations, interactive dossiers,
              and cryptographic evidence provenance.
            </p>
          </div>

          <div className="reg-live-card" aria-live="polite">
            <div className="reg-live-head">
              <div className="reg-live-title">
                <i className={`reg-dot ${readinessPct === 100 ? "ready" : ""}`} />
                <span>WORKSPACE PROVISIONING</span>
              </div>
              <span className="reg-live-pct">{readinessPct}%</span>
            </div>

            <div className="reg-progress-track">
              <div className="reg-progress-fill" style={{ width: `${readinessPct}%` }} />
            </div>

            <div className="reg-steps">
              {readinessSteps.map((step) => (
                <div
                  key={step.num}
                  className={`reg-step ${step.done ? "done" : ""} ${step.active ? "active" : ""}`}
                >
                  <span className="reg-step-badge">
                    {step.done ? <Icon name="check" /> : step.num}
                  </span>
                  <div className="reg-step-body">
                    <b>{step.label}</b>
                    <small>{step.detail}</small>
                  </div>
                </div>
              ))}
            </div>

            <div className="reg-specs-grid">
              <div>
                <b>1,288</b>
                <span>OSINT Adapters</span>
              </div>
              <div>
                <b>230</b>
                <span>Email Service Checks</span>
              </div>
              <div>
                <b>46</b>
                <span>Phone Sources</span>
              </div>
              <div>
                <b>148</b>
                <span>Threat Sources</span>
              </div>
            </div>
          </div>

          <ul className="signin-feature-list">
            <li>
              <Icon name="lock" /> Per-analyst tenant isolation with anti-enumeration 404 safeguards
            </li>
            <li>
              <Icon name="file" /> Interactive HTML dossiers, STIX 2.1, GraphML, CSV &amp; SHA-256 custody
            </li>
            <li>
              <Icon name="shield" /> Immediate account &amp; investigation erasure on request
            </li>
          </ul>
        </div>

        <div className="signin-form-side">
          <form className="signin-form reg-form" id="rform" onSubmit={handleSubmit} noValidate>
            <h1>Create account</h1>
            <p className="signin-form-subtitle">
              Configure your analyst credentials to initialize your workspace.
            </p>

            {serverErr && (
              <div className="signin-server-error" role="alert">
                {serverErr}
              </div>
            )}

            <div className={`signin-field ${errs.name ? "is-bad" : ""}`} id="rf1">
              <div className="reg-label-row">
                <label htmlFor="ru">Username / Analyst Name</label>
                {nameValid && <span className="reg-valid-pill">✓ Valid</span>}
              </div>
              <input
                className={`signin-input ${errs.name ? "is-invalid" : nameValid ? "is-valid" : ""}`}
                id="ru"
                autoComplete="username"
                placeholder="analyst01"
                value={name}
                onFocus={() => setFocusedField("name")}
                onBlur={() => setFocusedField(null)}
                onChange={(e) => {
                  setName(e.target.value);
                  if (errs.name) setErrs((p) => ({ ...p, name: "" }));
                }}
              />
              {errs.name && <span className="signin-field-error">{errs.name}</span>}
            </div>

            <div className={`signin-field ${errs.email ? "is-bad" : ""}`} id="rf2">
              <div className="reg-label-row">
                <label htmlFor="re">Email</label>
                {emailValid && (
                  <span className="reg-valid-pill">✓ {detectedProvider || "Valid"}</span>
                )}
              </div>
              <input
                className={`signin-input ${errs.email ? "is-invalid" : emailValid ? "is-valid" : ""}`}
                id="re"
                type="email"
                autoComplete="email"
                spellCheck={false}
                placeholder="analyst@example.org"
                value={email}
                onFocus={() => setFocusedField("email")}
                onBlur={() => setFocusedField(null)}
                onChange={(e) => {
                  setEmail(e.target.value);
                  if (errs.email) setErrs((p) => ({ ...p, email: "" }));
                }}
              />
              {errs.email && <span className="signin-field-error">{errs.email}</span>}
            </div>

            <div className={`signin-field ${errs.password ? "is-bad" : ""}`} id="rf3">
              <div className="reg-label-row">
                <label htmlFor="rp">Password</label>
                {strength > 0 && (
                  <span className={`reg-str-lbl s${strength}`}>{strengthLabels[strength]}</span>
                )}
              </div>
              <div className="signin-password-wrap">
                <input
                  className={`signin-input signin-password-input ${errs.password ? "is-invalid" : password.length >= 8 ? "is-valid" : ""}`}
                  id="rp"
                  type={showPw ? "text" : "password"}
                  autoComplete="new-password"
                  placeholder="At least 8 characters"
                  value={password}
                  onFocus={() => setFocusedField("password")}
                  onBlur={() => setFocusedField(null)}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (errs.password) setErrs((p) => ({ ...p, password: "" }));
                  }}
                />
                <button
                  className="signin-eye-button"
                  type="button"
                  aria-label={showPw ? "Hide password" : "Show password"}
                  onClick={() => setShowPw((v) => !v)}
                >
                  <Icon name="eye" />
                </button>
              </div>
              <div className={`meter s${strength}`} id="meter" style={{ marginTop: 6 }}>
                {[0, 1, 2, 3].map((k) => (
                  <i key={k} className={k < strength ? "on" : ""} />
                ))}
              </div>
              {errs.password && <span className="signin-field-error">{errs.password}</span>}
            </div>

            <div className={`signin-field ${errs.confirm ? "is-bad" : ""}`} id="rf4">
              <div className="reg-label-row">
                <label htmlFor="rc">Confirm password</label>
                {pwValid && <span className="reg-valid-pill">✓ Matched</span>}
              </div>
              <input
                className={`signin-input ${errs.confirm ? "is-invalid" : pwValid ? "is-valid" : ""}`}
                id="rc"
                type="password"
                autoComplete="new-password"
                placeholder="Repeat password"
                value={confirm}
                onFocus={() => setFocusedField("confirm")}
                onBlur={() => setFocusedField(null)}
                onChange={(e) => {
                  setConfirm(e.target.value);
                  if (errs.confirm) setErrs((p) => ({ ...p, confirm: "" }));
                }}
              />
              {errs.confirm && <span className="signin-field-error">{errs.confirm}</span>}
            </div>

            <div className={`signin-field ${errs.accepted ? "is-bad" : ""}`} id="rf5">
              <label
                className="signin-remember"
                style={{ alignItems: "flex-start", lineHeight: 1.45 }}
                onMouseEnter={() => setFocusedField("policy")}
                onMouseLeave={() => setFocusedField(null)}
              >
                <input
                  type="checkbox"
                  id="rt"
                  style={{ marginTop: 3 }}
                  checked={accepted}
                  onChange={(e) => {
                    setAccepted(e.target.checked);
                    if (errs.accepted) setErrs((p) => ({ ...p, accepted: "" }));
                  }}
                />
                <span>
                  I will use OpenTrace for lawful purposes and have read the{" "}
                  <button
                    type="button"
                    className="signin-text-link"
                    onClick={() => onNavigate("ethics")}
                  >
                    Safe Harbor &amp; Ethics Policy
                  </button>
                  .
                </span>
              </label>
              {errs.accepted && <span className="signin-field-error">{errs.accepted}</span>}
            </div>

            <button
              className={`signin-submit ${readinessPct === 100 ? "is-ready" : ""}`}
              type="submit"
              disabled={busy}
            >
              {busy ? (
                <>
                  <span className="signin-spinner" aria-hidden="true" /> Provisioning workspace…
                </>
              ) : (
                "Create workspace"
              )}
            </button>

            <p className="signin-alt">
              Already have an account?{" "}
              <button
                className="signin-text-link"
                type="button"
                onClick={() => onNavigate("login")}
              >
                Sign in
              </button>
            </p>
          </form>
        </div>
      </div>
    </section>
  );
}

export function ForgotPasswordPage({ onNavigate }: { onNavigate: (route: string) => void }) {
  const [email, setEmail] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [sentMsg, setSentMsg] = useState("");

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email.trim())) {
      setErr("Enter a valid email address");
      return;
    }
    setErr("");
    setBusy(true);
    try {
      const res = await api.auth.forgotPassword(email.trim());
      setSentMsg(
        res.message ||
          "If an account exists for that address, a reset link is on its way."
      );
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Failed to request password reset");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="page on" id="p-forgot">
      <div className="auth" style={{ gridTemplateColumns: "1fr" }}>
        <div className="R2">
          <form className="fcard" id="fform" onSubmit={handleSubmit} noValidate>
            <h1>Reset password</h1>
            <p className="sub">Enter your account email. We will send a one-time reset link.</p>
            <div className={`field ${err ? "bad" : ""}`} id="ff1">
              <span className="lbl">Email</span>
              <input
                className="in"
                id="fe"
                type="email"
                placeholder="analyst@example.org"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
              <span className="err">{err}</span>
            </div>
            <button
              className="btn pri"
              style={{ width: "100%", padding: 14 }}
              id="fbtn"
              disabled={busy || Boolean(sentMsg)}
            >
              {busy ? (
                <>
                  <span className="spin" /> Sending…
                </>
              ) : sentMsg ? (
                "Request sent"
              ) : (
                "Send reset link"
              )}
            </button>
            <div className={`ok-box mt ${sentMsg ? "on" : ""}`} id="fok">
              {sentMsg}
            </div>
            <p className="alt">
              <a onClick={() => onNavigate("login")}>← Back to sign in</a>
            </p>
          </form>
        </div>
      </div>
    </section>
  );
}
