import React, { useState } from "react";
import { api, authStorage } from "../api/client";
import { Icon, LogoMark } from "../components/Icons";
import { RadarSvg } from "../components/RadarSvg";
import type { User } from "../types";

const AUTH_RADAR_NODES = [
  { x: 188, y: 115, c: "#2dd4bf", t: "Social & Dev", u: "118+ NETWORKS" },
  { x: 332, y: 115, c: "#60a5fa", t: "Email & DNS", u: "MAIL & RECORDS" },
  { x: 378, y: 254, c: "#f5a524", t: "Telephony", u: "E.164" },
  { x: 260, y: 340, c: "#a78bfa", t: "Passive Keys", u: "PUBLIC CRYPTO" },
  { x: 142, y: 254, c: "#4ade80", t: "Research", u: "PUBLICATIONS" },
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
    summary: "118+ Networks",
    description: "Profile existence checks, handle normalization and developer platforms.",
    color: "#2dd4bf",
    chips: ["github", "gitlab", "npm", "pypi", "reddit", "+ more"],
  },
  {
    name: "Email & DNS Telemetry",
    summary: "Mail & Records",
    description: "MX, SPF, DKIM and DMARC records, mail providers and public domain signals.",
    color: "#60a5fa",
    chips: ["mx", "spf", "dkim", "dmarc", "whois", "rdap"],
  },
  {
    name: "Telephony & Carrier",
    summary: "E.164 Specs",
    description: "Number normalization, carrier prefixes, number type and timezone metadata.",
    color: "#f5a524",
    chips: ["e164", "prefix", "region", "type", "timezone"],
  },
  {
    name: "Passive Keyrings & Certs",
    summary: "Public Crypto",
    description: "Public key servers, certificate transparency and passive crypto records.",
    color: "#a78bfa",
    chips: ["crt.sh", "pgp", "wkd", "keybase", "ocsp"],
  },
  {
    name: "Scholarly & Academia",
    summary: "Publications",
    description: "Public author identifiers, publications and citation indexes.",
    color: "#4ade80",
    chips: ["orcid", "crossref", "openalex", "arxiv", "dblp"],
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

  const strength =
    (password.length >= 8 ? 1 : 0) +
    (/[A-Z]/.test(password) ? 1 : 0) +
    (/\d/.test(password) ? 1 : 0) +
    (/[^A-Za-z0-9]/.test(password) ? 1 : 0);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setServerErr("");
    const nextErrs: Record<string, string> = {};
    if (!/^[A-Za-z0-9_.\- ]{2,48}$/.test(name.trim())) {
      nextErrs.name = "2–48 characters (letters, numbers, spaces or underscores)";
    }
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email.trim())) {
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
    <section className="page on" id="p-register">
      <div className="auth">
        <div className="L2">
          <div className="tag ac" style={{ alignSelf: "flex-start" }}>
            FREE FOREVER · NO PAID KEYS
          </div>
          <h2>
            Create your
            <br />
            <span style={{ color: "var(--ac)" }}>isolated workspace.</span>
          </h2>
          <p>Your investigations are visible only to you and can be deleted at any time.</p>
          <ul>
            <li>
              <Icon name="check" /> 1,180+ public source adapters, zero API keys
            </li>
            <li>
              <Icon name="check" /> JSON, CSV, GraphML and standalone HTML report exports
            </li>
            <li>
              <Icon name="check" /> Immediate account deletion on request
            </li>
          </ul>
        </div>

        <div className="R2">
          <form className="fcard" id="rform" onSubmit={handleSubmit} noValidate>
            <h1>Create account</h1>
            <p className="sub">It takes less than a minute.</p>

            {serverErr && (
              <div
                className="err"
                style={{
                  display: "block",
                  marginBottom: 16,
                  padding: "10px 12px",
                  border: "1px solid rgba(248,113,113,.4)",
                  background: "rgba(248,113,113,.08)",
                }}
              >
                {serverErr}
              </div>
            )}

            <div className={`field ${errs.name ? "bad" : ""}`} id="rf1">
              <span className="lbl">Username / Analyst Name</span>
              <input
                className="in"
                id="ru"
                autoComplete="username"
                placeholder="analyst01"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
              <span className="err">{errs.name}</span>
            </div>

            <div className={`field ${errs.email ? "bad" : ""}`} id="rf2">
              <span className="lbl">Email</span>
              <input
                className="in"
                id="re"
                type="email"
                autoComplete="email"
                placeholder="analyst@example.org"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
              <span className="err">{errs.email}</span>
            </div>

            <div className={`field ${errs.password ? "bad" : ""}`} id="rf3">
              <span className="lbl">Password</span>
              <div className="pw">
                <input
                  className="in"
                  id="rp"
                  type={showPw ? "text" : "password"}
                  autoComplete="new-password"
                  placeholder="At least 8 characters"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <button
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
              <span className="err">{errs.password}</span>
            </div>

            <div className={`field ${errs.confirm ? "bad" : ""}`} id="rf4">
              <span className="lbl">Confirm password</span>
              <input
                className="in"
                id="rc"
                type="password"
                autoComplete="new-password"
                placeholder="Repeat password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
              />
              <span className="err">{errs.confirm}</span>
            </div>

            <div className={`field ${errs.accepted ? "bad" : ""}`} id="rf5">
              <label className="chk">
                <input
                  type="checkbox"
                  id="rt"
                  checked={accepted}
                  onChange={(e) => setAccepted(e.target.checked)}
                />
                <span>
                  I will use OpenTrace for lawful purposes and have read the{" "}
                  <a style={{ color: "var(--ac)", cursor: "pointer" }} onClick={() => onNavigate("ethics")}>
                    Safe Harbor &amp; Ethics Policy
                  </a>
                  .
                </span>
              </label>
              <span className="err">{errs.accepted}</span>
            </div>

            <button className="btn pri" style={{ width: "100%", padding: 14 }} disabled={busy}>
              {busy ? (
                <>
                  <span className="spin" /> Creating account…
                </>
              ) : (
                "Create account"
              )}
            </button>

            <p className="alt">
              Already have an account? <a onClick={() => onNavigate("login")}>Sign in</a>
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
