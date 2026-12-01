import React, { useState } from "react";
import { api, authStorage } from "../api/client";
import { Icon } from "../components/Icons";
import { RadarSvg } from "../components/RadarSvg";
import type { User } from "../types";

const AUTH_RADAR_NODES = [
  { x: 60, y: 50, c: "#2dd4bf" },
  { x: 340, y: 48, c: "#60a5fa" },
  { x: 70, y: 150, c: "#a78bfa" },
  { x: 335, y: 148, c: "#f5a524" },
  { x: 200, y: 182, c: "#4ade80" },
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
    <section className="page on" id="p-login">
      <div className="auth">
        <div className="L2">
          <svg
            className="trc dim"
            viewBox="0 0 600 700"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            <path d="M0 240 L150 240 L150 380 L340 380 L340 160 L520 160 L520 420 L600 420" pathLength={1} />
          </svg>
          <div className="tag ac" style={{ alignSelf: "flex-start" }}>
            SECURE ANALYST ACCESS
          </div>
          <h2>
            Investigate signals.
            <br />
            <span style={{ color: "var(--ac)" }}>Preserve the evidence.</span>
          </h2>
          <p>
            Sign in to your isolated workspace to run investigations, review evidence and export
            reports.
          </p>
          <RadarSvg
            id="aradar"
            cx={200}
            cy={95}
            R={82}
            nodes={AUTH_RADAR_NODES}
            packets
            viewBox="0 0 400 190"
            style={{ width: "100%", maxWidth: 440, marginTop: 26 }}
          />
          <ul>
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

        <div className="R2">
          <form className="fcard" id="lform" onSubmit={handleSubmit} noValidate>
            <h1>Sign in</h1>
            <p className="sub">Welcome back. Enter your credentials to continue.</p>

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

            <div className={`field ${errEmail ? "bad" : ""}`} id="lf1">
              <span className="lbl">Email</span>
              <input
                className="in"
                id="lu"
                type="email"
                autoComplete="email"
                placeholder="analyst@example.org"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
              <span className="err">{errEmail}</span>
            </div>

            <div className={`field ${errPw ? "bad" : ""}`} id="lf2">
              <span className="lbl">Password</span>
              <div className="pw">
                <input
                  className="in"
                  id="lp"
                  type={showPw ? "text" : "password"}
                  autoComplete="current-password"
                  placeholder="••••••••••"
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
              <span className="err">{errPw}</span>
            </div>

            <div className="row" style={{ justifyContent: "space-between", marginBottom: 22 }}>
              <label className="chk">
                <input
                  type="checkbox"
                  checked={keepSignedIn}
                  onChange={(e) => setKeepSignedIn(e.target.checked)}
                />
                Keep me signed in
              </label>
              <a
                style={{ fontSize: 13.5, color: "var(--mut)", cursor: "pointer", textDecoration: "underline" }}
                onClick={() => onNavigate("forgot")}
              >
                Forgot password?
              </a>
            </div>

            <button className="btn pri" style={{ width: "100%", padding: 14 }} id="lbtn" disabled={busy}>
              {busy ? (
                <>
                  <span className="spin" /> Signing in…
                </>
              ) : (
                "Sign in"
              )}
            </button>

            <p className="alt">
              New to OpenTrace? <a onClick={() => onNavigate("register")}>Create an account</a>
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
