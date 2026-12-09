import React, { useEffect, useRef, useState } from "react";
import { Icon, LogoMark } from "./Icons";
import type { User } from "../types";
import { useLocale } from "../i18n/LocaleContext";

export const APP_NAV_GROUPS: Array<{
  group: string;
  items: Array<{ id: string; label: string }>;
}> = [
  {
    group: "WORKSPACE",
    items: [
      { id: "overview", label: "Overview" },
      { id: "console", label: "Console" },
      { id: "investigations", label: "Investigations" },
      { id: "dossier", label: "Dossier" },
    ],
  },
  {
    group: "INTELLIGENCE",
    items: [
      { id: "social", label: "Social Intel" },
      { id: "telegram", label: "Telegram" },
      { id: "leaks", label: "Leaks" },
      { id: "full-osint", label: "Full OSINT 🔐" },
      { id: "images", label: "Image OSINT" },
      { id: "org", label: "Org Surface" },
    ],
  },
  {
    group: "CATALOG",
    items: [
      { id: "sources", label: "Sources & Modules" },
      { id: "reports", label: "Reports" },
      { id: "health", label: "System Health" },
    ],
  },
  {
    group: "ACCOUNT",
    items: [
      { id: "account", label: "Account" },
      { id: "audit", label: "Audit log" },
      { id: "tokens", label: "API & Tokens" },
      { id: "settings", label: "Settings" },
    ],
  },
];

export const VIEW_TITLES: Record<string, string> = {
  overview: "OVERVIEW",
  console: "CONSOLE",
  investigations: "INVESTIGATIONS",
  dossier: "DOSSIER",
  social: "SOCIAL INTEL",
  telegram: "TELEGRAM",
  leaks: "LEAKS",
  "full-osint": "FULL OSINT",
  images: "IMAGE OSINT",
  org: "ORG SURFACE",
  sources: "SOURCES & MODULES",
  reports: "REPORTS",
  health: "SYSTEM HEALTH",
  account: "ACCOUNT",
  audit: "AUDIT LOG",
  tokens: "API & TOKENS",
  settings: "SETTINGS",
};

interface PublicShellProps {
  page: string;
  user: User | null;
  onNavigate: (route: string) => void;
  children: React.ReactNode;
}

export function PublicShell({ page, user, onNavigate, children }: PublicShellProps) {
  return (
    <div id="pub">
      <header className="pn">
        <div className="in2">
          <button
            className="lg lgx"
            onClick={() => onNavigate("home")}
            type="button"
          >
            <LogoMark width={44} height={44} />
            <b>
              OpenTrace <em>OSINT</em>
            </b>
          </button>
          <nav id="pnav" aria-label="Public navigation">
            <button
              type="button"
              className={page === "home" ? "on" : ""}
              onClick={() => onNavigate("home")}
            >
              Home
            </button>
            <button
              type="button"
              className={page === "features" ? "on" : ""}
              onClick={() => onNavigate("features")}
            >
              Features
            </button>
            <button
              type="button"
              className={page === "ethics" ? "on" : ""}
              onClick={() => onNavigate("ethics")}
            >
              Ethics &amp; Privacy
            </button>
          </nav>
          <div className="acts" id="pacts">
            {user ? (
              <button
                type="button"
                className="btn pri"
                onClick={() => onNavigate("app/overview")}
              >
                Open workspace
              </button>
            ) : (
              <>
                <button
                  type="button"
                  className="btn"
                  onClick={() => onNavigate("login")}
                >
                  Sign in
                </button>
                <button
                  type="button"
                  className="btn pri"
                  onClick={() => onNavigate("register")}
                >
                  Get started
                </button>
              </>
            )}
          </div>
        </div>
      </header>

      {children}

      <footer className="pf">
        <div className="cw">
          <div>
            OpenTrace OSINT · v0.2 · Free &amp; Open-Source
            <br />
            Zero Paid APIs · Bounded Asynchronous Scheduling
          </div>
          <div>
            <a onClick={() => onNavigate("ethics")}>Safe Harbor &amp; Ethics Policy</a>
            <a onClick={() => onNavigate("features")}>Architecture Specs</a>
          </div>
        </div>
      </footer>
    </div>
  );
}

export interface NotificationItem {
  id: string;
  title: string;
  detail: string;
  unread: boolean;
  icon: "check" | "warn" | "file" | "key";
}

interface AppShellProps {
  view: string;
  user: User;
  readyModulesCount: number;
  notifications: NotificationItem[];
  onMarkAllRead: () => void;
  onNavigate: (view: string) => void;
  onOpenCmd: () => void;
  onOpenShortcuts: () => void;
  onRefresh: () => void;
  onLogout: () => void;
  skeletonActive: boolean;
  children: React.ReactNode;
}

export function AppShell({
  view,
  user,
  readyModulesCount,
  notifications,
  onMarkAllRead,
  onNavigate,
  onOpenCmd,
  onOpenShortcuts,
  onRefresh,
  onLogout,
  skeletonActive,
  children,
}: AppShellProps) {
  const [ddOpen, setDdOpen] = useState<"notif" | "user" | null>(null);
  const ddRef = useRef<HTMLDivElement>(null);
  const { locale, toggleLocale, t } = useLocale();

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (ddRef.current && !ddRef.current.contains(e.target as Node)) {
        setDdOpen(null);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setDdOpen(null);
    };
    document.addEventListener("click", onDocClick);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("click", onDocClick);
      window.removeEventListener("keydown", onKey);
    };
  }, []);

  const unreadCount = notifications.filter((n) => n.unread).length;
  const userName = user.name || user.email.split("@")[0];
  const userInitial = (userName[0] || "A").toUpperCase();

  let navIdx = 0;

  return (
    <div className="app" id="app">
      <aside>
        <div
          className="logo"
          style={{ cursor: "pointer" }}
          onClick={() => onNavigate("overview")}
        >
          <LogoMark width={38} height={38} />
          <div>
            <b>
              OpenTrace <em>OSINT</em>
            </b>
            <small>ANALYST WORKSPACE</small>
          </div>
        </div>

        <nav className="nav" id="anav" aria-label="Workspace navigation">
          {APP_NAV_GROUPS.map((grp) => (
            <React.Fragment key={grp.group}>
              <h6>{t(grp.group.charAt(0) + grp.group.slice(1).toLowerCase())}</h6>
              {grp.items.map((item) => {
                navIdx += 1;
                const num = String(navIdx).padStart(2, "0");
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={view === item.id ? "on" : ""}
                    onClick={() => onNavigate(item.id)}
                  >
                    <i>{num}</i>
                    {t(item.label)}
                  </button>
                );
              })}
            </React.Fragment>
          ))}
        </nav>

        <div className="side-foot">
          v0.2 PRODUCTION
          <br />
          MODULES: <span id="sf-m">{readyModulesCount} READY</span>
          <br />
          TENANT: <span>ISOLATED</span>
        </div>
      </aside>

      <main>
        <div className="mnav" id="amnav">
          {APP_NAV_GROUPS.flatMap((g) => g.items).map((item) => (
            <button
              key={item.id}
              type="button"
              className={view === item.id ? "on" : ""}
              onClick={() => onNavigate(item.id)}
            >
              {item.label.split(" ")[0]}
            </button>
          ))}
        </div>

        <div className="top">
          <div className="crumb">
            <i className="sq" />
            WORKSPACE <span className="dim">/</span>{" "}
            <b id="acrumb">{VIEW_TITLES[view] || view.toUpperCase()}</b>
          </div>

          <div className="r" ref={ddRef}>
            <button type="button" className="srch" id="srch" onClick={onOpenCmd}>
              <Icon name="search" />
              <span>{t("Search or jump to…")}</span>
              <kbd>Ctrl K</kbd>
            </button>

            <button
              type="button"
              className="ibtn"
              onClick={toggleLocale}
              aria-label="Toggle Arabic / English"
              title={locale === "ar" ? "Switch to English (LTR)" : "التبديل إلى العربية (RTL)"}
              style={{
                width: "auto",
                padding: "0 10px",
                fontSize: 11.5,
                fontWeight: 700,
                fontFamily: "var(--mono)",
                color: locale === "ar" ? "var(--ac)" : "var(--ink)",
                borderColor: locale === "ar" ? "rgba(45,212,191,0.45)" : undefined,
              }}
            >
              {locale === "ar" ? "EN" : "عربي"}
            </button>

            <button
              type="button"
              className="ibtn"
              onClick={onRefresh}
              aria-label="Refresh workspace"
              title="Refresh data"
            >
              <Icon name="refresh" />
            </button>

            <button
              type="button"
              className="ibtn"
              id="bell"
              aria-label="Notifications"
              onClick={(e) => {
                e.stopPropagation();
                setDdOpen((prev) => (prev === "notif" ? null : "notif"));
              }}
            >
              <Icon name="bell" />
              {unreadCount > 0 && <i className="dotn" id="belldot" />}
            </button>

            <button
              type="button"
              className="userm"
              id="um"
              onClick={(e) => {
                e.stopPropagation();
                setDdOpen((prev) => (prev === "user" ? null : "user"));
              }}
            >
              <i id="uav">{userInitial}</i>
              <span id="unm">{userName}</span>
              <Icon name="chev" style={{ width: 14, height: 14, transform: "rotate(90deg)" }} />
            </button>

            {ddOpen === "notif" && (
              <div className="dd" id="dd">
                <h6>NOTIFICATIONS</h6>
                {notifications.length === 0 ? (
                  <div className="mut" style={{ padding: "14px 16px", fontSize: 13 }}>
                    No recent notifications.
                  </div>
                ) : (
                  notifications.map((n) => (
                    <button
                      key={n.id}
                      type="button"
                      className={`it ${n.unread ? "un" : ""}`}
                      onClick={() => setDdOpen(null)}
                    >
                      <Icon name={n.icon} />
                      <span>
                        {n.title}
                        <small>{n.detail}</small>
                      </span>
                    </button>
                  ))
                )}
                {notifications.length > 0 && (
                  <button
                    type="button"
                    className="it"
                    id="nread"
                    style={{ justifyContent: "center", color: "var(--ac)" }}
                    onClick={() => {
                      onMarkAllRead();
                      setDdOpen(null);
                    }}
                  >
                    Mark all as read
                  </button>
                )}
              </div>
            )}

            {ddOpen === "user" && (
              <div className="dd sm" id="dd">
                <h6>SIGNED IN AS {userName.toUpperCase()}</h6>
                <button
                  type="button"
                  className="it"
                  onClick={() => {
                    setDdOpen(null);
                    onNavigate("settings");
                  }}
                >
                  <Icon name="user" />
                  Profile &amp; settings
                </button>
                <button
                  type="button"
                  className="it"
                  onClick={() => {
                    setDdOpen(null);
                    onNavigate("tokens");
                  }}
                >
                  <Icon name="key" />
                  API tokens
                </button>
                <button
                  type="button"
                  className="it"
                  onClick={() => {
                    setDdOpen(null);
                    onOpenShortcuts();
                  }}
                >
                  <Icon name="cmd" />
                  Keyboard shortcuts
                </button>
                <button
                  type="button"
                  className="it"
                  onClick={() => {
                    setDdOpen(null);
                    onLogout();
                  }}
                >
                  <Icon name="logout" />
                  Sign out
                </button>
              </div>
            )}
          </div>
        </div>

        <div className="wrap">
          {skeletonActive && (
            <div className="skl" aria-hidden="true">
              <i />
              <i />
              <i />
              <i />
            </div>
          )}
          <div className="view on">{children}</div>
        </div>
      </main>
    </div>
  );
}
