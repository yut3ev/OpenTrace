import { useCallback, useEffect, useMemo, useState } from "react";
import { api, authStorage } from "./api/client";
import { CommandPalette } from "./components/CommandPalette";
import {
  EvidenceDrawer,
  type DrawerEvidenceItem,
} from "./components/EvidenceDrawer";
import { SvgSprite } from "./components/Icons";
import { Modal, Toast } from "./components/Modal";
import { LandingFrame } from "./components/LandingFrame";
import { AppShell, type NotificationItem } from "./components/Shells";
import {
  ForgotPasswordPage,
  LoginPage,
  RegisterPage,
} from "./pages/AuthPages";
import { ConsolePage } from "./pages/ConsolePage";
import { DossierPage } from "./pages/DossierPage";
import { InvestigationsPage } from "./pages/InvestigationsPage";
import { ImageOsintPage } from "./pages/ImageOsintPage";
import { OrgReconPage } from "./pages/OrgReconPage";
import { LeaksPage } from "./pages/LeaksPage";
import { FullOsintPage } from "./pages/FullOsintPage";
import { OverviewPage } from "./pages/OverviewPage";
import { NotFoundPage } from "./pages/PublicPages";
import { SourcesModulesPage } from "./pages/SourcesModulesPage";
import { SocialIntelPage } from "./pages/SocialIntelPage";
import { SystemHealthPage } from "./pages/SystemHealthPage";
import { TelegramPage } from "./pages/TelegramPage";
import {
  AccountPage,
  AuditLogPage,
  DEFAULT_PREFS,
  ReportsPage,
  SettingsPage,
  TokensPage,
  type UserPrefs,
} from "./pages/WorkspaceAccountPages";
import type {
  AuditEntry,
  DirectSearchSource,
  Finding,
  Investigation,
  ManifestSource,
  ModuleInfo,
  PersonalToken,
  PlatformStats,
  SystemVerificationResponse,
  User,
} from "./types";
import { prefersReducedMotion } from "./utils/reference";

const PUBLIC_ROUTES = new Set(["home", "features", "ethics", "login", "register", "forgot", "404"]);
const APP_VIEWS = new Set([
  "app/overview",
  "app/console",
  "app/investigations",
  "app/dossier",
  "app/social",
  "app/telegram",
  "app/leaks",
  "app/full-osint",
  "app/images",
  "app/org",
  "app/sources",
  "app/reports",
  "app/audit",
  "app/tokens",
  "app/account",
  "app/settings",
  "app/health",
]);

const BARE_APP_VIEWS = new Set([
  "overview",
  "console",
  "investigations",
  "dossier",
  "social",
  "telegram",
  "leaks",
  "full-osint",
  "images",
  "org",
  "sources",
  "reports",
  "audit",
  "tokens",
  "account",
  "settings",
  "health",
]);

function normalizeRoute(rawRoute: string): string {
  const clean = rawRoute.replace(/^#\/?/, "").trim();
  if (!clean) return "home";
  if (BARE_APP_VIEWS.has(clean)) return `app/${clean}`;
  if (PUBLIC_ROUTES.has(clean) || APP_VIEWS.has(clean)) return clean;
  return "404";
}

function parseHashRoute(): string {
  if (typeof window === "undefined") return "home";
  return normalizeRoute(window.location.hash || "");
}

function loadPrefs(user?: User | null): UserPrefs {
  const base = { ...DEFAULT_PREFS };
  try {
    const raw = localStorage.getItem("ot_prefs");
    if (raw) Object.assign(base, JSON.parse(raw));
  } catch {
    // ignore
  }
  if (user?.preferences) {
    Object.keys(DEFAULT_PREFS).forEach((k) => {
      const val = user.preferences?.[k];
      if (val !== undefined) {
        (base as Record<string, unknown>)[k] = val;
      }
    });
  }
  return base;
}

export default function App() {
  const [route, setRoute] = useState<string>(() => parseHashRoute());
  const [user, setUser] = useState<User | null>(null);
  const [authChecked, setAuthChecked] = useState(false);

  const [prefs, setPrefs] = useState<UserPrefs>(() => loadPrefs(null));
  const [stats, setStats] = useState<PlatformStats | null>(null);
  const [modules, setModules] = useState<ModuleInfo[]>([]);
  const [sources, setSources] = useState<ManifestSource[]>([]);
  const [directSources, setDirectSources] = useState<DirectSearchSource[]>([]);
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [activeInvId, setActiveInvId] = useState<string | null>(null);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [tokens, setTokens] = useState<PersonalToken[]>([]);
  const [systemHealth, setSystemHealth] =
    useState<SystemVerificationResponse | null>(null);

  const [drawerItem, setDrawerItem] = useState<DrawerEvidenceItem | null>(null);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [modalState, setModalState] = useState<{
    open: boolean;
    title: string;
    body: React.ReactNode;
  }>({ open: false, title: "", body: null });
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const [skeletonActive, setSkeletonActive] = useState(false);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);

  const showToast = useCallback((msg: string) => {
    setToastMsg(msg);
  }, []);

  useEffect(() => {
    if (!toastMsg) return;
    const t = window.setTimeout(() => setToastMsg(null), 2600);
    return () => window.clearTimeout(t);
  }, [toastMsg]);

  // Apply accent & compact prefs
  useEffect(() => {
    document.documentElement.style.setProperty("--ac", prefs.accent || "#2dd4bf");
    document.body.classList.toggle("compact", Boolean(prefs.compact));
  }, [prefs]);

  const navigate = useCallback((nextRoute: string) => {
    const clean = normalizeRoute(nextRoute);
    if (window.location.hash !== `#/${clean}`) {
      window.location.hash = `#/${clean}`;
    } else {
      setRoute(clean);
    }
    window.scrollTo({ top: 0, behavior: "auto" });
  }, []);

  useEffect(() => {
    const onHashChange = () => {
      const next = parseHashRoute();
      setRoute(next);
      if (next.startsWith("app/") && !prefersReducedMotion()) {
        setSkeletonActive(true);
        window.setTimeout(() => setSkeletonActive(false), 280);
      }
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const loadWorkspaceData = useCallback(async () => {
    const [
      statsRes,
      modsRes,
      srcsRes,
      directRes,
      invRes,
      auditRes,
      tokensRes,
      healthRes,
    ] = await Promise.allSettled([
      api.stats(),
      api.modules(),
      api.sources(),
      api.directSearch.sources(),
      api.list(),
      api.audit.list({ limit: 100 }),
      api.tokens.list(),
      api.systemHealth.getVerification(),
    ]);

    if (statsRes.status === "fulfilled") setStats(statsRes.value);
    if (modsRes.status === "fulfilled") setModules(modsRes.value);
    if (srcsRes.status === "fulfilled") setSources(srcsRes.value);
    if (directRes.status === "fulfilled") {
      setDirectSources(directRes.value || []);
    }
    if (invRes.status === "fulfilled") {
      const list = invRes.value;
      setInvestigations(list);
      setActiveInvId((prev) => prev || list[0]?.id || null);
    }
    if (auditRes.status === "fulfilled") {
      setAuditEntries(auditRes.value.entries || []);
    }
    if (tokensRes.status === "fulfilled") setTokens(tokensRes.value);
    if (healthRes.status === "fulfilled") setSystemHealth(healthRes.value);
  }, []);

  // Initial auth & public stats load
  useEffect(() => {
    api
      .stats()
      .then((s) => setStats(s))
      .catch(() => {});

    const tok = authStorage.getToken();
    if (!tok) {
      setAuthChecked(true);
      return;
    }

    api.auth
      .me()
      .then((me) => {
        setUser(me);
        setPrefs(loadPrefs(me));
        setAuthChecked(true);
        void loadWorkspaceData();
      })
      .catch(() => {
        authStorage.setToken(null);
        setUser(null);
        setAuthChecked(true);
      });
  }, [loadWorkspaceData]);

  // Auth route guards
  useEffect(() => {
    if (!authChecked) return;
    if (route.startsWith("app/") && !user) {
      navigate("login");
    } else if ((route === "login" || route === "register") && user) {
      navigate("app/overview");
    }
  }, [authChecked, route, user, navigate]);

  // Global keyboard shortcuts (Ctrl+K, Esc)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (user) setCmdOpen((o) => !o);
      } else if (e.key === "Escape") {
        setCmdOpen(false);
        setDrawerItem(null);
        setModalState((m) => ({ ...m, open: false }));
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [user]);

  const activeInvestigation = useMemo(
    () =>
      investigations.find((v) => v.id === activeInvId) ||
      investigations[0] ||
      null,
    [investigations, activeInvId]
  );

  const handleInvestigationUpdated = useCallback((inv: Investigation) => {
    setInvestigations((prev) => {
      const idx = prev.findIndex((x) => x.id === inv.id);
      if (idx === -1) return [inv, ...prev];
      const next = [...prev];
      next[idx] = inv;
      return next;
    });
    setActiveInvId(inv.id);
    if (inv.status === "completed" || inv.status === "failed") {
      setNotifications((prev) => [
        {
          id: `${inv.id}-${inv.status}`,
          title:
            inv.status === "completed"
              ? "Investigation completed"
              : "Investigation failed",
          detail: `${
            inv.request.username ||
            inv.request.email ||
            inv.request.query ||
            inv.id.slice(0, 8)
          } · ${inv.findings.length} findings`,
          unread: true,
          icon: inv.status === "completed" ? "check" : "warn",
        },
        ...prev.slice(0, 7),
      ]);
    }
  }, []);

  const handleSelectFinding = useCallback((f: Finding) => {
    setDrawerItem({
      title: f.source_name,
      subtitle: f.module_id,
      finding: f,
    });
  }, []);

  const handleDeleteInvestigation = useCallback(
    async (id: string) => {
      try {
        await api.delete(id);
        setInvestigations((prev) => prev.filter((v) => v.id !== id));
        if (activeInvId === id) setActiveInvId(null);
        showToast("Investigation deleted");
      } catch (err) {
        showToast((err as Error).message || "Delete failed");
      }
    },
    [activeInvId, showToast]
  );

  const handleLoginSuccess = useCallback(
    (loggedInUser: User) => {
      setUser(loggedInUser);
      setPrefs(loadPrefs(loggedInUser));
      void loadWorkspaceData();
      navigate("app/overview");
    },
    [loadWorkspaceData, navigate]
  );

  const handleLogout = useCallback(async () => {
    try {
      await api.auth.logout();
    } catch {
      // ignore
    }
    authStorage.setToken(null);
    setUser(null);
    navigate("home");
    showToast("Signed out");
  }, [navigate, showToast]);

  const handleSavePrefs = useCallback(
    (next: UserPrefs) => {
      setPrefs(next);
      try {
        localStorage.setItem("ot_prefs", JSON.stringify(next));
      } catch {
        // ignore
      }
      if (user) {
        api.auth
          .updateProfile({
            preferences: { ...(user.preferences || {}), ...next },
          })
          .then((u) => setUser(u))
          .catch(() => {});
      }
    },
    [user]
  );

  const openShortcutsModal = useCallback(() => {
    setModalState({
      open: true,
      title: "Keyboard shortcuts",
      body: (
        <div style={{ display: "grid", gap: 10 }}>
          {[
            ["Ctrl / Cmd + K", "Open command palette"],
            ["Esc", "Close drawer, modal, or palette"],
            ["Enter (in console)", "Launch investigation"],
          ].map(([k, desc]) => (
            <div key={k} className="act">
              <span>{desc}</span>
              <kbd className="m">{k}</kbd>
            </div>
          ))}
        </div>
      ),
    });
  }, []);

  const readyModulesCount = useMemo(
    () =>
      modules.filter(
        (m) => m.enabled && m.implementation_status !== "disabled"
      ).length,
    [modules]
  );

  // Render Public / Auth routes
  if (!route.startsWith("app/")) {
    if (route === "login") {
      return (
        <>
          <SvgSprite />
          <LoginPage onSuccess={handleLoginSuccess} onNavigate={navigate} />
          <Toast message={toastMsg} />
        </>
      );
    }
    if (route === "register") {
      return (
        <>
          <SvgSprite />
          <RegisterPage onSuccess={handleLoginSuccess} onNavigate={navigate} />
          <Toast message={toastMsg} />
        </>
      );
    }
    if (route === "forgot") {
      return (
        <>
          <SvgSprite />
          <ForgotPasswordPage onNavigate={navigate} />
          <Toast message={toastMsg} />
        </>
      );
    }
    if (route === "404") {
      return (
        <>
          <SvgSprite />
          <NotFoundPage onNavigate={navigate} />
          <Toast message={toastMsg} />
        </>
      );
    }

    const publicPage: "home" | "features" | "ethics" =
      route === "features" ? "features" : route === "ethics" ? "ethics" : "home";

    return (
      <>
        <LandingFrame page={publicPage} user={user} onNavigate={navigate} />
        <Toast message={toastMsg} />
      </>
    );
  }

  // App routes (auth checked)
  if (!user) {
    return (
      <>
        <SvgSprite />
        <LoginPage onSuccess={handleLoginSuccess} onNavigate={navigate} />
        <Toast message={toastMsg} />
      </>
    );
  }

  const presetShort =
    prefs.preset === "quick"
      ? "quick"
      : prefs.preset === "deep"
        ? "deep"
        : "std";

  return (
    <>
      <SvgSprite />
      <AppShell
        view={route}
        user={user}
        readyModulesCount={readyModulesCount || stats?.total_active_modules || 0}
        notifications={notifications}
        onMarkAllRead={() =>
          setNotifications((prev) => prev.map((n) => ({ ...n, unread: false })))
        }
        onNavigate={navigate}
        onOpenCmd={() => setCmdOpen(true)}
        onOpenShortcuts={openShortcutsModal}
        onRefresh={() => {
          void loadWorkspaceData();
          showToast("Workspace refreshed");
        }}
        onLogout={() => void handleLogout()}
        skeletonActive={skeletonActive}
      >
        {route === "app/overview" && (
          <OverviewPage
            user={user}
            stats={stats}
            investigations={investigations}
            sources={sources}
            auditEntries={auditEntries}
            systemHealth={systemHealth}
            onNavigate={navigate}
            onOpenCmd={() => setCmdOpen(true)}
          />
        )}
        {route === "app/console" && (
          <ConsolePage
            modules={modules}
            stats={stats}
            investigations={investigations}
            activeInvestigation={activeInvestigation}
            onInvestigationUpdated={handleInvestigationUpdated}
            onOpenDossier={(inv) => {
              setActiveInvId(inv.id);
              navigate("app/dossier");
            }}
            onSelectFinding={handleSelectFinding}
            onNavigate={navigate}
            onToast={showToast}
            defaultPreset={presetShort}
          />
        )}
        {route === "app/investigations" && (
          <InvestigationsPage
            investigations={investigations}
            onNewInvestigation={() => navigate("app/console")}
            onOpenDossier={(id) => {
              setActiveInvId(id);
              navigate("app/dossier");
            }}
            onDelete={(id) => void handleDeleteInvestigation(id)}
          />
        )}
        {route === "app/dossier" && (
          <DossierPage
            investigation={activeInvestigation}
            modules={modules}
            onSelectFinding={handleSelectFinding}
            onNavigate={navigate}
            onToast={showToast}
          />
        )}
        {route === "app/social" && <SocialIntelPage onToast={showToast} />}
        {route === "app/telegram" && <TelegramPage onToast={showToast} />}
        {route === "app/leaks" && <LeaksPage onToast={showToast} />}
        {route === "app/full-osint" && <FullOsintPage onToast={showToast} />}
        {route === "app/images" && <ImageOsintPage onToast={showToast} />}
        {route === "app/org" && <OrgReconPage onToast={showToast} />}
        {route === "app/sources" && (
          <SourcesModulesPage
            sources={sources}
            modules={modules}
            directSources={directSources}
            onRefresh={loadWorkspaceData}
            onToast={showToast}
          />
        )}
        {route === "app/reports" && (
          <ReportsPage investigations={investigations} onToast={showToast} />
        )}
        {route === "app/audit" && (
          <AuditLogPage
            entries={auditEntries}
            onRefresh={async () => {
              const res = await api.audit.list({ limit: 100 });
              setAuditEntries(res.entries || []);
            }}
            onToast={showToast}
          />
        )}
        {route === "app/tokens" && (
          <TokensPage
            tokens={tokens}
            onRefresh={async () => {
              const list = await api.tokens.list();
              setTokens(list);
            }}
            onToast={showToast}
            onOpenModal={(title, body) =>
              setModalState({ open: true, title, body })
            }
            onCloseModal={() =>
              setModalState((m) => ({ ...m, open: false }))
            }
          />
        )}
        {route === "app/account" && (
          <AccountPage
            user={user}
            stats={stats}
            tokens={tokens}
            auditEntries={auditEntries}
            onNavigate={navigate}
          />
        )}
        {route === "app/settings" && (
          <SettingsPage
            user={user}
            prefs={prefs}
            onSavePrefs={handleSavePrefs}
            onUserUpdated={setUser}
            onAccountDeleted={() => {
              authStorage.setToken(null);
              setUser(null);
              navigate("home");
            }}
            onToast={showToast}
            onOpenModal={(title, body) =>
              setModalState({ open: true, title, body })
            }
            onCloseModal={() =>
              setModalState((m) => ({ ...m, open: false }))
            }
          />
        )}
        {route === "app/health" && <SystemHealthPage />}
      </AppShell>

      <EvidenceDrawer
        item={drawerItem}
        onClose={() => setDrawerItem(null)}
        onToast={showToast}
      />
      <CommandPalette
        open={cmdOpen}
        onClose={() => setCmdOpen(false)}
        onNavigate={navigate}
        onOpenInvestigation={(id) => {
          setActiveInvId(id);
          navigate("app/dossier");
        }}
        onSignOut={() => void handleLogout()}
        investigations={investigations}
      />
      <Modal
        open={modalState.open}
        title={modalState.title}
        onClose={() => setModalState((m) => ({ ...m, open: false }))}
      >
        {modalState.body}
      </Modal>
      <Toast message={toastMsg} />
    </>
  );
}
