import { useEffect, useRef } from "react";
import type { User } from "../types";

export interface LandingFrameProps {
  page: "home" | "features" | "ethics";
  user: User | null;
  onNavigate: (route: string) => void;
}

export function LandingFrame({ page, user, onNavigate }: LandingFrameProps) {
  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const initialSrcRef = useRef<string>(
    page === "features"
      ? "/landing.html#/features"
      : page === "ethics"
        ? "/landing.html#/ethics"
        : "/landing.html"
  );

  const pushStateToFrame = (targetPage: "home" | "features" | "ethics", isSignedIn: boolean) => {
    const win = iframeRef.current?.contentWindow;
    if (!win) return;
    win.postMessage(
      {
        type: "opentrace:state",
        page: targetPage,
        signedIn: isSignedIn,
      },
      window.location.origin
    );
  };

  useEffect(() => {
    pushStateToFrame(page, Boolean(user));
  }, [page, user]);

  useEffect(() => {
    const onMessage = (e: MessageEvent) => {
      if (e.origin !== window.location.origin || !e.data || typeof e.data !== "object") {
        return;
      }
      const msg = e.data as { type?: string; route?: string; page?: string };
      if (msg.type === "opentrace:ready") {
        pushStateToFrame(page, Boolean(user));
      } else if (msg.type === "opentrace:navigate" && msg.route) {
        if (msg.route === "start") {
          onNavigate(user ? "app/console" : "login");
        } else if (msg.route.startsWith("app/")) {
          onNavigate(user ? msg.route : "login");
        } else {
          onNavigate(msg.route);
        }
      } else if (msg.type === "opentrace:page-changed" && msg.page) {
        if (
          (msg.page === "home" || msg.page === "features" || msg.page === "ethics") &&
          msg.page !== page
        ) {
          onNavigate(msg.page);
        }
      }
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [onNavigate, page, user]);

  return (
    <iframe
      ref={iframeRef}
      src={initialSrcRef.current}
      title="OpenTrace OSINT"
      style={{
        position: "fixed",
        inset: 0,
        width: "100vw",
        height: "100vh",
        border: 0,
        margin: 0,
        padding: 0,
        display: "block",
        background: "#010507",
        zIndex: 10,
      }}
    />
  );
}
