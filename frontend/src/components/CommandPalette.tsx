import { useEffect, useMemo, useRef, useState } from "react";
import { Icon, type IconName } from "./Icons";
import type { Investigation } from "../types";

export interface CommandItem {
  group: string;
  label: string;
  hint: string;
  icon: IconName;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (view: string) => void;
  onOpenInvestigation: (id: string) => void;
  onSignOut: () => void;
  investigations: Investigation[];
}

export function CommandPalette({
  open,
  onClose,
  onNavigate,
  onOpenInvestigation,
  onSignOut,
  investigations,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setCursor(0);
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const items = useMemo<CommandItem[]>(() => {
    const navItems: Array<[string, string, IconName]> = [
      ["overview", "Overview", "grid"],
      ["console", "Console", "term"],
      ["investigations", "Investigations", "list"],
      ["dossier", "Dossier", "user"],
      ["telegram", "Telegram", "send"],
      ["leaks", "Leaks", "unlock"],
      ["images", "Image OSINT & Reverse Search", "image"],
      ["sources", "Sources & Modules", "db"],
      ["reports", "Reports", "file"],
      ["health", "System Health", "shield"],
      ["account", "Account", "user"],
      ["audit", "Audit log", "shield"],
      ["tokens", "API & Tokens", "key"],
      ["settings", "Settings", "cog"],
    ];

    const list: CommandItem[] = navItems.map(([id, label, icon]) => ({
      group: "Go to",
      label,
      hint: "Go",
      icon,
      run: () => onNavigate(id),
    }));

    list.push(
      {
        group: "Actions",
        label: "New investigation",
        hint: "N",
        icon: "plus",
        run: () => onNavigate("console"),
      },
      {
        group: "Actions",
        label: "Generate report",
        hint: "R",
        icon: "file",
        run: () => onNavigate("reports"),
      },
      {
        group: "Actions",
        label: "Create API token",
        hint: "T",
        icon: "key",
        run: () => onNavigate("tokens"),
      },
      {
        group: "Actions",
        label: "Verify audit chain",
        hint: "V",
        icon: "shield",
        run: () => onNavigate("audit"),
      },
      {
        group: "Actions",
        label: "Sign out",
        hint: "",
        icon: "logout",
        run: onSignOut,
      }
    );

    for (const inv of investigations.slice(0, 4)) {
      const target =
        inv.request?.username ||
        inv.request?.email ||
        inv.request?.phone ||
        inv.request?.name ||
        inv.request?.web ||
        inv.request?.ip ||
        inv.request?.query ||
        inv.id.slice(0, 8);
      const t = inv.request?.target_type || "target";
      list.push({
        group: "Investigations",
        label: `${target} · ${t}`,
        hint: inv.status,
        icon: "search",
        run: () => onOpenInvestigation(inv.id),
      });
    }

    const q = query.trim().toLowerCase();
    return q ? list.filter((it) => it.label.toLowerCase().includes(q)) : list;
  }, [query, investigations, onNavigate, onOpenInvestigation, onSignOut]);

  useEffect(() => {
    if (cursor >= items.length) setCursor(Math.max(0, items.length - 1));
  }, [items.length, cursor]);

  const grouped = useMemo(() => {
    const groups: Array<{ title: string; items: Array<CommandItem & { idx: number }> }> = [];
    const map = new Map<string, Array<CommandItem & { idx: number }>>();
    items.forEach((it, idx) => {
      if (!map.has(it.group)) {
        const arr: Array<CommandItem & { idx: number }> = [];
        map.set(it.group, arr);
        groups.push({ title: it.group, items: arr });
      }
      map.get(it.group)!.push({ ...it, idx });
    });
    return groups;
  }, [items]);

  if (!open) return null;

  return (
    <div className="mdl cmd on" id="cmd" role="dialog" aria-modal="true">
      <div className="mdl-b" onClick={onClose} />
      <div className="mdl-p">
        <div className="cmd-in">
          <Icon name="search" />
          <input
            ref={inputRef}
            id="cmdi"
            placeholder="Type a command or search…"
            autoComplete="off"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setCursor(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setCursor((c) => Math.min(items.length - 1, c + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setCursor((c) => Math.max(0, c - 1));
              } else if (e.key === "Enter" && items[cursor]) {
                e.preventDefault();
                onClose();
                items[cursor].run();
              } else if (e.key === "Escape") {
                onClose();
              }
            }}
          />
          <kbd>esc</kbd>
        </div>
        <div id="cmdl" className="cmd-l">
          {grouped.length === 0 ? (
            <div className="mut" style={{ padding: "24px 20px", fontSize: 13.5 }}>
              No matching commands.
            </div>
          ) : (
            grouped.map((g) => (
              <div key={g.title}>
                <h6>{g.title.toUpperCase()}</h6>
                {g.items.map((it) => (
                  <div
                    key={`${g.title}-${it.label}-${it.idx}`}
                    className={`cmd-i ${it.idx === cursor ? "on" : ""}`}
                    onClick={() => {
                      onClose();
                      it.run();
                    }}
                  >
                    <Icon name={it.icon} />
                    <span>{it.label}</span>
                    <small>{it.hint}</small>
                  </div>
                ))}
              </div>
            ))
          )}
        </div>
        <div className="cmd-f">
          <span>↑↓ navigate</span>
          <span>↵ select</span>
          <span>esc close</span>
        </div>
      </div>
    </div>
  );
}
