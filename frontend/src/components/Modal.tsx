import React, { useEffect } from "react";
import { Icon } from "./Icons";

interface ModalProps {
  open: boolean;
  title: string;
  onClose: () => void;
  children: React.ReactNode;
}

export function Modal({ open, title, onClose, children }: ModalProps) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && open) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="mdl on" id="md" role="dialog" aria-modal="true" aria-labelledby="mdt">
      <div className="mdl-b" onClick={onClose} />
      <div className="mdl-p">
        <div className="mdl-h">
          <b id="mdt">{title}</b>
          <button className="btn sm ghost" onClick={onClose} aria-label="Close">
            <Icon name="x" />
          </button>
        </div>
        <div className="mdl-c" id="mdc">
          {children}
        </div>
      </div>
    </div>
  );
}

export function Toast({ message }: { message: string | null }) {
  return (
    <div className={`toast ${message ? "on" : ""}`} id="toast" role="status" aria-live="polite">
      {message || ""}
    </div>
  );
}
