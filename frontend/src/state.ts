// Application state — authoritative session machine + navigation.
//
// Security rules:
// - No password or secret is EVER stored here. Only session status and UI
//   navigation are tracked. Vault data is fetched on demand from Rust.
// - The session state mirrors the Rust `SessionState`. There is no separate
//   frontend "logged in" truth that could diverge.
// - `busy` guards against duplicate concurrent submissions of critical ops.

import { getSessionStatus, type SessionStatus } from "./ipc";

export type Session = "locked" | "unlocked";

export type View =
  | "welcome"
  | "create-vault"
  | "unlock"
  | "vault"
  | "item"
  | "generator"
  | "analyzer"
  | "dashboard"
  | "settings";

export interface Toast {
  id: number;
  kind: "success" | "error" | "info" | "warning";
  text: string;
}

class AppState {
  private _session: Session = "locked";
  private _status: SessionStatus = {
    state: "locked",
    has_vault_path: false,
    record_count: 0,
    vault_name: null,
    vault_path: null,
  };
  private _view: View = "welcome";
  private _busy = false;
  private _selectedItem: string | null = null;
  private _toasts: Toast[] = [];
  private _listeners: Set<() => void> = new Set();
  private _toastSeq = 0;
  /** A generated password waiting to be saved into a new item (transient). */
  pendingSecret: string | null = null;

  get session(): Session {
    return this._session;
  }

  get status(): SessionStatus {
    return this._status;
  }

  get view(): View {
    return this._view;
  }

  get busy(): boolean {
    return this._busy;
  }

  get selectedItem(): string | null {
    return this._selectedItem;
  }

  get toasts(): Toast[] {
    return this._toasts;
  }

  subscribe(fn: () => void): () => void {
    this._listeners.add(fn);
    return () => this._listeners.delete(fn);
  }

  private notify() {
    this._listeners.forEach((fn) => fn());
  }

  /** Re-read the authoritative Rust session status and sync local mirror. */
  async refreshStatus() {
    try {
      this._status = await getSessionStatus();
      this._session = this._status.state;
      // When the vault is locked, drop any sensitive navigation.
      if (this._session === "locked") {
        this._selectedItem = null;
        if (this._view === "vault" || this._view === "item") {
          this._view = "welcome";
        }
      }
    } catch {
      this._session = "locked";
    }
    this.notify();
  }

  /** The entry view based on whether the user has any vault yet. */
  initialView(): View {
    if (this._status.has_vault_path || this._status.vault_path) {
      return "unlock";
    }
    return "welcome";
  }

  setView(view: View) {
    this._view = view;
    this.notify();
  }

  selectItem(name: string | null) {
    this._selectedItem = name;
    this._view = name ? "item" : "vault";
    this.notify();
  }

  /** Wrap a critical async operation: set busy, run, clear busy. */
  async withBusy<T>(fn: () => Promise<T>): Promise<T> {
    if (this._busy) throw new Error("An operation is already in progress.");
    this._busy = true;
    this.notify();
    try {
      return await fn();
    } finally {
      this._busy = false;
      this.notify();
    }
  }

  toast(kind: Toast["kind"], text: string) {
    const id = ++this._toastSeq;
    this._toasts.push({ id, kind, text });
    if (this._toasts.length > 4) this._toasts.shift();
    this.notify();
    // Auto-dismiss after 4s.
    setTimeout(() => {
      this._toasts = this._toasts.filter((t) => t.id !== id);
      this.notify();
    }, 4000);
  }

  clear() {
    this._selectedItem = null;
    this._view = "welcome";
    this.notify();
  }
}

export const state = new AppState();
