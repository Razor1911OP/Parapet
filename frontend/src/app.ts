// App shell: routing + top-level render dispatch.
//
// Security: routing is a pure view-layer concern. Whether the vault is
// actually unlocked is decided ONLY by the Rust session (via state.session).
// Route guards use the Rust session, never frontend-only flags.

import { state } from "./state";
import { renderWelcome } from "./screens/welcome";
import { renderCreateVault } from "./screens/create-vault";
import { renderUnlock } from "./screens/unlock";
import { renderVault } from "./screens/vault";
import { renderItem } from "./screens/item";
import { renderGenerator } from "./screens/generator";
import { renderAnalyzer } from "./screens/analyzer";
import { renderDashboard } from "./screens/dashboard";
import { renderSettings } from "./screens/settings";

export let app: HTMLElement;
export let toastHost: HTMLElement;

/** Set up the fixed DOM containers once. */
export function initShell() {
  app = document.getElementById("app")!;
  toastHost = document.createElement("div");
  toastHost.className = "toast-region";
  toastHost.setAttribute("aria-live", "polite");
  document.body.appendChild(toastHost);
}

/** Re-render the toast notifications (called after any state change). */
export function renderToasts() {
  if (!toastHost) return;
  toastHost.innerHTML = state.toasts
    .map(
      (t) =>
        `<div class="toast toast-${t.kind}" role="status">${
          t.kind === "success" ? "✓" : t.kind === "error" ? "✕" : t.kind === "warning" ? "⚠" : "ℹ"
        }<span>${t.text}</span></div>`
    )
    .join("");
}

export function render() {
  const { session, view } = state;

  // Route guards based on the authoritative Rust session state.
  if (session === "locked" && (view === "vault" || view === "item")) {
    state.setView(view === "item" ? "unlock" : "welcome");
    return;
  }
  if (session === "unlocked" && (view === "unlock" || view === "welcome" || view === "create-vault")) {
    state.setView("vault");
    return;
  }

  switch (view) {
    case "welcome":
      renderWelcome();
      break;
    case "create-vault":
      renderCreateVault();
      break;
    case "unlock":
      renderUnlock();
      break;
    case "vault":
      renderVault();
      break;
    case "item":
      renderItem();
      break;
    case "generator":
      renderGenerator();
      break;
    case "analyzer":
      renderAnalyzer();
      break;
    case "dashboard":
      renderDashboard();
      break;
    case "settings":
      renderSettings();
      break;
    default:
      renderWelcome();
  }
}
