// Settings screen. Placeholder for now (auto-lock, clipboard, etc. later).

import { app, renderToasts } from "../app";
import { state } from "../state";
import { esc } from "../dom";

export async function renderSettings() {
  const path = state.status.vault_path;
  app.innerHTML = `
    <div class="tool-layout">
      <header class="main-header">
        <div><button class="btn btn-ghost" id="back-btn">← Back</button><h1>Settings</h1></div>
      </header>

      <div class="tool-card">
        <div class="field">
          <label>Vault file</label>
          <div class="detail-value pre">${esc(path || "—")}</div>
        </div>
        <div class="field">
          <label>Auto-lock</label>
          <input type="number" id="auto-lock" value="5" min="1" max="60" disabled />
          <span class="muted">minutes of inactivity (coming soon)</span>
        </div>
        <div class="field">
          <label>Clipboard clear</label>
          <p class="muted">Copied secrets are cleared from the clipboard after 30 seconds.</p>
        </div>
      </div>
    </div>
  `;

  document.getElementById("back-btn")?.addEventListener("click", () => state.setView("vault"));
  renderToasts();
}
