// Welcome / first-run screen: choose to create or open a vault.

import { app, renderToasts } from "../app";
import { state } from "../state";

export async function renderWelcome() {
  const name = state.status.vault_name || "vault";
  app.innerHTML = `
    <div class="center-layout">
      <div class="brand-mark" aria-hidden="true">🔒</div>
      <h1 class="brand-title">Parapet</h1>
      <p class="brand-subtitle">Zero-knowledge password manager.<br/>Your secrets never leave this device unencrypted.</p>

      <div class="welcome-actions">
        <button class="btn btn-primary" id="create-new-btn">
          <span class="btn-icon">＋</span> Create New Vault
        </button>
        <button class="btn btn-secondary" id="open-existing-btn">
          <span class="btn-icon">🗄</span> Open Existing Vault
        </button>
      </div>

      <div class="welcome-note">
        <strong>What is zero-knowledge?</strong>
        <span>Your master password is never sent anywhere. Parapet encrypts your vault locally with Argon2id and authenticated encryption — even a stolen vault file is useless without your password.</span>
      </div>
    </div>
  `;

  document.getElementById("create-new-btn")?.addEventListener("click", () => {
    state.setView("create-vault");
  });

  document.getElementById("open-existing-btn")?.addEventListener("click", () => {
    state.setView("unlock");
  });

  renderToasts();
}
