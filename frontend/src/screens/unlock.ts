// Unlock screen: open an existing vault by path + master password.
// Shows explicit "Unlocking…" state and inline, non-sensitive errors.

import { app, renderToasts } from "../app";
import { state } from "../state";
import { unlockVault, suggestVaultPath, vaultExists } from "../ipc";
import { esc, val, setButton } from "../dom";

export async function renderUnlock() {
  const knownPath = state.status.vault_path || "";
  const knownName = state.status.vault_name || "this vault";

  app.innerHTML = `
    <div class="auth-layout">
      <div class="auth-side">
        <button class="btn btn-ghost" id="back-btn">← Back</button>
        <h1>Unlock your vault</h1>
        <p class="auth-hint">Enter your master password to decrypt <strong>${esc(knownName)}</strong> locally.</p>
      </div>

      <form class="auth-form" id="unlock-form" novalidate>
        <div class="field">
          <label for="vault-location">Vault file</label>
          <div class="inline-input">
            <input type="text" id="vault-location" value="${esc(knownPath)}" placeholder="C:\\Users\\you\\vault.ppv" autocomplete="off" />
          </div>
        </div>

        <div class="field">
          <label for="master-pw">Master password</label>
          <div class="inline-input">
            <input type="password" id="master-pw" placeholder="Enter your master password" autocomplete="current-password" />
            <button type="button" class="btn btn-ghost" id="toggle-pw">Show</button>
          </div>
        </div>

        <p class="form-error" id="form-error" hidden></p>

        <button type="submit" class="btn btn-primary btn-block" id="unlock-btn">Unlock Vault</button>
        <button type="button" class="btn btn-ghost btn-block" id="forgot-btn" hidden>Forgot / Recovery</button>
      </form>
    </div>
  `;

  document.getElementById("back-btn")?.addEventListener("click", () => state.setView("welcome"));

  const locInput = document.getElementById("vault-location") as HTMLInputElement;
  if (!locInput.value) {
    void suggestVaultPath().then((p) => (locInput.value = p));
  }

  document.getElementById("toggle-pw")?.addEventListener("click", () => {
    const pw = document.getElementById("master-pw") as HTMLInputElement;
    pw.type = pw.type === "password" ? "text" : "password";
    (document.getElementById("toggle-pw") as HTMLButtonElement).textContent =
      pw.type === "password" ? "Show" : "Hide";
  });

  const form = document.getElementById("unlock-form") as HTMLFormElement;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const loc = val("vault-location");
    const pw = (document.getElementById("master-pw") as HTMLInputElement).value;
    const errBox = document.getElementById("form-error")!;

    errBox.hidden = true;
    if (!loc) {
      errBox.textContent = "Choose a vault file to unlock.";
      errBox.hidden = false;
      return;
    }
    if (!pw) {
      errBox.textContent = "Enter your master password.";
      errBox.hidden = false;
      return;
    }

    setButton("unlock-btn", "Unlock Vault", "Unlocking…", true);
    try {
      const exists = await vaultExists(loc);
      if (!exists) {
        throw new Error("That vault file does not exist. Check the path or create a new vault.");
      }
      await state.withBusy(() => unlockVault(pw, loc));
      await state.refreshStatus();
      state.toast("success", "Vault unlocked");
    } catch (err) {
      errBox.textContent =
        "Unable to unlock vault. Check your password or the vault file integrity.";
      errBox.hidden = false;
      state.toast("error", "Unable to unlock vault.");
    } finally {
      setButton("unlock-btn", "Unlock Vault", undefined, false);
    }
    renderToasts();
  });

  // Focus the password field for keyboard entry.
  (document.getElementById("master-pw") as HTMLInputElement)?.focus();
  renderToasts();
}
