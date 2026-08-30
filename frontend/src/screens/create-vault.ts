// Create New Vault flow: name, location, master password + confirm, strength.
// Security: generation of the vault happens in Rust. This screen only
// collects validated inputs and invokes `create_vault`, showing explicit
// running → success → error states.

import { app, renderToasts } from "../app";
import { state } from "../state";
import { createVault, suggestVaultPath, vaultExists, analyzePassword } from "../ipc";
import { val, setButton } from "../dom";

export async function renderCreateVault() {
  app.innerHTML = `
    <div class="auth-layout">
      <div class="auth-side">
        <button class="btn btn-ghost" id="back-btn">← Back</button>
        <h1>Create your vault</h1>
        <p class="auth-hint">This master password is the only key to your vault. It cannot be recovered.</p>
        <div class="strength-meter" hidden id="strength-wrap">
          <div class="strength-track"><div class="strength-fill" id="strength-fill"></div></div>
          <span class="strength-label" id="strength-label"></span>
          <span class="strength-notes" id="strength-notes"></span>
        </div>
      </div>

      <form class="auth-form" id="create-form" novalidate>
        <div class="field">
          <label for="vault-name">Vault name</label>
          <input type="text" id="vault-name" placeholder="e.g. Personal Vault" autocomplete="off" />
        </div>

        <div class="field">
          <label for="vault-location">Vault location</label>
          <div class="inline-input">
            <input type="text" id="vault-location" placeholder="C:\\Users\\you\\Personal Vault.ppv" autocomplete="off" />
            <button type="button" class="btn btn-secondary" id="choose-location-btn" title="Suggest a default location">Suggest</button>
          </div>
          <p class="field-error" id="location-error" hidden>This vault file already exists. Choose another location or open it instead.</p>
        </div>

        <div class="field">
          <label for="master-pw">Master password</label>
          <div class="inline-input">
            <input type="password" id="master-pw" placeholder="Choose a strong password" autocomplete="new-password" />
            <button type="button" class="btn btn-ghost" id="toggle-pw">Show</button>
          </div>
        </div>

        <div class="field">
          <label for="confirm-pw">Confirm master password</label>
          <input type="password" id="confirm-pw" placeholder="Re-enter your master password" autocomplete="new-password" />
        </div>

        <p class="form-error" id="form-error" hidden></p>

        <button type="submit" class="btn btn-primary btn-block" id="create-btn">Create Vault</button>
      </form>
    </div>
  `;

  document.getElementById("back-btn")?.addEventListener("click", () => state.setView("welcome"));

  // Prefill a sensible default location.
  const nameInput = document.getElementById("vault-name") as HTMLInputElement;
  const locInput = document.getElementById("vault-location") as HTMLInputElement;
  nameInput.focus();
  void suggestVaultPath().then((p) => {
    if (locInput && !locInput.value) locInput.value = p;
    checkExists();
  });

  nameInput.addEventListener("input", () => {
    const name = nameInput.value;
    if (name && !locInput.value.includes(name.replace(/\s+/g, ""))) {
      void suggestVaultPath(name).then((p) => (locInput.value = p));
    }
    checkExists();
  });

  locInput.addEventListener("input", checkExists);
  document.getElementById("choose-location-btn")?.addEventListener("click", () => {
    void suggestVaultPath(nameInput.value).then((p) => (locInput.value = p));
    checkExists();
  });

  document.getElementById("toggle-pw")?.addEventListener("click", () => {
    const pw = document.getElementById("master-pw") as HTMLInputElement;
    pw.type = pw.type === "password" ? "text" : "password";
    (document.getElementById("toggle-pw") as HTMLButtonElement).textContent =
      pw.type === "password" ? "Show" : "Hide";
  });

  // Live strength meter.
  (document.getElementById("master-pw") as HTMLInputElement).addEventListener("input", async () => {
    const pw = (document.getElementById("master-pw") as HTMLInputElement).value;
    const wrap = document.getElementById("strength-wrap")!;
    if (!pw) {
      wrap.hidden = true;
      return;
    }
    wrap.hidden = false;
    try {
      const r = await analyzePassword(pw);
      const pct = Math.min(100, Math.max(5, (r.entropy_bits / 100) * 100));
      const fill = document.getElementById("strength-fill") as HTMLDivElement;
      fill.style.width = `${pct}%`;
      const cls = r.strength.replace(/\s+/g, "-");
      wrap.dataset.level = cls;
      document.getElementById("strength-label")!.textContent = `${r.strength} · ${r.entropy_bits.toFixed(1)} bits`;
      document.getElementById("strength-notes")!.textContent = r.issues.slice(0, 2).join(" · ");
    } catch {
      wrap.hidden = true;
    }
  });

  async function checkExists() {
    const err = document.getElementById("location-error")!;
    try {
      const exists = await vaultExists(locInput.value);
      err.hidden = !exists;
    } catch {
      err.hidden = true;
    }
  }

  const form = document.getElementById("create-form") as HTMLFormElement;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = val("vault-name");
    const loc = val("vault-location");
    const pw = (document.getElementById("master-pw") as HTMLInputElement).value;
    const pw2 = (document.getElementById("confirm-pw") as HTMLInputElement).value;
    const errBox = document.getElementById("form-error")!;

    function fail(msg: string) {
      errBox.textContent = msg;
      errBox.hidden = false;
    }
    errBox.hidden = true;

    if (!name) return fail("Give your vault a name.");
    if (!loc) return fail("Choose a vault location.");
    if (!pw) return fail("Create a master password.");
    if (pw.length < 8) return fail("The master password must be at least 8 characters.");
    if (pw !== pw2) return fail("Passwords do not match.");

    try {
      const exists = await vaultExists(loc);
      if (exists) return fail("That vault file already exists. Choose another location or open it.");
    } catch {}

    setButton("create-btn", "Create Vault", "Creating…", true);
    try {
      await state.withBusy(() => createVault(pw, loc));
      await state.refreshStatus();
      state.toast("success", "Vault created successfully");
      // refreshStatus route-guards into the vault view.
    } catch (err) {
      fail(String(err));
      state.toast("error", "Unable to create vault.");
    } finally {
      setButton("create-btn", "Create Vault", undefined, false);
    }
    renderToasts();
  });

  renderToasts();
}
