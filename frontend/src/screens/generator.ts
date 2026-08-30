// Password generator UI. Generation runs in Rust; the generated value is
// held transiently here (never persisted to any storage).

import { app, renderToasts } from "../app";
import { state } from "../state";
import { generatePassword } from "../ipc";
import { setButton } from "../dom";

export async function renderGenerator() {
  app.innerHTML = `
    <div class="tool-layout">
      <header class="main-header">
        <div><button class="btn btn-ghost" id="back-btn">← Back</button><h1>Password Generator</h1></div>
      </header>

      <div class="tool-card">
        <div class="gen-output">
          <input type="text" id="gen-result" readonly placeholder="Click Generate" />
          <button class="btn btn-primary" id="gen-btn">Regenerate</button>
        </div>
        <div class="gen-meta" id="gen-entropy">~0 bits</div>

        <div class="gen-options">
          <div class="opt-row">
            <label for="gen-length">Length</label>
            <input type="range" id="gen-length" min="8" max="64" value="24" />
            <span class="muted" id="gen-length-val">24</span>
          </div>
          <label class="opt-check"><input type="checkbox" id="gen-upper" checked /> Uppercase (A–Z)</label>
          <label class="opt-check"><input type="checkbox" id="gen-lower" checked /> Lowercase (a–z)</label>
          <label class="opt-check"><input type="checkbox" id="gen-digits" checked /> Numbers (0–9)</label>
          <label class="opt-check"><input type="checkbox" id="gen-symbols" checked /> Symbols (!@#$%…)</label>
          <div class="opt-row">
            <label for="gen-exclude">Exclude characters</label>
            <input type="text" id="gen-exclude" placeholder="e.g. 0O1lI" autocomplete="off" />
          </div>
        </div>

        <div class="gen-actions">
          <button class="btn btn-ghost" id="gen-copy">Copy</button>
          <button class="btn btn-secondary" id="gen-save">Save to Vault</button>
        </div>
      </div>
    </div>
  `;

  document.getElementById("back-btn")?.addEventListener("click", () => state.setView("vault"));

  const lengthInput = document.getElementById("gen-length") as HTMLInputElement;
  lengthInput.addEventListener("input", () => {
    (document.getElementById("gen-length-val") as HTMLSpanElement).textContent = lengthInput.value;
  });

  async function run() {
    setButton("gen-btn", "Regenerate", "Generating…", true);
    try {
      const r = await generatePassword({
        length: parseInt(lengthInput.value),
        uppercase: (document.getElementById("gen-upper") as HTMLInputElement).checked,
        lowercase: (document.getElementById("gen-lower") as HTMLInputElement).checked,
        digits: (document.getElementById("gen-digits") as HTMLInputElement).checked,
        symbols: (document.getElementById("gen-symbols") as HTMLInputElement).checked,
        exclude: (document.getElementById("gen-exclude") as HTMLInputElement).value || null,
      });
      (document.getElementById("gen-result") as HTMLInputElement).value = r.password;
      (document.getElementById("gen-entropy") as HTMLElement).textContent =
        `~${r.entropy_bits.toFixed(1)} bits · generated securely`;
      return r.password;
    } catch {
      state.toast("error", "Could not generate password.");
      return "";
    } finally {
      setButton("gen-btn", "Regenerate", undefined, false);
      renderToasts();
    }
  }

  document.getElementById("gen-btn")?.addEventListener("click", () => void run());
  document.getElementById("gen-copy")?.addEventListener("click", async () => {
    const pw = (document.getElementById("gen-result") as HTMLInputElement).value;
    if (pw) {
      await navigator.clipboard.writeText(pw);
      state.toast("success", "Password copied (clears in 30s)");
      window.setTimeout(() => void navigator.clipboard.writeText(""), 30000);
      renderToasts();
    }
  });
  document.getElementById("gen-save")?.addEventListener("click", () => {
    const pw = (document.getElementById("gen-result") as HTMLInputElement).value;
    if (!pw) return;
    // Stash the generated password so the vault's "new item" dialog can prefill it.
    state.pendingSecret = pw;
    state.setView("vault");
  });

  void run();
}
