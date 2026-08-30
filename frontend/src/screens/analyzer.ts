// Password analyzer UI.

import { app, renderToasts } from "../app";
import { state } from "../state";
import { analyzePassword } from "../ipc";
import { setButton } from "../dom";

export async function renderAnalyzer() {
  app.innerHTML = `
    <div class="tool-layout">
      <header class="main-header">
        <div><button class="btn btn-ghost" id="back-btn">← Back</button><h1>Password Analyzer</h1></div>
      </header>

      <div class="tool-card">
        <div class="field">
          <label for="analyze-input">Enter a password to analyze</label>
          <input type="password" id="analyze-input" placeholder="Paste or type a password…" autocomplete="off" />
        </div>
        <button class="btn btn-primary" id="analyze-btn">Analyze</button>
        <div id="analyze-result" class="analysis-result"></div>
      </div>
    </div>
  `;

  document.getElementById("back-btn")?.addEventListener("click", () => state.setView("vault"));

  async function run() {
    const pw = (document.getElementById("analyze-input") as HTMLInputElement).value;
    if (!pw) return;
    setButton("analyze-btn", "Analyze", "Analyzing…", true);
    try {
      const r = await analyzePassword(pw);
      document.getElementById("analyze-result")!.innerHTML = `
        <div class="meter-row">
          <span class="strength-pill pill-${r.strength.replace(/\s+/g, "-")}">${r.strength}</span>
          <span class="muted">${r.entropy_bits.toFixed(1)} bits · ${pw.length} characters</span>
        </div>
        ${
          r.issues.length
            ? `<div class="issue-block"><h3>Findings</h3><ul>${r.issues.map((i: string) => `<li>${i}</li>`).join("")}</ul></div>`
            : ""
        }
        ${
          r.recommendations.length
            ? `<div class="rec-block"><h3>Recommendations</h3><ul>${r.recommendations.map((x: string) => `<li>${x}</li>`).join("")}</ul></div>`
            : ""
        }
      `;
    } catch {
      state.toast("error", "Could not analyze that password.");
    } finally {
      setButton("analyze-btn", "Analyze", undefined, false);
      renderToasts();
    }
  }

  document.getElementById("analyze-btn")?.addEventListener("click", () => void run());
  document.getElementById("analyze-input")?.addEventListener("keydown", (e) => {
    if ((e as KeyboardEvent).key === "Enter") {
      e.preventDefault();
      void run();
    }
  });

  renderToasts();
}
