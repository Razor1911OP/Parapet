// Security dashboard. Values shown are configuration posture indicators,
// NOT probabilities. Each is a factual report from the Rust layer.

import { app, renderToasts } from "../app";
import { state } from "../state";
import { getSecurityPosture } from "../ipc";

export async function renderDashboard() {
  let posture;
  try {
    posture = await getSecurityPosture();
  } catch {
    state.toast("error", "Unable to load security posture.");
    state.setView("vault");
    renderToasts();
    return;
  }

  // Map string posture fields to a confidence indicator + label.
  const rows = [
    { id: "vault", label: "Vault Encryption", value: posture.vault_protection, grade: "ok" },
    { id: "auth", label: "Authentication", value: posture.authentication, grade: "info" },
    { id: "device", label: "Device Protection", value: posture.device_protection, grade: "warn" },
    { id: "hygiene", label: "Credential Hygiene", value: posture.credential_hygiene, grade: "info" },
    { id: "backup", label: "Backups", value: posture.backup_protection, grade: "warn" },
  ];

  const grade = (v: string): string => {
    const s = v.toLowerCase();
    if (s.includes("none") || s.includes("unavailable") || s.includes("unknown")) return "warn";
    if (s.includes("aes") || s.includes("chacha") || s.includes("verified")) return "ok";
    return "info";
  };

  app.innerHTML = `
    <div class="tool-layout">
      <header class="main-header">
        <div><button class="btn btn-ghost" id="back-btn">← Back</button><h1>Security Posture</h1></div>
      </header>

      <div class="tool-card">
        <div class="posture-head">
          <span class="strength-pill pill-ok">${posture.overall === "elevated" ? "High" : "Moderate"}</span>
          <span class="muted">Configuration indicators — not probabilities.</span>
        </div>

        <div class="posture-list">
          ${rows
            .map(
              (r) => `
            <div class="posture-row">
              <label>${r.label}</label>
              <div class="posture-value">
                <span class="dot dot-${grade(r.value)}"></span>
                <span>${r.value}</span>
              </div>
            </div>`
            )
            .join("")}
        </div>

        ${
          posture.recommendations.length
            ? `<div class="issue-block"><h3>Recommendations</h3><ul>${posture.recommendations.map((x: string) => `<li>${x}</li>`).join("")}</ul></div>`
            : ""
        }
      </div>
    </div>
  `;

  document.getElementById("back-btn")?.addEventListener("click", () => state.setView("vault"));
  renderToasts();
}
