// Item detail with reveal/copy security. Secrets auto-hide & clipboard clears.

import { app, renderToasts } from "../app";
import { state } from "../state";
import { getItem, deleteItem } from "../ipc";
import { esc, setButton } from "../dom";

export async function renderItem() {
  const name = state.selectedItem;
  if (!name) {
    state.setView("vault");
    return;
  }

  let item;
  try {
    item = await getItem(name);
  } catch {
    state.toast("error", "Unable to load that item.");
    state.setView("vault");
    renderToasts();
    return;
  }

  app.innerHTML = `
    <div class="item-detail-page">
      <header class="main-header">
        <div>
          <button class="btn btn-ghost" id="back-btn">← All Items</button>
          <h1>${esc(item.name)}</h1>
          <span class="badge">${item.kind === "note" ? "Secure Note" : "Login"}</span>
        </div>
        <div class="header-actions">
          <button class="btn btn-danger" id="delete-btn">Delete</button>
        </div>
      </header>

      <div class="detail-cards">
        ${item.kind === "password" ? `
          <div class="detail-card">
            <label>Username / Email</label>
            <div class="detail-value">${esc(item.username || "—")}</div>
          </div>
          <div class="detail-card">
            <label>Password</label>
            <div class="detail-value secret-value">
              <span id="secret-display">••••••••••••••••••••</span>
              <button class="btn btn-ghost" id="reveal-btn">Show</button>
              <button class="btn btn-ghost" id="copy-btn">Copy</button>
            </div>
          </div>
        ` : ""}

        ${item.url ? `
          <div class="detail-card">
            <label>Website</label>
            <div class="detail-value"><a href="${esc(item.url)}" rel="noopener noreferrer">${esc(item.url)}</a></div>
          </div>
        ` : ""}

        ${item.notes ? `
          <div class="detail-card">
            <label>Notes</label>
            <div class="detail-value pre">${esc(item.notes)}</div>
          </div>
        ` : ""}

        <div class="detail-card muted-cards">
          <label>Created</label>
          <div class="detail-value">${new Date(item.created_at * 1000).toLocaleString()}</div>
          <label>Updated</label>
          <div class="detail-value">${new Date(item.updated_at * 1000).toLocaleString()}</div>
        </div>
      </div>
    </div>
  `;

  document.getElementById("back-btn")?.addEventListener("click", () => state.setView("vault"));

  if (item.kind === "password") {
    let revealed = false;
    const display = document.getElementById("secret-display")!;
    const revealBtn = document.getElementById("reveal-btn") as HTMLButtonElement;

    revealBtn.addEventListener("click", () => {
      if (revealed) {
        display.textContent = "••••••••••••••••••••";
        revealBtn.textContent = "Show";
        revealed = false;
      } else {
        display.textContent = item.secret;
        revealBtn.textContent = "Hide";
        revealed = true;
        // Auto-hide after 30s.
        window.setTimeout(() => {
          if (revealed) {
            display.textContent = "••••••••••••••••••••";
            revealBtn.textContent = "Show";
            revealed = false;
          }
        }, 30000);
      }
    });

    document.getElementById("copy-btn")?.addEventListener("click", () => {
      void navigator.clipboard.writeText(item.secret);
      state.toast("success", "Password copied (clears in 30s)");
      // Clear clipboard after 30s.
      window.setTimeout(() => void navigator.clipboard.writeText(""), 30000);
      renderToasts();
    });
  }

  document.getElementById("delete-btn")?.addEventListener("click", async () => {
    if (!window.confirm(`Delete "${item.name}" permanently?`)) return;
    setButton("delete-btn", "Delete", "Deleting…", true);
    try {
      await state.withBusy(() => deleteItem(name));
      state.toast("success", "Item deleted");
      state.setView("vault");
    } catch {
      state.toast("error", "Unable to delete item.");
      setButton("delete-btn", "Delete", undefined, false);
    }
    renderToasts();
  });

  renderToasts();
}
