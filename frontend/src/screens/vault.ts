// Main vault screen: sidebar + search + item list + New Item dialog.
// Fixes the prior bug where the "Add" button had no handler at all.

import { app, renderToasts } from "../app";
import { state } from "../state";
import { listItems, searchItems, createItem, lockVault, generatePassword, type ItemSummary } from "../ipc";
import { esc, val, setButton } from "../dom";

let listData: ItemSummary[] = [];
let filter: "all" | "password" | "note" = "all";
let searchTimer: number | null = null;

export async function renderVault() {
  app.innerHTML = `
    <div class="vault-layout">
      <aside class="sidebar">
        <div class="sidebar-brand">
          <span class="brand-mark small">🔒</span>
          <span class="sidebar-name">${esc(state.status.vault_name || "Vault")}</span>
        </div>
        <nav class="sidebar-nav">
          <button class="nav-item is-active" data-filter="all"><span>🗂</span> All Items</button>
          <button class="nav-item" data-filter="password"><span>🔑</span> Logins</button>
          <button class="nav-item" data-filter="note"><span>📝</span> Secure Notes</button>
        </nav>
        <div class="sidebar-footer">
          <button class="nav-item" id="dashboard-nav"><span>🛡</span> Security</button>
          <button class="nav-item" id="generator-nav"><span>🎲</span> Generator</button>
          <button class="nav-item" id="analyzer-nav"><span>🔬</span> Analyzer</button>
          <button class="nav-item" id="settings-nav"><span>⚙</span> Settings</button>
        </div>
      </aside>

      <main class="main">
        <header class="main-header">
          <div>
            <h1>${esc(state.status.vault_name || "Vault")}</h1>
            <span class="muted" id="item-count"></span>
          </div>
          <div class="header-actions">
            <button class="btn btn-ghost" id="lock-btn">Lock</button>
            <button class="btn btn-primary" id="new-item-btn"><span>＋</span> New Item</button>
          </div>
        </header>

        <div class="search-bar">
          <input type="search" id="search-input" placeholder="Search your vault…" autocomplete="off" />
        </div>

        <div class="item-grid" id="item-grid"></div>
      </main>
    </div>

    ${newItemDialog()}
  `;

  wireNav();
  wireSearch();
  document
    .getElementById("item-grid")!
    .addEventListener("click", (e) => {
      const el = (e.target as HTMLElement).closest<HTMLElement>("[data-name]");
      if (el) state.selectItem(el.dataset.name!);
    });

  await loadItems();

  document.getElementById("new-item-btn")?.addEventListener("click", () => openDialog());
  document.getElementById("lock-btn")?.addEventListener("click", async () => {
    try {
      await state.withBusy(() => lockVault());
      await state.refreshStatus();
      state.toast("info", "Vault locked");
    } catch (err) {
      state.toast("error", "Unable to lock vault.");
    }
    renderToasts();
  });

  wireDialog();
  renderToasts();
}

function wireNav() {
  document.querySelectorAll<HTMLElement>(".nav-item[data-filter]").forEach((b) =>
    b.addEventListener("click", () => {
      filter = (b.dataset.filter as "all" | "password" | "note") || "all";
      document.querySelectorAll<HTMLElement>(".nav-item[data-filter]").forEach((x) => x.classList.remove("is-active"));
      b.classList.add("is-active");
      renderList();
    })
  );
  document.getElementById("dashboard-nav")?.addEventListener("click", () => state.setView("dashboard"));
  document.getElementById("generator-nav")?.addEventListener("click", () => state.setView("generator"));
  document.getElementById("analyzer-nav")?.addEventListener("click", () => state.setView("analyzer"));
  document.getElementById("settings-nav")?.addEventListener("click", () => state.setView("settings"));
}

function wireSearch() {
  const input = document.getElementById("search-input") as HTMLInputElement;
  input?.addEventListener("input", () => {
    if (searchTimer) window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(async () => {
      const q = input.value.trim();
      const grid = document.getElementById("item-grid");
      if (grid) grid.innerHTML = `<div class="empty-state">Searching…</div>`;
      listData = q ? await searchItems(q) : await listItems();
      renderList();
    }, 200);
  });
}

async function loadItems() {
  listData = await listItems();
  renderList();
}

function applyFilter(items: ItemSummary[]): ItemSummary[] {
  return filter === "all" ? items : items.filter((i) => i.kind === filter);
}

function renderList() {
  const grid = document.getElementById("item-grid")!;
  const count = document.getElementById("item-count")!;
  const items = applyFilter(listData);
  count.textContent = `${items.length} item${items.length === 1 ? "" : "s"}`;
  if (!items.length) {
    grid.innerHTML = `<div class="empty-state">No items here yet. Click <strong>New Item</strong> to add your first credential.</div>`;
    return;
  }
  grid.innerHTML = items
    .map(
      (i) => `
      <button class="item-card" data-name="${esc(i.name)}">
        <div class="item-avatar">${i.kind === "note" ? "📝" : "🔑"}</div>
        <div class="item-info">
          <div class="item-title">${esc(i.name)}</div>
          <div class="item-sub">${esc(i.username || (i.kind === "note" ? "Secure note" : "No username"))}</div>
        </div>
        <div class="item-meta">Open →</div>
      </button>`
    )
    .join("");
}

// ─── New Item dialog ────────────────────────────────────

function newItemDialog(): string {
  return `
    <dialog class="modal" id="item-dialog">
      <form method="dialog" class="modal-card" id="item-form">
        <header class="modal-header">
          <h2>New Login</h2>
          <button type="button" class="btn btn-ghost" id="dialog-close">✕</button>
        </header>

        <div class="field">
          <label for="di-name">Website / App</label>
          <input type="text" id="di-name" placeholder="e.g. GitHub" autocomplete="off" />
        </div>
        <div class="field">
          <label for="di-url">Website URL <span class="muted">(optional)</span></label>
          <input type="text" id="di-url" placeholder="https://github.com" autocomplete="off" />
        </div>
        <div class="field">
          <label for="di-username">Username / Email</label>
          <input type="text" id="di-username" placeholder="user@example.com" autocomplete="off" />
        </div>
        <div class="field">
          <label for="di-secret">Password</label>
          <div class="inline-input">
            <input type="password" id="di-secret" placeholder="••••••••••••••••" autocomplete="off" />
            <button type="button" class="btn btn-ghost" id="di-show">Show</button>
            <button type="button" class="btn btn-ghost" id="di-generate" title="Generate a strong password">Generate</button>
          </div>
        </div>
        <div class="field">
          <label for="di-notes">Notes <span class="muted">(optional)</span></label>
          <textarea id="di-notes" rows="2" placeholder="Anything else…"></textarea>
        </div>

        <p class="form-error" id="di-error" hidden></p>

        <footer class="modal-footer">
          <button type="button" class="btn btn-secondary" id="di-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary" id="di-save">Save</button>
        </footer>
      </form>
    </dialog>
  `;
}

function openDialog() {
  const d = document.getElementById("item-dialog") as HTMLDialogElement;
  setButton("di-save", "Save", undefined, false);
  (document.getElementById("di-error") as HTMLElement).hidden = true;
  // Prefill from a generated password, if one is pending.
  if (state.pendingSecret) {
    (document.getElementById("di-secret") as HTMLInputElement).value = state.pendingSecret;
    state.pendingSecret = null;
  }
  d.showModal();
  (document.getElementById("di-name") as HTMLInputElement).focus();
}

function wireDialog() {
  const d = document.getElementById("item-dialog") as HTMLDialogElement;

  document.getElementById("dialog-close")?.addEventListener("click", () => d.close());
  document.getElementById("di-cancel")?.addEventListener("click", () => d.close());

  document.getElementById("di-show")?.addEventListener("click", () => {
    const s = document.getElementById("di-secret") as HTMLInputElement;
    s.type = s.type === "password" ? "text" : "password";
    (document.getElementById("di-show") as HTMLButtonElement).textContent =
      s.type === "password" ? "Show" : "Hide";
  });

  document.getElementById("di-generate")?.addEventListener("click", async () => {
    try {
      const r = await generatePassword({
        length: 20, uppercase: true, lowercase: true, digits: true, symbols: true, exclude: null,
      });
      (document.getElementById("di-secret") as HTMLInputElement).value = r.password;
      state.toast("info", "Generated a strong password");
    } catch {
      state.toast("error", "Could not generate password.");
    }
    renderToasts();
  });

  (document.getElementById("item-form") as HTMLFormElement).addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = val("di-name");
    const secret = (document.getElementById("di-secret") as HTMLInputElement).value;
    const errBox = document.getElementById("di-error") as HTMLElement;
    errBox.hidden = true;

    if (!name) {
      errBox.textContent = "Enter a name for this login.";
      errBox.hidden = false;
      return;
    }
    if (!secret) {
      errBox.textContent = "Enter a password (or click Generate).";
      errBox.hidden = false;
      return;
    }

    setButton("di-save", "Save", "Saving…", true);
    try {
      await state.withBusy(() =>
        createItem({
          name,
          kind: "password",
          username: val("di-username") || null,
          secret,
          url: val("di-url") || null,
          notes: (document.getElementById("di-notes") as HTMLTextAreaElement).value.trim() || null,
        })
      );
      d.close();
      state.toast("success", `Added ${name}`);
      await loadItems();
    } catch (err) {
      errBox.textContent = "Could not save the item.";
      errBox.hidden = false;
    } finally {
      setButton("di-save", "Save", undefined, false);
    }
    renderToasts();
  });
}
