// Application entry point. Sets up the shell, subscribes to state, and
// performs the initial route.

import { initShell, render, renderToasts } from "./app";
import { state } from "./state";

initShell();

// Render on any state change.
state.subscribe(() => {
  render();
  renderToasts();
});

// Initial load: read authoritative Rust session state, then route.
async function boot() {
  await state.refreshStatus();
  if (state.session === "unlocked") {
    state.setView("vault");
  } else {
    state.setView(state.initialView());
  }
  render();
  renderToasts();
}

void boot();
