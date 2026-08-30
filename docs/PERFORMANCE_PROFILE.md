# Performance Profile

> Phase 4 remediation.

## Sources of prior lag

The original UI was interruptible and laggy. Root causes:

1. **Whole-app re-render on every state change.** `state.subscribe(render)`
   re-created the entire `#app` DOM on every notification, including on
   every `setError`/`setView`. This is expensive and, because the screens
   are async, caused the flicker/blank behavior observed.

2. **Unbounded search IPC on every keystroke.** Each `input` event called
   `search_items`/`list_items` and re-rendered the whole list. For large
   vaults this was a per-keystroke IPC + render.

3. **Fetching the full item list on every render.** The list was re-fetched
   each time the view re-rendered.

## Fixes

1. **Split render and toasts.** `render()` only updates `#app`; toasts live
   in a separate fixed container (`toastHost`) so notifications survive
   screen changes without a full re-render.

2. **Debounced search.** The search input waits 200ms before calling IPC
   and re-renders only the grid, not the whole screen.

3. **List held in module state.** `listData` is fetched once per screen
   entry and reused for filter/sort. It is refreshed after mutations.

4. **Busy flag prevents duplicate work.** Concurrent submissions of
   create/unlock/lock/save are blocked, so a user can't trigger redundant
   crypto operations.

## Remaining / measured

Argon2id is intentionally expensive (~hundreds of ms) — it runs in Rust
and the UI shows a busy state rather than blocking. The Tauri IPC boundary
sends only minimal results (item summaries, not the full vault). No
plaintext search index is created.

## To measure

A benchmark suite is a Phase 7 item. For now, functional verification
shows the UI stays responsive during unlock/generate because those are
async IPC calls that set a busy state and return.
