// Small DOM helpers for safe, escaped rendering.

/** Escape untrusted text before injecting into HTML. */
export function esc(s: string | null | undefined): string {
  if (s == null) return "";
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Extract a trimmed form value by id. */
export function val(id: string): string {
  const el = document.getElementById(id) as HTMLInputElement | null;
  return el ? el.value.trim() : "";
}

/** Set a button's label and busy state. */
export function setButton(id: string, text: string, busyText?: string, busy?: boolean) {
  const btn = document.getElementById(id) as HTMLButtonElement | null;
  if (!btn) return;
  btn.disabled = !!busy;
  btn.textContent = busy && busyText ? busyText : text;
  btn.classList.toggle("is-busy", !!busy);
}
