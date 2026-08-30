# Desktop Threat Model

> Per §24 of the Master Engineering Directive.
> Extends `docs/THREAT_MODEL.md` with desktop-specific threats.

## Desktop-specific attackers

### DT-1: Compromised WebView runtime

| Field | Value |
|-------|-------|
| **Capability** | The WebView (Edge WebView2 / WKWebView / WebKitGTK) has a vulnerability that allows code execution or DOM manipulation |
| **Assets at risk** | Secrets displayed in the UI, IPC command sequences |
| **Attack surface** | Frontend JavaScript, CSS, HTML rendering |
| **Protection** | Narrow IPC API (no raw keys), strict CSP (no remote content), least-privilege capabilities (no filesystem/shell) |
| **Residual risk** | A compromised WebView could intercept revealed secrets. Inherent to GUI password managers. |
| **Detection** | CSP violation reports, unexpected IPC call patterns (future: audit log) |
| **Recovery** | Lock vault immediately, restart application |

### DT-2: Path traversal via IPC

| Field | Value |
|-------|-------|
| **Capability** | A compromised frontend sends path traversal sequences (`../`) to vault commands |
| **Assets at risk** | Arbitrary file read/write |
| **Attack surface** | `create_vault`, `unlock_vault` path parameters |
| **Protection** | `validate_vault_path()` rejects `..`, UNC paths, non-`.ppv` extensions |
| **Residual risk** | None (for current command set) |
| **Detection** | Error responses |
| **Recovery** | N/A (prevented) |

### DT-3: Secret leakage via DevTools

| Field | Value |
|-------|-------|
| **Capability** | An attacker with physical access opens DevTools and inspects frontend state |
| **Assets at risk** | Secrets in JS memory, DOM text content |
| **Attack surface** | DevTools, console, state inspector |
| **Protection** | DevTools disabled in production builds. Source maps disabled. No secrets stored in localStorage/sessionStorage. Auto-hide for revealed secrets. |
| **Residual risk**** | A debugger attached to the process can inspect memory. Inherent. |
| **Detection** | N/A |
| **Recovery** | Lock vault |

### DT-4: Clipboard interception

| Field | Value |
|-------|-------|
| **Capability** | A clipboard manager or malware reads the clipboard after a copy operation |
| **Assets at risk** | Copied passwords |
| **Attack surface** | System clipboard |
| **Protection** | Clipboard is cleared after 30 seconds. User is warned about clipboard managers (future). |
| **Residual risk** | During the 30-second window, a clipboard manager may capture the secret. |
| **Detection** | N/A |
| **Recovery** | Clipboard is cleared automatically |

### DT-5: Inactivity / session hijacking

| Field | Value |
|-------|-------|
| **Capability** | An attacker gains physical access to an unlocked session while the user is away |
| **Assets at risk** | All unlocked vault contents |
| **Attack surface** | Unlocked application |
| **Protection** | Auto-lock after inactivity timeout (future). Manual lock button. Lock on system sleep (future). |
| **Residual risk** | During the inactivity window, the attacker can access secrets. |
| **Detection** | N/A |
| **Recovery** | Manual lock |

## Relation to core threat model

The core threat model (`docs/THREAT_MODEL.md`) covers:
- Database thief → protected by AEAD encryption
- Malware on device → NOT protected (documented limitation)
- Compromised host → NOT protected (documented limitation)

The desktop threat model adds:
- Compromised WebView → mitigated by narrow IPC + CSP
- Path traversal → mitigated by path validation
- DevTools exploitation → mitigated by production DevTools disable
- Clipboard interception → mitigated by clipboard timeout
- Inactivity hijacking → mitigated by auto-lock (future)
