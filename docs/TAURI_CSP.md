# Content Security Policy

> Per §12 of the Master Engineering Directive.

## CSP configuration

The CSP is defined in `crates/parapet-app/tauri.conf.json` under
`app.security.csp`:

```
default-src 'self';
script-src 'self';
style-src 'self' 'unsafe-inline';
img-src 'self' data:;
font-src 'self';
connect-src 'self' ipc: http://ipc.localhost;
frame-src 'none';
object-src 'none';
base-uri 'self';
form-action 'self'
```

## Directive rationale

| Directive | Value | Rationale |
|-----------|-------|-----------|
| `default-src` | `'self'` | Everything defaults to bundled assets only |
| `script-src` | `'self'` | No inline scripts, no remote JS, no CDN, no eval |
| `style-src` | `'self' 'unsafe-inline'` | Inline styles needed for dynamic UI; no remote CSS |
| `img-src` | `'self' data:` | Allow data: URIs for icons; no remote images |
| `font-src` | `'self'` | Bundled fonts only |
| `connect-src` | `'self' ipc: http://ipc.localhost` | Allow Tauri IPC; no remote connections |
| `frame-src` | `'none'` | No iframes |
| `object-src` | `'none'` | No plugins/embeds |
| `base-uri` | `'self'` | Prevent base URI injection |
| `form-action` | `'self'` | Prevent form submission to external URLs |

## What is NOT allowed

- ❌ Remote JavaScript from CDNs
- ❌ Remote stylesheets
- ❌ Remote fonts
- ❌ Remote images
- ❌ Inline `<script>` tags
- ❌ `eval()` or `new Function()`
- ❌ Web Workers from remote sources
- ❌ WebSocket connections to remote servers
- ❌ XHR/fetch to remote URLs
- ❌ iframes
- ❌ Flash/Java/plugins

## Development CSP

In development, `devCsp` is set to `null` (uses the production CSP). DevTools
are controlled by the `devtools` cargo feature, not by CSP relaxation.

## Remote content policy

**No remote content is loaded inside the privileged application WebView.**

If future documentation or help pages need remote content, they will be:
1. Loaded in a separate, unprivileged window
2. Isolated from the vault interface
3. Unable to access IPC commands
