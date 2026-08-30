# IPC Contract

> Phase 4 remediation. The typed command API between frontend and Rust.

## Command matrix

| Command | In | Out | Locked allowed? | Sensitive out? |
|---------|----|-----|-----------------|---------------|
| `get_session_status` | — | `SessionStatus` | yes | no |
| `suggest_vault_path` | `vaultName?` | `String` | yes | no |
| `vault_exists` | `path` | `bool` | yes | no |
| `create_vault` | `password`, `path` | `()` | yes | no |
| `unlock_vault` | `password`, `path` | `()` | yes | no |
| `lock_vault` | — | `()` | no | no |
| `list_items` | — | `ItemSummary[]` | no | no |
| `get_item` | `name` | `ItemDetail` | no | **yes** |
| `search_items` | `query` | `ItemSummary[]` | no | no |
| `create_item` | `CreateItemInput` | `()` | no | no |
| `delete_item` | `name` | `()` | no | no |
| `generate_password` | `GenerateOptions` | `GeneratedPassword` | yes | **yes** |
| `analyze_password` | `passwordValue` | `AnalysisResult` | yes | no |
| `get_security_posture` | — | `SecurityPosture` | yes | no |

## Types

```ts
interface SessionStatus {
  state: "locked" | "unlocked";
  has_vault_path: boolean;
  record_count: number;
  vault_name: string | null;   // NEW: friendly name
  vault_path: string | null;   // NEW: lock location prefill
}

interface ItemSummary { id; name; kind; username; url; created_at; updated_at; }

interface CreateItemInput {
  name: string;          // Website / App
  kind: "password" | "note";
  username: string | null;
  secret: string;        // Password
  url: string | null;    // Website URL
  notes: string | null;
}
```

## Error semantics

All commands return `Result<T, String>`. The frontend maps errors to
safe, human-readable messages. Vault access errors when locked are the
string `"vault is locked"`. Authentication failures are deliberately
indistinct (no decryption oracle).

## Security properties

- Only `get_item` returns secret data; it requires an unlocked session.
- `generate_password` returns a generated secret; it is never persisted
  by the frontend.
- No command returns raw keys or internal cryptographic state.
- Path inputs are validated (`validate_vault_path`) before reaching the
  vault service.
