//! Authentication: extract device token from Authorization header.
//!
//! Usage in routes: the handler takes `State(store): State<SharedStore>`
//! and calls `store.auth_device(token)` directly. This avoids the
//! complex `FromRequestParts` + `FromRef` machinery.

use crate::storage::SharedStore;
use axum::http::HeaderMap;

/// Extract the bearer token from the Authorization header.
pub fn extract_token(headers: &HeaderMap) -> Result<String, axum::http::StatusCode> {
    let auth_header = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;

    Ok(token.to_string())
}

/// Authenticate a request and return the vault_id.
pub fn authenticate(
    headers: &HeaderMap,
    store: &SharedStore,
) -> Result<[u8; 16], axum::http::StatusCode> {
    let token = extract_token(headers)?;
    store.auth_device(&token).map_err(|e| {
        axum::http::StatusCode::from_u16(e.status_code())
            .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
    })
}
