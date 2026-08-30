//! HTTP route handlers for the sync server.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::auth::authenticate;
use crate::storage::{SharedStore, StoredObject};

/// Sync request.
#[derive(Debug, Deserialize)]
pub struct SyncRequest {
    pub push_objects: Vec<PushObject>,
    pub pull_since_version: u64,
}

#[derive(Debug, Deserialize)]
pub struct PushObject {
    pub object_id: [u8; 16],
    pub object_version: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Serialize)]
pub struct SyncResponse {
    pub server_checkpoint: u64,
    pub pulled_objects: Vec<PulledObject>,
}

#[derive(Debug, Serialize)]
pub struct PulledObject {
    pub object_id: [u8; 16],
    pub object_version: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterDeviceRequest {
    pub vault_id: [u8; 16],
    pub device_name: String,
}

#[derive(Debug, Serialize)]
pub struct RegisterDeviceResponse {
    pub device_id: String,
    pub device_token: String,
}

#[derive(Debug, Deserialize)]
pub struct RevokeDeviceRequest {
    pub device_token: String,
}

#[derive(Debug, Serialize)]
pub struct VaultStateResponse {
    pub server_checkpoint: u64,
    pub object_count: usize,
    pub device_count: usize,
}

/// POST /vault/sync
pub async fn sync(
    State(store): State<SharedStore>,
    headers: HeaderMap,
    Json(req): Json<SyncRequest>,
) -> Result<Json<SyncResponse>, (StatusCode, String)> {
    let vault_id = authenticate(&headers, &store).map_err(|s| (s, "unauthorized".into()))?;

    let push_stored: Vec<StoredObject> = req
        .push_objects
        .into_iter()
        .map(|p| StoredObject {
            vault_id,
            object_id: p.object_id,
            object_version: p.object_version,
            data: p.data,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        })
        .collect();

    store
        .push_objects(vault_id, push_stored)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let pulled = store
        .pull_objects(vault_id, req.pull_since_version)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let checkpoint = store
        .get_checkpoint(vault_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if let Some(max_ver) = pulled.iter().map(|o| o.object_version).max() {
        store.update_checkpoint(vault_id, max_ver);
    }

    let response = SyncResponse {
        server_checkpoint: checkpoint,
        pulled_objects: pulled
            .into_iter()
            .map(|o| PulledObject {
                object_id: o.object_id,
                object_version: o.object_version,
                data: o.data,
            })
            .collect(),
    };

    Ok(Json(response))
}

/// GET /vault/state
pub async fn vault_state(
    State(store): State<SharedStore>,
    headers: HeaderMap,
) -> Result<Json<VaultStateResponse>, (StatusCode, String)> {
    let vault_id = authenticate(&headers, &store).map_err(|s| (s, "unauthorized".into()))?;

    let checkpoint = store
        .get_checkpoint(vault_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let objects = store
        .pull_objects(vault_id, 0)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let devices = store.list_devices(vault_id);

    Ok(Json(VaultStateResponse {
        server_checkpoint: checkpoint,
        object_count: objects.len(),
        device_count: devices.len(),
    }))
}

/// POST /device/register
pub async fn register_device(
    State(store): State<SharedStore>,
    Json(req): Json<RegisterDeviceRequest>,
) -> Result<Json<RegisterDeviceResponse>, (StatusCode, String)> {
    let reg = store
        .register_device(req.vault_id, &req.device_name)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(RegisterDeviceResponse {
        device_id: reg.device_id,
        device_token: reg.device_token,
    }))
}

/// POST /device/revoke
pub async fn revoke_device(
    State(store): State<SharedStore>,
    headers: HeaderMap,
    Json(req): Json<RevokeDeviceRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _vault_id = authenticate(&headers, &store).map_err(|s| (s, "unauthorized".into()))?;

    store.revoke_device(&req.device_token).map_err(|e| {
        let code =
            StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (code, e.to_string())
    })?;
    Ok(StatusCode::OK)
}

/// Health check.
pub async fn health() -> &'static str {
    "ok"
}

/// Build the router.
pub fn router(store: SharedStore) -> axum::Router {
    axum::Router::new()
        .route("/health", axum::routing::get(health))
        .route("/vault/sync", axum::routing::post(sync))
        .route("/vault/state", axum::routing::get(vault_state))
        .route("/device/register", axum::routing::post(register_device))
        .route("/device/revoke", axum::routing::post(revoke_device))
        .layer(tower_http::limit::RequestBodyLimitLayer::new(
            16 * 1024 * 1024,
        ))
        .with_state(store)
}
