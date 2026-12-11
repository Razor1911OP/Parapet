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

    // Read the cursor after the push has been applied. The previous handler
    // snapshotted the checkpoint first, then tried to derive the next value
    // from the pull set. A client that already holds its own write asks for
    // changes strictly newer than that version, so the pull set is empty and
    // the callback answered `server_checkpoint: 0` for a write it had stored.
    let checkpoint = store
        .get_checkpoint(vault_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use std::sync::Arc;
    use tower::ServiceExt;

    fn test_app() -> axum::Router {
        router(Arc::new(crate::MemoryStore::new()))
    }

    async fn call(app: &axum::Router, request: Request<Body>) -> (StatusCode, String) {
        let response = app
            .clone()
            .oneshot(request)
            .await
            .expect("handler callback");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("response body");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn json_request(
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: serde_json::Value,
    ) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        builder
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    async fn register(app: &axum::Router, name: &str) -> String {
        let vault_id = [0x11u8; 16];
        let (status, body) = call(
            app,
            json_request(
                "POST",
                "/device/register",
                None,
                serde_json::json!({
                    "vault_id": vault_id,
                    "device_name": name,
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["device_token"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn vault_state_callback_succeeds_before_any_object() {
        let app = test_app();
        let token = register(&app, "laptop").await;
        let (status, body) = call(
            &app,
            json_request("GET", "/vault/state", Some(&token), serde_json::json!({})),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "empty vault state callback failed: {body}"
        );
        let state: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(state["server_checkpoint"], 0);
        assert_eq!(state["object_count"], 0);
        assert_eq!(state["device_count"], 1);
    }

    #[tokio::test]
    async fn sync_callback_acknowledges_push_without_echoing_it() {
        let app = test_app();
        let laptop = register(&app, "laptop").await;
        let phone = register(&app, "phone").await;
        let ciphertext = vec![0xAAu8, 0xBB, 0xCC, 0xDD];
        let object_id = [0x22u8; 16];

        let (status, body) = call(
            &app,
            json_request(
                "POST",
                "/vault/sync",
                Some(&laptop),
                serde_json::json!({
                    "push_objects": [{
                        "object_id": object_id,
                        "object_version": 4,
                        "data": ciphertext,
                    }],
                    "pull_since_version": 4
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "sync callback failed: {body}");
        let sync: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            sync["server_checkpoint"], 4,
            "sync callback did not acknowledge the write: {body}"
        );
        assert_eq!(sync["pulled_objects"].as_array().unwrap().len(), 0);

        let (status, body) = call(
            &app,
            json_request(
                "POST",
                "/vault/sync",
                Some(&laptop),
                serde_json::json!({
                    "push_objects": [{
                        "object_id": object_id,
                        "object_version": 2,
                        "data": [1, 2, 3],
                    }],
                    "pull_since_version": 4
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let stale: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            stale["server_checkpoint"], 4,
            "stale push rolled the checkpoint back: {body}"
        );

        let (status, body) = call(
            &app,
            json_request(
                "POST",
                "/vault/sync",
                Some(&phone),
                serde_json::json!({
                    "push_objects": [],
                    "pull_since_version": 0
                }),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let pulled: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(pulled["server_checkpoint"], 4);
        let objects = pulled["pulled_objects"].as_array().unwrap();
        assert_eq!(objects.len(), 1);
        assert_eq!(objects[0]["object_version"], 4);
        assert_eq!(objects[0]["data"], serde_json::json!(ciphertext));
    }
}
