//! Parapet sync server binary.

#![forbid(unsafe_code)]

use parapet_server::{routes, MemoryStore};
use std::sync::Arc;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let store = Arc::new(MemoryStore::new());
    let app = routes::router(store);

    let addr = std::env::var("PARAPET_SERVER_ADDR").unwrap_or_else(|_| "0.0.0.0:3000".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    tracing::info!("Parapet sync server listening on {}", addr);
    axum::serve(listener, app).await.unwrap();
}
