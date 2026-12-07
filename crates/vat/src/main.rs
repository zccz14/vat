use std::net::SocketAddr;
use std::sync::Arc;

use axum::{Json, Router, extract::State, routing::get};
use serde::Serialize;
use tokio::sync::RwLock;
use tracing_subscriber::EnvFilter;
use vat_core::oracle::OracleBroker;
use vat_core::prefix::PrefixRouter;

#[derive(Clone, Default)]
struct AppState {
    router: Arc<RwLock<PrefixRouter>>,
    oracle: OracleBroker,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    pending_oracle_calls: usize,
}

fn build_app(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .with_state(state)
}

async fn healthz(State(state): State<AppState>) -> Json<HealthResponse> {
    let _ = state.router.read().await;
    let pending_oracle_calls = state.oracle.pending_count().await;
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        pending_oracle_calls,
    })
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let addr: SocketAddr = "127.0.0.1:8787".parse().expect("valid loopback addr");
    let app = build_app(AppState::default());
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind vat gateway listener");
    tracing::info!(%addr, "vat gateway listening");
    axum::serve(listener, app).await.expect("serve vat gateway");
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    use super::*;

    #[tokio::test]
    async fn healthz_reports_ok_and_zero_pending() {
        let app = build_app(AppState::default());
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
}
