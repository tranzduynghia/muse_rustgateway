pub mod admin;
pub mod openai;

use axum::{
    extract::DefaultBodyLimit,
    middleware,
    routing::{delete, get, post},
    Router,
};
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};

use crate::mcp::handle_mcp;
use crate::security::admin_guard_middleware;
use crate::AppState;

pub fn build_router(state: Arc<AppState>) -> Router {
    let v1_cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let v1_routes = Router::new()
        .route("/models", get(openai::list_models))
        .route("/models/:model", get(openai::get_model))
        .route("/chat/completions", post(openai::chat_completions))
        .route("/responses", post(openai::responses_api))
        .route("/images/generations", post(openai::images_generations))
        .route("/audio/speech", post(openai::audio_speech))
        .route("/tasks", get(openai::v1_list_tasks).post(openai::v1_create_task))
        .route("/tasks/:id", get(openai::v1_get_task).delete(openai::v1_cancel_task))
        .route("/mcp", post(handle_mcp))
        .layer(v1_cors);

    let api_routes = Router::new()
        .route("/health", get(admin::health))
        .route("/overview", get(admin::overview))
        .route("/usage", get(admin::list_usage))
        .route("/sessions", get(admin::list_sessions).post(admin::create_session))
        .route("/sessions/:id", delete(admin::delete_session))
        .route("/sessions/:id/refresh", post(admin::refresh_session_cookie))
        .route("/sessions/test", post(admin::test_session))
        .route(
            "/cookie-capture",
            get(admin::list_cookie_captures).post(admin::start_cookie_capture),
        )
        .route("/cookie-capture/:id", get(admin::get_cookie_capture))
        .route(
            "/cookie-capture/:id/interact",
            post(admin::interact_cookie_capture),
        )
        .route(
            "/cookie-capture/:id/cancel",
            post(admin::cancel_cookie_capture),
        )
        .route("/keys", get(admin::list_keys).post(admin::create_key))
        .route("/keys/:id", delete(admin::delete_key))
        .route("/tunnel/status", get(admin::tunnel_status))
        .route("/tunnel/start", post(admin::tunnel_start))
        .route("/tunnel/stop", post(admin::tunnel_stop))
        .route("/tasks", get(admin::admin_list_tasks))
        .route("/tasks/download", post(admin::download_tasks_zip))
        .route("/media", get(admin::list_media))
        .route("/media/:name", get(admin::serve_media))
        .route("/telegram", get(admin::get_telegram).post(admin::update_telegram))
        .route("/license", get(admin::get_license).post(admin::activate_license))
        .route("/settings", get(admin::get_settings).patch(admin::patch_settings))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            admin_guard_middleware,
        ));

    Router::new()
        .route("/", get(admin::serve_dashboard))
        .route("/health", get(admin::health))
        .nest("/v1", v1_routes)
        .nest("/api", api_routes)
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024))
        .with_state(state)
}
