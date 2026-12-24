//! `topoforge-server`：纯无状态同步 REST API 服务（Axum + OpenAPI 3.1）

use axum::{
    extract::{Query, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use topoforge_core::{
    diff_topologies, discover, export_diff, export_topology, validate_snapshot_limits,
    DiscoverOptions, ExportFormat, InputLimits, NetworkSnapshot, ScopeFilter, TopologyDiff,
    TopologyResult,
};
use topoforge_parsers::{parse_bundle, ParseBundleResult, RawDeviceInput};
use tower_http::{
    cors::CorsLayer, limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer,
};
use utoipa::{OpenApi, ToSchema};

/// 默认请求体上限（16 MiB）
pub const DEFAULT_BODY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
/// 默认单次请求超时时间（30 秒）
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// 默认并发计算配额（防止 CPU/内存 DoS 拖垮异步运行时）
pub const DEFAULT_MAX_CONCURRENT_JOBS: usize = 4;

/// 服务端运行配置（可由环境变量或测试注入）
#[derive(Clone)]
pub struct ServerConfig {
    pub api_token: Option<String>,
    pub cors_origins: Vec<String>,
    pub limits: InputLimits,
    pub max_concurrent_jobs: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let api_token = std::env::var("TOPOFORGE_API_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let cors_origins = std::env::var("TOPOFORGE_CORS_ORIGINS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Self {
            api_token,
            cors_origins,
            limits: InputLimits::default(),
            max_concurrent_jobs: DEFAULT_MAX_CONCURRENT_JOBS,
        }
    }
}

#[derive(Clone)]
struct AppState {
    config: Arc<ServerConfig>,
    compute_permits: Arc<Semaphore>,
}

/// 导出格式查询参数
#[derive(Debug, Default, Deserialize)]
pub struct FormatQuery {
    #[serde(default)]
    pub format: Option<String>,
}

/// 健康检查响应
#[derive(Debug, Serialize, ToSchema)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub version: String,
}

/// 标准拓扑发现请求体
#[derive(Debug, Deserialize, ToSchema)]
pub struct DiscoverRequest {
    #[schema(value_type = Object)]
    pub snapshot: NetworkSnapshot,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub options: Option<DiscoverOptions>,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub scope: Option<ScopeFilter>,
}

/// 原始厂商 CLI 文本发现请求体
#[derive(Debug, Deserialize, ToSchema)]
pub struct DiscoverRawRequest {
    #[schema(value_type = Vec<Object>)]
    pub devices: Vec<RawDeviceInput>,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub options: Option<DiscoverOptions>,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub scope: Option<ScopeFilter>,
}

/// 原始 CLI 解析请求体
#[derive(Debug, Deserialize, ToSchema)]
pub struct ParseCliRequest {
    #[schema(value_type = Vec<Object>)]
    pub devices: Vec<RawDeviceInput>,
}

/// 拓扑差异分析请求体（支持直接传入两份快照）
#[derive(Debug, Deserialize, ToSchema)]
pub struct DiffRequest {
    #[schema(value_type = Object)]
    pub before: NetworkSnapshot,
    #[schema(value_type = Object)]
    pub after: NetworkSnapshot,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub options: Option<DiscoverOptions>,
}

/// 原始 CLI 发现组合响应
#[derive(Debug, Serialize, ToSchema)]
pub struct DiscoverRawResponse {
    #[schema(value_type = Object)]
    pub topology: TopologyResult,
    #[schema(value_type = Vec<Object>)]
    pub parse_reports: Vec<topoforge_parsers::ParseReport>,
}

/// 标准错误响应
#[derive(Debug, Serialize, ToSchema)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "topoforge API",
        version = "0.1.0",
        description = "Stateless, deterministic, multi-source network topology discovery REST API."
    ),
    paths(
        healthz,
        discover_topology,
        discover_topology_raw,
        parse_cli,
        diff_topology
    ),
    components(schemas(
        HealthResponse,
        DiscoverRequest,
        DiscoverRawRequest,
        ParseCliRequest,
        DiffRequest,
        DiscoverRawResponse,
        ApiError
    )),
    tags(
        (name = "system", description = "Service health and metadata"),
        (name = "topology", description = "Topology discovery and diff"),
        (name = "parsers", description = "Multi-vendor CLI text parsing")
    )
)]
pub struct ApiDoc;

/// 使用默认环境配置构建 Axum 路由
pub fn build_router() -> Router {
    build_router_with_config(ServerConfig::default())
}

/// 使用显式配置构建带请求体限制、规模校验、并发配额、可选鉴权与默认拒绝 CORS 的 Axum 路由
pub fn build_router_with_config(config: ServerConfig) -> Router {
    let permits = config.max_concurrent_jobs.max(1);
    let cors_origins = config.cors_origins.clone();
    let state = AppState {
        config: Arc::new(config),
        compute_permits: Arc::new(Semaphore::new(permits)),
    };

    let api_routes = Router::new()
        .route("/api/v1/topology/discover", post(discover_topology))
        .route("/api/v1/topology/discover/raw", post(discover_topology_raw))
        .route("/api/v1/topology/diff", post(diff_topology))
        .route("/api/v1/parsers/parse", post(parse_cli))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/openapi.json", get(openapi_json))
        .route("/docs", get(docs_page))
        .merge(api_routes)
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(DEFAULT_BODY_LIMIT_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        ))
        .layer(TraceLayer::new_for_http());

    // 默认不开放跨站访问，仅在显式配置 TOPOFORGE_CORS_ORIGINS 时启用白名单
    if !cors_origins.is_empty() {
        let allowed: Vec<HeaderValue> = cors_origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        if !allowed.is_empty() {
            router = router.layer(CorsLayer::new().allow_origin(allowed));
        }
    }

    router
}

/// 可选 Bearer / X-API-Key 鉴权中间件（设置 `TOPOFORGE_API_TOKEN` 后生效）
async fn auth_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(expected) = &state.config.api_token else {
        return next.run(req).await;
    };
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .or_else(|| req.headers().get("x-api-key").and_then(|v| v.to_str().ok()));

    match provided {
        Some(tok) if constant_time_eq(tok.trim().as_bytes(), expected.as_bytes()) => {
            next.run(req).await
        }
        _ => (
            StatusCode::UNAUTHORIZED,
            Json(ApiError {
                code: "unauthorized".to_string(),
                message: "缺少或无效的 API Token".to_string(),
            }),
        )
            .into_response(),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // 长度差异与内容差异统一累计，避免长度不匹配时短路泄漏时序
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let xa = if i < a.len() { a[i] } else { 0 };
        let xb = if i < b.len() { b[i] } else { 0 };
        diff |= (xa ^ xb) as usize;
    }
    diff == 0
}

#[utoipa::path(
    get,
    path = "/healthz",
    tag = "system",
    responses((status = 200, description = "OK", body = HealthResponse))
)]
async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
        service: "topoforge-server".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

#[utoipa::path(
    post,
    path = "/api/v1/topology/discover",
    tag = "topology",
    params(("format" = Option<String>, Query, description = "Export format: json | dot | mermaid | cytoscape | llm-compact")),
    request_body = DiscoverRequest,
    responses(
        (status = 200, description = "Discovered topology"),
        (status = 400, description = "Invalid format or request", body = ApiError),
        (status = 413, description = "Snapshot exceeds limits", body = ApiError),
        (status = 429, description = "Server compute quota saturated", body = ApiError)
    )
)]
async fn discover_topology(
    State(state): State<AppState>,
    Query(query): Query<FormatQuery>,
    Json(req): Json<DiscoverRequest>,
) -> Response {
    let format = match parse_format(query.format.as_deref()) {
        Ok(f) => f,
        Err(msg) => return bad_request("invalid_format", msg),
    };
    if let Err(msg) = validate_snapshot_limits(&req.snapshot, &state.config.limits) {
        return payload_too_large("snapshot_limit_exceeded", msg);
    }
    let Ok(_permit) = state.compute_permits.clone().try_acquire_owned() else {
        return too_many_requests("compute_quota_exceeded", "并发计算配额已满，请稍后重试");
    };

    let options = req.options.unwrap_or_default();
    let res = tokio::task::spawn_blocking(move || {
        let started = std::time::Instant::now();
        let mut result = discover(&req.snapshot, &options, req.scope.as_ref());
        result.stats.elapsed_micros = started.elapsed().as_micros() as u64;
        result
    })
    .await;

    match res {
        Ok(result) => render_result(&result, format),
        Err(e) => internal_error(format!("计算任务失败: {e}")),
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/topology/discover/raw",
    tag = "topology",
    params(("format" = Option<String>, Query, description = "Export format: json | dot | mermaid | cytoscape | llm-compact")),
    request_body = DiscoverRawRequest,
    responses(
        (status = 200, description = "Parsed and discovered topology"),
        (status = 400, description = "Invalid format or request", body = ApiError),
        (status = 413, description = "Input exceeds limits", body = ApiError),
        (status = 429, description = "Server compute quota saturated", body = ApiError)
    )
)]
async fn discover_topology_raw(
    State(state): State<AppState>,
    Query(query): Query<FormatQuery>,
    Json(req): Json<DiscoverRawRequest>,
) -> Response {
    let format = match parse_format(query.format.as_deref()) {
        Ok(f) => f,
        Err(msg) => return bad_request("invalid_format", msg),
    };
    if req.devices.len() > state.config.limits.max_devices {
        return payload_too_large(
            "device_limit_exceeded",
            format!(
                "设备数量 {} 超过上限 {}",
                req.devices.len(),
                state.config.limits.max_devices
            ),
        );
    }
    let Ok(_permit) = state.compute_permits.clone().try_acquire_owned() else {
        return too_many_requests("compute_quota_exceeded", "并发计算配额已满，请稍后重试");
    };

    let options = req.options.unwrap_or_default();
    let limits = state.config.limits;
    let res = tokio::task::spawn_blocking(move || {
        let started = std::time::Instant::now();
        let parsed = parse_bundle(&req.devices);
        validate_snapshot_limits(&parsed.snapshot, &limits)?;
        let mut topology = discover(&parsed.snapshot, &options, req.scope.as_ref());
        topology.stats.elapsed_micros = started.elapsed().as_micros() as u64;
        Ok((topology, parsed.reports))
    })
    .await;

    match res {
        Ok(Ok((topology, parse_reports))) => {
            if format == ExportFormat::Json {
                (
                    StatusCode::OK,
                    Json(DiscoverRawResponse {
                        topology,
                        parse_reports,
                    }),
                )
                    .into_response()
            } else {
                render_result(&topology, format)
            }
        }
        Ok(Err(msg)) => payload_too_large("snapshot_limit_exceeded", msg),
        Err(e) => internal_error(format!("计算任务失败: {e}")),
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/parsers/parse",
    tag = "parsers",
    request_body = ParseCliRequest,
    responses(
        (status = 200, description = "Normalized IR snapshot and parse reports"),
        (status = 413, description = "Input exceeds limits", body = ApiError),
        (status = 429, description = "Server compute quota saturated", body = ApiError)
    )
)]
async fn parse_cli(State(state): State<AppState>, Json(req): Json<ParseCliRequest>) -> Response {
    if req.devices.len() > state.config.limits.max_devices {
        return payload_too_large(
            "device_limit_exceeded",
            format!(
                "设备数量 {} 超过上限 {}",
                req.devices.len(),
                state.config.limits.max_devices
            ),
        );
    }
    let Ok(_permit) = state.compute_permits.clone().try_acquire_owned() else {
        return too_many_requests("compute_quota_exceeded", "并发计算配额已满，请稍后重试");
    };
    let limits = state.config.limits;
    match tokio::task::spawn_blocking(move || {
        let parsed: ParseBundleResult = parse_bundle(&req.devices);
        validate_snapshot_limits(&parsed.snapshot, &limits)?;
        Ok::<_, String>(parsed)
    })
    .await
    {
        Ok(Ok(parsed)) => (StatusCode::OK, Json(parsed)).into_response(),
        Ok(Err(msg)) => payload_too_large("snapshot_limit_exceeded", msg),
        Err(e) => internal_error(format!("解析任务失败: {e}")),
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/topology/diff",
    tag = "topology",
    params(("format" = Option<String>, Query, description = "json | llm-compact")),
    request_body = DiffRequest,
    responses(
        (status = 200, description = "Topology diff report"),
        (status = 400, description = "Invalid format", body = ApiError),
        (status = 413, description = "Snapshot exceeds limits", body = ApiError),
        (status = 429, description = "Server compute quota saturated", body = ApiError)
    )
)]
async fn diff_topology(
    State(state): State<AppState>,
    Query(query): Query<FormatQuery>,
    Json(req): Json<DiffRequest>,
) -> Response {
    let format = match parse_format(query.format.as_deref()) {
        Ok(f) => f,
        Err(msg) => return bad_request("invalid_format", msg),
    };
    if let Err(msg) = validate_snapshot_limits(&req.before, &state.config.limits) {
        return payload_too_large("snapshot_limit_exceeded", msg);
    }
    if let Err(msg) = validate_snapshot_limits(&req.after, &state.config.limits) {
        return payload_too_large("snapshot_limit_exceeded", msg);
    }
    let Ok(_permit) = state.compute_permits.clone().try_acquire_owned() else {
        return too_many_requests("compute_quota_exceeded", "并发计算配额已满，请稍后重试");
    };
    let opts = req.options.unwrap_or_default();
    let res = tokio::task::spawn_blocking(move || {
        let before = discover(&req.before, &opts, None);
        let after = discover(&req.after, &opts, None);
        diff_topologies(&before, &after)
    })
    .await;

    let diff: TopologyDiff = match res {
        Ok(d) => d,
        Err(e) => return internal_error(format!("Diff 任务失败: {e}")),
    };

    if format == ExportFormat::LlmCompact {
        match export_diff(&diff, format) {
            Ok(text) => (
                StatusCode::OK,
                [("content-type", "text/markdown; charset=utf-8")],
                text,
            )
                .into_response(),
            Err(e) => internal_error(e),
        }
    } else {
        (StatusCode::OK, Json(diff)).into_response()
    }
}

async fn openapi_json() -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "application/json; charset=utf-8")],
        serde_json::to_string_pretty(&ApiDoc::openapi()).unwrap_or_else(|_| json!({}).to_string()),
    )
}

/// 内嵌离线可读文档页面，同时展示 OpenAPI 3.1 入口与核心端点列表
async fn docs_page() -> Html<&'static str> {
    Html(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>topoforge API Documentation</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 920px; margin: 2rem auto; padding: 0 1rem; color: #1e293b; }
    code { background: #f1f5f9; padding: 2px 6px; border-radius: 4px; }
    table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
    th, td { text-align: left; border-bottom: 1px solid #e2e8f0; padding: 0.6rem; }
    .method { font-weight: 700; color: #0369a1; }
  </style>
</head>
<body>
  <h1>topoforge REST API (OpenAPI 3.1)</h1>
  <p>Stateless, deterministic, multi-source network topology discovery engine.</p>
  <p>Security: set <code>TOPOFORGE_API_TOKEN</code> to enforce Bearer / <code>X-API-Key</code> auth on <code>/api/*</code>, and <code>TOPOFORGE_CORS_ORIGINS</code> to allow specific origins.</p>
  <p>Raw OpenAPI schema: <a href="/openapi.json"><code>/openapi.json</code></a></p>
  <table>
    <tr><th>Method</th><th>Path</th><th>Description</th></tr>
    <tr><td class="method">GET</td><td><code>/healthz</code></td><td>Health check &amp; version</td></tr>
    <tr><td class="method">POST</td><td><code>/api/v1/topology/discover?format=...</code></td><td>Discover topology from normalized IR JSON</td></tr>
    <tr><td class="method">POST</td><td><code>/api/v1/topology/discover/raw?format=...</code></td><td>Parse H3C/Huawei/Cisco CLI text and discover topology</td></tr>
    <tr><td class="method">POST</td><td><code>/api/v1/topology/diff?format=json|llm-compact</code></td><td>Compute deterministic diff between two snapshots</td></tr>
    <tr><td class="method">POST</td><td><code>/api/v1/parsers/parse</code></td><td>Parse raw CLI text into normalized IR snapshot + ParseReport</td></tr>
    <tr><td class="method">GET</td><td><code>/openapi.json</code></td><td>OpenAPI 3.1 specification</td></tr>
  </table>
</body>
</html>"#,
    )
}

fn parse_format(raw: Option<&str>) -> Result<ExportFormat, String> {
    match raw {
        None | Some("") => Ok(ExportFormat::Json),
        Some(s) => s.parse::<ExportFormat>(),
    }
}

fn render_result(result: &TopologyResult, format: ExportFormat) -> Response {
    match format {
        ExportFormat::Json => (StatusCode::OK, Json(result)).into_response(),
        ExportFormat::Cytoscape => match export_topology(result, format) {
            Ok(body) => (
                StatusCode::OK,
                [("content-type", "application/json; charset=utf-8")],
                body,
            )
                .into_response(),
            Err(e) => internal_error(e),
        },
        ExportFormat::Dot => match export_topology(result, format) {
            Ok(body) => (
                StatusCode::OK,
                [("content-type", "text/vnd.graphviz; charset=utf-8")],
                body,
            )
                .into_response(),
            Err(e) => internal_error(e),
        },
        ExportFormat::Mermaid | ExportFormat::LlmCompact => match export_topology(result, format) {
            Ok(body) => (
                StatusCode::OK,
                [("content-type", "text/markdown; charset=utf-8")],
                body,
            )
                .into_response(),
            Err(e) => internal_error(e),
        },
    }
}

fn bad_request(code: &str, message: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(ApiError {
            code: code.to_string(),
            message,
        }),
    )
        .into_response()
}

fn payload_too_large(code: &str, message: String) -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        Json(ApiError {
            code: code.to_string(),
            message,
        }),
    )
        .into_response()
}

fn too_many_requests(code: &str, message: &str) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(ApiError {
            code: code.to_string(),
            message: message.to_string(),
        }),
    )
        .into_response()
}

fn internal_error(message: String) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ApiError {
            code: "internal_error".to_string(),
            message,
        }),
    )
        .into_response()
}
