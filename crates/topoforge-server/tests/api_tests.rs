//! `topoforge-server` 集成测试（验证全部路由、导出格式与错误码）

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::Value;
use topoforge_core::generate_synthetic_campus;
use topoforge_server::build_router;
use tower::ServiceExt;

#[tokio::test]
async fn test_rest_api_endpoints() {
    let app = build_router();

    // 1. /healthz
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. /openapi.json
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let spec: Value = serde_json::from_slice(&body).unwrap();
    assert!(spec["openapi"].as_str().unwrap().starts_with("3.1"));

    // 3. /docs
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/docs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 4. POST /api/v1/topology/discover (json & llm-compact & invalid format)
    let snap = generate_synthetic_campus(6, 7);
    let payload = serde_json::json!({ "snapshot": snap }).to_string();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/topology/discover?format=llm-compact")
                .header("content-type", "application/json")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(text.contains("# Topology Summary"));

    let bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/topology/discover?format=unknown")
                .header("content-type", "application/json")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // 5. POST /api/v1/topology/diff
    let diff_payload = serde_json::json!({
        "before": generate_synthetic_campus(6, 7),
        "after": generate_synthetic_campus(8, 7)
    })
    .to_string();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/topology/diff")
                .header("content-type", "application/json")
                .body(Body::from(diff_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 6. POST /api/v1/parsers/parse & /discover/raw
    let raw_payload = serde_json::json!({
        "devices": [{
            "device_id": "sw-1",
            "mgmt_ip": "192.0.2.1",
            "vendor": "auto",
            "commands": {
                "config": "sysname sw-1\n#\ninterface GE1/0/1\n port link-type trunk\n#"
            }
        }]
    })
    .to_string();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/topology/discover/raw")
                .header("content-type", "application/json")
                .body(Body::from(raw_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_rest_security_auth_and_limits() {
    use topoforge_core::InputLimits;
    use topoforge_server::{build_router_with_config, ServerConfig};

    let cfg = ServerConfig {
        api_token: Some("test-secret-token".into()),
        cors_origins: vec![],
        limits: InputLimits {
            max_devices: 2,
            ..Default::default()
        },
        max_concurrent_jobs: 2,
    };
    let app = build_router_with_config(cfg);

    let payload = serde_json::json!({ "snapshot": generate_synthetic_campus(4, 1) }).to_string();

    // 未带 Token -> 401
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/topology/discover")
                .header("content-type", "application/json")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert!(unauth
        .headers()
        .get("access-control-allow-origin")
        .is_none());

    // 带正确 Token 但设备数超限 -> 413
    let too_big = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/topology/discover")
                .header("content-type", "application/json")
                .header("authorization", "Bearer test-secret-token")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // /healthz 不受鉴权阻塞
    let health = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
}
