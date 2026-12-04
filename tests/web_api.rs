use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

use rustsbc::config::AuthBootstrap;
use rustsbc::state::AppState;
use rustsbc::storage::Storage;
use rustsbc::web;

fn test_app() -> (axum::Router, String) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.keep().join("api_test.db");
    let storage = Arc::new(Storage::open(&db_path).unwrap());
    let auth = AuthBootstrap {
        initial_username: "admin".into(),
        initial_password: "test-password".into(),
        jwt_secret: "test-jwt-secret".into(),
    };
    let init = storage.bootstrap(&auth).unwrap();
    let state = Arc::new(AppState::new(
        init.runtime_config,
        init.active_revision,
        storage,
        init.jwt_secret,
    ));
    (web::build_router(state), "test-password".into())
}

#[tokio::test]
async fn health_login_preset_and_accounts_flow() {
    let (app, password) = test_app();

    // 1. Health endpoint is public
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Status requires JWT
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Login returns JWT token
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "username": "admin",
                        "password": password
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let login_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let token = login_json["token"].as_str().unwrap().to_string();

    // 4. Apply ext_to_ext preset -> revision becomes 2
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/config/apply-preset")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mode": "ext_to_ext",
                        "private_ip": "172.16.0.10",
                        "public_ip": "8.8.8.8"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let preset_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(preset_json["revision"], 2);
    assert_eq!(preset_json["config"]["topology"], "ext_to_ext");

    // 5. Rollback to revision 1 -> creates revision 3
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/config/rollback/1")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let rb_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(rb_json["revision"], 3);
    assert_eq!(rb_json["config"]["topology"], "ext_to_int");

    // 6. Route simulator
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/routes/test")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "inbound_realm": "public",
                        "caller": "1001",
                        "callee": "9000"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let sim_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(sim_json["kind"], "candidates");

    // 7. Export TOML -> Import TOML roundtrip
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/config/export")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let exported_toml = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/config/import")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "toml": exported_toml,
                        "note": "roundtrip import"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 8. Regenerate TLS self-signed cert
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/certs/regenerate")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "sans": ["sbc.local"] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 9. Prometheus metrics endpoint
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains("rustsbc_active_calls"));
}
