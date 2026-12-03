use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use rust_embed::Embed;

#[derive(Embed)]
#[folder = "web/dist"]
struct WebAssets;

pub async fn static_handler(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some(file) = WebAssets::get(path) {
        return serve_asset(path, file.data.into_owned());
    }

    // API 路径不回退到 SPA index.html
    if raw_path.starts_with("api/") {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }

    if let Some(index) = WebAssets::get("index.html") {
        return serve_asset("index.html", index.data.into_owned());
    }

    (
        StatusCode::SERVICE_UNAVAILABLE,
        "Web UI assets not built. Run `cd web && npm install && npm run build` first.",
    )
        .into_response()
}

fn serve_asset(path: &str, bytes: Vec<u8>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, mime.as_ref().to_string())],
        bytes,
    )
        .into_response()
}
