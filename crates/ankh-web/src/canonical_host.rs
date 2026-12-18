//! Enforce the product origin before starting authentication.

use axum::{
    extract::{Request, State},
    http::{Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

/// Redirect browser navigation from www to the configured HTTPS origin
/// before a session cookie is issued. Never forward an OAuth callback.
pub async fn canonical_host(
    State(origin): State<String>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    let redirect = matches!(*request.method(), Method::GET | Method::HEAD)
        && !matches!(
            path.split('/').nth(1),
            Some("healthz" | "health" | "api" | "admin" | "internal" | "dev")
        )
        && origin.strip_prefix("https://").is_some_and(|apex| {
            request
                .headers()
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                .map(|host| host.strip_suffix(":443").unwrap_or(host))
                .is_some_and(|host| host.eq_ignore_ascii_case(&format!("www.{apex}")))
        });
    if !redirect {
        return next.run(request).await;
    }

    // Assemble the destination from a trusted origin, never the incoming
    // authority.
    let suffix = request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str());
    (
        StatusCode::TEMPORARY_REDIRECT,
        [
            (header::LOCATION, format!("{origin}{suffix}")),
            (header::CACHE_CONTROL, "no-store".to_string()),
            (header::REFERRER_POLICY, "no-referrer".to_string()),
        ],
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::{Router, body::Body, middleware::from_fn_with_state};
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn redirects_only_www_pages_before_cookie_creation() {
        let app = Router::new()
            .fallback(|| async { [(header::SET_COOKIE, "visited=1")] })
            .layer(from_fn_with_state(
                "https://example.com".to_owned(),
                canonical_host,
            ));
        for (method, host, path, redirect) in [
            ("GET", "www.example.com", "/login?return=%2Fapp", true),
            ("HEAD", "WWW.example.com:443", "/authorize-device", true),
            ("GET", "example.com", "/login", false),
            ("GET", "www.example.com.evil", "/login", false),
            ("POST", "www.example.com", "/login", false),
            ("GET", "www.example.com", "/health/ready", false),
            (
                "GET",
                "www.example.com",
                "/api/v1/auth/providers/google/callback?code=test",
                false,
            ),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, host)
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            if redirect {
                assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
                assert_eq!(
                    response.headers()[header::LOCATION],
                    format!("https://example.com{path}")
                );
                assert!(!response.headers().contains_key(header::SET_COOKIE));
            } else {
                assert_eq!(response.status(), StatusCode::OK);
                assert!(response.headers().contains_key(header::SET_COOKIE));
            }
        }
    }
}
