use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;

const WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(10);

#[tokio::test]
async fn answers_a_real_client_over_loopback() {
    let served = crate::testing::Served::start().await.unwrap();

    let mut client = crate::proto::scaffold_service_client::ScaffoldServiceClient::connect(
        served.grpc_url.clone(),
    )
    .await
    .unwrap();
    let response = client.ping(crate::proto::PingRequest {}).await.unwrap().into_inner();

    assert_eq!(response.message, "pong");
}

#[tokio::test]
async fn answers_healthz_with_no_content() {
    let served = crate::testing::Served::start().await.unwrap();

    let request = axum::http::Request::get("/healthz").body(axum::body::Body::empty()).unwrap();
    let response = served.rest(request).await;

    assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);
    assert!(axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_path_or_a_method_that_no_route_takes_is_a_refusal() {
    let served = crate::testing::Served::start().await.unwrap();
    let public_id = "0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2b";
    let no_route = (axum::http::StatusCode::NOT_FOUND, "no route has that path");
    let no_method =
        (axum::http::StatusCode::METHOD_NOT_ALLOWED, "the route doesn't take that method");
    let cases = [
        (axum::http::Method::GET, "/nope".to_owned(), no_route, None),
        (axum::http::Method::GET, "/samples/".to_owned(), no_route, None),
        (axum::http::Method::POST, "/healthz/".to_owned(), no_route, None),
        (axum::http::Method::POST, "/healthz".to_owned(), no_method, Some(vec!["GET", "HEAD"])),
        (
            axum::http::Method::PUT,
            "/samples".to_owned(),
            no_method,
            Some(vec!["GET", "HEAD", "POST"]),
        ),
        (
            axum::http::Method::DELETE,
            format!("/samples/{public_id}"),
            no_method,
            Some(vec!["GET", "HEAD"]),
        ),
        (
            axum::http::Method::GET,
            format!("/samples/{public_id}/archive"),
            no_method,
            Some(vec!["POST"]),
        ),
    ];

    for (method, uri, (status, message), allowed) in cases {
        let request = axum::http::Request::builder()
            .method(&method)
            .uri(&uri)
            .body(axum::body::Body::empty());
        let response = served.rest(request.unwrap()).await;

        assert_eq!(response.status(), status, "{method} {uri}");
        let allow = response.headers().get(axum::http::header::ALLOW).map(|allow| {
            let mut allowed: Vec<_> =
                allow.to_str().unwrap().split(',').map(str::to_owned).collect();
            allowed.sort_unstable();
            allowed
        });
        let allowed = allowed.map(|allowed| allowed.into_iter().map(str::to_owned).collect());
        assert_eq!(allow, allowed, "{method} {uri}");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body, serde_json::json!({ "message": message }), "{method} {uri}");
    }
}

#[tokio::test]
async fn a_connection_waits_on_its_client_and_not_on_the_service() {
    const CLIENT_WAIT: std::time::Duration = std::time::Duration::from_millis(500);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let slow = async || {
        tokio::time::sleep(CLIENT_WAIT * 3).await;
        axum::http::StatusCode::NO_CONTENT
    };
    let router = handlers::rest::served::<_, crate::serve::limit::Serving>(
        handlers::rest::budgeted::BudgetedRouter::new(
            database::Budget::of(0),
            axum::Router::new().route("/slow", axum::routing::any(slow)),
        ),
    );
    let listener = crate::serve::limit::Limited::new(listener, 2, CLIENT_WAIT);
    tokio::spawn(crate::serve::serve_on(listener, router, std::future::pending()));

    let started = tokio::time::Instant::now();
    let mut slow = tokio::net::TcpStream::connect(address).await.unwrap();
    slow.write_all(b"GET /slow HTTP/1.1\r\nHost: scaffold\r\n\r\n").await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(WAIT_MAX, slow.read_to_end(&mut response)).await.unwrap().unwrap();
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 204 No Content\r\n"), "{response}");
    assert!(response.ends_with("\r\n\r\n"), "{response}");
    assert!(started.elapsed() >= CLIENT_WAIT * 4, "{:?}", started.elapsed());

    let mut stalled = tokio::net::TcpStream::connect(address).await.unwrap();
    let head = b"POST /slow HTTP/1.1\r\nHost: scaffold\r\nContent-Length: 1\r\n\r\n";
    stalled.write_all(head).await.unwrap();
    let mut response = Vec::new();
    drop(tokio::time::timeout(WAIT_MAX, stalled.read_to_end(&mut response)).await.unwrap());
    assert_eq!(String::from_utf8_lossy(&response), "");
}
