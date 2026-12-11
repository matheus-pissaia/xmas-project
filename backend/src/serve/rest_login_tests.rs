const PEER: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));

fn request(
    method: axum::http::Method,
    uri: &str,
    body: &serde_json::Value,
    cookie: Option<&str>,
) -> axum::http::Request<axum::body::Body> {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header(axum::http::header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        builder = builder.header(axum::http::header::COOKIE, cookie);
    }
    let mut request = builder.body(axum::body::Body::from(body.to_string())).unwrap();
    request.extensions_mut().insert(handlers::rest::Peer(PEER));
    request
}

async fn json(response: axum::response::Response) -> serde_json::Value {
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    if body.is_empty() { serde_json::Value::Null } else { serde_json::from_slice(&body).unwrap() }
}

async fn asked_code(served: &crate::testing::Served, email: &str) -> String {
    let body = serde_json::json!({ "email": email });
    let response = served.rest(request(axum::http::Method::POST, "/auth/code", &body, None)).await;
    assert_eq!(response.status(), axum::http::StatusCode::ACCEPTED);
    let client = served.look().await.unwrap();
    let select = "SELECT id::text FROM login_codes ORDER BY created_at DESC LIMIT 1";
    let id: String = client.query_one(select, &[]).await.unwrap().get(0);
    let id: database::types::Uuidv7 = id.parse().unwrap();
    let wait = database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();
    let pool = database::testing::pool(served.test_database.url(), std::num::NonZeroU16::MIN, wait)
        .unwrap();
    let cipher = seal::testing::cipher();
    match features::login::pending_code(&pool, &cipher, id).await.unwrap() {
        features::login::PendingOutcome::Pending { code, .. } => code,
        features::login::PendingOutcome::Gone => panic!("the code is gone"),
    }
}

fn cookie_of(response: &axum::response::Response) -> String {
    let set = response.headers().get(axum::http::header::SET_COOKIE).unwrap();
    set.to_str().unwrap().to_owned()
}

#[tokio::test]
async fn a_malformed_email_is_refused_and_a_good_one_is_accepted() {
    let served = crate::testing::Served::start().await.unwrap();

    for email in ["", "no-at", "a@b", "a b@example.com"] {
        let body = serde_json::json!({ "email": email });
        let response =
            served.rest(request(axum::http::Method::POST, "/auth/code", &body, None)).await;
        assert_eq!(response.status(), axum::http::StatusCode::UNPROCESSABLE_ENTITY, "{email}");
    }
    let body = serde_json::json!({ "email": "  Ana@Example.com " });
    let response = served.rest(request(axum::http::Method::POST, "/auth/code", &body, None)).await;

    assert_eq!(response.status(), axum::http::StatusCode::ACCEPTED);
    let client = served.look().await.unwrap();
    let email: String =
        client.query_one("SELECT email::text FROM login_codes", &[]).await.unwrap().get(0);
    assert_eq!(email, "ana@example.com");
}

#[tokio::test]
async fn a_request_with_no_peer_address_is_an_internal_error() {
    let served = crate::testing::Served::start().await.unwrap();
    let body = serde_json::json!({ "email": "ana@example.com" });
    let mut asked = request(axum::http::Method::POST, "/auth/code", &body, None);
    asked.extensions_mut().remove::<handlers::rest::Peer>();

    let response = served.rest(asked).await;

    assert_eq!(response.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn the_fourth_code_asked_for_in_a_row_is_too_many() {
    let served = crate::testing::Served::start().await.unwrap();
    let body = serde_json::json!({ "email": "ana@example.com" });

    for _ in 0..features::login::REQUESTS_PER_EMAIL_MAX {
        let response =
            served.rest(request(axum::http::Method::POST, "/auth/code", &body, None)).await;
        assert_eq!(response.status(), axum::http::StatusCode::ACCEPTED);
    }
    let response = served.rest(request(axum::http::Method::POST, "/auth/code", &body, None)).await;

    assert_eq!(response.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_right_code_sets_a_session_cookie_that_names_the_email_until_it_is_deleted() {
    let served = crate::testing::Served::start().await.unwrap();
    let code = asked_code(&served, "ana@example.com").await;

    let body = serde_json::json!({ "email": "ANA@example.com", "code": code });
    let response =
        served.rest(request(axum::http::Method::POST, "/auth/session", &body, None)).await;

    assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);
    let set = cookie_of(&response);
    let (pair, attributes) = set.split_once("; ").unwrap();
    assert_eq!(attributes, "HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000");
    assert!(pair.starts_with("session="), "{pair}");
    assert_eq!(pair.len(), "session=".len() + 43);

    let nothing = serde_json::Value::Null;
    let got =
        served.rest(request(axum::http::Method::GET, "/auth/session", &nothing, Some(pair))).await;
    assert_eq!(got.status(), axum::http::StatusCode::OK);
    assert_eq!(json(got).await, serde_json::json!({ "email": "ana@example.com" }));

    let deleted = served
        .rest(request(axum::http::Method::DELETE, "/auth/session", &nothing, Some(pair)))
        .await;
    assert_eq!(deleted.status(), axum::http::StatusCode::NO_CONTENT);
    assert_eq!(cookie_of(&deleted), "session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");
    let again =
        served.rest(request(axum::http::Method::GET, "/auth/session", &nothing, Some(pair))).await;
    assert_eq!(again.status(), axum::http::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_wrong_code_and_a_missing_or_made_up_cookie_are_unauthorized_without_a_cookie_set() {
    let served = crate::testing::Served::start().await.unwrap();
    let code = asked_code(&served, "ana@example.com").await;
    let wrong = if code == "000000" { "000001" } else { "000000" };

    let body = serde_json::json!({ "email": "ana@example.com", "code": wrong });
    let response =
        served.rest(request(axum::http::Method::POST, "/auth/session", &body, None)).await;
    assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(axum::http::header::SET_COOKIE).is_none());
    assert_eq!(
        json(response).await,
        serde_json::json!({ "message": "the code is wrong or expired" })
    );

    let nothing = serde_json::Value::Null;
    for cookie in [None, Some("session=made-up"), Some("theme=dark")] {
        let response =
            served.rest(request(axum::http::Method::GET, "/auth/session", &nothing, cookie)).await;
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED, "{cookie:?}");
        assert_eq!(json(response).await, serde_json::json!({ "message": "not signed in" }));
    }
}

#[tokio::test]
async fn deleting_a_session_with_no_cookie_still_clears_the_cookie() {
    let served = crate::testing::Served::start().await.unwrap();
    let nothing = serde_json::Value::Null;

    let response =
        served.rest(request(axum::http::Method::DELETE, "/auth/session", &nothing, None)).await;

    assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);
    assert!(cookie_of(&response).contains("Max-Age=0"));
}
