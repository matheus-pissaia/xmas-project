const TRANSACTIONS_MAX: database::Budget = database::Budget::of(2);

const SESSION_COOKIE: &str = "session";

pub(super) fn routes() -> crate::rest::budgeted::BudgetedRouter<crate::state::AppState> {
    crate::rest::budgeted::BudgetedRouter::new(
        TRANSACTIONS_MAX,
        axum::Router::new().route("/auth/code", axum::routing::post(post_code)).route(
            "/auth/session",
            axum::routing::post(post_session).get(get_session).delete(delete_session),
        ),
    )
}

fn failure_refusal(error: &features::login::Error) -> crate::rest::Refusal {
    match error {
        features::login::Error::Database(error) => crate::rest::database_refusal(error),
        features::login::Error::Seal(_)
        | features::login::Error::Open(_)
        | features::login::Error::NoRandomness(_) => {
            tracing::error!(%error, "a login failed");
            crate::rest::Refusal::internal()
        },
    }
}

fn rate_limited() -> crate::rest::Refusal {
    crate::rest::Refusal::new(
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        "too many codes asked for, try again later",
    )
}

fn wrong_code() -> crate::rest::Refusal {
    crate::rest::Refusal::new(axum::http::StatusCode::UNAUTHORIZED, "the code is wrong or expired")
}

fn signed_out() -> crate::rest::Refusal {
    crate::rest::Refusal::new(axum::http::StatusCode::UNAUTHORIZED, "not signed in")
}

#[derive(serde::Deserialize)]
#[serde(transparent)]
struct EmailText(String);

impl crate::parse::FromWire<EmailText> for database::types::NonEmptyText {
    fn from_wire(wire: EmailText) -> Result<Self, String> {
        features::login::normalize_ascii_email(&wire.0).map_err(|error| error.to_string())
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeBody {
    email: EmailText,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionBody {
    email: EmailText,
    code: String,
}

#[derive(serde::Serialize)]
struct SessionResponse {
    email: String,
}

fn client_ip(
    state: &crate::state::AppState,
    peer: Option<axum::Extension<crate::rest::Peer>>,
    headers: &axum::http::HeaderMap,
) -> Result<database::types::NonEmptyText, crate::rest::Refusal> {
    let Some(axum::Extension(crate::rest::Peer(peer))) = peer else {
        tracing::error!("a login request arrived with no peer address");
        return Err(crate::rest::Refusal::internal());
    };
    let lines =
        headers.get_all(features::forwarded::HEADER).iter().map(axum::http::HeaderValue::as_bytes);
    let address = features::forwarded::client_address(peer, lines, &state.trusted_proxies);
    database::types::NonEmptyText::try_from(address.to_string())
        .map_err(|_| unreachable!("{address}: an address is text"))
}

fn session_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == SESSION_COOKIE).then_some(value))
        .filter(|value| !value.is_empty())
}

fn set_cookie(value: &str, max_age_seconds: i64) -> [(axum::http::header::HeaderName, String); 1] {
    let cookie = format!(
        "{SESSION_COOKIE}={value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={max_age_seconds}"
    );
    [(axum::http::header::SET_COOKIE, cookie)]
}

async fn post_code(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
    peer: Option<axum::Extension<crate::rest::Peer>>,
    headers: axum::http::HeaderMap,
    body: Result<axum::Json<CodeBody>, axum::extract::rejection::JsonRejection>,
) -> Result<axum::http::StatusCode, crate::rest::Refusal> {
    let axum::Json(CodeBody { email }) = body?;
    let email = crate::parse::parse!(email)?;
    let ip = client_ip(&state, peer, &headers)?;

    match features::login::request_code(&state.database, state.cipher.as_ref(), email, ip).await {
        Ok(features::login::RequestOutcome::Sent) => Ok(axum::http::StatusCode::ACCEPTED),
        Ok(features::login::RequestOutcome::RateLimited) => Err(rate_limited()),
        Err(error) => Err(failure_refusal(&error)),
    }
}

async fn post_session(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
    body: Result<axum::Json<SessionBody>, axum::extract::rejection::JsonRejection>,
) -> Result<
    (axum::http::StatusCode, [(axum::http::header::HeaderName, String); 1]),
    crate::rest::Refusal,
> {
    let axum::Json(SessionBody { email, code }) = body?;
    let email = crate::parse::parse!(email)?;

    match features::login::verify_code(&state.database, state.cipher.as_ref(), email, &code).await {
        Ok(features::login::VerifyOutcome::SignedIn(token)) => Ok((
            axum::http::StatusCode::NO_CONTENT,
            set_cookie(token.as_str(), database::queries::login::SESSION_LIFETIME.whole_seconds()),
        )),
        Ok(features::login::VerifyOutcome::Wrong | features::login::VerifyOutcome::NoLiveCode) => {
            Err(wrong_code())
        },
        Err(error) => Err(failure_refusal(&error)),
    }
}

async fn get_session(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
    headers: axum::http::HeaderMap,
) -> Result<axum::Json<SessionResponse>, crate::rest::Refusal> {
    let Some(token) = session_token(&headers) else {
        return Err(signed_out());
    };
    match features::login::current(&state.database, token).await {
        Ok(features::login::SessionOutcome::Active { email }) => {
            Ok(axum::Json(SessionResponse { email: email.into_string() }))
        },
        Ok(features::login::SessionOutcome::SignedOut) => Err(signed_out()),
        Err(error) => Err(failure_refusal(&error)),
    }
}

async fn delete_session(
    axum::extract::State(state): axum::extract::State<crate::state::AppState>,
    headers: axum::http::HeaderMap,
) -> Result<
    (axum::http::StatusCode, [(axum::http::header::HeaderName, String); 1]),
    crate::rest::Refusal,
> {
    if let Some(token) = session_token(&headers) {
        features::login::sign_out(&state.database, token)
            .await
            .map_err(|error| failure_refusal(&error))?;
    }
    Ok((axum::http::StatusCode::NO_CONTENT, set_cookie("", 0)))
}

#[cfg(test)]
mod tests {
    fn headers(lines: &[&str]) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        for line in lines {
            headers.append(axum::http::header::COOKIE, line.parse().unwrap());
        }
        headers
    }

    #[test]
    fn the_session_cookie_is_found_among_others_and_across_lines() {
        let token =
            |lines: &[&str]| crate::rest::login::session_token(&headers(lines)).map(str::to_owned);
        assert_eq!(token(&["session=abc"]), Some("abc".to_owned()));
        assert_eq!(token(&["theme=dark; session=abc; other=1"]), Some("abc".to_owned()));
        assert_eq!(token(&["theme=dark", "session=abc"]), Some("abc".to_owned()));
        assert_eq!(token(&["session="]), None);
        assert_eq!(token(&["xsession=abc", "theme=dark"]), None);
        assert_eq!(token(&[]), None);
    }

    #[test]
    fn the_cookie_that_signs_in_is_http_only_secure_and_same_site_lax() {
        let [(name, cookie)] = crate::rest::login::set_cookie("abc", 60);
        assert_eq!(name, axum::http::header::SET_COOKIE);
        assert_eq!(cookie, "session=abc; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=60");
    }
}
