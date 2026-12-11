use axum::extract::FromRequest as _;

mod login;
mod samples;

const BODY_MAX: usize = 64 * 1024;

pub trait InService: Send + Sync + 'static {
    type Guard: Send;

    fn enter(&self) -> Self::Guard;
}

#[derive(Clone)]
struct Tracked<C>(C);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer(pub std::net::IpAddr);

pub mod budgeted {
    #[must_use]
    pub struct BudgetedRouter<S>(axum::Router<S>);

    impl<S: Clone + Send + Sync + 'static> BudgetedRouter<S> {
        pub fn new(budget: database::Budget, routes: axum::Router<S>) -> Self {
            Self(routes.layer(axum::middleware::from_fn_with_state(budget, within_budget)))
        }

        pub fn merge(self, other: Self) -> Self {
            Self(self.0.merge(other.0))
        }

        pub(super) fn into_router(self) -> axum::Router<S> {
            self.0
        }
    }

    async fn within_budget(
        axum::extract::State(transactions): axum::extract::State<database::Budget>,
        request: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        database::within(transactions, next.run(request)).await
    }
}

#[derive(Clone)]
pub struct Connection<C> {
    router: axum::Router,
    tracker: Tracked<C>,
    peer: Peer,
}

impl<C: InService + Clone> tower::Service<axum::http::Request<axum::body::Body>> for Connection<C> {
    type Response = axum::response::Response;
    type Error = std::convert::Infallible;
    type Future = axum::routing::future::RouteFuture<std::convert::Infallible>;

    fn poll_ready(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        tower::Service::<axum::http::Request<axum::body::Body>>::poll_ready(
            &mut self.router,
            context,
        )
    }

    fn call(&mut self, mut request: axum::http::Request<axum::body::Body>) -> Self::Future {
        request.extensions_mut().insert(self.tracker.clone());
        request.extensions_mut().insert(self.peer);
        tower::Service::call(&mut self.router, request)
    }
}

#[must_use]
pub struct Served<C: InService, S = ()> {
    router: axum::Router<S>,
    _connection: std::marker::PhantomData<fn(C)>,
}

impl<C: InService, S: Clone + Send + Sync + 'static> Served<C, S> {
    pub fn with_state<S2>(self, state: S) -> Served<C, S2> {
        Served { router: self.router.with_state(state), _connection: std::marker::PhantomData }
    }
}

impl<C: InService + Clone> Served<C> {
    #[must_use]
    pub fn for_connection(&self, connection: C, peer: std::net::IpAddr) -> Connection<C> {
        Connection { router: self.router.clone(), tracker: Tracked(connection), peer: Peer(peer) }
    }
}

fn app_routes(draining: stop::Draining) -> budgeted::BudgetedRouter<crate::state::AppState> {
    let readyz = move || {
        std::future::ready(if draining.has_begun() {
            Err(Refusal::new(axum::http::StatusCode::SERVICE_UNAVAILABLE, "the server is stopping"))
        } else {
            Ok(axum::http::StatusCode::OK)
        })
    };
    let probes = budgeted::BudgetedRouter::new(
        database::Budget::of(0),
        axum::Router::new()
            .route("/healthz", axum::routing::get(healthz))
            .route("/readyz", axum::routing::get(readyz)),
    );
    probes.merge(samples::routes()).merge(login::routes())
}

fn with_fallbacks<S: Clone + Send + Sync + 'static>(
    routes: budgeted::BudgetedRouter<S>,
) -> axum::Router<S> {
    routes
        .into_router()
        .fallback(|| database::within(database::Budget::of(0), std::future::ready(no_route())))
        .method_not_allowed_fallback(|| {
            database::within(database::Budget::of(0), std::future::ready(no_method()))
        })
}

fn outer_layers<S: Clone + Send + Sync + 'static>(routes: axum::Router<S>) -> axum::Router<S> {
    routes
        .layer(axum::extract::DefaultBodyLimit::max(BODY_MAX))
        .layer(telemetry::Requests::http(&telemetry::meter(), matched_route))
}

pub fn router(state: crate::state::AppState, draining: stop::Draining) -> axum::Router {
    let routes = with_fallbacks(app_routes(draining)).layer(axum::middleware::from_fn(read_body));
    outer_layers(routes).with_state(state)
}

pub fn router_with<C: InService + Clone>(
    state: crate::state::AppState,
    draining: stop::Draining,
) -> Served<C> {
    served::<_, C>(app_routes(draining)).with_state(state)
}

pub fn served<S: Clone + Send + Sync + 'static, C: InService + Clone>(
    routes: budgeted::BudgetedRouter<S>,
) -> Served<C, S> {
    let routes = with_fallbacks(routes).layer(axum::middleware::from_fn(in_service::<C>));
    Served { router: outer_layers(routes), _connection: std::marker::PhantomData }
}

fn matched_route(extensions: &axum::http::Extensions) -> Option<&str> {
    extensions.get::<axum::extract::MatchedPath>().map(axum::extract::MatchedPath::as_str)
}

async fn read_body(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, Refusal> {
    let (parts, body) = request.into_parts();
    let whole = axum::body::Bytes::from_request(
        axum::extract::Request::from_parts(parts.clone(), body),
        &(),
    )
    .await?;
    Ok(next.run(axum::extract::Request::from_parts(parts, axum::body::Body::from(whole))).await)
}

async fn in_service<C: InService + Clone>(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, Refusal> {
    let (parts, body) = request.into_parts();
    let whole = axum::body::Bytes::from_request(
        axum::extract::Request::from_parts(parts.clone(), body),
        &(),
    )
    .await?;
    let Some(Tracked(serving)) = parts.extensions.get::<Tracked<C>>() else {
        tracing::error!("a REST request arrived with no InService tracker");
        return Err(Refusal::internal());
    };
    let in_service = serving.enter();
    let response =
        next.run(axum::extract::Request::from_parts(parts, axum::body::Body::from(whole))).await;
    drop(in_service);
    Ok(response)
}

fn no_route() -> Refusal {
    Refusal::new(axum::http::StatusCode::NOT_FOUND, "no route has that path")
}

fn no_method() -> Refusal {
    Refusal::new(axum::http::StatusCode::METHOD_NOT_ALLOWED, "the route doesn't take that method")
}

async fn healthz() -> axum::http::StatusCode {
    axum::http::StatusCode::NO_CONTENT
}

pub(crate) struct Refusal {
    status: axum::http::StatusCode,
    message: String,
}

impl Refusal {
    fn new(status: axum::http::StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }

    fn internal() -> Self {
        Self::new(axum::http::StatusCode::INTERNAL_SERVER_ERROR, crate::failure::INTERNAL)
    }
}

#[derive(serde::Serialize)]
struct RefusalBody {
    message: String,
}

impl axum::response::IntoResponse for Refusal {
    fn into_response(self) -> axum::response::Response {
        (self.status, axum::Json(RefusalBody { message: self.message })).into_response()
    }
}

impl From<crate::parse::FieldError> for Refusal {
    fn from(error: crate::parse::FieldError) -> Self {
        Self::new(axum::http::StatusCode::UNPROCESSABLE_ENTITY, error.to_string())
    }
}

impl From<axum::extract::rejection::JsonRejection> for Refusal {
    fn from(rejection: axum::extract::rejection::JsonRejection) -> Self {
        Self::new(rejection.status(), rejection.body_text())
    }
}

impl From<axum::extract::rejection::BytesRejection> for Refusal {
    fn from(rejection: axum::extract::rejection::BytesRejection) -> Self {
        Self::new(rejection.status(), rejection.body_text())
    }
}

impl From<axum::extract::rejection::QueryRejection> for Refusal {
    fn from(rejection: axum::extract::rejection::QueryRejection) -> Self {
        Self::new(axum::http::StatusCode::UNPROCESSABLE_ENTITY, rejection.body_text())
    }
}

impl From<axum::extract::rejection::PathRejection> for Refusal {
    fn from(rejection: axum::extract::rejection::PathRejection) -> Self {
        Self::new(rejection.status(), rejection.body_text())
    }
}

fn database_refusal(error: &database::Error) -> Refusal {
    tracing::error!(%error, "database error");
    let failure = crate::failure::DatabaseFailure::classify(error);
    let status = match failure {
        crate::failure::DatabaseFailure::Unavailable
        | crate::failure::DatabaseFailure::Conflicted => {
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        },
        crate::failure::DatabaseFailure::CommitUnknown
        | crate::failure::DatabaseFailure::Internal => {
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        },
    };
    Refusal::new(status, failure.message())
}

#[cfg(test)]
mod tests {
    use axum::response::IntoResponse as _;
    use tower::ServiceExt as _;

    const WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(10);

    fn refused(kind: diesel::result::DatabaseErrorKind) -> diesel::result::Error {
        diesel::result::Error::DatabaseError(kind, Box::new("refused on table samples".to_owned()))
    }

    #[tokio::test]
    async fn a_database_error_is_a_status_for_what_the_client_can_do_and_says_no_more() {
        let unavailable =
            (axum::http::StatusCode::SERVICE_UNAVAILABLE, "the database is unavailable, try again");
        let conflicted = (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "the request conflicted with others, try again",
        );
        let unknown = (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "the change may or may not have been made",
        );
        let internal = (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        let cases = [
            (
                database::Error::Pool(database::PoolError::Timeout(
                    deadpool::managed::TimeoutType::Wait,
                )),
                unavailable,
            ),
            (
                database::Error::Query(refused(
                    diesel::result::DatabaseErrorKind::SerializationFailure,
                )),
                conflicted,
            ),
            (
                database::Error::Aborted(diesel::result::DatabaseErrorKind::SerializationFailure),
                conflicted,
            ),
            (
                database::Error::CommitUnknown(refused(
                    diesel::result::DatabaseErrorKind::UniqueViolation,
                )),
                unknown,
            ),
            (
                database::Error::Query(refused(diesel::result::DatabaseErrorKind::UniqueViolation)),
                internal,
            ),
            (
                database::Error::Aborted(diesel::result::DatabaseErrorKind::UniqueViolation),
                internal,
            ),
            (
                database::Error::RowCount { expected: 1..=1, found: database::Found::Exactly(0) },
                internal,
            ),
            (
                database::Error::RowCount { expected: 0..=1, found: database::Found::PastMax },
                internal,
            ),
        ];

        for (error, (status, message)) in cases {
            let response = crate::rest::database_refusal(&error).into_response();

            assert_eq!(response.status(), status, "{error}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body, serde_json::json!({ "message": message }), "{error}");
        }
    }

    #[tokio::test]
    async fn readyz_is_200_until_the_signal_and_503_from_then() {
        let wait = database::WaitTimeout::new(WAIT_MAX).unwrap();
        let database = database::testing::pool(
            "postgres://scaffold@127.0.0.1:1/scaffold",
            std::num::NonZeroU16::MIN,
            wait,
        );
        let tasks = stop::Tasks::new();
        let (draining, drain) = stop::Draining::within(&tasks);
        let (cipher, indexes) = (
            std::sync::Arc::new(seal::testing::cipher()),
            std::sync::Arc::new(blind_index::testing::indexes()),
        );
        let state = crate::state::AppState {
            database: database.unwrap(),
            cipher,
            indexes,
            trusted_proxies: features::forwarded::TrustedProxies::none(),
        };
        let router = crate::rest::router(state, draining);
        let readyz =
            || axum::http::Request::get("/readyz").body(axum::body::Body::empty()).unwrap();

        let response = router.clone().oneshot(readyz()).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert!(axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap().is_empty());

        drop(drain);
        let response = router.oneshot(readyz()).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body, serde_json::json!({ "message": "the server is stopping" }));
    }

    #[derive(Clone)]
    struct Dummy;

    impl crate::rest::InService for Dummy {
        type Guard = ();

        fn enter(&self) -> Self::Guard {}
    }

    #[tokio::test]
    async fn served_without_tracker_fails_loudly_with_internal_error() {
        let served = crate::rest::served::<(), Dummy>(crate::rest::budgeted::BudgetedRouter::new(
            database::Budget::of(0),
            axum::Router::new().route("/ping", axum::routing::get(|| async { "ok" })),
        ));
        let request = || axum::http::Request::get("/ping").body(axum::body::Body::empty()).unwrap();

        let response = served.router.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body, serde_json::json!({ "message": "internal error" }));

        let response = served
            .for_connection(Dummy, std::net::Ipv4Addr::LOCALHOST.into())
            .oneshot(request())
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }
}
