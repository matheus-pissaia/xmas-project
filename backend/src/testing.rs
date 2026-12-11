use tower::ServiceExt as _;

const WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(10);

pub(crate) struct Served {
    pub(crate) test_database: database::testing::TestDatabase,
    router: axum::Router,
    _drain: stop::Drain,
    _tasks: stop::Tasks,
}

impl Served {
    pub(crate) async fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let test_database = database::testing::test_database().await;
        let wait = database::WaitTimeout::new(WAIT_MAX).ok_or("a wait of zero")?;
        let (database, _close_pool) = database_runtime::Database::build(
            test_database.database_url(),
            database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, wait),
        );
        let state = handlers::state::AppState {
            database: database.pool(),
            cipher: std::sync::Arc::new(seal::testing::cipher()),
            indexes: std::sync::Arc::new(blind_index::testing::indexes()),
            trusted_proxies: features::forwarded::TrustedProxies::none(),
        };

        let tasks = stop::Tasks::new();
        let (draining, drain) = stop::Draining::within(&tasks);
        let router = handlers::rest::router(state, draining);
        Ok(Self { test_database, router, _drain: drain, _tasks: tasks })
    }

    pub(crate) async fn rest(
        &self,
        request: axum::http::Request<axum::body::Body>,
    ) -> axum::response::Response {
        let response = self.router.clone().oneshot(request).await;
        match response {
            Ok(response) => response,
            Err(infallible) => match infallible {},
        }
    }

    pub(crate) async fn look(&self) -> Result<tokio_postgres::Client, tokio_postgres::Error> {
        let (client, connection) =
            tokio_postgres::connect(self.test_database.url(), tokio_postgres::NoTls).await?;
        tokio::spawn(connection);
        client.batch_execute("SET default_transaction_isolation = 'read committed'").await?;
        Ok(client)
    }
}
