pub mod listen;
pub mod lock;

#[cfg(feature = "testing")]
pub mod testing;

mod budget;
mod call;
mod connection;
#[cfg(doctest)]
mod doctests;
mod error;
mod metrics;
mod shape;
mod transaction;

#[cfg(test)]
mod tests;

use diesel_async::SimpleAsyncConnection as _;

#[cfg(feature = "testing")]
pub use crate::budget::Budgeting;
pub use crate::{
    budget::{Budget, within},
    connection::{Page, ReadConnection, Run, TransactionAt, WriteConnection, sealed::Shape},
    error::{BuildError, Error, Found, PoolError, PoolOptionsError},
    transaction::{ATTEMPTS_END_WITHIN, ATTEMPTS_MAX, Clock},
};

type Connection = diesel_async::AsyncPgConnection;

const SESSION: &str = "SET SESSION statement_timeout = '5s'; \
                       SET SESSION lock_timeout = '2s'; \
                       SET SESSION idle_in_transaction_session_timeout = '1s'; \
                       SET SESSION transaction_timeout = '10s'";

pub const TRANSACTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub const LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

pub const POOL_NAME_SIZE_MAX: usize = 63;

pub const CONNECTIONS_MAX: u16 = 1024;

pub const WAIT_PHASES: u32 = 3;

pub const URL_BYTES_MAX: usize = 4096;

pub const HOSTS_MAX: usize = 16;

#[must_use]
pub const fn is_words(text: &str, size_max: usize) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes.len() > size_max {
        return false;
    }
    let mut word_starts = true;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'a'..=b'z' | b'0'..=b'9' => word_starts = false,
            b'-' if !word_starts => word_starts = true,
            _ => return false,
        }
        index += 1;
    }
    !word_starts
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitTimeout {
    per_phase: std::time::Duration,
    checkout_max: std::time::Duration,
}

impl WaitTimeout {
    #[must_use]
    pub const fn new(timeout: std::time::Duration) -> Option<Self> {
        if timeout.is_zero() {
            return None;
        }
        let Some(checkout_max) = timeout.checked_mul(WAIT_PHASES) else {
            return None;
        };
        Some(Self { per_phase: timeout, checkout_max })
    }

    #[must_use]
    pub const fn get(self) -> std::time::Duration {
        self.per_phase
    }

    #[must_use]
    pub const fn checkout_max(self) -> std::time::Duration {
        self.checkout_max
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolName(&'static str);

impl PoolName {
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        assert!(
            is_words(name, POOL_NAME_SIZE_MAX),
            "a pool's name is lowercase words joined by '-'"
        );
        Self(name)
    }

    pub const fn try_new(name: &'static str) -> Result<Self, crate::error::PoolOptionsError> {
        if is_words(name, POOL_NAME_SIZE_MAX) {
            Ok(Self(name))
        } else {
            Err(crate::error::PoolOptionsError::InvalidName)
        }
    }

    #[must_use]
    pub const fn get(self) -> &'static str {
        self.0
    }

    #[must_use]
    pub const fn same(self, other: Self) -> bool {
        let (left, right) = (self.0.as_bytes(), other.0.as_bytes());
        if left.len() != right.len() {
            return false;
        }
        let mut index = 0;
        while index < left.len() {
            if left[index] != right[index] {
                return false;
            }
            index += 1;
        }
        true
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PoolOptions {
    name: PoolName,
    connections_max: std::num::NonZeroU16,
    wait_max: WaitTimeout,
}

impl PoolOptions {
    #[must_use]
    pub const fn new(
        name: &'static str,
        connections_max: std::num::NonZeroU16,
        wait_max: WaitTimeout,
    ) -> Self {
        let name = PoolName::new(name);
        assert!(
            connections_max.get() <= CONNECTIONS_MAX,
            "a pool's connections_max exceeds CONNECTIONS_MAX"
        );
        Self { name, connections_max, wait_max }
    }

    pub const fn try_new(
        name: &'static str,
        connections_max: std::num::NonZeroU16,
        wait_max: WaitTimeout,
    ) -> Result<Self, crate::error::PoolOptionsError> {
        let name = match PoolName::try_new(name) {
            Ok(name) => name,
            Err(error) => return Err(error),
        };
        if connections_max.get() > CONNECTIONS_MAX {
            return Err(crate::error::PoolOptionsError::TooManyConnections(connections_max.get()));
        }
        Ok(Self { name, connections_max, wait_max })
    }

    #[must_use]
    pub const fn name(self) -> PoolName {
        self.name
    }

    #[must_use]
    pub const fn connections_max(self) -> std::num::NonZeroU16 {
        self.connections_max
    }

    #[must_use]
    pub const fn wait_max(self) -> WaitTimeout {
        self.wait_max
    }

    #[must_use]
    pub const fn checkout_max(self) -> std::time::Duration {
        self.wait_max.checkout_max()
    }
}

#[derive(Clone)]
pub struct Url(zeroize::Zeroizing<String>);

impl zeroize::ZeroizeOnDrop for Url {}

const _: fn(&Url) = |url| wipes(&url.0);

const fn wipes<T: zeroize::ZeroizeOnDrop>(_: &T) {}

impl Url {
    pub fn parse(url: &str) -> Result<Self, crate::error::BuildError> {
        if url.len() > URL_BYTES_MAX {
            return Err(crate::error::BuildError(crate::error::BuildFailure::UrlTooLong(
                url.len(),
            )));
        }
        assert!(url.len() <= URL_BYTES_MAX);
        let config = url.parse::<tokio_postgres::Config>();
        let config = config.map_err(|error| {
            crate::error::BuildError(crate::error::BuildFailure::Unreadable(error))
        })?;

        let hosts = config.get_hosts();
        let hostaddrs = config.get_hostaddrs();
        let targets = hosts.len().max(hostaddrs.len());
        if targets > HOSTS_MAX {
            return Err(crate::error::BuildError(crate::error::BuildFailure::TooManyHosts(
                targets,
            )));
        }
        assert!(hosts.len() <= HOSTS_MAX);
        assert!(hostaddrs.len() <= HOSTS_MAX);
        let is_named = |host: &tokio_postgres::config::Host| match host {
            tokio_postgres::config::Host::Tcp(name) => !name.is_empty(),
            tokio_postgres::config::Host::Unix(path) => !path.as_os_str().is_empty(),
        };
        let has_named_host = hosts.iter().any(is_named);
        if !has_named_host && hostaddrs.is_empty() {
            return Err(crate::error::BuildError(crate::error::BuildFailure::NoHost));
        }
        if !hosts.iter().all(is_named) {
            return Err(crate::error::BuildError(crate::error::BuildFailure::EmptyHost));
        }
        if !hosts.is_empty() && !hostaddrs.is_empty() && hosts.len() != hostaddrs.len() {
            return Err(crate::error::BuildError(
                crate::error::BuildFailure::MismatchedHostaddrs {
                    hosts: hosts.len(),
                    hostaddrs: hostaddrs.len(),
                },
            ));
        }

        if !matches!(
            config.get_ssl_mode(),
            tokio_postgres::config::SslMode::Disable | tokio_postgres::config::SslMode::Prefer
        ) {
            return Err(crate::error::BuildError(crate::error::BuildFailure::RequiresTls(
                "sslmode",
            )));
        }
        if !matches!(
            config.get_channel_binding(),
            tokio_postgres::config::ChannelBinding::Disable
                | tokio_postgres::config::ChannelBinding::Prefer
        ) {
            return Err(crate::error::BuildError(crate::error::BuildFailure::RequiresTls(
                "channel_binding",
            )));
        }

        Ok(Self(zeroize::Zeroizing::new(url.to_owned())))
    }

    fn config(&self) -> tokio_postgres::Config {
        self.0.parse().unwrap_or_else(|error| unreachable!("validated by Url::parse: {error}"))
    }
}

impl std::str::FromStr for Url {
    type Err = crate::error::BuildError;

    fn from_str(url: &str) -> Result<Self, Self::Err> {
        Self::parse(url)
    }
}

impl std::fmt::Debug for Url {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Url(..)")
    }
}

async fn connect(
    config: std::sync::Arc<tokio_postgres::Config>,
) -> Result<Connection, diesel::ConnectionError> {
    let (client, connection) = config
        .connect(tokio_postgres::NoTls)
        .await
        .map_err(|error| diesel::ConnectionError::BadConnection(error.to_string()))?;
    let mut connection = Connection::try_from_client_and_connection(client, connection).await?;
    let set = connection.batch_execute(SESSION).await;
    set.map_err(diesel::ConnectionError::CouldntSetupConfiguration)?;
    Ok(connection)
}

pub struct Closer(CloseTarget);

enum CloseTarget {
    Pool(diesel_async::pooled_connection::deadpool::Pool<Connection>),
    Sessions(std::sync::Arc<std::sync::atomic::AtomicBool>),
}

impl Closer {
    pub fn close(self) {
        match self.0 {
            CloseTarget::Pool(pool) => pool.close(),
            CloseTarget::Sessions(closed) => {
                closed.store(true, std::sync::atomic::Ordering::SeqCst);
            },
        }
    }
}

#[derive(Clone)]
pub struct Sessions {
    config: std::sync::Arc<tokio_postgres::Config>,
    closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Sessions {
    #[must_use]
    pub fn new(url: &Url) -> (Self, Closer) {
        let config = std::sync::Arc::new(url.config());
        let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sessions = Self { config, closed: std::sync::Arc::clone(&closed) };
        (sessions, Closer(CloseTarget::Sessions(closed)))
    }

    fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub async fn acquire(&self, lock: lock::Lock) -> Result<lock::Held, lock::Error> {
        if self.is_closed() {
            return Err(lock::Error::Closed);
        }
        let held = lock::acquire(&self.config, lock).await?;
        if self.is_closed() {
            return Err(lock::Error::Closed);
        }
        Ok(held)
    }

    pub async fn pending_migrations(&self) -> Result<Vec<String>, lock::MigrateError> {
        if self.is_closed() {
            return Err(lock::MigrateError::closed());
        }
        lock::pending(&self.config).await
    }

    pub async fn listen(
        &self,
        channel: listen::Channel,
    ) -> Result<listen::Listener, listen::Error> {
        if self.is_closed() {
            return Err(listen::Error::Closed);
        }
        let listener = listen::listen(&self.config, channel).await?;
        if self.is_closed() {
            return Err(listen::Error::Closed);
        }
        Ok(listener)
    }

    pub async fn usable_connections(&self) -> Result<u32, lock::Error> {
        if self.is_closed() {
            return Err(lock::Error::Closed);
        }
        lock::usable_connections(&self.config).await
    }
}

#[derive(Clone)]
pub struct Pool {
    connections: diesel_async::pooled_connection::deadpool::Pool<Connection>,
    clock: std::sync::Arc<crate::transaction::Clock>,
    metrics: metrics::Recorder,
    #[cfg(feature = "testing")]
    budgeting: crate::budget::Budgeting,
}

impl Pool {
    async fn connection(
        &self,
    ) -> Result<diesel_async::pooled_connection::deadpool::Object<Connection>, crate::error::Error>
    {
        let waited = std::time::Instant::now();
        let connection = self.connections.get().await;
        self.metrics.get().waited(waited.elapsed().as_secs_f64());
        connection.map_err(crate::error::Error::Pool)
    }

    #[must_use]
    pub fn now(&self) -> crate::TransactionAt {
        crate::TransactionAt::new((self.clock)())
    }

    pub async fn read<T, Body>(&self, body: Body) -> Result<T, crate::error::Error>
    where
        Body: AsyncFn(&mut crate::connection::ReadConnection<'_>) -> Result<T, crate::error::Error>,
    {
        let spent = crate::budget::spend(
            #[cfg(feature = "testing")]
            self.budgeting,
        );
        let mut connection = self.connection().await?;
        transaction::run::<transaction::Read, T>(
            spent,
            &mut connection,
            &*self.clock,
            self.metrics.get(),
            body,
        )
        .await
    }

    pub async fn write<T, Body>(&self, body: Body) -> Result<T, crate::error::Error>
    where
        Body:
            AsyncFn(&mut crate::connection::WriteConnection<'_>) -> Result<T, crate::error::Error>,
    {
        let spent = crate::budget::spend(
            #[cfg(feature = "testing")]
            self.budgeting,
        );
        let mut connection = self.connection().await?;
        transaction::run::<transaction::Write, T>(
            spent,
            &mut connection,
            &*self.clock,
            self.metrics.get(),
            body,
        )
        .await
    }
}

fn production_clock() -> std::sync::Arc<crate::transaction::Clock> {
    #[expect(
        clippy::disallowed_methods,
        reason = "the production clock, which each transaction reads once"
    )]
    std::sync::Arc::new(time::OffsetDateTime::now_utc)
}

#[derive(Clone)]
pub struct Database {
    pool: Pool,
}

impl Database {
    #[must_use]
    pub fn build(url: &Url, options: PoolOptions) -> (Self, Closer) {
        Self::with_clock(
            url,
            options,
            production_clock(),
            #[cfg(feature = "testing")]
            crate::budget::Budgeting::Required,
        )
    }

    #[cfg(feature = "testing")]
    #[must_use]
    pub fn build_with_budgeting(
        url: &Url,
        options: PoolOptions,
        budgeting: crate::budget::Budgeting,
    ) -> (Self, Closer) {
        Self::with_clock(url, options, production_clock(), budgeting)
    }

    #[cfg(feature = "testing")]
    #[must_use]
    pub fn build_with_clock(
        url: &Url,
        options: PoolOptions,
        clock: std::sync::Arc<crate::transaction::Clock>,
        budgeting: crate::budget::Budgeting,
    ) -> (Self, Closer) {
        Self::with_clock(url, options, clock, budgeting)
    }

    fn with_clock(
        url: &Url,
        options: PoolOptions,
        clock: std::sync::Arc<crate::transaction::Clock>,
        #[cfg(feature = "testing")] budgeting: crate::budget::Budgeting,
    ) -> (Self, Closer) {
        let mut pool_config = url.config();
        if pool_config.get_application_name().is_none() {
            pool_config.application_name(options.name.get());
        }
        let pool_config = std::sync::Arc::new(pool_config);

        let mut manager_config = diesel_async::pooled_connection::ManagerConfig::default();
        manager_config.recycling_method =
            diesel_async::pooled_connection::RecyclingMethod::Verified;
        manager_config.custom_setup = Box::new(move |_| {
            let config = std::sync::Arc::clone(&pool_config);
            Box::pin(connect(config))
        });
        let manager =
            diesel_async::pooled_connection::AsyncDieselConnectionManager::new_with_config(
                "",
                manager_config,
            );
        let connections_max = usize::from(options.connections_max.get());
        assert!(connections_max <= usize::from(CONNECTIONS_MAX));
        let wait_timeout = options.wait_max.get();
        assert!(!wait_timeout.is_zero());
        let built = diesel_async::pooled_connection::deadpool::Pool::builder(manager)
            .runtime(deadpool::Runtime::Tokio1)
            .max_size(connections_max)
            .wait_timeout(Some(wait_timeout))
            .create_timeout(Some(wait_timeout))
            .recycle_timeout(Some(wait_timeout))
            .build();
        #[expect(clippy::expect_used, reason = "deadpool's build fails in no other way")]
        let pool = built.expect("deadpool refuses timeouts with no runtime, and this names one");
        let status = pool.status();
        assert_eq!(status.max_size, connections_max);
        assert_eq!(status.size, 0);
        assert_eq!(status.available, 0);

        let metrics = metrics::Recorder::new(pool.clone(), options.name);
        let closer = Closer(CloseTarget::Pool(pool.clone()));
        (
            Self {
                pool: Pool {
                    connections: pool,
                    clock,
                    metrics,
                    #[cfg(feature = "testing")]
                    budgeting,
                },
            },
            closer,
        )
    }

    #[must_use]
    pub fn pool(&self) -> Pool {
        self.pool.clone()
    }

    #[must_use]
    pub fn now(&self) -> crate::TransactionAt {
        self.pool.now()
    }

    pub async fn read<T, Body>(&self, body: Body) -> Result<T, crate::error::Error>
    where
        Body: AsyncFn(&mut crate::connection::ReadConnection<'_>) -> Result<T, crate::error::Error>,
    {
        self.pool.read(body).await
    }

    pub async fn write<T, Body>(&self, body: Body) -> Result<T, crate::error::Error>
    where
        Body:
            AsyncFn(&mut crate::connection::WriteConnection<'_>) -> Result<T, crate::error::Error>,
    {
        self.pool.write(body).await
    }
}
