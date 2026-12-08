#[rustfmt::skip]
#[allow(
    clippy::allow_attributes,
    clippy::wildcard_imports,
    reason = "diesel::table! writes a wildcard import for each table, and with no table an \
              `expect` would go unfulfilled"
)]
pub mod schema;

pub mod listen;
pub mod queries;
pub mod types;

#[cfg(feature = "testing")]
pub use database_runtime::testing;

#[cfg(doctest)]
mod doctests;
mod shape;

pub use database_runtime::ATTEMPTS_MAX;
pub use database_runtime::Budget;
#[cfg(feature = "testing")]
pub use database_runtime::Budgeting;
pub use database_runtime::BuildError;
pub use database_runtime::Clock;
pub use database_runtime::Error;
pub use database_runtime::Found;
pub use database_runtime::Page;
pub use database_runtime::Pool;
pub use database_runtime::PoolError;
pub use database_runtime::ReadConnection;
pub use database_runtime::Run;
pub use database_runtime::TRANSACTION_TIMEOUT;
pub use database_runtime::TransactionAt;
pub use database_runtime::WaitTimeout;
pub use database_runtime::WriteConnection;
pub use database_runtime::within;
