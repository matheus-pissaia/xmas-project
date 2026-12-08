use crate::connection::sealed::Session as _;
use diesel_async::SimpleAsyncConnection as _;
use diesel_async::TransactionManager as _;
use tracing::Instrument as _;

pub(crate) const READ: &str =
    "BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE READ ONLY NOT DEFERRABLE";
pub(crate) const WRITE: &str =
    "BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE READ WRITE NOT DEFERRABLE";

pub const ATTEMPTS_MAX: u8 = 10;

const _: () = assert!(ATTEMPTS_MAX >= 1);

const PAUSE_STEP_MICROSECONDS: u64 = 10_000;

const PAUSE_STEP: std::time::Duration = std::time::Duration::from_micros(PAUSE_STEP_MICROSECONDS);

#[expect(clippy::as_conversions, reason = "a u8 to a u32, which widens, as `From` isn't const")]
const fn pause_max(attempt: u8) -> std::time::Duration {
    match PAUSE_STEP.checked_mul(attempt as u32 + 1) {
        Some(pause) => pause,
        None => unreachable!(),
    }
}

const PAUSES_MAX: std::time::Duration = {
    let mut pauses = std::time::Duration::ZERO;
    let mut attempt = 1;
    while attempt < ATTEMPTS_MAX {
        pauses = match pauses.checked_add(pause_max(attempt)) {
            Some(pauses) => pauses,
            None => panic!("the pauses overflow a duration"),
        };
        attempt += 1;
    }
    pauses
};

#[expect(clippy::as_conversions, reason = "a u8 to a u32, which widens, as `From` isn't const")]
pub const ATTEMPTS_END_WITHIN: std::time::Duration =
    match crate::TRANSACTION_TIMEOUT.checked_mul(ATTEMPTS_MAX as u32) {
        Some(attempts) => match attempts.checked_add(PAUSES_MAX) {
            Some(within) => within,
            None => panic!("the attempts and their pauses overflow a duration"),
        },
        None => panic!("the attempts overflow a duration"),
    };

fn pause_after(attempt: u8) -> std::time::Duration {
    assert!((1..ATTEMPTS_MAX).contains(&attempt), "no pause after attempt {attempt}");
    let step = PAUSE_STEP * u32::from(attempt);
    let random = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), attempt);
    let jitter = std::time::Duration::from_micros(random % PAUSE_STEP_MICROSECONDS);
    let pause = step + jitter;
    assert!(pause < pause_max(attempt), "{pause:?}");
    pause
}

pub type Clock = dyn Fn() -> time::OffsetDateTime + Send + Sync;

pub(crate) trait Mode {
    const BEGIN: &'static str;

    const NAME: &'static str;

    const SPAN: &'static str;

    const COMMITS_AN_ERROR: bool;

    type Session<'connection>: crate::connection::sealed::Session;

    fn open<'connection>(
        connection: &'connection mut crate::Connection,
        now: crate::TransactionAt,
        metrics: &'connection crate::metrics::Metrics,
    ) -> Self::Session<'connection>;
}

pub(crate) enum Read {}

impl Mode for Read {
    const BEGIN: &'static str = READ;
    const NAME: &'static str = "read";
    const SPAN: &'static str = "read transaction";
    const COMMITS_AN_ERROR: bool = true;

    type Session<'connection> = crate::ReadConnection<'connection>;

    fn open<'connection>(
        connection: &'connection mut crate::Connection,
        now: crate::TransactionAt,
        metrics: &'connection crate::metrics::Metrics,
    ) -> Self::Session<'connection> {
        crate::ReadConnection::new(connection, now, metrics)
    }
}

pub(crate) enum Write {}

impl Mode for Write {
    const BEGIN: &'static str = WRITE;
    const NAME: &'static str = "write";
    const SPAN: &'static str = "write transaction";
    const COMMITS_AN_ERROR: bool = false;

    type Session<'connection> = crate::WriteConnection<'connection>;

    fn open<'connection>(
        connection: &'connection mut crate::Connection,
        now: crate::TransactionAt,
        metrics: &'connection crate::metrics::Metrics,
    ) -> Self::Session<'connection> {
        crate::WriteConnection::new(connection, now, metrics)
    }
}

enum Attempt<T> {
    Done(Result<T, crate::Error>),

    Retry(crate::error::SerializationFailure),
}

impl<T> Attempt<T> {
    fn ended(result: Result<T, crate::Error>) -> Self {
        match result {
            Ok(value) => Self::Done(Ok(value)),
            Err(error) => match error.serialization_failure() {
                Ok(failure) => Self::Retry(failure),
                Err(error) => Self::Done(Err(error)),
            },
        }
    }
}

pub(crate) async fn run<M: Mode, T>(
    _spent: crate::budget::Spent,
    connection: &mut crate::Connection,
    clock: &Clock,
    metrics: &crate::metrics::Metrics,
    body: impl AsyncFn(&mut M::Session<'_>) -> Result<T, crate::Error>,
) -> Result<T, crate::Error> {
    let mut attempt: u8 = 1;
    loop {
        assert!((1..=ATTEMPTS_MAX).contains(&attempt), "attempt {attempt}");

        let span = tracing::info_span!(
            "transaction",
            otel.name = M::SPAN,
            otel.status_code = tracing::field::Empty,
            db.system.name = "postgresql",
            db.transaction.mode = M::NAME,
            db.transaction.attempt = i64::from(attempt),
            error.type = tracing::field::Empty,
            db.response.status_code = tracing::field::Empty,
        );
        let now = crate::TransactionAt::new(clock());
        let attempted = async {
            let depth = transaction_depth(connection);
            assert!(
                matches!(depth, Ok(None)),
                "an attempt starts outside a transaction: {depth:?}"
            );

            if let Err(error) =
                diesel_async::AnsiTransactionManager::begin_transaction_sql(connection, M::BEGIN)
                    .await
            {
                return Attempt::Done(Err(crate::Error::Query(error)));
            }
            let depth = transaction_depth(connection);
            let one_deep = matches!(depth, Ok(Some(level)) if level.get() == 1);
            assert!(one_deep, "the closure runs in one transaction, not nested: {depth:?}");

            let (result, standing) = {
                let mut session = M::open(connection, now, metrics);
                let result = body(&mut session).await;
                if session.standing() == crate::connection::sealed::Standing::InDoubt {
                    let checked = session.raw().batch_execute("SELECT 1").await;
                    drop(crate::connection::settled(&mut session, checked));
                }
                (result, session.standing())
            };
            let error = match (result, standing) {
                (Ok(value), crate::connection::sealed::Standing::Alive) => {
                    return commit(connection, Ok(value)).await;
                },
                (Err(error), crate::connection::sealed::Standing::Alive) if M::COMMITS_AN_ERROR => {
                    return commit(connection, Err(error)).await;
                },
                (Ok(_), crate::connection::sealed::Standing::Miscounted { least, most, found }) => {
                    crate::Error::RowCount { expected: least..=most, found }
                },
                (Ok(_), crate::connection::sealed::Standing::InDoubt) => {
                    crate::Error::Aborted(diesel::result::DatabaseErrorKind::Unknown)
                },
                (Ok(_), crate::connection::sealed::Standing::Aborted(kind)) => {
                    crate::Error::Aborted(kind)
                },
                (Err(error), _) => error,
            };
            if diesel_async::AnsiTransactionManager::rollback_transaction(connection).await.is_err()
            {
                return Attempt::Done(Err(error));
            }

            let depth = transaction_depth(connection);
            assert!(matches!(depth, Ok(None)), "a rollback ends the transaction: {depth:?}");
            let swallowed = standing
                == crate::connection::sealed::Standing::Aborted(
                    diesel::result::DatabaseErrorKind::SerializationFailure,
                );
            if swallowed && !error.is_serialization_failure() {
                return Attempt::ended(Err(crate::Error::Aborted(
                    diesel::result::DatabaseErrorKind::SerializationFailure,
                )));
            }
            Attempt::ended(Err(error))
        };
        match attempted.instrument(span.clone()).await {
            Attempt::Done(result) => return result,
            Attempt::Retry(failure) => {
                span.record("error.type", crate::call::ErrorType::SerializationFailure.name());
                span.record("db.response.status_code", "40001");
                span.record("otel.status_code", "error");
                metrics.serialization_failure::<M>();
                if attempt == ATTEMPTS_MAX {
                    metrics.exhausted::<M>();
                    return Err(failure.into_error());
                }
                tokio::time::sleep(pause_after(attempt)).await;
            },
        }
        attempt += 1;
    }
}

async fn commit<T>(
    connection: &mut crate::Connection,
    result: Result<T, crate::Error>,
) -> Attempt<T> {
    if let Err(error) = diesel_async::AnsiTransactionManager::commit_transaction(connection).await {
        let error = match error {
            diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::SerializationFailure
                | diesel::result::DatabaseErrorKind::UniqueViolation
                | diesel::result::DatabaseErrorKind::ForeignKeyViolation
                | diesel::result::DatabaseErrorKind::ExclusionViolation
                | diesel::result::DatabaseErrorKind::CheckViolation
                | diesel::result::DatabaseErrorKind::NotNullViolation
                | diesel::result::DatabaseErrorKind::RestrictViolation,
                _,
            ) => crate::Error::Query(error),
            unknown => crate::Error::CommitUnknown(unknown),
        };
        return Attempt::ended(Err(error));
    }

    let depth = transaction_depth(connection);
    assert!(matches!(depth, Ok(None)), "a commit ends the transaction: {depth:?}");
    Attempt::ended(result)
}

fn transaction_depth(
    connection: &mut crate::Connection,
) -> diesel::QueryResult<Option<std::num::NonZeroU32>> {
    diesel_async::AnsiTransactionManager::transaction_manager_status_mut(connection)
        .transaction_depth()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_pause_is_ten_milliseconds_an_attempt_and_less_than_ten_more() {
        for attempt in 1..crate::ATTEMPTS_MAX {
            let step = std::time::Duration::from_millis(10) * u32::from(attempt);
            let pauses: std::collections::BTreeSet<_> =
                (0..100).map(|_| crate::transaction::pause_after(attempt)).collect();
            assert!(pauses.len() > 1, "attempt {attempt}: no jitter in {pauses:?}");
            for pause in pauses {
                assert!(pause >= step, "attempt {attempt}: {pause:?}");
                assert!(pause < step + std::time::Duration::from_millis(10), "{pause:?}");
            }
        }
    }

    #[test]
    #[should_panic = "no pause after attempt 10"]
    fn there_is_no_pause_after_the_last_attempt() {
        let _ = crate::transaction::pause_after(crate::ATTEMPTS_MAX);
    }

    #[test]
    #[should_panic = "no pause after attempt 0"]
    fn there_is_no_pause_before_the_first_attempt() {
        let _ = crate::transaction::pause_after(0);
    }

    #[test]
    fn ten_attempts_take_a_hundred_seconds_at_most_and_their_pauses_540_milliseconds() {
        assert_eq!(crate::ATTEMPTS_MAX, 10);
        assert_eq!(crate::transaction::PAUSES_MAX, std::time::Duration::from_millis(540));
        assert_eq!(
            crate::transaction::ATTEMPTS_END_WITHIN,
            std::time::Duration::from_millis(100_540)
        );
    }
}
