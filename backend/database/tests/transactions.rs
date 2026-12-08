#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime and sockets")]

use opentelemetry::trace::TracerProvider as _;
use std::io::Read as _;
use std::io::Write as _;
use tracing_subscriber::layer::SubscriberExt as _;

use database::Run as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

diesel::table! {
    items (id) {
        id -> Int4,
        at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    numbers (id) {
        id -> Int4,
    }
}

diesel::table! {
    doctors (name) {
        name -> Text,
        on_call -> Bool,
    }
}

#[diesel::expression::functions::declare_sql_function]
extern "SQL" {
    fn fail_with(sqlstate: diesel::sql_types::Text) -> Integer;

    fn slow_fail_with(sqlstate: diesel::sql_types::Nullable<diesel::sql_types::Text>) -> Integer;

    fn pg_backend_pid() -> Integer;

    fn set_config(
        setting_name: diesel::sql_types::Text,
        new_value: diesel::sql_types::Text,
        is_local: diesel::sql_types::Bool,
    ) -> Text;

    fn current_setting(
        setting_name: diesel::sql_types::Text,
        missing_ok: diesel::sql_types::Bool,
    ) -> Nullable<Text>;
}

const SERIALIZATION_FAILURE: &str = "40001";

const OTHER_FAILURE: &str = "P0001";

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

const WAIT_SHORT: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_millis(100)).unwrap();

async fn setup()
-> Result<(database::testing::TestDatabase, tokio_postgres::Client), tokio_postgres::Error> {
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await?;
    tokio::spawn(connection);

    client
        .batch_execute(
            "DO $$ BEGIN
               EXECUTE format('ALTER DATABASE %I SET default_transaction_isolation = %L',
                              current_database(), 'read committed');
             END $$;

             CREATE TABLE items (id INT PRIMARY KEY, at TIMESTAMPTZ);

             CREATE TABLE doctors (name TEXT PRIMARY KEY, on_call BOOLEAN NOT NULL);
             INSERT INTO doctors VALUES ('alice', true), ('bob', true);

             CREATE TABLE numbers (id INT NOT NULL);
             INSERT INTO numbers VALUES (1), (2);

             CREATE FUNCTION fail_with(sqlstate TEXT) RETURNS INT LANGUAGE plpgsql AS $body$
             BEGIN
               RAISE EXCEPTION 'failed on purpose' USING ERRCODE = sqlstate;
             END $body$;

             CREATE FUNCTION slow_fail_with(sqlstate TEXT) RETURNS INT LANGUAGE plpgsql AS $body$
             BEGIN
               PERFORM pg_sleep(0.5);
               IF sqlstate IS NULL THEN
                 RETURN 1;
               END IF;
               RAISE EXCEPTION 'failed on purpose' USING ERRCODE = sqlstate;
             END $body$;",
        )
        .await?;

    Ok((test_database, client))
}

const ONE: std::num::NonZeroU16 = std::num::NonZeroU16::MIN;
const TWO: std::num::NonZeroU16 = ONE.saturating_add(1);

fn database_of(
    test_database: &database::testing::TestDatabase,
    connections_max: std::num::NonZeroU16,
) -> database_runtime::Database {
    let (database, _close) = database_runtime::Database::build_with_budgeting(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", connections_max, CONNECTION_WAIT_MAX),
        database::Budgeting::WhenScoped,
    );
    database
}

fn next(attempts: &std::sync::atomic::AtomicU8) -> u8 {
    attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
}

fn past_the_last_attempt() -> database::Error {
    let message = format!("ran past the last of {} attempts", database::ATTEMPTS_MAX);
    database::Error::Query(diesel::result::Error::QueryBuilderError(message.into()))
}

fn is_serialization_failure(error: &database::Error) -> bool {
    matches!(
        error,
        database::Error::Query(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::SerializationFailure,
            _
        ))
    )
}

async fn fail(
    connection: &mut database::ReadConnection<'_>,
    sqlstate: &str,
) -> Result<i32, database::Error> {
    diesel::select(fail_with(sqlstate)).load_one(connection).await
}

async fn insert(
    connection: &mut database::WriteConnection<'_>,
    id: i32,
) -> Result<(), database::Error> {
    let at = connection.now();
    diesel::insert_into(items::table)
        .values((items::id.eq(id), items::at.eq(at)))
        .execute_exact(connection, 1)
        .await
}

async fn item_ids(client: &tokio_postgres::Client) -> Result<Vec<i32>, tokio_postgres::Error> {
    let rows = client.query("SELECT id FROM items ORDER BY id", &[]).await?;
    rows.iter().map(|row| row.try_get(0)).collect()
}

#[derive(Clone)]
enum Gate {
    Meet(std::sync::Arc<tokio::sync::Barrier>),
    Committed(std::sync::Arc<tokio::sync::Notify>),
}

async fn pass(gates: &[Gate]) {
    for gate in gates {
        match gate {
            Gate::Meet(barrier) => {
                barrier.wait().await;
            },
            Gate::Committed(committed) => committed.notified().await,
        }
    }
}

struct OffCall {
    database: database_runtime::Database,
    name: String,
    after_read: Vec<Gate>,
    after_write: Vec<Gate>,
    before_retry: Vec<Gate>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Ran {
    went_off_call: bool,
    attempts: u8,
    updated: u8,
    refused_at_update: u8,
}

impl OffCall {
    fn new(
        database: &database_runtime::Database,
        name: &str,
        after_read: Vec<Gate>,
        after_write: Vec<Gate>,
    ) -> Self {
        Self {
            database: database.clone(),
            name: name.to_owned(),
            after_read,
            after_write,
            before_retry: vec![],
        }
    }

    async fn run(self) -> Result<Ran, database::Error> {
        let Self { database, name, after_read, after_write, before_retry } = self;
        let [attempts, updated, refused] =
            [(); 3].map(|()| std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0)));
        let counts = [&attempts, &updated, &refused].map(std::sync::Arc::clone);

        let went_off_call = database
            .write(async move |connection| {
                let [attempts, updated, refused] = &counts;
                let attempt = next(attempts);
                if attempt > database::ATTEMPTS_MAX {
                    return Err(past_the_last_attempt());
                }
                let first = attempt == 1;
                if !first {
                    pass(&before_retry).await;
                }

                let on_call: i64 =
                    doctors::table.filter(doctors::on_call).count().load_one(connection).await?;
                if first {
                    pass(&after_read).await;
                }
                if on_call < 2 {
                    return Ok(false);
                }

                let update = diesel::update(doctors::table.find(&name))
                    .set(doctors::on_call.eq(false))
                    .execute_exact(connection, 1)
                    .await;
                if update.as_ref().is_err_and(is_serialization_failure) {
                    next(refused);
                }
                update?;
                next(updated);

                if first {
                    pass(&after_write).await;
                }
                Ok(true)
            })
            .await?;

        let [attempts, updated, refused_at_update] = [attempts, updated, refused]
            .map(|count| count.load(std::sync::atomic::Ordering::SeqCst));
        Ok(Ran { went_off_call, attempts, updated, refused_at_update })
    }
}

async fn on_call(client: &tokio_postgres::Client) -> Result<Vec<String>, tokio_postgres::Error> {
    let rows = client.query("SELECT name FROM doctors WHERE on_call ORDER BY name", &[]).await?;
    rows.iter().map(|row| row.try_get(0)).collect()
}

#[tokio::test]
async fn a_write_skew_caught_at_commit_is_retried_and_the_invariant_holds() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, TWO);
    let both_read = Gate::Meet(std::sync::Arc::new(tokio::sync::Barrier::new(2)));
    let both_wrote = Gate::Meet(std::sync::Arc::new(tokio::sync::Barrier::new(2)));
    let done = [(); 2].map(|()| std::sync::Arc::new(tokio::sync::Notify::new()));

    let doctors = [("alice", 0), ("bob", 1)].map(|(name, me)| {
        let mut off_call =
            OffCall::new(&database, name, vec![both_read.clone()], vec![both_wrote.clone()]);
        off_call.before_retry = vec![Gate::Committed(std::sync::Arc::clone(&done[1 - me]))];
        let done = std::sync::Arc::clone(&done[me]);
        tokio::spawn(async move {
            let ran = off_call.run().await;
            done.notify_one();
            ran
        })
    });
    let mut ran = Vec::new();
    for doctor in doctors {
        ran.push(doctor.await.unwrap().unwrap());
    }

    ran.sort_unstable();
    let refused_at_commit =
        Ran { went_off_call: false, attempts: 2, updated: 1, refused_at_update: 0 };
    let committed = Ran { went_off_call: true, attempts: 1, updated: 1, refused_at_update: 0 };
    assert_eq!(ran, [refused_at_commit, committed]);
    assert_eq!(on_call(&client).await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_write_skew_caught_at_the_write_is_retried_and_the_invariant_holds() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, TWO);
    let both_read = Gate::Meet(std::sync::Arc::new(tokio::sync::Barrier::new(2)));
    let alice_committed = std::sync::Arc::new(tokio::sync::Notify::new());

    let alice = OffCall::new(&database, "alice", vec![both_read.clone()], Vec::new());
    let alice = tokio::spawn({
        let alice_committed = std::sync::Arc::clone(&alice_committed);
        async move {
            let ran = alice.run().await;
            alice_committed.notify_one();
            ran
        }
    });
    let bob = OffCall::new(
        &database,
        "bob",
        vec![both_read, Gate::Committed(alice_committed)],
        Vec::new(),
    );
    let bob = tokio::spawn(bob.run());

    let alice = alice.await.unwrap().unwrap();
    let bob = bob.await.unwrap().unwrap();

    assert_eq!(alice, Ran { went_off_call: true, attempts: 1, updated: 1, refused_at_update: 0 });
    assert_eq!(bob, Ran { went_off_call: false, attempts: 2, updated: 0, refused_at_update: 1 });
    assert_eq!(on_call(&client).await.unwrap(), ["bob"]);
}

#[tokio::test]
async fn a_serialization_failure_that_keeps_coming_stops_after_three_attempts() {
    let (test_database, _client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);
    let (reads, writes) =
        (std::sync::atomic::AtomicU8::new(0), std::sync::atomic::AtomicU8::new(0));

    let read = database
        .read(async |connection| {
            if next(&reads) > database::ATTEMPTS_MAX {
                return Err(past_the_last_attempt());
            }
            fail(connection, SERIALIZATION_FAILURE).await
        })
        .await;
    let write = database
        .write(async |connection| {
            if next(&writes) > database::ATTEMPTS_MAX {
                return Err(past_the_last_attempt());
            }
            fail(connection, SERIALIZATION_FAILURE).await
        })
        .await;

    assert!(read.as_ref().is_err_and(is_serialization_failure), "{read:?}");
    assert!(write.as_ref().is_err_and(is_serialization_failure), "{write:?}");
    assert_eq!(
        [reads.into_inner(), writes.into_inner()],
        [database::ATTEMPTS_MAX, database::ATTEMPTS_MAX]
    );
}

#[tokio::test]
async fn any_other_failure_is_not_retried() {
    let (test_database, _client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);
    let [reads, writes, own_reads, own_writes] =
        [(); 4].map(|()| std::sync::atomic::AtomicU8::new(0));

    let read = database
        .read(async |connection| {
            next(&reads);
            fail(connection, OTHER_FAILURE).await
        })
        .await;
    let write = database
        .write(async |connection| {
            next(&writes);
            fail(connection, OTHER_FAILURE).await
        })
        .await;
    let own_read: Result<(), _> = database
        .read(async |_connection| {
            next(&own_reads);
            Err(database::Error::RowCount { expected: 1..=1, found: database::Found::Exactly(0) })
        })
        .await;
    let own_write: Result<(), _> = database
        .write(async |_connection| {
            next(&own_writes);
            Err(database::Error::RowCount { expected: 1..=1, found: database::Found::Exactly(0) })
        })
        .await;

    for failed in [read, write] {
        let failed = failed.map(|_| ());
        let unknown = matches!(
            failed,
            Err(database::Error::Query(diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::Unknown,
                _
            )))
        );
        assert!(unknown, "{failed:?}");
    }
    for own in [own_read, own_write] {
        let own_error = matches!(
            own,
            Err(database::Error::RowCount { found: database::Found::Exactly(0), .. })
        );
        assert!(own_error, "{own:?}");
    }
    let attempts =
        [reads, writes, own_reads, own_writes].map(std::sync::atomic::AtomicU8::into_inner);
    assert_eq!(attempts, [1, 1, 1, 1]);
}

#[tokio::test]
async fn a_write_that_returns_an_error_leaves_nothing_behind() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);

    let written: Result<(), _> = database
        .write(async |connection| {
            insert(connection, 1).await?;
            Err(database::Error::RowCount { expected: 1..=1, found: database::Found::PastMax })
        })
        .await;

    let own_error =
        matches!(written, Err(database::Error::RowCount { found: database::Found::PastMax, .. }));
    assert!(own_error, "{written:?}");
    assert_eq!(item_ids(&client).await.unwrap(), [0_i32; 0]);
}

#[tokio::test]
async fn a_read_that_returns_an_error_commits_and_a_write_rolls_back() {
    let (test_database, _client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);
    let own_error =
        || database::Error::RowCount { expected: 1..=1, found: database::Found::Exactly(0) };

    let read: Result<(), _> = database
        .read(async |connection| {
            let set = set_config("scaffold.read", "set", false);
            diesel::select(set).load_one::<String>(connection).await?;
            Err(own_error())
        })
        .await;
    let written: Result<(), _> = database
        .write(async |connection| {
            let set = set_config("scaffold.write", "set", false);
            diesel::select(set).load_one::<String>(connection).await?;
            Err(own_error())
        })
        .await;
    let settings = database
        .read(async |connection| {
            let setting = |name| diesel::select(current_setting(name, true));
            let read = setting("scaffold.read").load_one::<Option<String>>(connection).await?;
            let written = setting("scaffold.write").load_one::<Option<String>>(connection).await?;
            Ok((read, written))
        })
        .await
        .unwrap();

    for own in [read, written] {
        assert!(
            matches!(
                own,
                Err(database::Error::RowCount { found: database::Found::Exactly(0), .. })
            ),
            "{own:?}"
        );
    }
    let (read, written) = settings;
    assert_eq!(read.as_deref(), Some("set"));
    assert_ne!(written.as_deref(), Some("set"), "{written:?}");
}

#[tokio::test]
async fn a_closure_that_swallows_a_failed_statement_commits_nothing_and_fails() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);
    let attempts = std::sync::atomic::AtomicU8::new(0);

    let written = database
        .write(async |connection| {
            next(&attempts);
            insert(connection, 1).await?;
            let again = insert(connection, 1).await;
            assert!(again.is_err(), "the second insert of one key has to fail");
            Ok("committed")
        })
        .await;

    let read = database
        .read(async |connection| {
            let failed = fail(connection, OTHER_FAILURE).await;
            assert!(failed.is_err(), "fail_with has to fail");
            Ok("read")
        })
        .await;

    let aborted = matches!(
        written,
        Err(database::Error::Aborted(diesel::result::DatabaseErrorKind::UniqueViolation))
    );
    assert!(aborted, "{written:?}");
    assert_eq!(attempts.into_inner(), 1);
    assert_eq!(item_ids(&client).await.unwrap(), [0_i32; 0]);
    assert!(
        matches!(read, Err(database::Error::Aborted(diesel::result::DatabaseErrorKind::Unknown))),
        "{read:?}"
    );
}

#[tokio::test]
async fn a_statement_after_a_refused_one_fails_with_that_refusal() {
    let (test_database, client) = setup().await.unwrap();
    client.batch_execute("INSERT INTO items (id) VALUES (1)").await.unwrap();
    let database = database_of(&test_database, ONE);

    let got = database
        .write(async |connection| {
            let inserted = insert(connection, 1).await;
            let taken = matches!(
                inserted,
                Err(database::Error::Query(diesel::result::Error::DatabaseError(
                    diesel::result::DatabaseErrorKind::UniqueViolation,
                    _
                )))
            );
            assert!(taken, "{inserted:?}");
            items::table.select(items::id).filter(items::id.eq(1)).load_one::<i32>(connection).await
        })
        .await;

    let aborted = matches!(
        got,
        Err(database::Error::Aborted(diesel::result::DatabaseErrorKind::UniqueViolation))
    );
    assert!(aborted, "{got:?}");
    assert_eq!(item_ids(&client).await.unwrap(), [1]);
}

#[tokio::test]
async fn a_swallowed_serialization_failure_is_retried_whatever_the_closure_returns() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);

    for (id, returns_ok) in [(1, true), (2, false)] {
        let attempts = std::sync::atomic::AtomicU8::new(0);
        let written = database
            .write(async |connection| {
                let attempt = next(&attempts);
                if attempt > database::ATTEMPTS_MAX {
                    return Err(past_the_last_attempt());
                }
                if attempt > 1 {
                    return insert(connection, id).await;
                }

                let failed = fail(connection, SERIALIZATION_FAILURE).await;
                assert!(failed.as_ref().is_err_and(is_serialization_failure), "{failed:?}");
                let ignored = insert(connection, id).await;
                assert!(ignored.is_err(), "the server takes nothing after a failure");
                if returns_ok {
                    Ok(())
                } else {
                    Err(database::Error::RowCount {
                        expected: 1..=1,
                        found: database::Found::Exactly(0),
                    })
                }
            })
            .await;

        assert!(written.is_ok(), "returns ok: {returns_ok}, {written:?}");
        assert_eq!(attempts.into_inner(), 2, "returns ok: {returns_ok}");
    }
    assert_eq!(item_ids(&client).await.unwrap(), [1, 2]);
}

#[derive(Debug)]
enum After {
    ReturnsOk,
    ReturnsItsOwnError,
    RunsAnotherStatement,
}

#[tokio::test]
async fn a_swallowed_serialization_failure_that_keeps_coming_is_what_the_write_fails_with() {
    let (test_database, _client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);

    for after in [After::ReturnsOk, After::ReturnsItsOwnError, After::RunsAnotherStatement] {
        let attempts = std::sync::atomic::AtomicU8::new(0);
        let written = database
            .write(async |connection| {
                if next(&attempts) > database::ATTEMPTS_MAX {
                    return Err(past_the_last_attempt());
                }
                let failed = fail(connection, SERIALIZATION_FAILURE).await;
                assert!(failed.as_ref().is_err_and(is_serialization_failure), "{failed:?}");
                match after {
                    After::ReturnsOk => Ok(()),
                    After::ReturnsItsOwnError => Err(database::Error::RowCount {
                        expected: 1..=1,
                        found: database::Found::Exactly(0),
                    }),
                    After::RunsAnotherStatement => {
                        let refused = insert(connection, 1).await;
                        assert!(refused.is_err(), "the server takes nothing after a failure");
                        refused
                    },
                }
            })
            .await;

        let failed = matches!(
            written,
            Err(database::Error::Aborted(diesel::result::DatabaseErrorKind::SerializationFailure))
        );
        assert!(failed, "{after:?}: {written:?}");
        assert_eq!(attempts.into_inner(), database::ATTEMPTS_MAX, "{after:?}");
    }
}

#[tokio::test]
async fn an_attempt_after_a_serialization_failure_waits_ten_milliseconds_for_each_attempt_before() {
    let (test_database, _client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);
    let started = std::sync::Mutex::new(Vec::new());

    let read = database
        .read(async |connection| {
            started.lock().unwrap().push(std::time::Instant::now());
            fail(connection, SERIALIZATION_FAILURE).await
        })
        .await;

    assert!(read.as_ref().is_err_and(is_serialization_failure), "{read:?}");
    let started = started.into_inner().unwrap();
    assert_eq!(started.len(), usize::from(database::ATTEMPTS_MAX));
    for (attempt, pair) in (1..).zip(started.windows(2)) {
        let waited = pair[1] - pair[0];
        let step = std::time::Duration::from_millis(10) * attempt;
        assert!(waited >= step, "after attempt {attempt}: {waited:?}");
    }
}

fn stepping_clock(
    reads: std::sync::Arc<std::sync::atomic::AtomicI64>,
    offset: time::UtcOffset,
) -> std::sync::Arc<database::Clock> {
    std::sync::Arc::new(move || {
        let read = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let at = time::OffsetDateTime::UNIX_EPOCH
            + time::Duration::seconds(read)
            + time::Duration::nanoseconds(123_456_789);
        at.to_offset(offset)
    })
}

#[tokio::test]
async fn now_is_one_time_for_each_attempt_and_a_new_one_for_the_next() {
    let (test_database, _client) = setup().await.unwrap();
    let reads = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0));
    let clock =
        stepping_clock(std::sync::Arc::clone(&reads), time::UtcOffset::from_hms(3, 0, 0).unwrap());
    let (database, _close) = database_runtime::Database::build_with_clock(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", ONE, CONNECTION_WAIT_MAX),
        clock,
        database::Budgeting::WhenScoped,
    );
    let attempts = std::sync::atomic::AtomicU8::new(0);
    let seen = std::sync::Mutex::new(Vec::new());

    let committed = database
        .write(async |connection| {
            let attempt = next(&attempts);
            let at_start = connection.now();
            insert(connection, 1).await?;
            insert(connection, 2).await?;
            seen.lock().unwrap().push((at_start, connection.now()));
            if attempt == 1 {
                fail(connection, SERIALIZATION_FAILURE).await?;
            }
            Ok(connection.now())
        })
        .await
        .unwrap();
    let (stored, found) = database
        .read(async |connection| {
            let stored: Vec<Option<time::OffsetDateTime>> =
                items::table.select(items::at).order(items::id).load_exact(connection, 2).await?;
            let found: i64 =
                items::table.filter(items::at.eq(committed)).count().load_one(connection).await?;
            Ok((stored, found))
        })
        .await
        .unwrap();

    let [(first, first_again), (second, second_again)] = seen.into_inner().unwrap()[..] else {
        panic!("two attempts");
    };
    assert_eq!(first, first_again);
    assert_eq!(second, second_again);
    assert_ne!(first, second);
    assert_eq!(committed, second);
    assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 3);

    let expected = time::OffsetDateTime::UNIX_EPOCH
        + time::Duration::seconds(1)
        + time::Duration::microseconds(123_456);
    assert_eq!(committed.get(), expected);
    assert_eq!(committed.get().offset(), time::UtcOffset::UTC);
    assert_eq!(stored, [Some(expected), Some(expected)]);
    assert_eq!(found, 2);
}

#[tokio::test]
async fn a_write_that_miscounts_rolls_back_whatever_the_closure_returns() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);

    let written = database
        .write(async |connection| {
            insert(connection, 1).await?;
            let now = connection.now();
            let clear = || diesel::update(items::table).set(items::at.eq(now));
            let first = clear().execute_exact(connection, 2).await;
            assert!(matches!(first, Err(database::Error::RowCount { .. })), "{first:?}");
            clear().execute_exact(connection, 1).await?;
            let second = clear().execute_command(connection).await;
            assert!(matches!(second, Err(database::Error::RowCount { .. })), "{second:?}");
            Ok(())
        })
        .await;

    let first = matches!(
        written,
        Err(database::Error::RowCount {
            ref expected,
            found: database::Found::Exactly(1),
        }) if *expected == (2..=2)
    );
    assert!(first, "{written:?}");
    assert_eq!(item_ids(&client).await.unwrap(), [0_i32; 0]);
}

#[tokio::test]
async fn a_read_that_miscounts_in_a_write_leaves_the_transaction_alive() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);

    let disagreed = database
        .write(async |connection| {
            insert(connection, 1).await?;
            let disagreed = items::table.select(items::id).load_exact::<i32>(connection, 2).await;
            Ok(disagreed)
        })
        .await
        .unwrap();

    let expected = matches!(
        disagreed,
        Err(database::Error::RowCount {
            ref expected,
            found: database::Found::Exactly(1),
        }) if *expected == (2..=2)
    );
    assert!(expected, "{disagreed:?}");
    assert_eq!(item_ids(&client).await.unwrap(), [1]);
}

#[tokio::test]
async fn a_serialization_failure_after_a_miscount_is_retried() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);
    let attempts = std::sync::atomic::AtomicU8::new(0);

    let written = database
        .write(async |connection| {
            let attempt = next(&attempts);
            if attempt > database::ATTEMPTS_MAX {
                return Err(past_the_last_attempt());
            }
            if attempt > 1 {
                return insert(connection, 1).await;
            }

            let now = connection.now();
            let none = diesel::update(items::table).set(items::at.eq(now));
            let miscounted = none.execute_one(connection).await;
            assert!(matches!(miscounted, Err(database::Error::RowCount { .. })), "{miscounted:?}");
            let failed = fail(connection, SERIALIZATION_FAILURE).await;
            assert!(failed.as_ref().is_err_and(is_serialization_failure), "{failed:?}");
            Ok(())
        })
        .await;

    assert!(written.is_ok(), "{written:?}");
    assert_eq!(attempts.into_inner(), 2);
    assert_eq!(item_ids(&client).await.unwrap(), [1]);
}

#[tokio::test]
async fn a_row_that_does_not_decode_leaves_the_transaction_alive() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);

    let undecodable = database
        .write(async |connection| {
            insert(connection, 1).await?;
            #[expect(clippy::disallowed_methods, reason = "one column, a NULL of type int")]
            let null = diesel::dsl::sql::<diesel::sql_types::Integer>("NULL::int");
            let undecodable = diesel::select(null).load_one::<i32>(connection).await;
            Ok(undecodable)
        })
        .await
        .unwrap();

    let decode = matches!(
        undecodable,
        Err(database::Error::Query(diesel::result::Error::DeserializationError(_)))
    );
    assert!(decode, "{undecodable:?}");
    assert_eq!(item_ids(&client).await.unwrap(), [1]);
}

#[tokio::test]
async fn a_refusal_after_a_row_that_does_not_decode_commits_nothing_and_fails() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);
    let attempts = std::sync::atomic::AtomicU8::new(0);

    let written = database
        .write(async |connection| {
            next(&attempts);
            insert(connection, 1).await?;
            let row = "CASE WHEN id = 1 THEN NULL ELSE fail_with('P0001') END";
            #[expect(clippy::disallowed_methods, reason = "one column, a CASE diesel can't write")]
            let rows = numbers::table
                .select(diesel::dsl::sql::<diesel::sql_types::Integer>(row))
                .load_exact::<i32>(connection, 2);
            let rows = rows.await;
            let decode = matches!(
                rows,
                Err(database::Error::Query(diesel::result::Error::DeserializationError(_)))
            );
            assert!(decode, "{rows:?}");
            Ok(())
        })
        .await;

    let aborted = matches!(
        written,
        Err(database::Error::Aborted(diesel::result::DatabaseErrorKind::Unknown))
    );
    assert!(aborted, "{written:?}");
    assert_eq!(attempts.into_inner(), 1);
    assert_eq!(item_ids(&client).await.unwrap(), [0_i32; 0]);
}

async fn drop_a_slow_statement(
    database: &database_runtime::Database,
    client: &tokio_postgres::Client,
    sqlstate: Option<&'static str>,
) -> Result<(), database::Error> {
    database
        .write(async |connection| {
            insert(connection, 1).await?;
            let pid: i32 = diesel::select(pg_backend_pid()).load_one(connection).await?;
            let slow = diesel::select(slow_fail_with(sqlstate)).load_one::<i32>(connection);
            let failed = |message: String| {
                database::Error::Query(diesel::result::Error::QueryBuilderError(message.into()))
            };
            let running = async {
                let running = "SELECT EXISTS (SELECT FROM pg_stat_activity
                                 WHERE pid = $1 AND state = 'active'
                                 AND query LIKE '%slow_fail_with%')";
                while !client.query_one(running, &[&pid]).await?.get::<_, bool>(0) {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Ok::<_, tokio_postgres::Error>(())
            };
            tokio::select! {
                ran = slow => Err(failed(format!("ran to its end before it was dropped: {ran:?}"))),
                running = running => {
                    running.map_err(|error| failed(error.to_string()))
                },
            }
        })
        .await
}

#[tokio::test]
async fn a_dropped_statement_that_the_server_refuses_commits_nothing_and_fails() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);

    let written = drop_a_slow_statement(&database, &client, Some(OTHER_FAILURE)).await;

    let aborted = matches!(
        written,
        Err(database::Error::Aborted(diesel::result::DatabaseErrorKind::Unknown))
    );
    assert!(aborted, "{written:?}");
    assert_eq!(item_ids(&client).await.unwrap(), [0_i32; 0]);
}

#[tokio::test]
async fn a_dropped_statement_that_the_server_takes_commits() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);

    let written = drop_a_slow_statement(&database, &client, None).await;

    written.unwrap();
    assert_eq!(item_ids(&client).await.unwrap(), [1]);
}

#[test]
fn a_url_that_the_client_cannot_read_fails_the_build() {
    let built = database_runtime::Url::parse("postgres://postgres:hunter2@127.0.0.1:x/scaffold");

    let Err(error) = built else { panic!("a port of `x` built") };
    let message = error.to_string();
    assert!(message.contains("`port`"), "{message}");
    assert!(!message.contains("hunter2"), "{message}");
}

#[test]
fn a_url_past_its_length_limit_fails_the_build() {
    let prefix = "postgres://postgres:hunter2@127.0.0.1:5432/scaffold?application_name=";
    let at_limit =
        format!("{prefix}{}", "a".repeat(database_runtime::URL_BYTES_MAX - prefix.len()));
    assert_eq!(at_limit.len(), database_runtime::URL_BYTES_MAX);
    let parsed = database_runtime::Url::parse(&at_limit).unwrap();
    assert_eq!(format!("{parsed:?}"), "Url(..)");

    let past_limit = format!("{at_limit}a");
    let Err(error) = database_runtime::Url::parse(&past_limit) else {
        panic!("a URL past URL_BYTES_MAX built");
    };
    let message = error.to_string();
    assert!(message.contains(&database_runtime::URL_BYTES_MAX.to_string()), "{message}");
    assert!(!message.contains("hunter2"), "{message}");
}

#[test]
fn a_url_with_too_many_hosts_fails_the_build() {
    let hosts = vec!["127.0.0.1"; database_runtime::HOSTS_MAX].join(",");
    let at_limit = format!("postgres://postgres:hunter2@{hosts}/scaffold");
    assert!(database_runtime::Url::parse(&at_limit).is_ok());

    let past_limit = format!("postgres://postgres:hunter2@{hosts},127.0.0.1/scaffold");
    let Err(error) = database_runtime::Url::parse(&past_limit) else {
        panic!("a URL past HOSTS_MAX built");
    };
    let message = error.to_string();
    assert!(message.contains(&database_runtime::HOSTS_MAX.to_string()), "{message}");
    assert!(!message.contains("hunter2"), "{message}");
}

#[test]
fn a_url_with_too_many_hostaddrs_or_mismatched_hostaddrs_fails_the_build() {
    let addrs = vec!["127.0.0.1"; database_runtime::HOSTS_MAX].join(",");
    let at_limit = format!("hostaddr={addrs} password=hunter2");
    assert!(database_runtime::Url::parse(&at_limit).is_ok());

    let past_limit = format!("hostaddr={addrs},127.0.0.1 password=hunter2");
    let Err(error) = database_runtime::Url::parse(&past_limit) else {
        panic!("hostaddrs past HOSTS_MAX built");
    };
    let message = error.to_string();
    assert!(message.contains(&database_runtime::HOSTS_MAX.to_string()), "{message}");
    assert!(!message.contains("hunter2"), "{message}");

    let mismatched = "postgres://postgres:hunter2@127.0.0.1/scaffold?hostaddr=127.0.0.1,127.0.0.2";
    let Err(error) = database_runtime::Url::parse(mismatched) else {
        panic!("mismatched hosts and hostaddrs built");
    };
    let message = error.to_string();
    assert!(message.contains("1 hosts and 2 hostaddrs"), "{message}");
    assert!(!message.contains("hunter2"), "{message}");
}

#[test]
fn a_url_with_a_hostaddr_alone_builds() {
    assert!(database_runtime::Url::parse("hostaddr=127.0.0.1").is_ok());
}

#[test]
fn a_url_that_names_no_host_or_an_empty_host_fails_the_build() {
    for url in ["", "dbname=scaffold password=hunter2", "postgres://,"] {
        let built = database_runtime::Url::parse(url);

        let Err(error) = built else { panic!("{url:?} built") };
        let message = error.to_string();
        assert_eq!(message, "the database URL names no host, so every connection would fail");
    }

    for url in [
        "postgres://,127.0.0.1/scaffold",
        "postgres://127.0.0.1,/scaffold",
        "postgres://postgres:hunter2@,127.0.0.1/scaffold",
    ] {
        let Err(error) = database_runtime::Url::parse(url) else { panic!("{url:?} built") };
        let message = error.to_string();
        assert_eq!(message, "the database URL has an empty host in its host list");
        assert!(!message.contains("hunter2"), "{message}");
    }
}

#[test]
fn a_url_that_requires_tls_fails_the_build() {
    for setting in ["sslmode", "channel_binding"] {
        let url = format!("postgres://postgres:hunter2@127.0.0.1:5432/scaffold?{setting}=require");
        let built = database_runtime::Url::parse(&url);

        let Err(error) = built else { panic!("{setting}=require built") };
        let message = error.to_string();
        assert!(message.contains(&format!("{setting}=require")), "{message}");
        assert!(!message.contains("hunter2"), "{message}");
    }
}

#[test]
fn pool_options_keeps_its_fields_and_computes_its_checkout_max() {
    const LONGEST_NAME: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert_eq!(LONGEST_NAME.len(), database_runtime::POOL_NAME_SIZE_MAX);
    let max_connections = std::num::NonZeroU16::new(database_runtime::CONNECTIONS_MAX).unwrap();
    let max_wait =
        database::WaitTimeout::new(std::time::Duration::MAX / database_runtime::WAIT_PHASES)
            .unwrap();
    let options = database_runtime::PoolOptions::new(LONGEST_NAME, max_connections, max_wait);
    assert_eq!(options.name().get(), LONGEST_NAME);
    assert_eq!(options.connections_max(), max_connections);
    assert_eq!(options.wait_max(), max_wait);
    assert_eq!(options.checkout_max(), max_wait.get() * database_runtime::WAIT_PHASES);
    let url = database_runtime::Url::parse("postgres://postgres@127.0.0.1:5432/scaffold").unwrap();
    let (_database, closer) = database_runtime::Database::build(&url, options);
    closer.close();

    let standard =
        database_runtime::PoolOptions::try_new("a-pool-1", ONE, CONNECTION_WAIT_MAX).unwrap();
    assert_eq!(standard.checkout_max(), std::time::Duration::from_secs(30));
    let at_max =
        database_runtime::PoolOptions::try_new(LONGEST_NAME, max_connections, max_wait).unwrap();
    assert_eq!(at_max.connections_max(), max_connections);
    assert_eq!(
        database_runtime::PoolOptions::try_new("Bad", ONE, CONNECTION_WAIT_MAX).unwrap_err(),
        database_runtime::PoolOptionsError::InvalidName
    );
    let past_max = std::num::NonZeroU16::new(database_runtime::CONNECTIONS_MAX + 1).unwrap();
    assert_eq!(
        database_runtime::PoolOptions::try_new("test", past_max, CONNECTION_WAIT_MAX).unwrap_err(),
        database_runtime::PoolOptionsError::TooManyConnections(past_max.get())
    );
    assert_eq!(
        database_runtime::PoolOptionsError::InvalidName.to_string(),
        "a pool's name is lowercase words joined by '-'"
    );
    assert!(
        database_runtime::PoolOptionsError::TooManyConnections(past_max.get())
            .to_string()
            .contains(&database_runtime::CONNECTIONS_MAX.to_string())
    );
}

#[test]
fn pool_name_same_matches_equal_names_alone() {
    const LONGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert_eq!(LONGEST.len(), database_runtime::POOL_NAME_SIZE_MAX);
    let longest = database_runtime::PoolName::new(LONGEST);
    assert!(longest.same(longest));
    let public = database_runtime::PoolName::new("public");
    assert!(public.same(database_runtime::PoolName::new("public")));
    assert!(!public.same(database_runtime::PoolName::new("admin")));
    assert!(!public.same(database_runtime::PoolName::new("publi")));
    assert!(!public.same(database_runtime::PoolName::new("xublic")));
    assert!(!public.same(database_runtime::PoolName::new("publix")));
    assert_eq!(database_runtime::PoolName::try_new("public"), Ok(public));
    assert_eq!(
        database_runtime::PoolName::try_new("Bad"),
        Err(database_runtime::PoolOptionsError::InvalidName)
    );
}

#[test]
#[should_panic = "a pool's name is lowercase words joined by '-'"]
fn a_pool_with_no_name_is_refused() {
    let _ = database_runtime::PoolOptions::new("", ONE, CONNECTION_WAIT_MAX);
}

#[test]
#[should_panic = "a pool's name is lowercase words joined by '-'"]
fn a_pool_with_an_uppercase_name_is_refused() {
    let _ = database_runtime::PoolOptions::new("Test", ONE, CONNECTION_WAIT_MAX);
}

#[test]
#[should_panic = "a pool's name is lowercase words joined by '-'"]
fn a_pool_with_a_name_past_its_limit_is_refused() {
    const TOO_LONG: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert_eq!(TOO_LONG.len(), database_runtime::POOL_NAME_SIZE_MAX + 1);
    let _ = database_runtime::PoolOptions::new(TOO_LONG, ONE, CONNECTION_WAIT_MAX);
}

#[test]
#[should_panic = "a pool's connections_max exceeds CONNECTIONS_MAX"]
fn a_pool_past_connections_max_is_refused() {
    let past_max = std::num::NonZeroU16::new(database_runtime::CONNECTIONS_MAX + 1).unwrap();
    let _ = database_runtime::PoolOptions::new("test", past_max, CONNECTION_WAIT_MAX);
}

#[test]
fn a_wait_timeout_of_zero_or_overflowing_checkout_is_none() {
    assert_eq!(database::WaitTimeout::new(std::time::Duration::ZERO), None);
    assert_eq!(database::WaitTimeout::new(std::time::Duration::MAX), None);
    let just_over = std::time::Duration::MAX / database_runtime::WAIT_PHASES
        + std::time::Duration::from_nanos(1);
    assert_eq!(database::WaitTimeout::new(just_over), None);
    let at_max =
        database::WaitTimeout::new(std::time::Duration::MAX / database_runtime::WAIT_PHASES)
            .unwrap();
    assert_eq!(at_max.checkout_max(), at_max.get() * database_runtime::WAIT_PHASES);
    let shortest = database::WaitTimeout::new(std::time::Duration::from_nanos(1))
        .map(database::WaitTimeout::get);
    assert_eq!(shortest, Some(std::time::Duration::from_nanos(1)));
}

#[tokio::test]
async fn a_pool_names_its_backends_by_its_pool_name_unless_the_url_sets_one() {
    const LONGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert_eq!(LONGEST.len(), database_runtime::POOL_NAME_SIZE_MAX);
    let (test_database, client) = setup().await.unwrap();
    for name in ["named-pool", LONGEST] {
        let (database, close) = database_runtime::Database::build_with_budgeting(
            test_database.database_url(),
            database_runtime::PoolOptions::new(name, ONE, CONNECTION_WAIT_MAX),
            database::Budgeting::WhenScoped,
        );
        let pid: i32 = database
            .read(async |connection| diesel::select(pg_backend_pid()).load_one(connection).await)
            .await
            .unwrap();
        let app_name: String = client
            .query_one("SELECT application_name FROM pg_stat_activity WHERE pid = $1", &[&pid])
            .await
            .unwrap()
            .get(0);
        assert_eq!(app_name, name);
        close.close();
    }

    let url = test_database.url();
    let separator = if url.contains('?') { '&' } else { '?' };
    let custom: database_runtime::Url =
        format!("{url}{separator}application_name=custom").parse().unwrap();
    let (database, close) = database_runtime::Database::build_with_budgeting(
        &custom,
        database_runtime::PoolOptions::new("named-pool", ONE, CONNECTION_WAIT_MAX),
        database::Budgeting::WhenScoped,
    );
    let pid: i32 = database
        .read(async |connection| diesel::select(pg_backend_pid()).load_one(connection).await)
        .await
        .unwrap();
    let app_name: String = client
        .query_one("SELECT application_name FROM pg_stat_activity WHERE pid = $1", &[&pid])
        .await
        .unwrap()
        .get(0);
    assert_eq!(app_name, "custom");
    close.close();
}

#[tokio::test]
async fn a_transaction_waits_for_a_connection_no_longer_than_the_timeout() {
    let (test_database, _client) = setup().await.unwrap();
    let (database, _close) = database_runtime::Database::build_with_budgeting(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", ONE, WAIT_SHORT),
        database::Budgeting::WhenScoped,
    );
    let (held, released) = (tokio::sync::Notify::new(), tokio::sync::Notify::new());

    let first = database.read(async |_connection| {
        held.notify_one();
        released.notified().await;
        Ok(())
    });
    let second = async {
        held.notified().await;
        let second = database.read(async |_connection| Ok(())).await;
        released.notify_one();
        second
    };
    let (first, second) = tokio::join!(first, second);

    first.unwrap();
    let timed_out = matches!(
        second,
        Err(database::Error::Pool(database::PoolError::Timeout(
            deadpool::managed::TimeoutType::Wait
        )))
    );
    assert!(timed_out, "{second:?}");
}

#[tokio::test]
async fn a_server_that_never_answers_is_given_up_on_at_the_timeout() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let url: database_runtime::Url =
        format!("postgres://postgres@127.0.0.1:{port}/scaffold").parse().unwrap();
    let (database, _close) = database_runtime::Database::build_with_budgeting(
        &url,
        database_runtime::PoolOptions::new("test", ONE, WAIT_SHORT),
        database::Budgeting::WhenScoped,
    );

    let read = database.read(async |_connection| Ok(())).await;

    let timed_out = matches!(
        read,
        Err(database::Error::Pool(database::PoolError::Timeout(
            deadpool::managed::TimeoutType::Create
        )))
    );
    assert!(timed_out, "{read:?}");
    drop(listener);
}

const WAIT_PROXIED: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(1)).unwrap();

#[tokio::test]
async fn a_server_that_never_answers_the_session_settings_is_given_up_on_at_the_timeout() {
    let (test_database, _client) = setup().await.unwrap();
    let held = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let config: tokio_postgres::Config = test_database.url().parse().unwrap();
    let (Some(user), Some(dbname), [tokio_postgres::config::Host::Unix(directory)], [port]) =
        (config.get_user(), config.get_dbname(), config.get_hosts(), config.get_ports())
    else {
        panic!("not one socket: {}", test_database.url());
    };
    let socket = directory.join(format!(".s.PGSQL.{port}"));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url: database_runtime::Url =
        format!("postgres://{user}@127.0.0.1:{}/{dbname}", listener.local_addr().unwrap().port())
            .parse()
            .unwrap();
    let marker = b"statement_timeout";
    let proxy_held = std::sync::Arc::clone(&held);
    std::thread::spawn(move || -> std::io::Result<()> {
        let (client, _) = listener.accept()?;
        let server = std::os::unix::net::UnixStream::connect(socket)?;
        let (mut from_server, mut to_client) = (server.try_clone()?, client.try_clone()?);
        std::thread::spawn(move || std::io::copy(&mut from_server, &mut to_client));

        let (mut from_client, mut to_server) = (client, server);
        let mut sent = Vec::new();
        let mut buffer = [0; 8192];
        loop {
            let read = from_client.read(&mut buffer)?;
            if read == 0 {
                return Ok(());
            }
            sent.extend_from_slice(&buffer[..read]);
            if sent.windows(marker.len()).any(|window| window == marker) {
                proxy_held.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            if !proxy_held.load(std::sync::atomic::Ordering::SeqCst) {
                to_server.write_all(&buffer[..read])?;
            }
        }
    });
    let (database, _close) = database_runtime::Database::build_with_budgeting(
        &url,
        database_runtime::PoolOptions::new("test", ONE, WAIT_PROXIED),
        database::Budgeting::WhenScoped,
    );

    let read = database.read(async |_connection| Ok(())).await;

    let timed_out = matches!(
        read,
        Err(database::Error::Pool(database::PoolError::Timeout(
            deadpool::managed::TimeoutType::Create
        )))
    );
    assert!(timed_out, "{read:?}");
    assert!(
        held.load(std::sync::atomic::Ordering::SeqCst),
        "the timeout came before the settings were sent"
    );
}

#[tokio::test]
async fn a_connection_that_dies_in_a_transaction_is_not_retried_on() {
    let (test_database, client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);
    let attempts = std::sync::atomic::AtomicU8::new(0);
    let killed = std::sync::Mutex::new(Vec::new());

    let written = database
        .write(async |connection| {
            next(&attempts);
            let pid: i32 = diesel::select(pg_backend_pid()).load_one(connection).await?;
            killed.lock().unwrap().push(pid);

            let failed = fail(connection, SERIALIZATION_FAILURE).await;
            let ended = client.query_one("SELECT pg_terminate_backend($1, 10000)", &[&pid]).await;
            assert!(ended.unwrap().get::<_, bool>(0), "{pid} didn't end");
            failed
        })
        .await;
    let next_pid = database
        .read(async |connection| diesel::select(pg_backend_pid()).load_one::<i32>(connection).await)
        .await;

    assert!(written.as_ref().is_err_and(is_serialization_failure), "{written:?}");
    assert_eq!(attempts.into_inner(), 1);
    let killed = killed.into_inner().unwrap();
    assert_eq!(killed.len(), 1);
    assert_ne!(killed[0], next_pid.unwrap());
}

#[tokio::test]
async fn a_commit_that_the_server_refuses_fails_with_the_refusal() {
    let (test_database, client) = setup().await.unwrap();
    client
        .batch_execute(
            "ALTER TABLE items DROP CONSTRAINT items_pkey,
               ADD CONSTRAINT items_id_key UNIQUE (id) DEFERRABLE INITIALLY DEFERRED",
        )
        .await
        .unwrap();
    let database = database_of(&test_database, ONE);
    let attempts = std::sync::atomic::AtomicU8::new(0);

    let written = database
        .write(async |connection| {
            next(&attempts);
            insert(connection, 1).await?;
            insert(connection, 1).await
        })
        .await;

    let refused = matches!(
        written,
        Err(database::Error::Query(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            _
        )))
    );
    assert!(refused, "{written:?}");
    assert_eq!(attempts.into_inner(), 1);
    assert_eq!(item_ids(&client).await.unwrap(), [0_i32; 0]);
}

#[tokio::test]
async fn a_commit_that_ends_with_no_refusal_is_unknown_and_not_retried() {
    let (test_database, client) = setup().await.unwrap();
    client
        .batch_execute(
            "CREATE FUNCTION end_session() RETURNS trigger LANGUAGE plpgsql AS $body$
             BEGIN
               PERFORM pg_terminate_backend(pg_backend_pid());
               RETURN NULL;
             END $body$;

             CREATE CONSTRAINT TRIGGER end_session_at_commit AFTER INSERT ON items
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION end_session();",
        )
        .await
        .unwrap();
    let database = database_of(&test_database, ONE);
    let attempts = std::sync::atomic::AtomicU8::new(0);

    let written = database
        .write(async |connection| {
            next(&attempts);
            insert(connection, 1).await
        })
        .await;

    assert!(matches!(written, Err(database::Error::CommitUnknown(_))), "{written:?}");
    assert_eq!(attempts.into_inner(), 1);
}

#[tokio::test]
async fn each_attempt_is_a_span_and_the_retries_and_the_pool_are_counted() {
    let metrics = opentelemetry_sdk::metrics::InMemoryMetricExporter::default();
    let meters = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
        .with_reader(opentelemetry_sdk::metrics::PeriodicReader::builder(metrics.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(meters.clone());
    let spans = opentelemetry_sdk::trace::InMemorySpanExporter::default();
    let traces = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_simple_exporter(spans.clone())
        .build();
    let layer = tracing_opentelemetry::layer().with_tracer(traces.tracer("test"));
    let _subscriber = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));

    let (test_database, _client) = setup().await.unwrap();
    let database = database_of(&test_database, ONE);
    let (reads, writes) =
        (std::sync::atomic::AtomicU8::new(0), std::sync::atomic::AtomicU8::new(0));
    let written = database
        .write(async |connection| {
            if next(&writes) < database::ATTEMPTS_MAX {
                fail(connection, SERIALIZATION_FAILURE).await?;
            }
            Ok(())
        })
        .await;
    written.unwrap();
    let read = database
        .read(async |connection| {
            if next(&reads) > database::ATTEMPTS_MAX {
                return Err(past_the_last_attempt());
            }
            fail(connection, SERIALIZATION_FAILURE).await
        })
        .await;
    assert!(read.as_ref().is_err_and(is_serialization_failure), "{read:?}");

    meters.force_flush().unwrap();
    let exported = metrics.get_finished_metrics().unwrap();
    let counted = |metrics: &[opentelemetry_sdk::metrics::data::ResourceMetrics], name: &str| {
        let mut counted = Vec::new();
        let last = metrics.last().unwrap();
        for metric in
            last.scope_metrics().flat_map(opentelemetry_sdk::metrics::data::ScopeMetrics::metrics)
        {
            if metric.name() != name {
                continue;
            }
            let opentelemetry_sdk::metrics::data::AggregatedMetrics::U64(
                opentelemetry_sdk::metrics::data::MetricData::Sum(sum),
            ) = metric.data()
            else {
                panic!("{name}");
            };
            for point in sum.data_points() {
                let mode = point
                    .attributes()
                    .find(|key_value| key_value.key.as_str() == "db.transaction.mode");
                counted.push((mode.unwrap().value.to_string(), point.value()));
            }
        }
        counted.sort();
        counted
    };
    let failures = counted(&exported, "db.transaction.serialization_failures");
    let attempts = u64::from(database::ATTEMPTS_MAX);
    assert_eq!(failures, [("read".to_owned(), attempts), ("write".to_owned(), attempts - 1)]);
    let exhausted = counted(&exported, "db.transaction.exhausted");
    assert_eq!(exhausted, [("read".to_owned(), 1)]);

    let last = exported.last().unwrap();
    let all: Vec<_> = last
        .scope_metrics()
        .flat_map(opentelemetry_sdk::metrics::data::ScopeMetrics::metrics)
        .collect();
    let named = |name: &str| *all.iter().find(|metric| metric.name() == name).unwrap();
    let opentelemetry_sdk::metrics::data::AggregatedMetrics::F64(
        opentelemetry_sdk::metrics::data::MetricData::Histogram(waits),
    ) = named("db.client.connection.wait_time").data()
    else {
        panic!("db.client.connection.wait_time");
    };
    let waits: Vec<_> = waits.data_points().collect();
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].count(), 2);
    let pool = waits[0]
        .attributes()
        .find(|key_value| key_value.key.as_str() == "db.client.connection.pool.name");
    assert_eq!(pool.map(|pool| pool.value.to_string()).as_deref(), Some("test"));
    let opentelemetry_sdk::metrics::data::AggregatedMetrics::I64(
        opentelemetry_sdk::metrics::data::MetricData::Sum(connections),
    ) = named("db.client.connection.count").data()
    else {
        panic!("db.client.connection.count");
    };
    let mut by_state: Vec<_> = connections
        .data_points()
        .map(|point| {
            let state = point
                .attributes()
                .find(|key_value| key_value.key.as_str() == "db.client.connection.state");
            (state.unwrap().value.to_string(), point.value())
        })
        .collect();
    by_state.sort();
    assert_eq!(by_state, [("idle".to_owned(), 1), ("used".to_owned(), 0)]);

    let attempts: Vec<_> = spans
        .get_finished_spans()
        .unwrap()
        .into_iter()
        .map(|span| {
            let attribute = |key: &str| {
                let found = span.attributes.iter().find(|key_value| key_value.key.as_str() == key);
                found.map(|key_value| key_value.value.to_string())
            };
            let failure = (attribute("error.type"), attribute("db.response.status_code"));
            (span.name.into_owned(), attribute("db.transaction.attempt"), failure)
        })
        .collect();
    let attempt = |name: &str, number: &str, failed: bool| {
        let failure = if failed {
            (Some("serialization_failure".to_owned()), Some("40001".to_owned()))
        } else {
            (None, None)
        };
        (name.to_owned(), Some(number.to_owned()), failure)
    };
    let last = database::ATTEMPTS_MAX;
    let writes =
        (1..=last).map(|number| attempt("write transaction", &number.to_string(), number < last));
    let reads = (1..=last).map(|number| attempt("read transaction", &number.to_string(), true));
    assert_eq!(attempts, writes.chain(reads).collect::<Vec<_>>());
}

#[tokio::test]
async fn a_closed_pool_ends_its_connections_and_takes_no_more() {
    let (test_database, client) = setup().await.unwrap();
    let (database, closer) = database_runtime::Database::build_with_budgeting(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", ONE, CONNECTION_WAIT_MAX),
        database::Budgeting::WhenScoped,
    );
    let pid = database
        .read(async |connection| diesel::select(pg_backend_pid()).load_one(connection).await)
        .await;
    let pid: i32 = pid.unwrap();
    let alive = "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE pid = $1)";
    assert!(client.query_one(alive, &[&pid]).await.unwrap().get::<_, bool>(0));

    closer.close();
    let ended = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while client.query_one(alive, &[&pid]).await.unwrap().get::<_, bool>(0) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    ended.await.unwrap();

    let read = database
        .read(async |connection| diesel::select(pg_backend_pid()).load_one(connection).await)
        .await;
    assert!(
        matches!(read, Err::<i32, _>(database::Error::Pool(database::PoolError::Closed))),
        "{read:?}"
    );
}
