#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

use proptest::strategy::Strategy as _;
const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

const KEY: database::queries::cron_runs::Key = database::queries::cron_runs::Key::new("a-cron");
const OTHER: database::queries::cron_runs::Key =
    database::queries::cron_runs::Key::new("another-cron");

const EVERY: database::queries::cron_runs::Interval =
    database::queries::cron_runs::Interval::new(std::time::Duration::from_secs(60));

const TIMEOUT: database::queries::cron_runs::Timeout =
    database::queries::cron_runs::Timeout::new(std::time::Duration::from_secs(60));

fn at(seconds: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_762_599_960 + seconds)
}

struct Setup {
    _test_database: database::testing::TestDatabase,
    database: database_runtime::Database,
    seconds: std::sync::Arc<std::sync::atomic::AtomicI64>,
    client: tokio_postgres::Client,
    switcher: database::testing::Switcher,
}

impl Setup {
    async fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let test_database = database::testing::test_database().await;
        let seconds = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0));
        let read = std::sync::Arc::clone(&seconds);
        let clock = std::sync::Arc::new(move || at(read.load(std::sync::atomic::Ordering::SeqCst)));
        let connections = std::num::NonZeroU16::MIN;
        let (database, _close) = database_runtime::Database::build_with_clock(
            test_database.database_url(),
            database_runtime::PoolOptions::new("test", connections, CONNECTION_WAIT_MAX),
            clock,
            database::Budgeting::WhenScoped,
        );
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await?;
        tokio::spawn(connection);
        let switcher = database::testing::Switcher::new(test_database.url()).await?;
        switcher.on(&["a-cron", "another-cron", "third", "finished", "open"]).await?;
        Ok(Self { _test_database: test_database, database, seconds, client, switcher })
    }

    fn at(&self, seconds: i64) {
        self.seconds.store(seconds, std::sync::atomic::Ordering::SeqCst);
    }

    async fn claim(
        &self,
        key: database::queries::cron_runs::Key,
    ) -> Result<database::queries::cron_runs::Claim, database::Error> {
        self.claim_for(key, TIMEOUT).await
    }

    async fn claim_for(
        &self,
        key: database::queries::cron_runs::Key,
        timeout: database::queries::cron_runs::Timeout,
    ) -> Result<database::queries::cron_runs::Claim, database::Error> {
        let claim = self.database.write(async |connection| {
            database::queries::cron_runs::claim(connection, key, EVERY, timeout).await
        });
        claim.await
    }

    async fn claimed(
        &self,
        key: database::queries::cron_runs::Key,
    ) -> Result<Option<database::queries::cron_runs::Claimed>, database::Error> {
        match self.claim(key).await?.run {
            database::queries::cron_runs::SlotRun::Claimed(run) => Ok(Some(run)),
            database::queries::cron_runs::SlotRun::Taken => Ok(None),
            database::queries::cron_runs::SlotRun::SwitchedOff => {
                unreachable!("{}: every cron here is switched on", key.get())
            },
        }
    }

    async fn finish(
        &self,
        run: &database::queries::cron_runs::Claimed,
        ended: database::queries::cron_runs::Ended,
    ) -> Result<database::queries::cron_runs::Finish, database::Error> {
        let finish = self.database.write(async |connection| {
            database::queries::cron_runs::finish(connection, run, &ended).await
        });
        finish.await
    }

    async fn abandon_all_overdue(
        &self,
        batch: std::num::NonZeroU16,
    ) -> Result<usize, database::Error> {
        let abandon = self.database.write(async |connection| {
            database::queries::cron_runs::abandon_all_overdue(connection, batch).await
        });
        abandon.await
    }

    async fn prune_finished_before(
        &self,
        before: time::OffsetDateTime,
        batch: std::num::NonZeroU16,
    ) -> Result<usize, database::Error> {
        let pruned = self.database.write(async |connection| {
            database::queries::cron_runs::prune_finished_before(connection, before, batch).await
        });
        pruned.await
    }

    async fn runs(&self) -> Result<Vec<Row>, tokio_postgres::Error> {
        let rows = self
            .client
            .query(
                "SELECT key, (EXTRACT(EPOCH FROM slot) * 1000000)::bigint,
                   (EXTRACT(EPOCH FROM started_at) * 1000000)::bigint,
                   (EXTRACT(EPOCH FROM deadline) * 1000000)::bigint,
                   (EXTRACT(EPOCH FROM finished_at) * 1000000)::bigint, outcome::text, error::text
                 FROM cron_runs ORDER BY key, slot",
                &[],
            )
            .await?;
        let row = |row: &tokio_postgres::Row| {
            let finished_at: Option<i64> = row.get(4);
            let outcome: Option<String> = row.get(5);
            let error: Option<String> = row.get(6);
            let state = match (finished_at, outcome.as_deref(), error) {
                (None, None, None) => RunState::Open,
                (Some(at), Some("success"), None) => {
                    RunState::Finished { at, outcome: RunOutcome::Success }
                },
                (Some(at), Some("interrupted"), None) => {
                    RunState::Finished { at, outcome: RunOutcome::Interrupted }
                },
                (Some(at), Some("abandoned"), None) => {
                    RunState::Finished { at, outcome: RunOutcome::Abandoned }
                },
                (Some(at), Some("failure"), Some(error)) => {
                    RunState::Finished { at, outcome: RunOutcome::Failure(error) }
                },
                (finished_at, outcome, error) => {
                    unreachable!(
                        "illegal cron_runs row state: ({finished_at:?}, {outcome:?}, {error:?})"
                    )
                },
            };
            Row {
                key: row.get(0),
                slot: row.get(1),
                started_at: row.get(2),
                deadline: row.get(3),
                state,
            }
        };
        Ok(rows.iter().map(row).collect())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RunOutcome {
    Success,
    Interrupted,
    Abandoned,
    Failure(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RunState {
    Open,
    Finished { at: i64, outcome: RunOutcome },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    key: String,
    slot: i64,
    started_at: i64,
    deadline: i64,
    state: RunState,
}

fn micros_at(seconds: i64) -> i64 {
    (1_762_599_960 + seconds) * 1_000_000
}

fn open(key: database::queries::cron_runs::Key, slot: i64, started: i64) -> Row {
    let started_at = micros_at(started);
    Row {
        key: key.get().to_owned(),
        slot: micros_at(slot),
        started_at,
        deadline: started_at + i64::try_from(TIMEOUT.get().as_micros()).unwrap_or(i64::MAX),
        state: RunState::Open,
    }
}

fn finished(run: Row, finished: i64, outcome: RunOutcome) -> Row {
    Row { state: RunState::Finished { at: micros_at(finished), outcome }, ..run }
}

#[tokio::test]
async fn a_slot_is_claimed_once_and_none_while_its_key_has_a_run_open() {
    let setup = Setup::new().await.unwrap();

    setup.at(5);
    let claim = setup.claim(KEY).await.unwrap();
    assert_eq!((claim.now, claim.slot, claim.abandoned), (at(5), at(0), false));
    let database::queries::cron_runs::SlotRun::Claimed(first) = claim.run else {
        unreachable!("{claim:?}")
    };
    assert_eq!(setup.claim(KEY).await.unwrap().run, database::queries::cron_runs::SlotRun::Taken);
    setup.at(65);
    let next = setup.claim(KEY).await.unwrap();
    assert_eq!((next.slot, next.run), (at(60), database::queries::cron_runs::SlotRun::Taken));
    assert_eq!(setup.claim(OTHER).await.unwrap().slot, at(60));
    assert_eq!(setup.runs().await.unwrap(), [open(KEY, 0, 5), open(OTHER, 60, 65)]);

    setup.at(70);
    assert_eq!(
        setup.finish(&first, database::queries::cron_runs::Ended::Success).await.unwrap(),
        database::queries::cron_runs::Finish::Closed(
            database::queries::cron_runs::Outcome::Success
        )
    );
    setup.at(6);
    assert_eq!(setup.claim(KEY).await.unwrap().run, database::queries::cron_runs::SlotRun::Taken);
    setup.at(70);
    let next = setup.claim(KEY).await.unwrap();
    assert_eq!(next.slot, at(60));
    assert!(matches!(next.run, database::queries::cron_runs::SlotRun::Claimed(_)));
    let first = finished(open(KEY, 0, 5), 70, RunOutcome::Success);
    assert_eq!(setup.runs().await.unwrap(), [first, open(KEY, 60, 70), open(OTHER, 60, 65)]);
}

#[tokio::test]
async fn a_finish_ends_an_open_run_once_as_it_ended() {
    let setup = Setup::new().await.unwrap();
    let ends = [
        (
            database::queries::cron_runs::Ended::Success,
            database::queries::cron_runs::Outcome::Success,
            RunOutcome::Success,
        ),
        (
            database::queries::cron_runs::Ended::Failure(
                database::queries::cron_runs::CronError::cut("refused"),
            ),
            database::queries::cron_runs::Outcome::Failure,
            RunOutcome::Failure("refused".to_owned()),
        ),
        (
            database::queries::cron_runs::Ended::Interrupted,
            database::queries::cron_runs::Outcome::Interrupted,
            RunOutcome::Interrupted,
        ),
    ];

    let (mut runs, mut expected) = (Vec::new(), Vec::new());
    for (slot, (ended, written, outcome)) in (0..).step_by(60).zip(ends) {
        setup.at(slot);
        let run = setup.claimed(KEY).await.unwrap().unwrap();
        setup.at(slot + 1);
        assert_eq!(
            setup.finish(&run, ended).await.unwrap(),
            database::queries::cron_runs::Finish::Closed(written)
        );
        runs.push(run);
        expected.push(finished(open(KEY, slot, slot), slot + 1, outcome));
    }
    assert_eq!(setup.runs().await.unwrap(), expected);

    setup.at(200);
    for run in &runs {
        assert_eq!(
            setup
                .finish(
                    run,
                    database::queries::cron_runs::Ended::Failure(
                        database::queries::cron_runs::CronError::cut("late")
                    )
                )
                .await
                .unwrap(),
            database::queries::cron_runs::Finish::ClosedAlready
        );
    }
    assert_eq!(setup.runs().await.unwrap(), expected);
}

#[tokio::test]
async fn the_longest_timeout_s_deadline_is_one_that_the_table_takes() {
    let setup = Setup::new().await.unwrap();

    setup.at(5);
    let claim = setup
        .claim_for(
            KEY,
            database::queries::cron_runs::Timeout::new(database::queries::cron_runs::TIMEOUT_MAX),
        )
        .await
        .unwrap();
    assert!(matches!(claim.run, database::queries::cron_runs::SlotRun::Claimed(_)));
    let day = i64::try_from(database::queries::cron_runs::TIMEOUT_MAX.as_micros()).unwrap();
    let run = Row { deadline: micros_at(5) + day, ..open(KEY, 0, 5) };
    assert_eq!(setup.runs().await.unwrap(), [run]);
}

#[test]
fn a_run_is_overdue_two_minutes_past_its_deadline() {
    assert_eq!(database::queries::cron_runs::OVERDUE_AFTER, std::time::Duration::from_secs(120));
}

#[tokio::test]
async fn a_claim_closes_its_key_s_run_once_it_is_two_minutes_past_its_deadline() {
    let setup = Setup::new().await.unwrap();
    setup.at(5);
    let run = setup.claimed(KEY).await.unwrap().unwrap();
    let _other = setup.claimed(OTHER).await.unwrap().unwrap();
    let overdue_at = 5 + 60 + 120;

    setup.at(overdue_at);
    let claim = setup.claim(KEY).await.unwrap();
    assert_eq!((claim.abandoned, claim.run), (false, database::queries::cron_runs::SlotRun::Taken));
    assert_eq!(setup.runs().await.unwrap(), [open(KEY, 0, 5), open(OTHER, 0, 5)]);

    setup.at(overdue_at + 1);
    let claim = setup.claim(KEY).await.unwrap();
    assert_eq!((claim.abandoned, claim.slot), (true, at(180)));
    assert!(matches!(claim.run, database::queries::cron_runs::SlotRun::Claimed(_)));
    let abandoned = finished(open(KEY, 0, 5), overdue_at + 1, RunOutcome::Abandoned);
    let runs = [abandoned, open(KEY, 180, overdue_at + 1), open(OTHER, 0, 5)];
    assert_eq!(setup.runs().await.unwrap(), runs);

    setup.at(overdue_at + 5);
    assert_eq!(
        setup.finish(&run, database::queries::cron_runs::Ended::Success).await.unwrap(),
        database::queries::cron_runs::Finish::ClosedAlready
    );
    assert_eq!(setup.runs().await.unwrap(), runs);
}

#[tokio::test]
async fn the_overdue_runs_of_any_key_are_closed_due_longest_ago_first_a_batch_at_most() {
    let setup = Setup::new().await.unwrap();
    let (third, finished_key) = (
        database::queries::cron_runs::Key::new("third"),
        database::queries::cron_runs::Key::new("finished"),
    );
    setup.at(0);
    let done = setup.claimed(finished_key).await.unwrap().unwrap();
    setup.at(1);
    assert_eq!(
        setup.finish(&done, database::queries::cron_runs::Ended::Success).await.unwrap(),
        database::queries::cron_runs::Finish::Closed(
            database::queries::cron_runs::Outcome::Success
        )
    );
    setup.at(0);
    let _first = setup.claimed(KEY).await.unwrap().unwrap();
    setup.at(30);
    let _second = setup.claimed(OTHER).await.unwrap().unwrap();
    setup.at(100);
    let _third = setup.claimed(third).await.unwrap().unwrap();
    let done = finished(open(finished_key, 0, 0), 1, RunOutcome::Success);

    setup.at(211);
    assert_eq!(setup.abandon_all_overdue(std::num::NonZeroU16::MIN).await.unwrap(), 1);
    let first = finished(open(KEY, 0, 0), 211, RunOutcome::Abandoned);
    let runs = [first.clone(), open(OTHER, 0, 30), done.clone(), open(third, 60, 100)];
    assert_eq!(setup.runs().await.unwrap(), runs);

    setup.at(212);
    let ten = std::num::NonZeroU16::new(10).unwrap();
    assert_eq!(setup.abandon_all_overdue(ten).await.unwrap(), 1);
    assert_eq!(setup.abandon_all_overdue(ten).await.unwrap(), 0);
    let second = finished(open(OTHER, 0, 30), 212, RunOutcome::Abandoned);
    assert_eq!(setup.runs().await.unwrap(), [first, second, done, open(third, 60, 100)]);
}

#[tokio::test]
async fn a_prune_deletes_only_the_runs_that_finished_before_its_time() {
    let setup = Setup::new().await.unwrap();
    for (key, slot, end) in [(KEY, 0, 10), (OTHER, 0, 20), (KEY, 60, 70)] {
        setup.at(slot);
        let run = setup.claimed(key).await.unwrap().unwrap();
        setup.at(end);
        assert_eq!(
            setup.finish(&run, database::queries::cron_runs::Ended::Success).await.unwrap(),
            database::queries::cron_runs::Finish::Closed(
                database::queries::cron_runs::Outcome::Success
            )
        );
    }
    setup.at(0);
    let _open =
        setup.claimed(database::queries::cron_runs::Key::new("open")).await.unwrap().unwrap();
    let runs = setup.runs().await.unwrap();

    setup.at(1_000);
    let prune = async |before, batch| {
        let (before, batch) = (at(before), std::num::NonZeroU16::new(batch).unwrap());
        setup.prune_finished_before(before, batch).await.unwrap()
    };
    assert_eq!(prune(10, 10).await, 0);
    assert_eq!(setup.runs().await.unwrap(), runs);
    assert_eq!(prune(21, 10).await, 2);
    assert_eq!(setup.runs().await.unwrap(), [runs[1].clone(), runs[3].clone()]);
    assert_eq!(prune(1_000, 10).await, 1);
    assert_eq!(setup.runs().await.unwrap(), [runs[3].clone()]);
}

#[tokio::test]
async fn a_prune_deletes_a_batch_of_the_oldest_at_most() {
    let setup = Setup::new().await.unwrap();
    for (key, slot, end) in [(KEY, 60, 70), (OTHER, 0, 80), (KEY, 120, 130)] {
        setup.at(slot);
        let run = setup.claimed(key).await.unwrap().unwrap();
        setup.at(end);
        assert_eq!(
            setup.finish(&run, database::queries::cron_runs::Ended::Success).await.unwrap(),
            database::queries::cron_runs::Finish::Closed(
                database::queries::cron_runs::Outcome::Success
            )
        );
    }
    let runs = setup.runs().await.unwrap();

    setup.at(1_000);
    let before = at(1_000);
    let batch = std::num::NonZeroU16::new(2).unwrap();
    let prune = async || setup.prune_finished_before(before, batch).await.unwrap();
    assert_eq!(prune().await, 2);
    let finished_last = runs.iter().find(|run| run.key == "a-cron" && run.slot == micros_at(120));
    assert_eq!(setup.runs().await.unwrap(), [finished_last.unwrap().clone()]);
    assert_eq!(prune().await, 1);
    assert_eq!(prune().await, 0);
    assert_eq!(setup.runs().await.unwrap(), []);
}

fn kind(key: &str) -> &'static str {
    if key.is_empty() {
        "empty"
    } else if key.len() > database::queries::cron_runs::KEY_SIZE_MAX {
        "long"
    } else if key.starts_with('-') || key.ends_with('-') || key.contains("--") {
        "a dash out of place"
    } else if key
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        "words"
    } else {
        "another byte"
    }
}

#[test]
fn a_key_is_valid_exactly_when_the_table_takes_it() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new()).unwrap();
    let isolation = "SET default_transaction_isolation = 'read committed'";
    runtime.block_on(setup.client.batch_execute(isolation)).unwrap();
    let insert_cron = "INSERT INTO crons (key, enabled, changed_at, changed_by_admin_user_id)
                       SELECT $1::text, TRUE, to_timestamp($2), id
                       FROM admin_users WHERE public_id = '01a1bb07-9a00-7e5f-8a6b-00000000c002'
                       ON CONFLICT (key) DO NOTHING";
    let insert_run = "INSERT INTO cron_runs (
                        key, interval_ms, slot, started_at, deadline, finished_at, outcome
                      ) VALUES ($1::text, 1000, to_timestamp($2), to_timestamp($2),
                                to_timestamp($2 + 1), to_timestamp($2), 'success')";

    let config = proptest::test_runner::Config {
        cases: 2 * proptest::test_runner::Config::default().cases,
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
    let slot = std::cell::Cell::new(0.0_f64);
    let bytes = proptest::prop_oneof![
        4 => proptest::sample::select(b"az09-".to_vec()),
        1 => proptest::sample::select(b"AZ_ .`{/:".to_vec()),
    ];
    let short = proptest::collection::vec(bytes.clone(), 0..8);
    let long = proptest::collection::vec(
        proptest::prop_oneof![9 => proptest::strategy::Just(b'a'), 1 => bytes],
        60..70,
    );
    let keys = proptest::prop_oneof![short, long]
        .prop_map(|bytes| bytes.into_iter().map(char::from).collect::<String>());
    runner
        .run(&keys, |key| {
            seen.borrow_mut().insert(kind(&key));
            slot.set(slot.get() + 1.0);
            let taken = match runtime
                .block_on(setup.client.execute(insert_cron, &[&key, &slot.get()]))
            {
                Ok(_) => {
                    runtime
                        .block_on(setup.client.execute(insert_run, &[&key, &slot.get()]))
                        .map_err(|error| {
                            proptest::test_runner::TestCaseError::fail(error.to_string())
                        })?;
                    true
                },
                Err(error)
                    if error.code() == Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION) =>
                {
                    false
                },
                Err(error) => {
                    return Err(proptest::test_runner::TestCaseError::fail(error.to_string()));
                },
            };
            proptest::prop_assert_eq!(
                database::queries::cron_runs::Key::is_valid(&key),
                taken,
                "{:?}",
                key
            );
            Ok(())
        })
        .unwrap();

    let kinds = ["empty", "long", "a dash out of place", "words", "another byte"];
    assert_eq!(seen.into_inner(), kinds.into_iter().collect());
}

fn error() -> impl proptest::strategy::Strategy<Value = String> {
    let chars = proptest::sample::select(vec!['x', ' ', '\0', '\u{e9}', '\u{20ac}']);
    let short = proptest::collection::vec(chars.clone(), 0..8);
    let long = proptest::collection::vec(
        proptest::prop_oneof![9 => proptest::strategy::Just('x'), 1 => chars],
        1000..1100,
    );
    proptest::prop_oneof![short, long].prop_map(|chars| chars.into_iter().collect())
}

#[test]
fn a_cut_error_is_one_that_the_domain_takes_and_is_the_text_where_it_takes_that() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new()).unwrap();
    let select = "SELECT $1::text::cron_error";
    let domain_takes = async |text: &str| match setup.client.query_one(select, &[&text]).await {
        Ok(_) => Ok(true),
        Err(error) => match error.code() {
            Some(
                &tokio_postgres::error::SqlState::CHECK_VIOLATION
                | &tokio_postgres::error::SqlState::CHARACTER_NOT_IN_REPERTOIRE,
            ) => Ok(false),
            _ => Err(error),
        },
    };

    let config = proptest::test_runner::Config {
        cases: 2 * proptest::test_runner::Config::default().cases,
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let (kept, changed) = (std::cell::Cell::new(0), std::cell::Cell::new(0));
    runner
        .run(&error(), |text| {
            let cut = database::queries::cron_runs::CronError::cut(&text);
            let as_is = runtime
                .block_on(domain_takes(&text))
                .map_err(|error| proptest::test_runner::TestCaseError::fail(error.to_string()))?;
            proptest::prop_assert!(runtime.block_on(domain_takes(&cut)).unwrap(), "{:?}", text);
            if as_is {
                kept.set(kept.get() + 1);
                proptest::prop_assert_eq!(&*cut, text.as_str());
            } else {
                changed.set(changed.get() + 1);
                proptest::prop_assert!(cut.len() <= database::queries::cron_runs::ERROR_SIZE_MAX);
            }
            Ok(())
        })
        .unwrap();

    assert!(kept.get() > 0 && changed.get() > 0, "{} {}", kept.get(), changed.get());
}

#[test]
fn the_slot_of_a_time_is_the_one_that_the_table_takes() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new()).unwrap();
    let isolation = "SET default_transaction_isolation = 'read committed'";
    runtime.block_on(setup.client.batch_execute(isolation)).unwrap();
    let insert = "INSERT INTO cron_runs (
                    key, interval_ms, slot, started_at, deadline, finished_at, outcome
                  ) SELECT 'a-cron', $1::int, slot, started_at, started_at + INTERVAL '1 second',
                      started_at, 'success'
                    FROM (
                      SELECT TIMESTAMPTZ 'epoch' + $2::bigint * INTERVAL '1 microsecond' AS slot,
                        TIMESTAMPTZ 'epoch' + $3::bigint * INTERVAL '1 microsecond' AS started_at
                    ) AS times";
    let takes = async |interval_ms: i32, slot: i64, started_at: i64| {
        let inserted = setup.client.execute(insert, &[&interval_ms, &slot, &started_at]).await;
        match inserted {
            Ok(_) => Ok(true),
            Err(error)
                if error.code() == Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION) =>
            {
                Ok(false)
            },
            Err(error) => Err(proptest::test_runner::TestCaseError::fail(error.to_string())),
        }
    };
    let week_ms = i32::try_from(database::queries::cron_runs::INTERVAL_MAX.as_millis()).unwrap();
    let intervals = proptest::prop_oneof![1..=1_000_i32, 1..=week_ms];
    let times = 0..4_000_000_000_000_000_i64;

    let config = proptest::test_runner::Config {
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    runner
        .run(&(intervals, times), |(interval_ms, now)| {
            let milliseconds = u64::try_from(interval_ms).unwrap();
            let interval = database::queries::cron_runs::Interval::new(
                std::time::Duration::from_millis(milliseconds),
            );
            let at = time::OffsetDateTime::UNIX_EPOCH + time::Duration::microseconds(now);
            let slot = interval.slot_of(at) - time::OffsetDateTime::UNIX_EPOCH;
            let slot = i64::try_from(slot.whole_microseconds()).unwrap();
            let interval_micros = i64::from(interval_ms) * 1_000;
            proptest::prop_assert!(!runtime.block_on(takes(
                interval_ms,
                slot - interval_micros,
                now
            ))?);
            proptest::prop_assert!(!runtime.block_on(takes(interval_ms, slot + 1, now))?);
            proptest::prop_assert!(
                runtime.block_on(takes(interval_ms, slot, now))?,
                "{} {}",
                interval_ms,
                now
            );
            runtime.block_on(setup.client.execute("DELETE FROM cron_runs", &[])).unwrap();
            Ok(())
        })
        .unwrap();
}

const ACTIONS_COUNT_MAX: usize = 39;

const BATCH_ROWS_MAX: u16 = 3;

const PRUNE_BATCH: std::num::NonZeroU16 = std::num::NonZeroU16::new(64).unwrap();

#[expect(clippy::as_conversions, reason = "a u16 widens to a usize, as `From` isn't const")]
const PRUNE_BATCH_ROWS: usize = PRUNE_BATCH.get() as usize;

const SLOT_INTERVAL_SECONDS: u64 = 60;

const OVERDUE_AFTER_SECONDS: i64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ModelKey {
    A,
    Another,
    Third,
}

impl ModelKey {
    const ALL: [Self; 3] = [Self::A, Self::Another, Self::Third];

    const fn index(self) -> usize {
        match self {
            Self::A => 0,
            Self::Another => 1,
            Self::Third => 2,
        }
    }

    const fn key(self) -> database::queries::cron_runs::Key {
        match self {
            Self::A => KEY,
            Self::Another => OTHER,
            Self::Third => database::queries::cron_runs::Key::new("third"),
        }
    }

    const fn timeout_offset_milliseconds(self) -> u64 {
        match self {
            Self::A => 0,
            Self::Another => 1,
            Self::Third => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModelTimeout {
    Short,
    Medium,
    Long,
}

impl ModelTimeout {
    const ALL: [Self; 3] = [Self::Short, Self::Medium, Self::Long];

    const fn seconds(self) -> u64 {
        match self {
            Self::Short => 1,
            Self::Medium => 60,
            Self::Long => 300,
        }
    }
}

const _: () = {
    assert!(SLOT_INTERVAL_SECONDS > 0);
    assert!(EVERY.get().subsec_nanos() == 0);
    assert!(EVERY.get().as_secs() == SLOT_INTERVAL_SECONDS);
    assert!(OVERDUE_AFTER_SECONDS > 0);
    assert!(database::queries::cron_runs::OVERDUE_AFTER.subsec_nanos() == 0);
    assert!(
        database::queries::cron_runs::OVERDUE_AFTER.as_secs()
            == OVERDUE_AFTER_SECONDS.cast_unsigned()
    );
    assert!(PRUNE_BATCH_ROWS > ACTIONS_COUNT_MAX);
    let mut left = 0;
    while left < ModelKey::ALL.len() {
        assert!(ModelKey::ALL[left].index() == left);
        assert!(ModelKey::ALL[left].timeout_offset_milliseconds() < 1_000);
        let mut right = left + 1;
        while right < ModelKey::ALL.len() {
            assert!(
                ModelKey::ALL[left].timeout_offset_milliseconds()
                    != ModelKey::ALL[right].timeout_offset_milliseconds()
            );
            right += 1;
        }
        left += 1;
    }
};

#[derive(Debug, Clone)]
enum Action {
    Wait(u32),
    Claim { key: ModelKey, timeout: ModelTimeout },
    Finish { run: proptest::sample::Index, ended: database::queries::cron_runs::Ended },
    AbandonAllOverdue(std::num::NonZeroU16),
    Prune { age_seconds: u32 },
    Switch(ModelKey),
}

fn actions() -> impl proptest::strategy::Strategy<Value = Vec<Action>> {
    let key = proptest::sample::select(&ModelKey::ALL[..]);
    let timeout = proptest::sample::select(&ModelTimeout::ALL[..]);
    let ended = proptest::prop_oneof![
        proptest::strategy::Just(database::queries::cron_runs::Ended::Success),
        proptest::strategy::Just(database::queries::cron_runs::Ended::Interrupted),
        proptest::strategy::Just(database::queries::cron_runs::Ended::Failure(
            database::queries::cron_runs::CronError::cut("it broke"),
        )),
    ];
    let action = proptest::prop_oneof![
        3 => proptest::prop_oneof![
            proptest::strategy::Just(0_u32),
            1..60_u32,
            60..400_u32,
            proptest::strategy::Just(86_400_u32),
        ]
        .prop_map(Action::Wait),
        4 => (key.clone(), timeout).prop_map(|(key, timeout)| Action::Claim { key, timeout }),
        3 => (proptest::arbitrary::any::<proptest::sample::Index>(), ended)
            .prop_map(|(run, ended)| Action::Finish { run, ended }),
        1 => (1..=BATCH_ROWS_MAX).prop_map(|batch| {
            let Some(batch) = std::num::NonZeroU16::new(batch) else {
                unreachable!("{batch} is in 1..={BATCH_ROWS_MAX}");
            };
            Action::AbandonAllOverdue(batch)
        }),
        1 => proptest::prop_oneof![
            proptest::strategy::Just(0_u32),
            proptest::strategy::Just(60_u32),
            proptest::strategy::Just(300_u32),
            proptest::strategy::Just(86_400_u32),
        ]
        .prop_map(|age_seconds| Action::Prune { age_seconds }),
        1 => key.prop_map(Action::Switch),
    ];
    proptest::collection::vec(action, 1..=ACTIONS_COUNT_MAX)
}

fn timeout_of(key: ModelKey, timeout: ModelTimeout) -> database::queries::cron_runs::Timeout {
    let milliseconds = timeout.seconds() * 1_000 + key.timeout_offset_milliseconds();
    assert!(milliseconds > 0);
    database::queries::cron_runs::Timeout::new(std::time::Duration::from_millis(milliseconds))
}

fn seconds_signed(seconds: u64) -> i64 {
    i64::try_from(seconds).unwrap_or_else(|_| unreachable!("{seconds}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimOutcome {
    Claimed,
    Taken,
    SwitchedOff,
}

impl ClaimOutcome {
    const fn label(self) -> &'static str {
        match self {
            Self::Claimed => "claimed",
            Self::Taken => "taken",
            Self::SwitchedOff => "switched-off",
        }
    }
}

struct ModelClaim {
    slot_seconds: u64,
    outcome: ClaimOutcome,
    abandoned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenRun {
    slot_seconds: u64,
    started_at: i64,
    deadline: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FinishedRun {
    started_at: i64,
    deadline: i64,
    finished_at: i64,
    outcome: RunOutcome,
}

#[derive(Debug)]
struct Model {
    seconds: u64,
    open: [Option<OpenRun>; ModelKey::ALL.len()],
    finished: std::collections::BTreeMap<(ModelKey, u64), FinishedRun>,
}

impl Model {
    fn new() -> Self {
        Self {
            seconds: 0,
            open: std::array::from_fn(|_| None),
            finished: std::collections::BTreeMap::new(),
        }
    }

    fn overdue_before_microseconds(&self) -> i64 {
        let now = seconds_signed(self.seconds);
        let threshold = micros_at(now - OVERDUE_AFTER_SECONDS);
        assert!(threshold < micros_at(now));
        threshold
    }

    fn abandon_open(&mut self, key: ModelKey, now: i64, overdue_before: i64) {
        let Some(run) = self.open[key.index()].take() else {
            unreachable!("open run for {key:?} exists in model");
        };
        assert!(now >= run.started_at);
        assert!(run.deadline < overdue_before);
        let replaced = self.finished.insert(
            (key, run.slot_seconds),
            FinishedRun {
                started_at: run.started_at,
                deadline: run.deadline,
                finished_at: now,
                outcome: RunOutcome::Abandoned,
            },
        );
        assert!(replaced.is_none());
    }

    fn claim(&mut self, key: ModelKey, timeout: ModelTimeout, switched_on: bool) -> ModelClaim {
        let slot_seconds = self.seconds - (self.seconds % SLOT_INTERVAL_SECONDS);
        assert!(slot_seconds <= self.seconds);
        assert!(self.seconds < slot_seconds + SLOT_INTERVAL_SECONDS);
        let now = micros_at(seconds_signed(self.seconds));
        let overdue_before = self.overdue_before_microseconds();
        let abandoned = match &self.open[key.index()] {
            Some(run) if run.deadline < overdue_before => {
                self.abandon_open(key, now, overdue_before);
                true
            },
            Some(_) | None => false,
        };
        let outcome = if switched_on {
            match &self.open[key.index()] {
                Some(_) => ClaimOutcome::Taken,
                None => {
                    if self.finished.contains_key(&(key, slot_seconds)) {
                        ClaimOutcome::Taken
                    } else {
                        self.open_run(key, timeout, slot_seconds, now);
                        ClaimOutcome::Claimed
                    }
                },
            }
        } else {
            ClaimOutcome::SwitchedOff
        };
        ModelClaim { slot_seconds, outcome, abandoned }
    }

    fn open_run(&mut self, key: ModelKey, timeout: ModelTimeout, slot_seconds: u64, now: i64) {
        let timeout_microseconds = timeout_of(key, timeout).get().as_micros();
        let timeout_microseconds = i64::try_from(timeout_microseconds)
            .unwrap_or_else(|_| unreachable!("{timeout_microseconds}"));
        assert!(timeout_microseconds > 0);
        let deadline = now + timeout_microseconds;
        assert!(deadline > now);
        let previous =
            self.open[key.index()].replace(OpenRun { slot_seconds, started_at: now, deadline });
        assert!(previous.is_none());
    }

    fn finish(
        &mut self,
        key: ModelKey,
        slot_seconds: u64,
        ended: &database::queries::cron_runs::Ended,
    ) -> database::queries::cron_runs::Finish {
        let now = micros_at(seconds_signed(self.seconds));
        let overdue_before = self.overdue_before_microseconds();
        let Some(run) = &self.open[key.index()] else {
            return database::queries::cron_runs::Finish::ClosedAlready;
        };
        if run.slot_seconds != slot_seconds {
            return database::queries::cron_runs::Finish::ClosedAlready;
        }
        assert!(now >= run.started_at);
        let (written, outcome) = match ended {
            database::queries::cron_runs::Ended::Success => {
                (database::queries::cron_runs::Outcome::Success, RunOutcome::Success)
            },
            database::queries::cron_runs::Ended::Failure(error) => (
                database::queries::cron_runs::Outcome::Failure,
                RunOutcome::Failure(error.to_string()),
            ),
            database::queries::cron_runs::Ended::Interrupted => {
                if run.deadline < overdue_before {
                    (database::queries::cron_runs::Outcome::Abandoned, RunOutcome::Abandoned)
                } else {
                    (database::queries::cron_runs::Outcome::Interrupted, RunOutcome::Interrupted)
                }
            },
        };
        let Some(run) = self.open[key.index()].take() else {
            unreachable!("open run for {key:?} exists in model");
        };
        let replaced = self.finished.insert(
            (key, run.slot_seconds),
            FinishedRun {
                started_at: run.started_at,
                deadline: run.deadline,
                finished_at: now,
                outcome,
            },
        );
        assert!(replaced.is_none());
        database::queries::cron_runs::Finish::Closed(written)
    }

    fn abandon_all_overdue(&mut self, batch: std::num::NonZeroU16) -> usize {
        let overdue_before = self.overdue_before_microseconds();
        let mut overdue: Vec<(i64, ModelKey)> = ModelKey::ALL
            .into_iter()
            .filter_map(|key| {
                let run = self.open[key.index()].as_ref()?;
                (run.deadline < overdue_before).then_some((run.deadline, key))
            })
            .collect();
        overdue.sort_unstable();
        for pair in overdue.windows(2) {
            assert!(pair[0].0 < pair[1].0, "distinct millisecond offsets prevent deadline ties");
        }
        overdue.truncate(usize::from(batch.get()));
        assert!(overdue.len() <= usize::from(batch.get()));
        let now = micros_at(seconds_signed(self.seconds));
        for &(_, key) in &overdue {
            self.abandon_open(key, now, overdue_before);
        }
        overdue.len()
    }

    fn prune_finished_before(&mut self, before_microseconds: i64) -> usize {
        let before_count = self.finished.len();
        self.finished.retain(|_, run| run.finished_at >= before_microseconds);
        before_count - self.finished.len()
    }

    fn rows(&self) -> Vec<Row> {
        let mut rows: Vec<Row> = Vec::with_capacity(self.finished.len() + ModelKey::ALL.len());
        for key in ModelKey::ALL {
            if let Some(run) = &self.open[key.index()] {
                rows.push(Row {
                    key: key.key().get().to_owned(),
                    slot: micros_at(seconds_signed(run.slot_seconds)),
                    started_at: run.started_at,
                    deadline: run.deadline,
                    state: RunState::Open,
                });
            }
        }
        for (&(key, slot_seconds), run) in &self.finished {
            rows.push(Row {
                key: key.key().get().to_owned(),
                slot: micros_at(seconds_signed(slot_seconds)),
                started_at: run.started_at,
                deadline: run.deadline,
                state: RunState::Finished { at: run.finished_at, outcome: run.outcome.clone() },
            });
        }
        rows.sort_by(|left, right| (&left.key, left.slot).cmp(&(&right.key, right.slot)));
        rows
    }
}

#[test]
fn claims_finishes_abandons_and_switches_in_any_order_leave_the_table_the_model_s() {
    let config = proptest::test_runner::Config {
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new()).unwrap();
    let switched_on = std::cell::RefCell::new([true; ModelKey::ALL.len()]);
    let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
    let fail = |error: &dyn std::error::Error| {
        proptest::test_runner::TestCaseError::fail(error.to_string())
    };
    runner
        .run(&actions(), |actions| {
            proptest::prop_assert!(actions.len() <= ACTIONS_COUNT_MAX);
            runtime
                .block_on(setup.client.execute("DELETE FROM cron_runs", &[]))
                .map_err(|error| fail(&error))?;
            for key in ModelKey::ALL {
                if !switched_on.borrow()[key.index()] {
                    runtime
                        .block_on(setup.switcher.switch(key.key().get(), true))
                        .map_err(|error| fail(&error))?;
                    switched_on.borrow_mut()[key.index()] = true;
                }
            }
            setup.at(0);
            let mut model = Model::new();
            let mut claimed: Vec<(ModelKey, u64, database::queries::cron_runs::Claimed)> =
                Vec::new();
            for action in &actions {
                match action {
                    Action::Wait(seconds) => {
                        model.seconds += u64::from(*seconds);
                        setup.at(seconds_signed(model.seconds));
                    },
                    Action::Claim { key, timeout } => {
                        let claim = runtime
                            .block_on(setup.claim_for(key.key(), timeout_of(*key, *timeout)))
                            .map_err(|error| fail(&error))?;
                        let is_on = switched_on.borrow()[key.index()];
                        let expected = model.claim(*key, *timeout, is_on);
                        seen.borrow_mut().insert(expected.outcome.label());
                        if expected.abandoned {
                            seen.borrow_mut().insert("abandoned by a claim");
                        }
                        proptest::prop_assert_eq!(claim.now, at(seconds_signed(model.seconds)));
                        proptest::prop_assert_eq!(
                            claim.slot,
                            at(seconds_signed(expected.slot_seconds))
                        );
                        proptest::prop_assert_eq!(
                            claim.run.label(),
                            expected.outcome.label(),
                            "{:?}",
                            action
                        );
                        proptest::prop_assert_eq!(
                            claim.abandoned,
                            expected.abandoned,
                            "{:?}",
                            action
                        );
                        if let database::queries::cron_runs::SlotRun::Claimed(run) = claim.run {
                            claimed.push((*key, expected.slot_seconds, run));
                        }
                    },
                    Action::Finish { run, ended } => {
                        if claimed.is_empty() {
                            continue;
                        }
                        let (key, slot_seconds, claimed_run) = &claimed[run.index(claimed.len())];
                        let actual = runtime
                            .block_on(setup.finish(claimed_run, ended.clone()))
                            .map_err(|error| fail(&error))?;
                        let expected = model.finish(*key, *slot_seconds, ended);
                        seen.borrow_mut().insert(match expected {
                            database::queries::cron_runs::Finish::Closed(
                                database::queries::cron_runs::Outcome::Abandoned,
                            ) => "abandoned by its interruption",
                            database::queries::cron_runs::Finish::Closed(
                                database::queries::cron_runs::Outcome::Success
                                | database::queries::cron_runs::Outcome::Failure
                                | database::queries::cron_runs::Outcome::Interrupted,
                            ) => "closed",
                            database::queries::cron_runs::Finish::ClosedAlready => "closed already",
                        });
                        proptest::prop_assert_eq!(actual, expected, "{:?}", action);
                    },
                    Action::AbandonAllOverdue(batch) => {
                        let abandoned = runtime
                            .block_on(setup.abandon_all_overdue(*batch))
                            .map_err(|error| fail(&error))?;
                        let expected = model.abandon_all_overdue(*batch);
                        if expected > 0 {
                            seen.borrow_mut().insert("abandoned in a sweep");
                        }
                        proptest::prop_assert_eq!(abandoned, expected, "{:?}", action);
                    },
                    Action::Prune { age_seconds } => {
                        let before_seconds =
                            seconds_signed(model.seconds) - i64::from(*age_seconds);
                        let pruned = runtime
                            .block_on(setup.prune_finished_before(at(before_seconds), PRUNE_BATCH))
                            .map_err(|error| fail(&error))?;
                        let expected = model.prune_finished_before(micros_at(before_seconds));
                        if expected > 0 {
                            seen.borrow_mut().insert("pruned");
                        }
                        proptest::prop_assert_eq!(pruned, expected, "{:?}", action);
                    },
                    Action::Switch(key) => {
                        let next_enabled = !switched_on.borrow()[key.index()];
                        runtime
                            .block_on(setup.switcher.switch(key.key().get(), next_enabled))
                            .map_err(|error| fail(&error))?;
                        switched_on.borrow_mut()[key.index()] = next_enabled;
                    },
                }
                let runs = runtime.block_on(setup.runs()).map_err(|error| fail(&error))?;
                proptest::prop_assert_eq!(&runs, &model.rows(), "after {:?}", action);
            }
            Ok(())
        })
        .unwrap();

    let kinds = [
        "abandoned by a claim",
        "abandoned by its interruption",
        "abandoned in a sweep",
        "claimed",
        "closed",
        "closed already",
        "pruned",
        "switched-off",
        "taken",
    ];
    assert_eq!(seen.into_inner(), kinds.into_iter().collect());
}
