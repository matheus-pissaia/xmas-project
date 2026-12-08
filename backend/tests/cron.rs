const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

const WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(30);

const QUIET: std::time::Duration = std::time::Duration::from_millis(500);

const POLL_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);

const EVERY: std::time::Duration = std::time::Duration::from_millis(200);

const CHILD_DATABASE_URL: &str = "CRON_TEST_CHILD_DATABASE_URL";

const SWITCHED_ON: [&str; 27] = [
    "prune-cron-runs",
    "purge-archived-samples",
    "expire-totp-enrolments",
    "expire-passkey-challenges",
    "once-a-slot",
    "two-pods",
    "outlasts-its-interval",
    "fails-then-panics",
    "past-its-budget",
    "panics-beside-its-poll",
    "hangs-past-its-timeout",
    "panics-past-the-catch",
    "claimed-past-its-timeout",
    "sees-the-stop",
    "ignores-the-stop",
    "would-start",
    "would-claim",
    "runs-through-the-drain",
    "queued-behind-the-prune",
    "retries",
    "killed-mid-run",
    "long-ago",
    "not-so-long-ago",
    "switched-off",
    "left-on",
    "in-flight",
    "beside-the-unswitched",
];

async fn setup()
-> (database::testing::TestDatabase, tokio_postgres::Client, database::testing::Switcher) {
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    client.batch_execute("SET default_transaction_isolation = 'read committed'").await.unwrap();
    let switcher = database::testing::Switcher::new(test_database.url()).await.unwrap();
    switcher.on(&SWITCHED_ON).await.unwrap();
    (test_database, client, switcher)
}

async fn observer(test_database: &database::testing::TestDatabase) -> tokio_postgres::Client {
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    client
}

async fn until_some<T>(what: &str, mut done: impl AsyncFnMut() -> Option<T>) -> T {
    let waited = tokio::time::timeout(WAIT_MAX, async {
        loop {
            if let Some(done) = done().await {
                return done;
            }
            tokio::time::sleep(POLL_PAUSE).await;
        }
    });
    match waited.await {
        Ok(done) => done,
        Err(elapsed) => panic!("{what}: {elapsed}"),
    }
}

fn database_ahead(url: &str, offset: time::Duration) -> database_runtime::Database {
    let clock = std::sync::Arc::new(move || {
        #[expect(clippy::disallowed_methods, reason = "a pod's clock, which this moves on")]
        let now = time::OffsetDateTime::now_utc();
        now + offset
    });
    let connections = std::num::NonZeroU16::new(4).unwrap();
    let url: database_runtime::Url = url.parse().unwrap();
    let (database, _close) = database_runtime::Database::build_with_clock(
        &url,
        database_runtime::PoolOptions::new("test", connections, CONNECTION_WAIT_MAX),
        clock,
        database::Budgeting::Required,
    );
    database
}

struct Scheduler {
    drain: Option<stop::Drain>,
    tasks: stop::Tasks,
}

impl Scheduler {
    fn start(crons: &'static [scaffold::cron::Cron], database: database_runtime::Database) -> Self {
        let schedule = std::sync::Arc::new(scaffold::cron::Schedule::new(crons).unwrap());
        let mut tasks = stop::Tasks::new();
        let (draining, drain) = stop::Draining::within(&tasks);
        tasks.spawn("crons", |stop| {
            scaffold::cron::run(schedule, scaffold::cron::Context { database }, draining, stop)
        });
        Self { drain: Some(drain), tasks }
    }

    fn on(crons: &'static [scaffold::cron::Cron], url: &str) -> Self {
        Self::start(crons, database_ahead(url, time::Duration::ZERO))
    }

    async fn stop(self) {
        let Self { drain, tasks } = self;
        drop(drain);
        tasks.stop().wait(tokio::time::Instant::now() + WAIT_MAX).await.unwrap();
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Row {
    slot: i64,
    started_at: i64,
    finished_at: Option<i64>,
    outcome: Option<String>,
    error: Option<String>,
}

async fn runs(client: &tokio_postgres::Client, key: &str) -> Vec<Row> {
    let rows = client
        .query(
            "SELECT (EXTRACT(EPOCH FROM slot) * 1000000)::bigint,
               (EXTRACT(EPOCH FROM started_at) * 1000000)::bigint,
               (EXTRACT(EPOCH FROM finished_at) * 1000000)::bigint, outcome::text, error::text
             FROM cron_runs WHERE key = $1 ORDER BY slot",
            &[&key],
        )
        .await
        .unwrap();
    let row = |row: &tokio_postgres::Row| Row {
        slot: row.get(0),
        started_at: row.get(1),
        finished_at: row.get(2),
        outcome: row.get(3),
        error: row.get(4),
    };
    rows.iter().map(row).collect()
}

async fn until(
    client: &tokio_postgres::Client,
    key: &str,
    done: impl Fn(&[Row]) -> bool,
) -> Vec<Row> {
    let waited = tokio::time::timeout(WAIT_MAX, async {
        loop {
            let runs = runs(client, key).await;
            if done(&runs) {
                return runs;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    });
    match waited.await {
        Ok(runs) => runs,
        Err(elapsed) => panic!("{key}, {elapsed}: {:?}", runs(client, key).await),
    }
}

async fn until_finished(client: &tokio_postgres::Client, key: &str, count: usize) -> Vec<Row> {
    let finished = |runs: &[Row]| runs.iter().filter(|run| run.finished_at.is_some()).count();
    until(client, key, |runs| finished(runs) >= count).await
}

#[derive(Clone, Default)]
struct Slots(std::sync::Arc<std::sync::Mutex<Vec<(String, Seen)>>>);

#[derive(Clone, Debug, PartialEq)]
enum Seen {
    Run(String),
    Said(String),
}

struct SlotKey(String);

struct Named {
    field: &'static str,
    value: Option<String>,
}

impl Named {
    const fn field(field: &'static str) -> Self {
        Self { field, value: None }
    }
}

impl tracing::field::Visit for Named {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == self.field {
            self.value = Some(value.to_owned());
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == self.field {
            self.value = Some(format!("{value:?}"));
        }
    }
}

impl<S> tracing_subscriber::Layer<S> for Slots
where
    S: tracing::Subscriber + for<'lookup> tracing_subscriber::registry::LookupSpan<'lookup>,
{
    fn on_new_span(
        &self,
        attributes: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut key = Named::field("cron.key");
        attributes.record(&mut key);
        if let (Some(key), Some(span)) = (key.value, context.span(id)) {
            span.extensions_mut().insert(SlotKey(key));
        }
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut run = Named::field("cron.run");
        values.record(&mut run);
        let (Some(run), Some(span)) = (run.value, context.span(id)) else { return };
        if let Some(SlotKey(key)) = span.extensions().get::<SlotKey>() {
            self.0.lock().unwrap().push((key.clone(), Seen::Run(run)));
        }
    }

    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let Some(scope) = context.event_scope(event) else { return };
        let mut message = Named::field("message");
        event.record(&mut message);
        let Some(message) = message.value else { return };
        for span in scope {
            if let Some(SlotKey(key)) = span.extensions().get::<SlotKey>() {
                self.0.lock().unwrap().push((key.clone(), Seen::Said(message)));
                return;
            }
        }
    }
}

impl Slots {
    fn watch() -> (Self, tracing::subscriber::DefaultGuard) {
        use tracing_subscriber::layer::SubscriberExt as _;
        let flavor = tokio::runtime::Handle::current().runtime_flavor();
        assert_eq!(flavor, tokio::runtime::RuntimeFlavor::CurrentThread, "a thread's subscriber");
        let slots = Self::default();
        let subscriber = tracing_subscriber::registry().with(slots.clone());
        (slots, tracing::subscriber::set_default(subscriber))
    }

    async fn until(&self, key: &str, seen: Seen) {
        let pair = (key.to_owned(), seen);
        let waited = tokio::time::timeout(WAIT_MAX, async {
            while !self.0.lock().unwrap().contains(&pair) {
                tokio::time::sleep(POLL_PAUSE).await;
            }
        });
        let waited = waited.await;
        assert!(waited.is_ok(), "{key}: no {:?} in {:?}", pair.1, self.0.lock().unwrap());
    }
}

fn steps(runs: &[Row]) -> Vec<i64> {
    runs.windows(2).map(|pair| pair[1].slot - pair[0].slot).collect()
}

fn microseconds(duration: std::time::Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap()
}

fn success(run: &Row) -> bool {
    run.outcome.as_deref() == Some("success") && run.error.is_none()
}

fn successes(runs: &[Row], pods: usize) -> usize {
    let other: Vec<_> = runs.iter().filter(|run| !success(run)).collect();
    assert!(other.len() <= pods, "{runs:?}");
    let interrupted =
        |run: &&Row| run.outcome.as_deref() == Some("interrupted") && run.error.is_none();
    assert!(other.iter().all(interrupted), "{runs:?}");
    runs.len() - other.len()
}

static ONCE_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static ONCE: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "once-a-slot",
    EVERY,
    std::time::Duration::from_secs(5),
    database::Budget::of(0),
    |_, _| {
        Box::pin(async {
            ONCE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(scaffold::cron::JobEnd::Finished)
        })
    },
)];

#[tokio::test]
async fn a_cron_runs_once_a_slot_with_a_row_for_each() {
    let (test_database, client, _switcher) = setup().await;
    let scheduler = Scheduler::on(&ONCE, test_database.url());
    until_finished(&client, "once-a-slot", 5).await;
    scheduler.stop().await;

    let runs = runs(&client, "once-a-slot").await;
    assert_eq!(ONCE_CALLS.load(std::sync::atomic::Ordering::SeqCst), successes(&runs, 1));
    assert!(steps(&runs).iter().all(|step| *step == microseconds(EVERY)), "{runs:?}");
    let pruned = crate::runs(&client, "prune-cron-runs").await;
    assert_eq!(pruned.len(), 1, "{pruned:?}");
    assert!(success(&pruned[0]), "{pruned:?}");
}

static TWO_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static TWO: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "two-pods",
    EVERY,
    std::time::Duration::from_secs(5),
    database::Budget::of(0),
    |_, _| {
        Box::pin(async {
            TWO_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(scaffold::cron::JobEnd::Finished)
        })
    },
)];

#[tokio::test]
async fn two_schedulers_on_one_database_run_each_slot_once() {
    let (test_database, client, _switcher) = setup().await;
    let first = Scheduler::on(&TWO, test_database.url());
    let second = Scheduler::on(&TWO, test_database.url());
    until_finished(&client, "two-pods", 15).await;
    first.stop().await;
    second.stop().await;

    let runs = runs(&client, "two-pods").await;
    assert!(runs.len() >= 15, "{runs:?}");
    assert_eq!(TWO_CALLS.load(std::sync::atomic::Ordering::SeqCst), successes(&runs, 2));
    assert!(steps(&runs).iter().all(|step| *step == microseconds(EVERY)), "{runs:?}");
    assert_eq!(crate::runs(&client, "prune-cron-runs").await.len(), 1);
}

static LONG_RUNNING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static LONG_MOST: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static LONG_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

const LONG_TAKES: std::time::Duration = std::time::Duration::from_millis(500);

static LONG: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "outlasts-its-interval",
    EVERY,
    std::time::Duration::from_secs(5),
    database::Budget::of(0),
    |_, _| {
        Box::pin(async {
            LONG_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let running = LONG_RUNNING.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            LONG_MOST.fetch_max(running, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(LONG_TAKES).await;
            LONG_RUNNING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            Ok(scaffold::cron::JobEnd::Finished)
        })
    },
)];

#[tokio::test]
async fn a_run_that_outlasts_its_interval_skips_the_next_slots_and_never_overlaps() {
    let (test_database, client, _switcher) = setup().await;
    let first = Scheduler::on(&LONG, test_database.url());
    let second = Scheduler::on(&LONG, test_database.url());
    until_finished(&client, "outlasts-its-interval", 4).await;
    first.stop().await;
    second.stop().await;

    let runs = runs(&client, "outlasts-its-interval").await;
    assert_eq!(LONG_CALLS.load(std::sync::atomic::Ordering::SeqCst), successes(&runs, 2));
    assert_eq!(LONG_MOST.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(steps(&runs).iter().all(|step| *step >= 3 * microseconds(EVERY)), "{runs:?}");
    for pair in runs.windows(2) {
        assert!(pair[1].started_at >= pair[0].finished_at.unwrap(), "{pair:?}");
    }
}

static FAILING_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static FAILING: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "fails-then-panics",
    EVERY,
    std::time::Duration::from_secs(5),
    database::Budget::of(0),
    |_, _| {
        Box::pin(async {
            match FAILING_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => Err("the partner refused".into()),
                1 => panic!("a bug in the job"),
                _ => Ok(scaffold::cron::JobEnd::Finished),
            }
        })
    },
)];

#[tokio::test]
async fn a_job_that_returns_an_error_or_panics_is_a_failure_and_the_next_slot_runs() {
    let (test_database, client, _switcher) = setup().await;
    let scheduler = Scheduler::on(&FAILING, test_database.url());
    until_finished(&client, "fails-then-panics", 3).await;
    scheduler.stop().await;

    let runs = runs(&client, "fails-then-panics").await;
    let ends: Vec<_> =
        runs.iter().map(|run| (run.outcome.as_deref(), run.error.as_deref())).collect();
    assert_eq!(
        ends[..3],
        [
            (Some("failure"), Some("the partner refused")),
            (Some("failure"), Some("panicked: a bug in the job")),
            (Some("success"), None),
        ],
    );
    assert_eq!(steps(&runs[..3]), [microseconds(EVERY); 2]);
}

static OVER_BUDGET_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static OVER_BUDGET_FIRST: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static OVER_BUDGET_SECOND: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static OVER_BUDGET: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "past-its-budget",
    EVERY,
    std::time::Duration::from_secs(5),
    database::Budget::of(1),
    |context, _| {
        Box::pin(async move {
            let call = OVER_BUDGET_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            context
                .database
                .read(async |_| {
                    OVER_BUDGET_FIRST.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(())
                })
                .await?;
            if call == 0 {
                context
                    .database
                    .read(async |_| {
                        OVER_BUDGET_SECOND.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    })
                    .await?;
            }
            Ok(scaffold::cron::JobEnd::Finished)
        })
    },
)];

#[tokio::test]
async fn a_job_past_its_transaction_budget_is_a_failure_and_the_next_slot_runs() {
    let (test_database, client, _switcher) = setup().await;
    let scheduler = Scheduler::on(&OVER_BUDGET, test_database.url());
    until_finished(&client, "past-its-budget", 2).await;
    scheduler.stop().await;

    let runs = runs(&client, "past-its-budget").await;
    let ends: Vec<_> =
        runs.iter().map(|run| (run.outcome.as_deref(), run.error.as_deref())).collect();
    assert_eq!(
        ends[..2],
        [
            (Some("failure"), Some("panicked: transaction 2 of a budget of 1")),
            (Some("success"), None),
        ],
    );
    assert!(OVER_BUDGET_FIRST.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    assert_eq!(OVER_BUDGET_SECOND.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[derive(Debug)]
struct PanicsInWords;

impl std::fmt::Display for PanicsInWords {
    fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        panic!("a bug in the error's words")
    }
}

impl std::error::Error for PanicsInWords {}

struct PanicsAsDropped;

impl Drop for PanicsAsDropped {
    fn drop(&mut self) {
        panic!("a bug in the job's drop");
    }
}

const BESIDE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(300);

static BESIDE_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static BESIDE: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "panics-beside-its-poll",
    EVERY,
    BESIDE_TIMEOUT,
    database::Budget::of(0),
    |_, _| {
        let job: scaffold::cron::JobFuture =
            match BESIDE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => panic!("a bug in the job's call"),
                1 => Box::pin(async { Err(Box::new(PanicsInWords).into()) }),
                2 => Box::pin(async {
                    let _dropped = PanicsAsDropped;
                    std::future::pending::<()>().await;
                    Ok(scaffold::cron::JobEnd::Finished)
                }),
                _ => Box::pin(async { Ok(scaffold::cron::JobEnd::Finished) }),
            };
        job
    },
)];

#[tokio::test]
async fn a_job_that_panics_beside_its_poll_is_a_failure_and_the_scheduler_runs_on() {
    let (test_database, client, _switcher) = setup().await;
    let scheduler = Scheduler::on(&BESIDE, test_database.url());
    until_finished(&client, "panics-beside-its-poll", 4).await;
    scheduler.stop().await;

    let runs = runs(&client, "panics-beside-its-poll").await;
    let ends: Vec<_> =
        runs.iter().map(|run| (run.outcome.as_deref(), run.error.as_deref())).collect();
    assert_eq!(
        ends[..4],
        [
            (Some("failure"), Some("panicked: a bug in the job's call")),
            (Some("failure"), Some("panicked: a bug in the error's words")),
            (Some("failure"), Some("timed out after 300ms")),
            (Some("success"), None),
        ],
    );
}

static HUNG_DROPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct Dropped;

impl Drop for Dropped {
    fn drop(&mut self) {
        HUNG_DROPPED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

const HUNG_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(300);

static HUNG: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "hangs-past-its-timeout",
    std::time::Duration::from_millis(500),
    HUNG_TIMEOUT,
    database::Budget::of(0),
    |_, _| {
        Box::pin(async {
            let _dropped = Dropped;
            std::future::pending::<()>().await;
            Ok(scaffold::cron::JobEnd::Finished)
        })
    },
)];

struct PanicsPastTheCatch;

impl Drop for PanicsPastTheCatch {
    fn drop(&mut self) {
        panic!("a bug past the catch");
    }
}

static PAST_THE_CATCH: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "panics-past-the-catch",
    EVERY,
    std::time::Duration::from_secs(5),
    database::Budget::of(0),
    |_, _| {
        let job: scaffold::cron::JobFuture = Box::pin(async {
            std::panic::panic_any(PanicsPastTheCatch);
            #[expect(unreachable_code, reason = "the job's type, after the panic")]
            Ok(scaffold::cron::JobEnd::Finished)
        });
        job
    },
)];

#[tokio::test]
async fn a_cron_s_task_that_fails_ends_the_others_and_fails_the_scheduler() {
    let (test_database, client, _switcher) = setup().await;
    let mut scheduler = Scheduler::on(&PAST_THE_CATCH, test_database.url());
    let failure = tokio::time::timeout(WAIT_MAX, scheduler.tasks.failure()).await.unwrap();
    scheduler.stop().await;

    assert_eq!(failure.to_string(), "crons: panics-past-the-catch panicked");
    assert_eq!(runs(&client, "prune-cron-runs").await.len(), 1);
}

static LATE_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

const LATE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(100);

static LATE: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "claimed-past-its-timeout",
    std::time::Duration::from_hours(1),
    LATE_TIMEOUT,
    database::Budget::of(0),
    |_, _| {
        LATE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(scaffold::cron::JobEnd::Finished) })
    },
)];

#[tokio::test]
async fn a_claim_answered_past_the_timeout_calls_no_job() {
    let (test_database, client, _switcher) = setup().await;
    client.batch_execute("BEGIN; LOCK TABLE cron_runs IN EXCLUSIVE MODE").await.unwrap();
    let scheduler = Scheduler::on(&LATE, test_database.url());
    let observer = observer(&test_database).await;
    let past_the_timeout = "SELECT count(*) > 0 FROM pg_stat_activity
                            WHERE datname = current_database() AND wait_event_type = 'Lock'
                              AND clock_timestamp() - query_start
                                > $1::bigint * INTERVAL '1 millisecond'";
    let timeout_ms = i64::try_from(LATE_TIMEOUT.as_millis()).unwrap();
    until_some("a claim's lock wait past its timeout", async || {
        let row = observer.query_one(past_the_timeout, &[&timeout_ms]).await.unwrap();
        row.get::<_, bool>(0).then_some(())
    })
    .await;
    client.batch_execute("COMMIT").await.unwrap();
    let runs = until_finished(&client, "claimed-past-its-timeout", 1).await;
    scheduler.stop().await;

    assert_eq!(runs.len(), 1, "{runs:?}");
    let ended = (runs[0].outcome.as_deref(), runs[0].error.as_deref());
    let timed_out = format!("timed out after {LATE_TIMEOUT:?}");
    assert_eq!(ended, (Some("failure"), Some(timed_out.as_str())));
    assert_eq!(LATE_CALLS.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_job_past_its_timeout_is_dropped_and_its_run_is_a_failure() {
    let (test_database, client, _switcher) = setup().await;
    let scheduler = Scheduler::on(&HUNG, test_database.url());
    until_finished(&client, "hangs-past-its-timeout", 2).await;
    scheduler.stop().await;

    let runs = runs(&client, "hangs-past-its-timeout").await;
    let (failed, other): (Vec<_>, Vec<_>) =
        runs.iter().partition(|run| run.outcome.as_deref() == Some("failure"));
    assert!(failed.len() >= 2, "{runs:?}");
    assert!(other.iter().all(|run| run.outcome.as_deref() == Some("interrupted")), "{runs:?}");
    for run in &failed {
        assert_eq!(run.outcome.as_deref(), Some("failure"), "{run:?}");
        assert_eq!(run.error.as_deref(), Some("timed out after 300ms"), "{run:?}");
        let took = run.finished_at.unwrap() - run.started_at;
        assert!(
            took < microseconds(HUNG_TIMEOUT + std::time::Duration::from_millis(200)),
            "{run:?}"
        );
    }
    assert_eq!(HUNG_DROPPED.load(std::sync::atomic::Ordering::SeqCst), failed.len());
}

static STOPPING_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static STOPPING_IGNORED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static STOPPING: [scaffold::cron::Cron; 3] = [
    scaffold::cron::Cron::new(
        "sees-the-stop",
        std::time::Duration::from_hours(1),
        std::time::Duration::from_secs(60),
        database::Budget::of(0),
        |_, stop| {
            Box::pin(async move {
                stop.closed().await;
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                Ok(scaffold::cron::JobEnd::Interrupted)
            })
        },
    ),
    scaffold::cron::Cron::new(
        "ignores-the-stop",
        std::time::Duration::from_hours(1),
        std::time::Duration::from_secs(60),
        database::Budget::of(0),
        |_, _| {
            Box::pin(async {
                STOPPING_IGNORED.store(true, std::sync::atomic::Ordering::SeqCst);
                std::future::pending::<()>().await;
                Ok(scaffold::cron::JobEnd::Finished)
            })
        },
    ),
    scaffold::cron::Cron::new(
        "would-start",
        std::time::Duration::from_millis(100),
        std::time::Duration::from_secs(5),
        database::Budget::of(0),
        |_, _| {
            Box::pin(async {
                STOPPING_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(scaffold::cron::JobEnd::Finished)
            })
        },
    ),
];

#[tokio::test]
async fn at_the_stop_no_run_starts_and_a_job_cut_short_is_interrupted() {
    let (test_database, client, _switcher) = setup().await;
    let scheduler = Scheduler::on(&STOPPING, test_database.url());
    until_finished(&client, "would-start", 3).await;
    for key in ["sees-the-stop", "ignores-the-stop"] {
        until(&client, key, |runs| matches!(runs, [run] if run.finished_at.is_none())).await;
    }
    tokio::time::timeout(WAIT_MAX, async {
        while !STOPPING_IGNORED.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let calls = STOPPING_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    let stopped = tokio::time::Instant::now();
    scheduler.stop().await;
    let took = stopped.elapsed();

    assert!(took >= scaffold::cron::STOP_WAIT, "{took:?}");
    assert!(took < scaffold::cron::FINISHED_WITHIN, "{took:?}");
    assert_eq!(STOPPING_CALLS.load(std::sync::atomic::Ordering::SeqCst), calls);
    for key in ["sees-the-stop", "ignores-the-stop"] {
        let runs = runs(&client, key).await;
        let ends: Vec<_> =
            runs.iter().map(|run| (run.outcome.as_deref(), run.error.as_deref())).collect();
        assert_eq!(ends, [(Some("interrupted"), None)], "{key}");
    }
    let runs = runs(&client, "would-start").await;
    assert_eq!(runs.iter().filter(|run| success(run)).count(), calls, "{runs:?}");
    let other = runs.iter().filter(|run| !success(run));
    assert!(other.into_iter().all(|run| run.outcome.as_deref() == Some("interrupted")), "{runs:?}");
}

static DRAINING_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

static DRAINING: [scaffold::cron::Cron; 2] = [
    scaffold::cron::Cron::new(
        "runs-through-the-drain",
        std::time::Duration::from_hours(1),
        std::time::Duration::from_secs(60),
        database::Budget::of(0),
        |_, stop| {
            Box::pin(async move {
                stop.closed().await;
                Ok(scaffold::cron::JobEnd::Interrupted)
            })
        },
    ),
    scaffold::cron::Cron::new(
        "would-claim",
        std::time::Duration::from_millis(100),
        std::time::Duration::from_secs(5),
        database::Budget::of(0),
        |_, _| {
            Box::pin(async {
                DRAINING_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(scaffold::cron::JobEnd::Finished)
            })
        },
    ),
];

#[tokio::test]
async fn in_the_drain_no_run_starts_and_a_job_that_runs_runs_on() {
    let (test_database, client, _switcher) = setup().await;
    let mut scheduler = Scheduler::on(&DRAINING, test_database.url());
    until_finished(&client, "would-claim", 3).await;
    until(
        &client,
        "runs-through-the-drain",
        |runs| matches!(runs, [run] if run.finished_at.is_none()),
    )
    .await;
    drop(scheduler.drain.take());
    let calls = DRAINING_CALLS.load(std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(QUIET).await;

    assert_eq!(DRAINING_CALLS.load(std::sync::atomic::Ordering::SeqCst), calls);
    let open = runs(&client, "runs-through-the-drain").await;
    assert!(matches!(&open[..], [run] if run.finished_at.is_none()), "{open:?}");
    scheduler.stop().await;

    let through = runs(&client, "runs-through-the-drain").await;
    assert_eq!(through.len(), 1, "{through:?}");
    assert_eq!((through[0].outcome.as_deref(), &through[0].error), (Some("interrupted"), &None));
    let claimed = runs(&client, "would-claim").await;
    assert_eq!(claimed.iter().filter(|run| success(run)).count(), calls, "{claimed:?}");
    let other: Vec<_> = claimed.iter().filter(|run| !success(run)).collect();
    assert!(other.len() <= 1, "{claimed:?}");
    assert!(other.iter().all(|run| run.outcome.as_deref() == Some("interrupted")), "{claimed:?}");
}

static QUEUED: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "queued-behind-the-prune",
    EVERY,
    std::time::Duration::from_secs(5),
    database::Budget::of(0),
    |_, _| Box::pin(async { Ok(scaffold::cron::JobEnd::Finished) }),
)];

#[tokio::test]
async fn at_the_stop_a_write_that_still_waits_is_dropped_in_time() {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url: database_runtime::Url =
        format!("postgres://cron@{}/cron", silent.local_addr().unwrap()).parse().unwrap();
    let (database, _close) = database_runtime::Database::build(
        &url,
        database_runtime::PoolOptions::new(
            "test",
            std::num::NonZeroU16::new(4).unwrap(),
            CONNECTION_WAIT_MAX,
        ),
    );
    let scheduler = Scheduler::start(&QUEUED, database);
    let waiting = tokio::time::timeout(WAIT_MAX, silent.accept()).await.unwrap().unwrap();
    let stopped = tokio::time::Instant::now();
    scheduler.stop().await;
    let took = stopped.elapsed();

    assert!(took >= scaffold::cron::WRITE_AFTER_STOP, "{took:?}");
    assert!(
        took < scaffold::cron::WRITE_AFTER_STOP + std::time::Duration::from_secs(1),
        "{took:?}"
    );
    drop(waiting);
}

const HANGS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const HANGS_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

static HANGS: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "killed-mid-run",
    HANGS_EVERY,
    HANGS_TIMEOUT,
    database::Budget::of(0),
    |_, _| {
        Box::pin(async {
            std::future::pending::<()>().await;
            Ok(scaffold::cron::JobEnd::Finished)
        })
    },
)];

static AFTER_KILL_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static AFTER_KILL: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "killed-mid-run",
    HANGS_EVERY,
    HANGS_TIMEOUT,
    database::Budget::of(0),
    |_, _| {
        Box::pin(async {
            AFTER_KILL_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(scaffold::cron::JobEnd::Finished)
        })
    },
)];

#[tokio::test]
#[ignore = "the child process of a test, which runs it with its database"]
async fn child_whose_job_hangs() {
    #[expect(clippy::disallowed_methods, reason = "the URL of the test that runs this as a child")]
    let Ok(url) = std::env::var(CHILD_DATABASE_URL) else {
        return;
    };
    let _scheduler = Scheduler::on(&HANGS, &url);
    std::future::pending::<()>().await;
}

#[tokio::test]
async fn a_pod_killed_mid_run_leaves_its_run_open_until_another_closes_it_once_overdue() {
    let (test_database, client, _switcher) = setup().await;
    let (slots, _watching) = Slots::watch();
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_whose_job_hangs", "--ignored", "--nocapture"])
        .env(CHILD_DATABASE_URL, test_database.url())
        .stdout(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let open = tokio::time::timeout(WAIT_MAX, async {
        loop {
            if let [run] = &runs(&client, "killed-mid-run").await[..] {
                return run.clone();
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    });
    let open = open.await.unwrap();
    child.start_kill().unwrap();
    child.wait().await.unwrap();
    assert_eq!(runs(&client, "killed-mid-run").await, std::slice::from_ref(&open));
    assert_eq!(open.finished_at, None);

    #[expect(clippy::disallowed_methods, reason = "how far on a clock is, from the run's start")]
    let now = time::OffsetDateTime::now_utc();
    let started =
        time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(open.started_at) * 1_000);
    let to_overdue = started.unwrap() + HANGS_TIMEOUT + scaffold::cron::OVERDUE_AFTER - now;
    let almost = to_overdue - time::Duration::seconds(1);
    let almost_overdue = Scheduler::start(&AFTER_KILL, database_ahead(test_database.url(), almost));
    slots
        .until(
            "killed-mid-run",
            Seen::Run(database::queries::cron_runs::SlotRun::Taken.label().to_owned()),
        )
        .await;
    almost_overdue.stop().await;
    assert_eq!(runs(&client, "killed-mid-run").await, std::slice::from_ref(&open));
    assert_eq!(AFTER_KILL_CALLS.load(std::sync::atomic::Ordering::SeqCst), 0);

    let past = to_overdue + HANGS_EVERY;
    let after = Scheduler::start(&AFTER_KILL, database_ahead(test_database.url(), past));
    let runs = until_finished(&client, "killed-mid-run", 2).await;
    after.stop().await;

    let closed = &runs[0];
    assert_eq!((closed.slot, closed.started_at), (open.slot, open.started_at));
    assert_eq!((closed.outcome.as_deref(), closed.error.as_deref()), (Some("abandoned"), None));
    let next = runs.last().unwrap();
    assert!(next.slot > closed.slot && success(next), "{runs:?}");
    assert!(AFTER_KILL_CALLS.load(std::sync::atomic::Ordering::SeqCst) >= 1);
}

const RETRIES_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

const _: () = assert!(scaffold::cron::RETRY_AFTER.as_millis() < RETRIES_EVERY.as_millis());

static RETRIES: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "retries",
    RETRIES_EVERY,
    std::time::Duration::from_secs(5),
    database::Budget::of(0),
    |_, _| Box::pin(async { Ok(scaffold::cron::JobEnd::Finished) }),
)];

#[tokio::test]
async fn a_claim_that_fails_is_tried_again_after_a_pause() {
    let (test_database, client, _switcher) = setup().await;
    let (slots, _watching) = Slots::watch();
    client
        .batch_execute(
            "INSERT INTO cron_runs (key, interval_ms, slot, started_at, deadline)
             SELECT 'retries', 30000, slot, slot, slot + interval '1 second'
             FROM (SELECT date_trunc('minute', now() - interval '1 hour') AS slot) AS hour_ago",
        )
        .await
        .unwrap();
    client
        .batch_execute("BEGIN; SELECT * FROM cron_runs WHERE key = 'retries' FOR UPDATE")
        .await
        .unwrap();

    let scheduler = Scheduler::on(&RETRIES, test_database.url());
    let observer = observer(&test_database).await;
    let waiting = "SELECT min((EXTRACT(EPOCH FROM xact_start) * 1000000)::bigint)
                   FROM pg_stat_activity
                   WHERE datname = current_database() AND wait_event_type = 'Lock'";
    let claim_began: i64 = until_some("the claim's lock wait", async || {
        observer.query_one(waiting, &[]).await.unwrap().get(0)
    })
    .await;
    let no_answer = "the slot's claim has no answer, so the pod skips it";
    slots.until("retries", Seen::Said(no_answer.to_owned())).await;
    client.batch_execute("ROLLBACK").await.unwrap();
    let runs = until(&client, "retries", |runs| runs.len() == 2 && runs[1].finished_at.is_some());
    let runs = runs.await;
    scheduler.stop().await;

    assert_eq!(runs[0].outcome.as_deref(), Some("abandoned"), "{runs:?}");
    assert!(success(&runs[1]), "{runs:?}");
    let after = runs[1].started_at - claim_began;
    assert!(
        (microseconds(database_runtime::LOCK_TIMEOUT + scaffold::cron::RETRY_AFTER)
            ..microseconds(WAIT_MAX))
            .contains(&after),
        "{after}us"
    );
}

static OLD: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "long-ago",
    EVERY,
    std::time::Duration::from_secs(5),
    database::Budget::of(0),
    |_, _| Box::pin(async { Ok(scaffold::cron::JobEnd::Finished) }),
)];

static RECENT: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "not-so-long-ago",
    EVERY,
    std::time::Duration::from_secs(5),
    database::Budget::of(0),
    |_, _| Box::pin(async { Ok(scaffold::cron::JobEnd::Finished) }),
)];

#[tokio::test]
async fn prune_cron_runs_deletes_the_runs_that_finished_30_days_ago_and_no_later_one() {
    let (test_database, client, _switcher) = setup().await;
    let on_day = |day| database_ahead(test_database.url(), time::Duration::days(day));
    let first = Scheduler::start(&OLD, on_day(0));
    until_finished(&client, "long-ago", 2).await;
    first.stop().await;
    let later = Scheduler::start(&RECENT, on_day(25));
    until_finished(&client, "not-so-long-ago", 2).await;
    later.stop().await;
    let recent = runs(&client, "not-so-long-ago").await;

    let last = Scheduler::start(&[], on_day(31));
    let day_after =
        recent.last().unwrap().started_at + microseconds(std::time::Duration::from_hours(24));
    let pruned = until(&client, "prune-cron-runs", |runs| {
        runs.iter().any(|run| run.started_at > day_after && run.finished_at.is_some())
    });
    pruned.await;
    last.stop().await;

    assert_eq!(runs(&client, "long-ago").await, []);
    assert_eq!(runs(&client, "not-so-long-ago").await, recent);
    let pruned = runs(&client, "prune-cron-runs").await;
    assert_eq!(pruned.len(), 2, "{pruned:?}");
    assert!(pruned.iter().all(success), "{pruned:?}");
}

#[tokio::test]
async fn prune_cron_runs_closes_the_overdue_run_of_a_key_that_no_cron_claims() {
    let (test_database, client, switcher) = setup().await;
    switcher.on(&["removed", "removed-too"]).await.unwrap();
    client
        .batch_execute(
            "INSERT INTO cron_runs (key, interval_ms, slot, started_at, deadline)
             SELECT 'removed', 60000, slot, slot, slot + interval '1 second'
             FROM (SELECT date_trunc('minute', now() - interval '1 hour') AS slot) AS hour_ago;
             INSERT INTO cron_runs (key, interval_ms, slot, started_at, deadline)
             SELECT 'removed-too', 60000, slot, slot, now() + interval '1 hour'
             FROM (SELECT date_trunc('minute', now()) AS slot) AS this_minute",
        )
        .await
        .unwrap();

    let scheduler = Scheduler::on(&[], test_database.url());
    until_finished(&client, "prune-cron-runs", 1).await;
    scheduler.stop().await;

    let removed = runs(&client, "removed").await;
    assert_eq!(removed.len(), 1, "{removed:?}");
    assert_eq!((removed[0].outcome.as_deref(), &removed[0].error), (Some("abandoned"), &None));
    let removed_too = runs(&client, "removed-too").await;
    assert_eq!(removed_too.len(), 1, "{removed_too:?}");
    assert_eq!(removed_too[0].finished_at, None, "{removed_too:?}");
}

#[tokio::test]
async fn purge_archived_samples_deletes_the_samples_archived_past_the_age_and_no_other() {
    let (test_database, client, _switcher) = setup().await;
    let cipher = seal::testing::cipher();
    let indexes = blind_index::testing::indexes();
    let at = |days| database_ahead(test_database.url(), time::Duration::days(days));
    let sample = || database::queries::samples::NewSample {
        non_empty_text: database::types::NonEmptyText::try_from("a".to_owned()).unwrap(),
        non_empty_bytea: database::types::NonEmptyBytea::try_from(vec![0]).unwrap(),
        positive_smallint: database::types::PositiveSmallint::try_from(1).unwrap(),
        positive_integer: database::types::PositiveInteger::try_from(1).unwrap(),
        positive_bigint: database::types::PositiveBigint::try_from(1).unwrap(),
        non_negative_smallint: database::types::NonNegativeSmallint::try_from(0).unwrap(),
        non_negative_integer: database::types::NonNegativeInteger::try_from(0).unwrap(),
        non_negative_bigint: database::types::NonNegativeBigint::try_from(0).unwrap(),
        tautology: database::types::Tautology,
        uuidv7: database::types::Uuidv7::try_from(uuid::Uuid::from_u128(
            0x0190_0000_0000_7000_8000_0000_0000_0000,
        ))
        .unwrap(),
    };
    let mut created = Vec::new();
    for secret in ["a secret", "another secret", "a third secret"] {
        let secret = database::types::NonEmptyText::try_from(secret.to_owned()).unwrap();
        let pool = at(0).pool();
        let outcome = database::within(
            database::Budget::of(1),
            features::samples::create(&pool, &cipher, &indexes, sample(), secret, None),
        )
        .await;
        let outcome = outcome.unwrap();
        let features::samples::CreateOutcome::Created(stored) = outcome else {
            panic!("{outcome:?}")
        };
        created.push(stored);
    }
    let pool = at(0).pool();
    let archived = database::within(
        database::Budget::of(1),
        features::samples::archive(&pool, &cipher, &indexes, created[0].public_id),
    )
    .await
    .unwrap();
    assert!(matches!(archived, features::samples::ArchiveOutcome::Archived(_)), "{archived:?}");
    let pool = at(10).pool();
    let archived = database::within(
        database::Budget::of(1),
        features::samples::archive(&pool, &cipher, &indexes, created[1].public_id),
    )
    .await
    .unwrap();
    assert!(matches!(archived, features::samples::ArchiveOutcome::Archived(_)), "{archived:?}");

    let scheduler = Scheduler::start(scaffold::crons::CRONS, at(31));
    until_finished(&client, "purge-archived-samples", 1).await;
    scheduler.stop().await;

    let left = client.query("SELECT public_id::text FROM samples ORDER BY id", &[]).await.unwrap();
    let left: Vec<String> = left.iter().map(|row| row.get(0)).collect();
    let expected: Vec<_> = created[1..].iter().map(|sample| sample.public_id.to_string()).collect();
    assert_eq!(left, expected);
    let purged = runs(&client, "purge-archived-samples").await;
    assert!(purged.iter().all(success), "{purged:?}");
}

static SWITCHED_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static SWITCHED: [scaffold::cron::Cron; 2] = [
    scaffold::cron::Cron::new(
        "switched-off",
        EVERY,
        std::time::Duration::from_secs(5),
        database::Budget::of(0),
        |_, _| {
            Box::pin(async {
                SWITCHED_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(scaffold::cron::JobEnd::Finished)
            })
        },
    ),
    scaffold::cron::Cron::new(
        "left-on",
        EVERY,
        std::time::Duration::from_secs(5),
        database::Budget::of(0),
        |_, _| Box::pin(async { Ok(scaffold::cron::JobEnd::Finished) }),
    ),
];

#[tokio::test]
async fn a_cron_switched_off_claims_no_slot_and_runs_again_once_switched_on() {
    let (test_database, client, switcher) = setup().await;
    switcher.switch("switched-off", false).await.unwrap();
    let scheduler = Scheduler::on(&SWITCHED, test_database.url());
    until_finished(&client, "left-on", 4).await;

    assert_eq!(SWITCHED_CALLS.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(runs(&client, "switched-off").await, []);
    switcher.switch("switched-off", true).await.unwrap();
    until_finished(&client, "switched-off", 2).await;
    scheduler.stop().await;

    let runs = runs(&client, "switched-off").await;
    assert_eq!(SWITCHED_CALLS.load(std::sync::atomic::Ordering::SeqCst), successes(&runs, 1));
}

static IN_FLIGHT_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static IN_FLIGHT_RELEASED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static IN_FLIGHT: [scaffold::cron::Cron; 1] = [scaffold::cron::Cron::new(
    "in-flight",
    EVERY,
    std::time::Duration::from_secs(5),
    database::Budget::of(0),
    |_, _| {
        Box::pin(async {
            IN_FLIGHT_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            while !IN_FLIGHT_RELEASED.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Ok(scaffold::cron::JobEnd::Finished)
        })
    },
)];

#[tokio::test]
async fn a_run_in_flight_as_its_cron_is_switched_off_finishes_and_no_slot_after_runs() {
    let (test_database, client, switcher) = setup().await;
    let (slots, _watching) = Slots::watch();
    let scheduler = Scheduler::on(&IN_FLIGHT, test_database.url());
    until(&client, "in-flight", |runs| matches!(runs, [run] if run.finished_at.is_none())).await;

    switcher.switch("in-flight", false).await.unwrap();
    IN_FLIGHT_RELEASED.store(true, std::sync::atomic::Ordering::SeqCst);
    until_finished(&client, "in-flight", 1).await;
    slots
        .until(
            "in-flight",
            Seen::Run(database::queries::cron_runs::SlotRun::SwitchedOff.label().to_owned()),
        )
        .await;
    scheduler.stop().await;

    let runs = runs(&client, "in-flight").await;
    assert!(matches!(&runs[..], [run] if success(run)), "{runs:?}");
    assert_eq!(IN_FLIGHT_CALLS.load(std::sync::atomic::Ordering::SeqCst), 1);
}

static UNSWITCHED_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static UNSWITCHED: [scaffold::cron::Cron; 2] = [
    scaffold::cron::Cron::new(
        "never-switched",
        EVERY,
        std::time::Duration::from_secs(5),
        database::Budget::of(0),
        |_, _| {
            Box::pin(async {
                UNSWITCHED_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(scaffold::cron::JobEnd::Finished)
            })
        },
    ),
    scaffold::cron::Cron::new(
        "beside-the-unswitched",
        EVERY,
        std::time::Duration::from_secs(5),
        database::Budget::of(0),
        |_, _| Box::pin(async { Ok(scaffold::cron::JobEnd::Finished) }),
    ),
];

#[tokio::test]
async fn a_cron_no_admin_switched_on_never_runs_and_its_claims_write_no_switch() {
    let (test_database, client, _switcher) = setup().await;
    let scheduler = Scheduler::on(&UNSWITCHED, test_database.url());
    until_finished(&client, "beside-the-unswitched", 4).await;
    scheduler.stop().await;

    assert_eq!(UNSWITCHED_CALLS.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(runs(&client, "never-switched").await, []);
    let rows = client.query("SELECT FROM crons WHERE key = 'never-switched'", &[]).await.unwrap();
    assert_eq!(rows.len(), 0);
}
