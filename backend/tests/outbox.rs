use database::Run as _;
use diesel::expression_methods::ExpressionMethods as _;

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

const WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(30);

const QUIET: std::time::Duration = std::time::Duration::from_millis(500);

const HOUR: std::time::Duration = std::time::Duration::from_hours(1);

const LAST: i16 = database::queries::outbox::Policy::DEFAULT.tries_max().cast_signed();

const CHILD_DATABASE_URL: &str = "OUTBOX_TEST_CHILD_DATABASE_URL";

struct NoMail;

impl scaffold::email::Mailer for NoMail {
    fn send(&self, _email: scaffold::email::Email) -> scaffold::email::Sending<'_> {
        Box::pin(std::future::ready(Err("these tests send no email".into())))
    }
}

async fn setup() -> (database::testing::TestDatabase, tokio_postgres::Client) {
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    client.batch_execute("SET default_transaction_isolation = 'read committed'").await.unwrap();
    (test_database, client)
}

fn database_with(url: &str, clock: std::sync::Arc<database::Clock>) -> database_runtime::Database {
    let connections = std::num::NonZeroU16::new(8).unwrap();
    let url: database_runtime::Url = url.parse().unwrap();
    let (database, _close) = database_runtime::Database::build_with_clock(
        &url,
        database_runtime::PoolOptions::new("test", connections, CONNECTION_WAIT_MAX),
        clock,
        database::Budgeting::Required,
    );
    database
}

fn database_ahead(url: &str, offset: time::Duration) -> database_runtime::Database {
    let clock = std::sync::Arc::new(move || {
        #[expect(clippy::disallowed_methods, reason = "a pod's clock, which this moves on")]
        let now = time::OffsetDateTime::now_utc();
        now + offset
    });
    database_with(url, clock)
}

#[derive(Clone, Default)]
struct Claims(std::sync::Arc<std::sync::Mutex<ClaimCounts>>);

#[derive(Debug, Default)]
struct ClaimCounts {
    begun: u64,
    succeeded_last: u64,
}

struct ClaimNumber(u64);

impl<S> tracing_subscriber::Layer<S> for Claims
where
    S: tracing::Subscriber + for<'lookup> tracing_subscriber::registry::LookupSpan<'lookup>,
{
    fn on_new_span(
        &self,
        attributes: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if attributes.metadata().name() != "outbox claim" {
            return;
        }
        let span = context.span(id).expect("a new span is in the registry");
        let mut counts = self.0.lock().unwrap();
        counts.begun += 1;
        span.extensions_mut().insert(ClaimNumber(counts.begun));
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let Some(span) = context.span(id) else { return };
        let Some(claimed) = span.metadata().fields().field("outbox.claimed") else { return };
        if !values.contains(&claimed) {
            return;
        }
        if let Some(ClaimNumber(number)) = span.extensions().get::<ClaimNumber>() {
            let mut counts = self.0.lock().unwrap();
            assert!(*number <= counts.begun, "claim {number} succeeded, of {counts:?}");
            assert!(*number >= counts.succeeded_last, "claim {number} succeeded, of {counts:?}");
            counts.succeeded_last = *number;
        }
    }
}

impl Claims {
    fn watch() -> (Self, tracing::subscriber::DefaultGuard) {
        use tracing_subscriber::layer::SubscriberExt as _;
        let flavor = tokio::runtime::Handle::current().runtime_flavor();
        assert_eq!(flavor, tokio::runtime::RuntimeFlavor::CurrentThread, "a thread's subscriber");
        let claims = Self::default();
        let subscriber = tracing_subscriber::registry().with(claims.clone());
        (claims, tracing::subscriber::set_default(subscriber))
    }

    async fn until_a_claim_begun_now_succeeds(&self) {
        let begun = self.0.lock().unwrap().begun;
        let succeeded = async || (self.0.lock().unwrap().succeeded_last > begun).then_some(());
        until("a claim begun now, succeeded", succeeded).await;
    }
}

fn database_on(url: &str) -> database_runtime::Database {
    database_ahead(url, time::Duration::ZERO)
}

struct Worker {
    guard: stop::Guard,
    running: tokio::task::JoinHandle<Result<(), stop::Error>>,
}

impl Worker {
    fn start(
        handlers: &'static [scaffold::outbox::Handler],
        url: &str,
        database: database_runtime::Database,
        poll_every: std::time::Duration,
    ) -> Self {
        let outbox = scaffold::outbox::Outbox::new(handlers).unwrap().polling_every(poll_every);
        let url: database_runtime::Url = url.parse().unwrap();
        let (sessions, _close) = database_runtime::Sessions::new(&url);
        let (stop, guard) = stop::new();
        let running = tokio::spawn(scaffold::outbox::run(
            outbox,
            scaffold::outbox::Context {
                database,
                cipher: std::sync::Arc::new(seal::testing::cipher()),
                mailer: std::sync::Arc::new(NoMail),
            },
            sessions,
            stop,
        ));
        Self { guard, running }
    }

    async fn stop(self) {
        let Self { guard, running } = self;
        drop(guard);
        tokio::time::timeout(WAIT_MAX, running).await.unwrap().unwrap().unwrap();
    }
}

async fn send<M: scaffold::outbox::Message>(
    database: &database_runtime::Database,
    message: &M,
) -> scaffold::outbox::MessageId {
    let outgoing = scaffold::outbox::Outgoing::new(message).unwrap();
    database::within(
        database::Budget::of(1),
        database.write(async |connection| scaffold::outbox::send(connection, &outgoing).await),
    )
    .await
    .unwrap()
}

#[derive(Debug, Clone, PartialEq)]
struct Row {
    id: String,
    attempts: i16,
    claimed: bool,
    last_error: Option<String>,
    dead: bool,
    expired: bool,
}

async fn rows(client: &tokio_postgres::Client) -> Vec<Row> {
    let rows = client
        .query(
            "SELECT id::text, attempts::smallint, claim IS NOT NULL, last_error::text,
               dead_at IS NOT NULL, expired_at IS NOT NULL
             FROM outbox ORDER BY id",
            &[],
        )
        .await
        .unwrap();
    let row = |row: &tokio_postgres::Row| Row {
        id: row.get(0),
        attempts: row.get(1),
        claimed: row.get(2),
        last_error: row.get(3),
        dead: row.get(4),
        expired: row.get(5),
    };
    rows.iter().map(row).collect()
}

async fn until<T>(what: &str, mut done: impl AsyncFnMut() -> Option<T>) -> T {
    let waited = tokio::time::timeout(WAIT_MAX, async {
        loop {
            if let Some(done) = done().await {
                return done;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    match waited.await {
        Ok(done) => done,
        Err(elapsed) => panic!("{what}: {elapsed}"),
    }
}

async fn until_empty(client: &tokio_postgres::Client) {
    until("an empty outbox", async || rows(client).await.is_empty().then_some(())).await;
}

async fn listeners(client: &tokio_postgres::Client) -> i64 {
    let row = client
        .query_one(
            "SELECT count(*) FROM pg_stat_activity
             WHERE application_name = 'outbox listener' AND datname = current_database()",
            &[],
        )
        .await
        .unwrap();
    row.get(0)
}

async fn until_listening(client: &tokio_postgres::Client, count: i64) {
    let listening = async || (listeners(client).await == count).then_some(());
    until("the workers listening", listening).await;
}

static PINGED: std::sync::Mutex<Vec<scaffold::outbox::MessageId>> =
    std::sync::Mutex::new(Vec::new());

fn pinged() -> Vec<scaffold::outbox::MessageId> {
    PINGED.lock().unwrap().clone()
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Ping;

impl scaffold::outbox::Message for Ping {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("ping");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(4);
}

impl scaffold::outbox::Outside for Ping {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    fn handle(
        _: scaffold::outbox::Context,
        id: scaffold::outbox::MessageId,
        _: Self,
    ) -> impl Future<Output = Result<(), scaffold::outbox::Error>> {
        PINGED.lock().unwrap().push(id);
        std::future::ready(Ok(()))
    }
}

static PINGS: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::outside::<Ping>()];

#[tokio::test]
async fn a_committed_message_is_handled_within_a_second_of_its_notification() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&PINGS, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;

    let sent_at = tokio::time::Instant::now();
    let id = send(&database, &Ping).await;
    until("the ping", async || (pinged() == [id]).then_some(())).await;
    let took = sent_at.elapsed();
    until_empty(&client).await;
    worker.stop().await;

    assert!(took < std::time::Duration::from_secs(1), "{took:?}");
    assert_eq!(pinged(), [id]);
}

#[tokio::test]
async fn a_message_that_commits_while_the_listener_reconnects_is_handled_without_the_poll() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&PINGS, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;

    let ended = client
        .query_one(
            "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
             WHERE application_name = 'outbox listener' AND datname = current_database()",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(ended.get::<_, i64>(0), 1);
    let id = send(&database, &Ping).await;
    until("the ping", async || (pinged() == [id]).then_some(())).await;
    until_listening(&client, 1).await;
    worker.stop().await;
    assert_eq!(pinged(), [id]);
}

#[tokio::test]
async fn a_rolled_back_send_is_never_handled_and_a_retried_one_once() {
    #[diesel::expression::functions::declare_sql_function]
    extern "SQL" {
        fn fail_with(sqlstate: diesel::sql_types::Text) -> diesel::sql_types::Integer;
    }

    let (test_database, client) = setup().await;
    client
        .batch_execute(
            "CREATE FUNCTION fail_with(sqlstate TEXT) RETURNS INT LANGUAGE plpgsql AS $$
             BEGIN
               RAISE EXCEPTION 'failed on purpose' USING ERRCODE = sqlstate;
             END $$",
        )
        .await
        .unwrap();
    let database = database_on(test_database.url());
    let worker = Worker::start(&PINGS, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;
    let outgoing = scaffold::outbox::Outgoing::new(&Ping).unwrap();

    let rolled_back = database::within(
        database::Budget::of(1),
        database.write(async |connection| {
            scaffold::outbox::send(connection, &outgoing).await?;
            Err::<(), _>(database::Error::RowCount {
                expected: 1..=1,
                found: database::Found::Exactly(0),
            })
        }),
    );
    assert!(rolled_back.await.is_err());

    let attempts = std::sync::atomic::AtomicUsize::new(0);
    let retried = database::within(
        database::Budget::of(1),
        database.write(async |connection| {
            let id = scaffold::outbox::send(connection, &outgoing).await?;
            if attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                diesel::select(fail_with("40001")).load_one::<i32>(connection).await?;
            }
            Ok(id)
        }),
    );
    let id = retried.await.unwrap();
    assert_eq!(attempts.into_inner(), 2);
    until("the ping", async || (pinged() == [id]).then_some(())).await;
    until_empty(&client).await;
    worker.stop().await;
    assert_eq!(pinged(), [id]);
}

diesel::table! {
    applied (message) {
        message -> BigInt,
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Applied {
    index: u32,
}

impl scaffold::outbox::Message for Applied {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("applied");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(1);
}

impl scaffold::outbox::InDatabase for Applied {
    async fn handle(
        connection: &mut database::WriteConnection<'_>,
        id: scaffold::outbox::MessageId,
        _: &Self,
    ) -> Result<(), database::Error> {
        let insert = diesel::insert_into(applied::table).values(applied::message.eq(*id));
        insert.execute_one(connection).await
    }
}

static TOUCHING: std::sync::Mutex<std::collections::BTreeSet<scaffold::outbox::MessageId>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());
static OVERLAPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static TOUCHED: std::sync::Mutex<Vec<scaffold::outbox::MessageId>> =
    std::sync::Mutex::new(Vec::new());

#[derive(serde::Serialize, serde::Deserialize)]
struct Touched {
    index: u32,
}

impl scaffold::outbox::Message for Touched {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("touched");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(4);
}

struct Touching(scaffold::outbox::MessageId);

impl Drop for Touching {
    fn drop(&mut self) {
        TOUCHING.lock().unwrap().remove(&self.0);
    }
}

impl scaffold::outbox::Outside for Touched {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    async fn handle(
        _: scaffold::outbox::Context,
        id: scaffold::outbox::MessageId,
        _: Self,
    ) -> Result<(), scaffold::outbox::Error> {
        if !TOUCHING.lock().unwrap().insert(id) {
            OVERLAPS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        let _touching = Touching(id);
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        TOUCHED.lock().unwrap().push(id);
        Ok(())
    }
}

static BOTH: [scaffold::outbox::Handler; 2] = [
    scaffold::outbox::Handler::in_database::<Applied>(),
    scaffold::outbox::Handler::outside::<Touched>(),
];

#[tokio::test]
async fn two_workers_apply_each_message_once_and_never_claim_one_both() {
    const MESSAGES: u32 = 200;
    let (test_database, client) = setup().await;
    client.batch_execute("CREATE TABLE applied (message BIGINT NOT NULL)").await.unwrap();
    let database = database_on(test_database.url());
    let workers: Vec<_> = (0..2)
        .map(|_| Worker::start(&BOTH, test_database.url(), database_on(test_database.url()), HOUR))
        .collect();
    until_listening(&client, 2).await;

    let applied: Vec<_> = (0..MESSAGES)
        .map(|index| scaffold::outbox::Outgoing::new(&Applied { index }).unwrap())
        .collect();
    let touched: Vec<_> = (0..MESSAGES)
        .map(|index| scaffold::outbox::Outgoing::new(&Touched { index }).unwrap())
        .collect();
    let sent = database::within(
        database::Budget::of(1),
        database.write(async |connection| {
            let (mut applied_ids, mut touched_ids) = (Vec::new(), Vec::new());
            for (applied, touched) in applied.iter().zip(&touched) {
                applied_ids.push(scaffold::outbox::send(connection, applied).await?);
                touched_ids.push(scaffold::outbox::send(connection, touched).await?);
            }
            Ok((applied_ids, touched_ids))
        }),
    );
    let (applied_ids, touched_ids) = sent.await.unwrap();
    until_empty(&client).await;
    for worker in workers {
        worker.stop().await;
    }

    let rows = client.query("SELECT message::text FROM applied", &[]).await.unwrap();
    let rows: Vec<String> = rows.iter().map(|row| row.get(0)).collect();
    let once: std::collections::BTreeSet<_> = rows.iter().cloned().collect();
    assert_eq!(once.len(), rows.len(), "a message applied twice");
    assert_eq!(once, applied_ids.iter().map(|id| id.to_string()).collect());
    let touched = TOUCHED.lock().unwrap().clone();
    let touched_once: std::collections::BTreeSet<_> = touched.iter().copied().collect();
    assert_eq!(touched_once.len(), touched.len(), "a message handled twice");
    assert_eq!(touched_once, touched_ids.into_iter().collect());
    assert_eq!(OVERLAPS.load(std::sync::atomic::Ordering::SeqCst), 0);
}

static REFUSALS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct Refused;

impl scaffold::outbox::Message for Refused {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("refused");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(4);
}

impl scaffold::outbox::Outside for Refused {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    fn handle(
        _: scaffold::outbox::Context,
        _: scaffold::outbox::MessageId,
        _: Self,
    ) -> impl Future<Output = Result<(), scaffold::outbox::Error>> {
        let call = REFUSALS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        std::future::ready(Err(format!("refused, call {call}").into()))
    }
}

static REFUSING: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::outside::<Refused>()];

async fn available_at(client: &tokio_postgres::Client) -> i64 {
    let select = "SELECT (EXTRACT(EPOCH FROM available_at) * 1000000)::bigint FROM outbox";
    client.query_one(select, &[]).await.unwrap().get(0)
}

#[tokio::test]
async fn a_failing_handler_is_tried_after_each_pause_and_after_the_last_its_message_is_dead() {
    let (test_database, client) = setup().await;
    let start = 1_762_599_960_000_000_i64;
    let microseconds = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(start));
    let read = std::sync::Arc::clone(&microseconds);
    let clock = std::sync::Arc::new(move || {
        let at = read.load(std::sync::atomic::Ordering::SeqCst);
        time::OffsetDateTime::UNIX_EPOCH + time::Duration::microseconds(at)
    });
    let (claims, _watching) = Claims::watch();
    let database = database_with(test_database.url(), clock);
    let worker = Worker::start(
        &REFUSING,
        test_database.url(),
        database.clone(),
        std::time::Duration::from_millis(10),
    );
    until_listening(&client, 1).await;
    send(&database, &Refused).await;

    for tries in 1..LAST {
        let tried = usize::try_from(tries).unwrap();
        let put_back = async || {
            let rows = rows(&client).await;
            let [row] = &rows[..] else { return None };
            (row.attempts == tries && !row.claimed).then(|| row.clone())
        };
        let row = until("the try put back", put_back).await;
        assert_eq!(row.last_error, Some(format!("refused, call {tried}")));
        assert_eq!(REFUSALS.load(std::sync::atomic::Ordering::SeqCst), tried);
        let pause =
            database::queries::outbox::Try::new(tries, database::queries::outbox::Policy::DEFAULT)
                .and_then(database::queries::outbox::Try::pause)
                .unwrap();
        let pause = i64::try_from(pause.as_micros()).unwrap();
        let now = microseconds.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(available_at(&client).await, now + pause);

        microseconds.store(now + pause - 1, std::sync::atomic::Ordering::SeqCst);
        claims.until_a_claim_begun_now_succeeds().await;
        assert_eq!(rows(&client).await, [row], "tried before its pause ended");
        assert_eq!(
            REFUSALS.load(std::sync::atomic::Ordering::SeqCst),
            tried,
            "tried before its pause ended"
        );
        microseconds.store(now + pause, std::sync::atomic::Ordering::SeqCst);
    }

    let dead = async || {
        let rows = rows(&client).await;
        let [row] = &rows[..] else { return None };
        row.dead.then(|| row.clone())
    };
    let row = until("the message dead", dead).await;
    let tries_max = usize::try_from(LAST).unwrap();
    let state = (row.attempts, row.claimed, row.last_error.clone());
    assert_eq!(state, (LAST, false, Some(format!("refused, call {tries_max}"))));

    let year = i64::try_from(std::time::Duration::from_hours(24 * 365).as_micros()).unwrap();
    microseconds.fetch_add(year, std::sync::atomic::Ordering::SeqCst);
    claims.until_a_claim_begun_now_succeeds().await;
    worker.stop().await;
    assert_eq!(REFUSALS.load(std::sync::atomic::Ordering::SeqCst), tries_max);
    assert_eq!(rows(&client).await, [row]);
}

static ONCE_CALLS: std::sync::Mutex<Vec<scaffold::outbox::MessageId>> =
    std::sync::Mutex::new(Vec::new());

#[derive(serde::Serialize, serde::Deserialize)]
struct Once;

impl scaffold::outbox::Message for Once {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("once");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const RETRY: scaffold::outbox::Policy = scaffold::outbox::Policy::new_or_panic(
        1,
        scaffold::outbox::Policy::DEFAULT.pause_first(),
        scaffold::outbox::Policy::DEFAULT.pause_max(),
    );
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(4);
}

impl scaffold::outbox::Outside for Once {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    fn handle(
        _: scaffold::outbox::Context,
        id: scaffold::outbox::MessageId,
        _: Self,
    ) -> impl Future<Output = Result<(), scaffold::outbox::Error>> {
        let mut calls = ONCE_CALLS.lock().unwrap();
        calls.push(id);
        let handled = if calls.len() == 1 { Err("refused, the first call".into()) } else { Ok(()) };
        std::future::ready(handled)
    }
}

static ONCES: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::outside::<Once>()];

#[tokio::test]
async fn a_message_of_one_try_dies_at_its_first_failure_and_revived_is_handled_under_its_id() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&ONCES, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;
    let id = send(&database, &Once).await;

    let dead = async || {
        let rows = rows(&client).await;
        let [row] = &rows[..] else { return None };
        row.dead.then(|| row.clone())
    };
    let row = until("the message dead", dead).await;
    let state = (row.attempts, row.claimed, row.last_error.as_deref());
    assert_eq!(state, (1, false, Some("refused, the first call")));
    assert_eq!(*ONCE_CALLS.lock().unwrap(), [id]);

    let revived = database::within(
        database::Budget::of(1),
        database.write(async |connection| {
            database::queries::outbox::revive(
                connection,
                id,
                &[<Once as scaffold::outbox::Message>::ADDRESS],
            )
            .await
        }),
    )
    .await
    .unwrap();
    assert_eq!(revived, database::queries::outbox::Revival::Revived);
    until_empty(&client).await;
    worker.stop().await;
    assert_eq!(*ONCE_CALLS.lock().unwrap(), [id, id]);
}

static STALE_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct Stale;

impl scaffold::outbox::Message for Stale {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("stale");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Expiring(
        scaffold::outbox::TimeToLive::new(std::time::Duration::from_secs(4)),
    );
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(4);
}

impl scaffold::outbox::Outside for Stale {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    fn handle(
        _: scaffold::outbox::Context,
        _: scaffold::outbox::MessageId,
        _: Self,
    ) -> impl Future<Output = Result<(), scaffold::outbox::Error>> {
        let call = STALE_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        std::future::ready(Err(format!("refused, call {call}").into()))
    }
}

static STALES: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::outside::<Stale>()];

fn set_clock() -> (std::sync::Arc<std::sync::atomic::AtomicI64>, std::sync::Arc<database::Clock>) {
    let microseconds =
        std::sync::Arc::new(std::sync::atomic::AtomicI64::new(1_762_599_960_000_000_i64));
    let read = std::sync::Arc::clone(&microseconds);
    let clock = std::sync::Arc::new(move || {
        let at = read.load(std::sync::atomic::Ordering::SeqCst);
        time::OffsetDateTime::UNIX_EPOCH + time::Duration::microseconds(at)
    });
    (microseconds, clock)
}

async fn until_expired(client: &tokio_postgres::Client) -> Row {
    let expired = async || {
        let rows = rows(client).await;
        let [row] = &rows[..] else { return None };
        row.expired.then(|| row.clone())
    };
    until("the message expired", expired).await
}

#[tokio::test]
async fn a_failing_handler_s_message_expires_before_its_last_try_and_is_purged_untried_a_week_on() {
    let (test_database, client) = setup().await;
    let (microseconds, clock) = set_clock();
    let start = microseconds.load(std::sync::atomic::Ordering::SeqCst);
    let (claims, _watching) = Claims::watch();
    let database = database_with(test_database.url(), clock);
    let worker = Worker::start(
        &STALES,
        test_database.url(),
        database.clone(),
        std::time::Duration::from_millis(10),
    );
    until_listening(&client, 1).await;
    send(&database, &Stale).await;

    let second = i64::try_from(std::time::Duration::from_secs(1).as_micros()).unwrap();
    for (tries, due) in [(1, start + second), (2, start + 3 * second)] {
        let put_back = async || {
            let rows = rows(&client).await;
            let [row] = &rows[..] else { return None };
            (row.attempts == tries && !row.claimed).then(|| row.clone())
        };
        until("the try put back", put_back).await;
        assert_eq!(available_at(&client).await, due);
        microseconds.store(due, std::sync::atomic::Ordering::SeqCst);
    }

    let row = until_expired(&client).await;
    let state = (row.attempts, row.claimed, row.last_error.clone(), row.dead);
    assert_eq!(state, (3, false, Some("refused, call 3".to_owned()), false));
    let kept_for = database::queries::outbox::EXPIRED_KEPT_FOR.as_micros();
    let kept_for = i64::try_from(kept_for).unwrap();
    microseconds.fetch_add(kept_for - 1, std::sync::atomic::Ordering::SeqCst);
    claims.until_a_claim_begun_now_succeeds().await;
    assert_eq!(rows(&client).await, [row]);
    microseconds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    until_empty(&client).await;
    worker.stop().await;
    assert_eq!(STALE_CALLS.load(std::sync::atomic::Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_message_whose_expiry_passes_with_no_worker_up_is_never_handled() {
    let (test_database, client) = setup().await;
    let (microseconds, clock) = set_clock();
    let database = database_with(test_database.url(), clock);
    send(&database, &Stale).await;
    let four = i64::try_from(std::time::Duration::from_secs(4).as_micros()).unwrap();
    microseconds.fetch_add(four, std::sync::atomic::Ordering::SeqCst);

    let worker = Worker::start(&STALES, test_database.url(), database.clone(), HOUR);
    let row = until_expired(&client).await;
    worker.stop().await;
    let state = (row.attempts, row.claimed, row.last_error, row.dead);
    assert_eq!(state, (0, false, None, false));
    assert_eq!(STALE_CALLS.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_backlog_past_its_expiry_is_expired_whole_before_the_next_poll() {
    let (test_database, client) = setup().await;
    let (microseconds, clock) = set_clock();
    let database = database_with(test_database.url(), clock);
    let backlog = 2 * usize::from(database::queries::outbox::EXPIRED_MAX.get()) + 1;
    for _ in 0..backlog {
        send(&database, &Stale).await;
    }
    let four = i64::try_from(std::time::Duration::from_secs(4).as_micros()).unwrap();
    microseconds.fetch_add(four, std::sync::atomic::Ordering::SeqCst);

    let worker = Worker::start(&STALES, test_database.url(), database.clone(), HOUR);
    let expired = async || {
        let rows = rows(&client).await;
        rows.iter().all(|row| row.expired).then_some(rows)
    };
    let rows = until("the backlog expired", expired).await;
    worker.stop().await;
    assert_eq!(rows.len(), backlog);
    assert!(rows.iter().all(|row| row.attempts == 0 && !row.dead), "{rows:?}");
    assert_eq!(STALE_CALLS.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_backlog_past_its_week_is_purged_whole_before_the_next_poll() {
    let (test_database, client) = setup().await;
    let backlog = usize::from(database::queries::outbox::PURGED_MAX.get()) + 1;
    let expired = format!(
        "INSERT INTO outbox (
           address, payload, created_at, attempts, available_at, expires_at, expired_at,
           tries_max, pause_first_ms, pause_max_ms, revivals, kind, concurrency
         ) SELECT 'a-removed-message', 'null', sent, 0, sent, sent + INTERVAL '1 second',
           sent + INTERVAL '1 second', 12, 1000, 600000, 0, 'expiring', 'concurrent'
         FROM generate_series(1, {backlog}), (SELECT now() - INTERVAL '8 days') AS at(sent)"
    );
    client.batch_execute(&expired).await.unwrap();
    assert_eq!(rows(&client).await.len(), backlog);

    let database = database_on(test_database.url());
    let worker = Worker::start(&STALES, test_database.url(), database.clone(), HOUR);
    until_empty(&client).await;
    worker.stop().await;
    assert_eq!(STALE_CALLS.load(std::sync::atomic::Ordering::SeqCst), 0);
}

static HANG_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct Hangs;

impl scaffold::outbox::Message for Hangs {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("hangs");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(4);
}

impl scaffold::outbox::Outside for Hangs {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    async fn handle(
        _: scaffold::outbox::Context,
        _: scaffold::outbox::MessageId,
        _: Self,
    ) -> Result<(), scaffold::outbox::Error> {
        HANG_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        #[expect(clippy::disallowed_methods, reason = "whether this runs as the child")]
        if std::env::var_os(CHILD_DATABASE_URL).is_some() {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
}

static HANGING: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::outside::<Hangs>()];

#[tokio::test]
#[ignore = "the child process of a test, which runs it with its database"]
async fn child_whose_handler_hangs() {
    #[expect(clippy::disallowed_methods, reason = "the URL of the test that runs this as a child")]
    let Ok(url) = std::env::var(CHILD_DATABASE_URL) else {
        return;
    };
    let _worker = Worker::start(&HANGING, &url, database_on(&url), HOUR);
    std::future::pending::<()>().await;
}

#[tokio::test]
async fn a_worker_killed_mid_handler_leaves_its_message_until_its_claim_lapses() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    send(&database, &Hangs).await;
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_whose_handler_hangs", "--ignored", "--nocapture"])
        .env(CHILD_DATABASE_URL, test_database.url())
        .stdout(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let claimed = async || {
        let rows = rows(&client).await;
        let [row] = &rows[..] else { return None };
        row.claimed.then(|| row.clone())
    };
    let held = until("the child's claim", claimed).await;
    child.start_kill().unwrap();
    child.wait().await.unwrap();
    assert_eq!(rows(&client).await, std::slice::from_ref(&held));
    assert_eq!(held.attempts, 1);

    let claim_for = time::Duration::try_from(database::queries::outbox::CLAIM_FOR).unwrap();
    let (claims, _watching) = Claims::watch();
    let almost = database_ahead(test_database.url(), claim_for - time::Duration::seconds(10));
    let early =
        Worker::start(&HANGING, test_database.url(), almost, std::time::Duration::from_millis(10));
    until_listening(&client, 1).await;
    claims.until_a_claim_begun_now_succeeds().await;
    early.stop().await;
    assert_eq!(rows(&client).await, [held]);
    assert_eq!(HANG_CALLS.load(std::sync::atomic::Ordering::SeqCst), 0);

    let past = database_ahead(test_database.url(), claim_for + time::Duration::seconds(1));
    let late =
        Worker::start(&HANGING, test_database.url(), past, std::time::Duration::from_millis(10));
    until_empty(&client).await;
    late.stop().await;
    assert_eq!(HANG_CALLS.load(std::sync::atomic::Ordering::SeqCst), 1);
}

static GATE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(0);
static HELD_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct Held;

impl scaffold::outbox::Message for Held {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("held");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(4);
}

impl scaffold::outbox::Outside for Held {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    async fn handle(
        _: scaffold::outbox::Context,
        _: scaffold::outbox::MessageId,
        _: Self,
    ) -> Result<(), scaffold::outbox::Error> {
        HELD_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        GATE.acquire().await?.forget();
        Ok(())
    }
}

static HOLDING: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::outside::<Held>()];

#[tokio::test]
async fn at_the_stop_the_worker_takes_no_new_message_and_finishes_what_every_slot_holds() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let Worker { guard, running } = Worker::start(
        &HOLDING,
        test_database.url(),
        database.clone(),
        std::time::Duration::from_millis(10),
    );
    until_listening(&client, 1).await;
    let held = [send(&database, &Held).await, send(&database, &Held).await];
    until("the handlers", async || {
        (HELD_CALLS.load(std::sync::atomic::Ordering::SeqCst) == 2).then_some(())
    })
    .await;

    drop(guard);
    let after = send(&database, &Held).await;
    tokio::time::sleep(QUIET).await;
    assert!(!running.is_finished(), "the worker ended before the messages that it holds");
    GATE.add_permits(1);
    tokio::time::sleep(QUIET).await;
    assert!(!running.is_finished(), "the worker ended before the second message that it holds");
    GATE.add_permits(1);
    tokio::time::timeout(WAIT_MAX, running).await.unwrap().unwrap().unwrap();

    assert_eq!(HELD_CALLS.load(std::sync::atomic::Ordering::SeqCst), 2);
    let rows = rows(&client).await;
    let ids: Vec<_> = rows.iter().map(|row| row.id.clone()).collect();
    assert_eq!(ids, [after.to_string()]);
    assert!(!held.contains(&after));
    assert_eq!((rows[0].attempts, rows[0].claimed), (0, false));
    assert_eq!(listeners(&client).await, 0);
}

static LARGE_SIZE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct Large {
    text: String,
}

impl scaffold::outbox::Message for Large {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("large");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(4);
}

impl scaffold::outbox::Outside for Large {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    fn handle(
        _: scaffold::outbox::Context,
        _: scaffold::outbox::MessageId,
        large: Self,
    ) -> impl Future<Output = Result<(), scaffold::outbox::Error>> {
        LARGE_SIZE.store(large.text.len(), std::sync::atomic::Ordering::SeqCst);
        std::future::ready(Ok(()))
    }
}

static LARGES: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::outside::<Large>()];

#[tokio::test]
async fn a_payload_past_what_a_notification_holds_is_handled() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&LARGES, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;
    send(&database, &Large { text: "x".repeat(20_000) }).await;
    until_empty(&client).await;
    worker.stop().await;
    assert_eq!(LARGE_SIZE.load(std::sync::atomic::Ordering::SeqCst), 20_000);
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Faulty {
    fault: Fault,
}

#[derive(serde::Serialize, serde::Deserialize)]
enum Fault {
    Panics,
    Hangs,
}

impl scaffold::outbox::Message for Faulty {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("faulty");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(4);
}

impl scaffold::outbox::Outside for Faulty {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    async fn handle(
        _: scaffold::outbox::Context,
        _: scaffold::outbox::MessageId,
        faulty: Self,
    ) -> Result<(), scaffold::outbox::Error> {
        match faulty.fault {
            Fault::Panics => panic!("a handler's bug"),
            Fault::Hangs => std::future::pending().await,
        }
    }
}

static FAULTY: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::outside::<Faulty>()];

async fn first_failure(client: &tokio_postgres::Client) -> String {
    let put_back = async || {
        let rows = rows(client).await;
        let [row] = &rows[..] else { return None };
        (row.attempts == 1 && !row.claimed).then(|| row.last_error.clone()).flatten()
    };
    until("the first try put back", put_back).await
}

#[tokio::test]
async fn a_handler_that_panics_puts_its_message_back_and_the_worker_goes_on() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&FAULTY, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;
    send(&database, &Faulty { fault: Fault::Panics }).await;
    assert_eq!(first_failure(&client).await, "panicked: a handler's bug");
    worker.stop().await;
}

static OVER_BUDGET_FIRST: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static OVER_BUDGET_SECOND: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct OverBudget;

impl scaffold::outbox::Message for OverBudget {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("over-budget");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const RETRY: scaffold::outbox::Policy = scaffold::outbox::Policy::new_or_panic(
        1,
        scaffold::outbox::Policy::DEFAULT.pause_first(),
        scaffold::outbox::Policy::DEFAULT.pause_max(),
    );
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(1);
}

impl scaffold::outbox::Outside for OverBudget {
    const TRANSACTIONS: database::Budget = database::Budget::of(1);

    async fn handle(
        context: scaffold::outbox::Context,
        _: scaffold::outbox::MessageId,
        _: Self,
    ) -> Result<(), scaffold::outbox::Error> {
        context
            .database
            .read(async |_| {
                OVER_BUDGET_FIRST.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
            .await?;
        context
            .database
            .read(async |_| {
                OVER_BUDGET_SECOND.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
            .await?;
        Ok(())
    }
}

static OVER_BUDGETS: [scaffold::outbox::Handler; 1] =
    [scaffold::outbox::Handler::outside::<OverBudget>()];

#[tokio::test]
async fn a_handler_past_its_transaction_budget_dies_without_running_the_extra_transaction() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&OVER_BUDGETS, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;
    send(&database, &OverBudget).await;

    let dead = async || {
        let rows = rows(&client).await;
        let [row] = &rows[..] else { return None };
        row.dead.then(|| row.clone())
    };
    let row = until("the over-budget message dead", dead).await;
    worker.stop().await;

    let state = (row.attempts, row.claimed, row.last_error.as_deref());
    assert_eq!(state, (1, false, Some("panicked: transaction 2 of a budget of 1")));
    assert_eq!(OVER_BUDGET_FIRST.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(OVER_BUDGET_SECOND.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_payload_that_is_not_its_type_puts_its_message_back() {
    let (test_database, client) = setup().await;
    client
        .batch_execute(
            "INSERT INTO outbox (address, payload, created_at, attempts, available_at, tries_max,
               pause_first_ms, pause_max_ms, revivals, kind, concurrency)
             VALUES ('faulty', '{\"fault\": \"Unknown\"}', now(), 0, now(), 12, 1000, 600000, 0,
               'lasting', 'concurrent')",
        )
        .await
        .unwrap();
    let worker =
        Worker::start(&FAULTY, test_database.url(), database_on(test_database.url()), HOUR);
    let error = first_failure(&client).await;
    worker.stop().await;
    assert!(error.starts_with("the payload isn't a outbox::Faulty: unknown variant"), "{error}");
}

#[tokio::test]
async fn a_handler_past_its_deadline_is_dropped_and_its_message_goes_back() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&FAULTY, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;
    let sent = tokio::time::Instant::now();
    send(&database, &Faulty { fault: Fault::Hangs }).await;
    assert_eq!(first_failure(&client).await, "timed out after 10s");
    let took = sent.elapsed();
    worker.stop().await;
    assert!(
        took >= std::time::Duration::from_secs(10) && took < std::time::Duration::from_secs(12),
        "{took:?}"
    );
}

#[diesel::expression::functions::declare_sql_function]
extern "SQL" {
    fn slept(seconds: diesel::sql_types::Double) -> diesel::sql_types::Integer;
}

async fn create_slept(client: &tokio_postgres::Client) {
    client
        .batch_execute(
            "CREATE FUNCTION slept(seconds FLOAT8) RETURNS INT LANGUAGE plpgsql AS $$
             BEGIN
               PERFORM pg_sleep(seconds);
               RETURN 1;
             END $$",
        )
        .await
        .unwrap();
}

static SLOW_STARTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct Slow;

impl scaffold::outbox::Message for Slow {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("slow");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(1);
}

impl scaffold::outbox::InDatabase for Slow {
    async fn handle(
        connection: &mut database::WriteConnection<'_>,
        _: scaffold::outbox::MessageId,
        _: &Self,
    ) -> Result<(), database::Error> {
        SLOW_STARTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        diesel::select(slept(4.0)).load_one::<i32>(connection).await.map(drop)
    }
}

static SLOWS: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::in_database::<Slow>()];

#[tokio::test]
async fn in_database_messages_are_claimed_one_at_a_time_so_none_runs_out_another_s_deadline() {
    let (test_database, client) = setup().await;
    create_slept(&client).await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&SLOWS, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;
    let slows: Vec<_> = (0..3).map(|_| scaffold::outbox::Outgoing::new(&Slow).unwrap()).collect();
    database::within(
        database::Budget::of(1),
        database.write(async |connection| {
            for slow in &slows {
                scaffold::outbox::send(connection, slow).await?;
            }
            Ok(())
        }),
    )
    .await
    .unwrap();

    until_empty(&client).await;
    worker.stop().await;
    assert_eq!(SLOW_STARTS.load(std::sync::atomic::Ordering::SeqCst), 3);
}

static QUICK_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct Quick;

impl scaffold::outbox::Message for Quick {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("quick");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(4);
}

impl scaffold::outbox::Outside for Quick {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    async fn handle(
        _: scaffold::outbox::Context,
        _: scaffold::outbox::MessageId,
        _: Self,
    ) -> Result<(), scaffold::outbox::Error> {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        QUICK_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Stuck;

impl scaffold::outbox::Message for Stuck {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("stuck");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(1);
}

impl scaffold::outbox::InDatabase for Stuck {
    async fn handle(
        connection: &mut database::WriteConnection<'_>,
        _: scaffold::outbox::MessageId,
        _: &Self,
    ) -> Result<(), database::Error> {
        for _ in 0..3 {
            diesel::select(slept(4.0)).load_one::<i32>(connection).await?;
        }
        Ok(())
    }
}

static QUICK_AND_STUCK: [scaffold::outbox::Handler; 2] = [
    scaffold::outbox::Handler::outside::<Quick>(),
    scaffold::outbox::Handler::in_database::<Stuck>(),
];

#[tokio::test]
async fn an_outside_message_s_delete_waits_past_its_deadline_and_it_is_not_put_back() {
    let (test_database, client) = setup().await;
    create_slept(&client).await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&QUICK_AND_STUCK, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;
    let (quick, stuck) = (
        scaffold::outbox::Outgoing::new(&Quick).unwrap(),
        scaffold::outbox::Outgoing::new(&Stuck).unwrap(),
    );
    let sent = tokio::time::Instant::now();
    let quick = database::within(
        database::Budget::of(1),
        database.write(async |connection| {
            let stuck = scaffold::outbox::send(connection, &stuck).await?;
            let quick = scaffold::outbox::send(connection, &quick).await?;
            Ok((quick, stuck))
        }),
    )
    .await
    .unwrap()
    .0;

    let gone = async || rows(&client).await.iter().all(|row| row.id != quick.to_string());
    until("the quick message deleted", async || gone().await.then_some(())).await;
    let took = sent.elapsed();
    assert_eq!(QUICK_CALLS.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(took >= std::time::Duration::from_secs(10), "it didn't wait for the turn: {took:?}");
    worker.stop().await;
}

struct Running {
    now: std::sync::atomic::AtomicUsize,
    most: std::sync::atomic::AtomicUsize,
}

impl Running {
    const fn new() -> Self {
        Self {
            now: std::sync::atomic::AtomicUsize::new(0),
            most: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn start(&'static self) -> RunningOne {
        let now = self.now.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        self.most.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
        RunningOne(self)
    }

    fn most(&self) -> usize {
        self.most.load(std::sync::atomic::Ordering::SeqCst)
    }
}

struct RunningOne(&'static Running);

impl Drop for RunningOne {
    fn drop(&mut self) {
        self.0.now.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

static GATED_GATE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(0);
static GATED_STARTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static UNGATED: std::sync::Mutex<Vec<scaffold::outbox::MessageId>> =
    std::sync::Mutex::new(Vec::new());

#[derive(serde::Serialize, serde::Deserialize)]
struct Gated {
    gated: bool,
}

impl scaffold::outbox::Message for Gated {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("gated");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(2);
}

impl scaffold::outbox::Outside for Gated {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    async fn handle(
        _: scaffold::outbox::Context,
        id: scaffold::outbox::MessageId,
        message: Self,
    ) -> Result<(), scaffold::outbox::Error> {
        if message.gated {
            GATED_STARTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            GATED_GATE.acquire().await?.forget();
        } else {
            UNGATED.lock().unwrap().push(id);
        }
        Ok(())
    }
}

static GATING: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::outside::<Gated>()];

async fn until_gated(count: usize) {
    until("the gated handlers", async || {
        (GATED_STARTS.load(std::sync::atomic::Ordering::SeqCst) == count).then_some(())
    })
    .await;
}

#[tokio::test]
async fn a_handler_held_to_its_deadline_holds_up_none_of_its_address_s_other_messages() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&GATING, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;
    let gated = send(&database, &Gated { gated: true }).await;
    until_gated(1).await;

    let mut ungated = Vec::new();
    for _ in 0..5 {
        ungated.push(send(&database, &Gated { gated: false }).await);
    }
    let only_gated = async || {
        let rows = rows(&client).await;
        let [row] = &rows[..] else { return None };
        (row.id == gated.to_string()).then(|| row.clone())
    };
    let row = until("the other messages", only_gated).await;
    assert!(row.claimed);
    assert_eq!(*UNGATED.lock().unwrap(), ungated);
    GATED_GATE.add_permits(1);
    until_empty(&client).await;
    worker.stop().await;
    assert_eq!(*UNGATED.lock().unwrap(), ungated);
    assert_eq!(GATED_STARTS.load(std::sync::atomic::Ordering::SeqCst), 1);
}

static PACED_RUNNING: Running = Running::new();
static PACED: std::sync::Mutex<Vec<scaffold::outbox::MessageId>> =
    std::sync::Mutex::new(Vec::new());

#[derive(serde::Serialize, serde::Deserialize)]
struct Paced;

impl scaffold::outbox::Message for Paced {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("paced");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(2);
}

impl scaffold::outbox::Outside for Paced {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    async fn handle(
        _: scaffold::outbox::Context,
        id: scaffold::outbox::MessageId,
        _: Self,
    ) -> Result<(), scaffold::outbox::Error> {
        let _running = PACED_RUNNING.start();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        PACED.lock().unwrap().push(id);
        Ok(())
    }
}

static PACING: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::outside::<Paced>()];

async fn send_all<M: scaffold::outbox::Message>(
    database: &database_runtime::Database,
    messages: Vec<M>,
) -> Vec<scaffold::outbox::MessageId> {
    let outgoing: Vec<_> =
        messages.iter().map(|message| scaffold::outbox::Outgoing::new(message).unwrap()).collect();
    let sent = database::within(
        database::Budget::of(1),
        database.write(async |connection| {
            let mut ids = Vec::with_capacity(outgoing.len());
            for outgoing in &outgoing {
                ids.push(scaffold::outbox::send(connection, outgoing).await?);
            }
            Ok(ids)
        }),
    );
    sent.await.unwrap()
}

#[tokio::test]
async fn an_address_that_runs_two_at_once_never_runs_more_under_a_backlog() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let sent = send_all(&database, (0..30).map(|_| Paced).collect()).await;
    let worker = Worker::start(&PACING, test_database.url(), database.clone(), HOUR);
    until_empty(&client).await;
    worker.stop().await;

    assert_eq!(PACED_RUNNING.most(), 2);
    let mut handled = PACED.lock().unwrap().clone();
    handled.sort();
    assert_eq!(handled, sent);
}

static GATED_AND_PACED: [scaffold::outbox::Handler; 2] =
    [scaffold::outbox::Handler::outside::<Gated>(), scaffold::outbox::Handler::outside::<Paced>()];

#[tokio::test]
async fn an_address_held_at_its_limit_holds_up_none_of_another_address_s_messages() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&GATED_AND_PACED, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;
    let gated = send_all(&database, vec![Gated { gated: true }, Gated { gated: true }]).await;
    until_gated(2).await;
    let waiting = send(&database, &Gated { gated: true }).await;

    let paced = send_all(&database, (0..3).map(|_| Paced).collect()).await;
    let gated_left = async || {
        let rows = rows(&client).await;
        (rows.len() == 3).then_some(rows)
    };
    let rows = until("the other address's messages", gated_left).await;
    let mut handled = PACED.lock().unwrap().clone();
    handled.sort();
    assert_eq!(handled, paced);
    let ids: Vec<_> = rows.iter().map(|row| row.id.clone()).collect();
    let expected = [gated[0], gated[1], waiting].map(|id| id.to_string());
    assert_eq!(ids, expected);
    assert_eq!(rows.iter().map(|row| row.claimed).collect::<Vec<_>>(), [true, true, false]);
    assert_eq!(GATED_STARTS.load(std::sync::atomic::Ordering::SeqCst), 2);

    GATED_GATE.add_permits(3);
    until_empty(&client).await;
    worker.stop().await;
    assert_eq!(GATED_STARTS.load(std::sync::atomic::Ordering::SeqCst), 3);
    let mut handled = PACED.lock().unwrap().clone();
    handled.sort();
    assert_eq!(handled, paced);
}

static SINGLE_RUNNING: Running = Running::new();
static SINGLES: std::sync::Mutex<Vec<scaffold::outbox::MessageId>> =
    std::sync::Mutex::new(Vec::new());

#[derive(serde::Serialize, serde::Deserialize)]
struct Single;

impl scaffold::outbox::Message for Single {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("single");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::Serial;
}

impl scaffold::outbox::Outside for Single {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    async fn handle(
        _: scaffold::outbox::Context,
        id: scaffold::outbox::MessageId,
        _: Self,
    ) -> Result<(), scaffold::outbox::Error> {
        let _running = SINGLE_RUNNING.start();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        SINGLES.lock().unwrap().push(id);
        Ok(())
    }
}

static SINGLE: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::outside::<Single>()];

#[tokio::test]
async fn a_serial_address_never_runs_two_at_once_across_two_workers_over_one_table() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let polled = std::time::Duration::from_millis(10);
            Worker::start(&SINGLE, test_database.url(), database_on(test_database.url()), polled)
        })
        .collect();
    until_listening(&client, 2).await;
    let sent = send_all(&database, (0..40).map(|_| Single).collect()).await;
    until_empty(&client).await;
    for worker in workers {
        worker.stop().await;
    }

    assert_eq!(SINGLE_RUNNING.most(), 1);
    let mut handled = SINGLES.lock().unwrap().clone();
    handled.sort();
    assert_eq!(handled, sent);
}

static BURST_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct Burst;

impl scaffold::outbox::Message for Burst {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("burst");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(4);
}

impl scaffold::outbox::Outside for Burst {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    fn handle(
        _: scaffold::outbox::Context,
        _: scaffold::outbox::MessageId,
        _: Self,
    ) -> impl Future<Output = Result<(), scaffold::outbox::Error>> {
        BURST_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::future::ready(Ok(()))
    }
}

static BURSTS: [scaffold::outbox::Handler; 1] = [scaffold::outbox::Handler::outside::<Burst>()];

#[tokio::test]
async fn under_a_backlog_claims_come_a_gap_apart_and_each_takes_what_has_freed() {
    const MESSAGES: usize = 200;
    let (test_database, client) = setup().await;
    client
        .batch_execute(
            "CREATE TABLE claims (claim UUID NOT NULL);
             CREATE FUNCTION claimed() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN
               INSERT INTO claims VALUES (NEW.claim);
               RETURN NULL;
             END $$;
             CREATE TRIGGER claimed AFTER UPDATE OF claim ON outbox
               FOR EACH ROW WHEN (NEW.claim IS NOT NULL) EXECUTE FUNCTION claimed();",
        )
        .await
        .unwrap();
    let database = database_on(test_database.url());
    send_all(&database, (0..MESSAGES).map(|_| Burst).collect()).await;

    let started = tokio::time::Instant::now();
    let worker = Worker::start(&BURSTS, test_database.url(), database.clone(), HOUR);
    until_empty(&client).await;
    let took = started.elapsed();
    worker.stop().await;

    let row = client.query_one("SELECT count(DISTINCT claim) FROM claims", &[]).await.unwrap();
    let claims = usize::try_from(row.get::<_, i64>(0)).unwrap();
    let gaps = took.as_micros() / scaffold::outbox::CLAIMS_APART_MIN.as_micros();
    let most = usize::try_from(gaps).unwrap() + 1;
    assert!(claims <= most, "{claims} claims in {took:?}, past {most}");
    assert!(claims < MESSAGES, "{claims} claims of {MESSAGES} messages");
    assert_eq!(BURST_CALLS.load(std::sync::atomic::Ordering::SeqCst), MESSAGES);
}

static FAILED_GATE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(0);
static FAILED_STARTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static FAILED_DONE: std::sync::Mutex<Vec<scaffold::outbox::MessageId>> =
    std::sync::Mutex::new(Vec::new());

#[derive(serde::Serialize, serde::Deserialize)]
struct FullOnError {
    gated: bool,
}

impl scaffold::outbox::Message for FullOnError {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("full-on-error");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(1);
}

impl scaffold::outbox::Outside for FullOnError {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    async fn handle(
        _: scaffold::outbox::Context,
        id: scaffold::outbox::MessageId,
        message: Self,
    ) -> Result<(), scaffold::outbox::Error> {
        if message.gated {
            FAILED_STARTED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            FAILED_GATE.acquire().await?.forget();
        }
        FAILED_DONE.lock().unwrap().push(id);
        Ok(())
    }
}

static PEER_DONE: std::sync::Mutex<Vec<scaffold::outbox::MessageId>> =
    std::sync::Mutex::new(Vec::new());

#[derive(serde::Serialize, serde::Deserialize)]
struct PeerOnError;

impl scaffold::outbox::Message for PeerOnError {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("peer-on-error");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(1);
}

impl scaffold::outbox::Outside for PeerOnError {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    fn handle(
        _: scaffold::outbox::Context,
        id: scaffold::outbox::MessageId,
        _: Self,
    ) -> impl Future<Output = Result<(), scaffold::outbox::Error>> {
        PEER_DONE.lock().unwrap().push(id);
        std::future::ready(Ok(()))
    }
}

static FULL_AND_PEER: [scaffold::outbox::Handler; 2] = [
    scaffold::outbox::Handler::outside::<FullOnError>(),
    scaffold::outbox::Handler::outside::<PeerOnError>(),
];

#[tokio::test]
async fn a_failed_claim_keeps_a_full_address_s_backlog_across_another_address_s_claim() {
    let (test_database, client) = setup().await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&FULL_AND_PEER, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;

    let first = send(&database, &FullOnError { gated: true }).await;
    until("the gated handler", async || {
        (FAILED_STARTED.load(std::sync::atomic::Ordering::SeqCst) == 1).then_some(())
    })
    .await;
    let queued = send(&database, &FullOnError { gated: false }).await;

    client
        .batch_execute(
            "CREATE SEQUENCE fail_once;
             CREATE FUNCTION fail_peer_claim_once() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN
               IF NEW.address = 'peer-on-error' AND nextval('fail_once') = 1 THEN
                 RAISE EXCEPTION 'transient claim failure' USING ERRCODE = '22000';
               END IF;
               RETURN NEW;
             END $$;
             CREATE TRIGGER fail_peer_claim_once BEFORE UPDATE OF claim ON outbox
               FOR EACH ROW WHEN (NEW.claim IS NOT NULL)
               EXECUTE FUNCTION fail_peer_claim_once();",
        )
        .await
        .unwrap();

    let peer = send(&database, &PeerOnError).await;
    until("the peer after retry", async || (*PEER_DONE.lock().unwrap() == [peer]).then_some(()))
        .await;
    let attempts = client.query_one("SELECT last_value FROM fail_once", &[]).await.unwrap();
    assert_eq!(attempts.get::<_, i64>(0), 2);
    until("the peer deleted", async || (rows(&client).await.len() == 2).then_some(())).await;

    FAILED_GATE.add_permits(1);
    until_empty(&client).await;
    worker.stop().await;

    assert_eq!(*FAILED_DONE.lock().unwrap(), [first, queued]);
    assert_eq!(*PEER_DONE.lock().unwrap(), [peer]);
}

static MULTI_DB_STARTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct SlowOne;

impl scaffold::outbox::Message for SlowOne {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("slow-one");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(1);
}

impl scaffold::outbox::InDatabase for SlowOne {
    async fn handle(
        connection: &mut database::WriteConnection<'_>,
        _: scaffold::outbox::MessageId,
        _: &Self,
    ) -> Result<(), database::Error> {
        MULTI_DB_STARTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        diesel::select(slept(4.0)).load_one::<i32>(connection).await.map(drop)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SlowTwo;

impl scaffold::outbox::Message for SlowTwo {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("slow-two");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::Serial;
}

impl scaffold::outbox::InDatabase for SlowTwo {
    async fn handle(
        connection: &mut database::WriteConnection<'_>,
        _: scaffold::outbox::MessageId,
        _: &Self,
    ) -> Result<(), database::Error> {
        MULTI_DB_STARTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        diesel::select(slept(4.0)).load_one::<i32>(connection).await.map(drop)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SlowThree;

impl scaffold::outbox::Message for SlowThree {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("slow-three");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(1);
}

impl scaffold::outbox::InDatabase for SlowThree {
    async fn handle(
        connection: &mut database::WriteConnection<'_>,
        _: scaffold::outbox::MessageId,
        _: &Self,
    ) -> Result<(), database::Error> {
        MULTI_DB_STARTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        diesel::select(slept(4.0)).load_one::<i32>(connection).await.map(drop)
    }
}

static MULTI_SLOW_IN_DATABASE: [scaffold::outbox::Handler; 3] = [
    scaffold::outbox::Handler::in_database::<SlowOne>(),
    scaffold::outbox::Handler::in_database::<SlowTwo>(),
    scaffold::outbox::Handler::in_database::<SlowThree>(),
];

#[tokio::test]
async fn in_database_handlers_of_different_addresses_run_one_at_a_time_and_none_times_out() {
    let (test_database, client) = setup().await;
    create_slept(&client).await;
    let database = database_on(test_database.url());
    let worker =
        Worker::start(&MULTI_SLOW_IN_DATABASE, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;
    let one = scaffold::outbox::Outgoing::new(&SlowOne).unwrap();
    let two = scaffold::outbox::Outgoing::new(&SlowTwo).unwrap();
    let three = scaffold::outbox::Outgoing::new(&SlowThree).unwrap();
    database::within(
        database::Budget::of(1),
        database.write(async |connection| {
            scaffold::outbox::send(connection, &one).await?;
            scaffold::outbox::send(connection, &two).await?;
            scaffold::outbox::send(connection, &three).await?;
            Ok(())
        }),
    )
    .await
    .unwrap();

    until_empty(&client).await;
    worker.stop().await;
    assert_eq!(MULTI_DB_STARTS.load(std::sync::atomic::Ordering::SeqCst), 3);
}

static HOLD_TURN_STARTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static AFTER_STOP_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct HoldTurn;

impl scaffold::outbox::Message for HoldTurn {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("hold-turn");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(1);
}

impl scaffold::outbox::InDatabase for HoldTurn {
    async fn handle(
        connection: &mut database::WriteConnection<'_>,
        _: scaffold::outbox::MessageId,
        _: &Self,
    ) -> Result<(), database::Error> {
        HOLD_TURN_STARTED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        diesel::select(slept(4.0)).load_one::<i32>(connection).await.map(drop)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct AfterStop;

impl scaffold::outbox::Message for AfterStop {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("after-stop");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(1);
}

impl scaffold::outbox::Outside for AfterStop {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    fn handle(
        _: scaffold::outbox::Context,
        _: scaffold::outbox::MessageId,
        _: Self,
    ) -> impl Future<Output = Result<(), scaffold::outbox::Error>> {
        AFTER_STOP_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::future::ready(Ok(()))
    }
}

static HOLD_AND_AFTER_STOP: [scaffold::outbox::Handler; 2] = [
    scaffold::outbox::Handler::in_database::<HoldTurn>(),
    scaffold::outbox::Handler::outside::<AfterStop>(),
];

#[tokio::test]
async fn a_stop_while_a_claim_waits_for_the_turn_claims_nothing_more() {
    let (test_database, client) = setup().await;
    create_slept(&client).await;
    let database = database_on(test_database.url());
    let worker = Worker::start(&HOLD_AND_AFTER_STOP, test_database.url(), database.clone(), HOUR);
    until_listening(&client, 1).await;

    send(&database, &HoldTurn).await;
    until("the in-database handler holding the turn", async || {
        (HOLD_TURN_STARTED.load(std::sync::atomic::Ordering::SeqCst) == 1).then_some(())
    })
    .await;

    let waiting = send(&database, &AfterStop).await;
    tokio::time::sleep(QUIET).await;
    worker.stop().await;

    assert_eq!(AFTER_STOP_CALLS.load(std::sync::atomic::Ordering::SeqCst), 0);
    let remaining = rows(&client).await;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, waiting.to_string());
    assert_eq!((remaining[0].attempts, remaining[0].claimed), (0, false));
}

static LAPSED_GATE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct Lapsed;

impl scaffold::outbox::Message for Lapsed {
    const ADDRESS: scaffold::outbox::Address = scaffold::outbox::Address::new("lapsed");
    const KIND: scaffold::outbox::Kind = scaffold::outbox::Kind::Lasting;
    const CONCURRENCY: scaffold::outbox::Concurrency = scaffold::outbox::Concurrency::concurrent(1);
}

impl scaffold::outbox::Outside for Lapsed {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    async fn handle(
        _: scaffold::outbox::Context,
        _: scaffold::outbox::MessageId,
        _: Self,
    ) -> Result<(), scaffold::outbox::Error> {
        LAPSED_GATE.acquire().await?.forget();
        Ok(())
    }
}

static LAPSED_AND_PING: [scaffold::outbox::Handler; 2] =
    [scaffold::outbox::Handler::outside::<Lapsed>(), scaffold::outbox::Handler::outside::<Ping>()];

#[tokio::test]
async fn a_backlog_of_lapsed_claims_is_released_whole_before_the_next_poll() {
    let (test_database, client) = setup().await;
    let released_max = usize::from(database::queries::outbox::RELEASED_MAX.get());
    let backlog = released_max + 1;
    let lapsed = format!(
        "INSERT INTO outbox (
           address, payload, created_at, attempts, available_at, claim, tries_max,
           pause_first_ms, pause_max_ms, revivals, kind, concurrency
         ) SELECT 'lapsed', 'null', now() - INTERVAL '1 second', 1, now() - INTERVAL '1 second',
             uuidv7(), 12, 1000, 600000, 0, 'lasting', 'concurrent'
         FROM generate_series(1, {backlog})"
    );
    client.batch_execute(&lapsed).await.unwrap();
    let database = database_on(test_database.url());
    let Worker { guard, running } =
        Worker::start(&LAPSED_AND_PING, test_database.url(), database.clone(), HOUR);
    let released = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let current = rows(&client).await;
            if current.iter().filter(|row| row.claimed).count() == 1 {
                return current;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    drop(guard);
    LAPSED_GATE.add_permits(1);
    tokio::time::timeout(WAIT_MAX, running).await.unwrap().unwrap().unwrap();

    assert_eq!(released.len(), backlog);
    let error = Some("the claim of its try lapsed, as its worker died or ran past it");
    assert!(
        released.iter().all(|row| row.last_error.as_deref() == error),
        "a lapsed claim wasn't released: {released:?}"
    );
    let remaining = rows(&client).await;
    assert_eq!(remaining.len(), released_max);
    assert!(remaining.iter().all(|row| !row.claimed && row.attempts == 1), "{remaining:?}");
}
