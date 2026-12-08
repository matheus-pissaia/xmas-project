const LEADING: &str = " leading";
const STOPPED: &str = "the leader's tasks stopped, so its lock goes";

const PENDING_FOR: std::time::Duration = std::time::Duration::from_secs(1);

async fn look(database_url: &str) -> tokio_postgres::Client {
    let (client, connection) =
        tokio_postgres::connect(database_url, tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    client
}

const LOCKS: &str = "locktype = 'advisory' AND classid = 1396916550 AND objid IN (1, 2) \
                     AND objsubid = 1";

async fn advisory(client: &tokio_postgres::Client) -> (i64, i64) {
    let row = client
        .query_one(
            &format!(
                "SELECT count(*) FILTER (WHERE granted), count(*) FILTER (WHERE NOT granted)
                 FROM pg_locks
                 WHERE {LOCKS} AND database = (
                   SELECT oid FROM pg_database WHERE datname = current_database()
                 )"
            ),
            &[],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

async fn until_advisory(client: &tokio_postgres::Client, expected: (i64, i64)) {
    let waited = tokio::time::timeout(crate::WAIT_MAX, async {
        while advisory(client).await != expected {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    });
    let found = || async { advisory(client).await };
    assert!(waited.await.is_ok(), "{:?}, where {expected:?} was waited for", found().await);
}

fn migrations_run(stdout: &str) -> Vec<String> {
    let versions = stdout.lines().filter_map(|line| {
        let (_, after) = line.split_once(" migration run version=")?;
        Some(after.trim().to_owned())
    });
    versions.collect()
}

fn written_at(line: &str) -> &str {
    line.split_whitespace().next().unwrap()
}

async fn leader_and_standby(
    name: &str,
    database_url: &str,
    environment: &[(&str, &str)],
    look: &tokio_postgres::Client,
) -> (crate::booted::Booted, crate::booted::Booted) {
    leader_and_standby_apart(name, database_url, environment, environment, look).await
}

async fn leader_and_standby_apart(
    name: &str,
    database_url: &str,
    leader_environment: &[(&str, &str)],
    standby_environment: &[(&str, &str)],
    look: &tokio_postgres::Client,
) -> (crate::booted::Booted, crate::booted::Booted) {
    let leader =
        crate::booted::Booted::start(&format!("{name}_leader"), database_url, leader_environment)
            .await;
    leader.line(LEADING).await;
    let standby =
        crate::booted::Booted::start(&format!("{name}_standby"), database_url, standby_environment)
            .await;
    until_advisory(look, (1, 1)).await;
    (leader, standby)
}

async fn end_the_session(look: &tokio_postgres::Client, granted: bool) {
    let ended = look
        .query_one(
            &format!(
                "SELECT pg_terminate_backend(pid) FROM pg_locks
                 WHERE {LOCKS} AND granted = $1 AND database = (
                   SELECT oid FROM pg_database WHERE datname = current_database()
                 )"
            ),
            &[&granted],
        )
        .await
        .unwrap();
    assert!(ended.get::<_, bool>(0));
}

#[tokio::test]
async fn two_that_boot_together_on_an_empty_database_both_get_ready_and_each_migration_ran_once() {
    let test_database = database::testing::empty_test_database().await;
    let (first, second) = tokio::join!(
        crate::booted::Booted::start("boot_together_first", test_database.url(), &[]),
        crate::booted::Booted::start("boot_together_second", test_database.url(), &[]),
    );

    let (first, second) = tokio::join!(first.terminate(), second.terminate());
    first.well();
    second.well();
    let (first, second) = (migrations_run(&first.stdout), migrations_run(&second.stdout));
    let recorded: Vec<String> = look(test_database.url())
        .await
        .query("SELECT version FROM __diesel_schema_migrations ORDER BY version", &[])
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_ne!(recorded.len(), 0);
    assert!(
        (first == recorded && second.is_empty()) || (first.is_empty() && second == recorded),
        "{first:?} and {second:?}, where {recorded:?} ran"
    );
}

#[tokio::test]
async fn one_that_boots_while_another_holds_the_migrations_lock_waits_then_runs_none() {
    let test_database = database::testing::test_database().await;
    let look = look(test_database.url()).await;
    let held = crate::hold(test_database.url(), database_runtime::lock::Lock::Migrations).await;

    let url = test_database.url().to_owned();
    let mut booting =
        tokio::spawn(
            async move { crate::booted::Booted::start("waits_to_migrate", &url, &[]).await },
        );
    until_advisory(&look, (1, 1)).await;
    assert!(
        tokio::time::timeout(PENDING_FOR, &mut booting).await.is_err(),
        "ready while the lock was held"
    );

    drop(held);
    let booted = booting.await.unwrap();
    let ended = booted.terminate().await;
    ended.well();
    assert_eq!(migrations_run(&ended.stdout), Vec::<String>::new());
    assert!(ended.stdout.contains(" migrated count=0\n"), "{}", ended.stdout);
}

#[tokio::test]
async fn one_that_cant_take_the_migrations_lock_before_its_deadline_exits_1() {
    let test_database = database::testing::test_database().await;
    let _held = crate::hold(test_database.url(), database_runtime::lock::Lock::Migrations).await;
    let directory = crate::directory("cant_take_the_migrations_lock");
    let environment = [
        ("GRPC_SOCKET", "127.0.0.1:0"),
        ("REST_SOCKET", "127.0.0.1:0"),
        crate::ADMIN_SOCKET,
        crate::ADMIN_SLOTS,
        crate::ERROR_FLOOR,
        crate::TRUSTED,
        crate::RELYING_PARTY_ID,
        crate::ORIGIN,
        ("DATABASE_URL", test_database.url()),
        crate::SENSITIVE,
        crate::REGULAR,
        crate::TOTP,
        crate::ADMIN_LOG,
        crate::BLIND_INDEX,
        crate::LOG,
        crate::VERSION,
        ("DRAIN_SECONDS", "0"),
        ("MIGRATE_WAIT_SECONDS", "1"),
    ];

    let started = tokio::time::Instant::now();
    let output =
        tokio::time::timeout(crate::WAIT_MAX, crate::binary(&directory, &environment).output())
            .await
            .unwrap();
    let output = output.unwrap();
    let took = started.elapsed();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{}: {stdout}", output.status);
    assert!(took >= std::time::Duration::from_secs(1), "{took:?}");
    let line = "stopped error=MIGRATE_WAIT_SECONDS=1: the migrations' lock was held for all of it";
    assert!(stdout.contains(line), "{stdout}");
    assert!(!stdout.contains("listening"), "{stdout}");
    assert_eq!(output.stderr, b"");
}

#[tokio::test]
async fn of_two_that_run_one_holds_the_leaders_lock_and_both_are_ready() {
    let test_database = database::testing::test_database().await;
    let look = look(test_database.url()).await;
    let (leader, standby) = leader_and_standby("two_run", test_database.url(), &[], &look).await;

    for booted in [&leader, &standby] {
        let ready = crate::booted::rest(booted.rest_address, "GET", "/readyz", &[], "").await;
        assert!(ready.starts_with("HTTP/1.1 200 OK\r\n"), "{ready}");
    }
    assert_eq!(advisory(&look).await, (1, 1));

    let standby = standby.terminate().await;
    let leader = leader.terminate().await;
    leader.well();
    standby.well();
    assert!(!standby.stdout.contains(LEADING), "{}", standby.stdout);
}

#[tokio::test]
async fn at_sigterm_to_the_leader_the_standby_takes_the_lock_once_the_leaders_tasks_stopped() {
    let test_database = database::testing::test_database().await;
    let look = look(test_database.url()).await;
    let (leader, standby) = leader_and_standby("handover", test_database.url(), &[], &look).await;

    let ended = leader.terminate().await;
    ended.well();
    let took_over = standby.line(LEADING).await;
    let stopped = crate::line_of(&ended.stdout, STOPPED);
    assert!(written_at(stopped) < written_at(&took_over), "{stopped}\n{took_over}");
    until_advisory(&look, (1, 0)).await;

    standby.terminate().await.well();
}

#[tokio::test]
async fn at_sigterm_to_a_standby_it_exits_within_the_drain_window_and_never_takes_the_lock() {
    let drain = std::time::Duration::from_secs(2);
    let test_database = database::testing::test_database().await;
    let look = look(test_database.url()).await;
    let standby_environment = [("DRAIN_SECONDS", "2")];
    let (leader, mut standby) =
        leader_and_standby_apart("standby", test_database.url(), &[], &standby_environment, &look)
            .await;

    let signalled = standby.signal("TERM").await;
    standby.line(" draining").await;
    leader.terminate().await.well();
    until_advisory(&look, (0, 0)).await;
    assert!(standby.runs(), "exited after {:?}", signalled.elapsed());

    let ended = standby.ended(signalled).await;
    ended.well();
    assert!(ended.took >= drain, "{:?}", ended.took);
    assert!(ended.took < drain + std::time::Duration::from_secs(2), "{:?}", ended.took);
    assert!(!ended.stdout.contains(LEADING), "{}", ended.stdout);
}

#[tokio::test]
async fn a_leader_whose_session_ends_stops_its_tasks_and_exits_1() {
    let test_database = database::testing::test_database().await;
    let look = look(test_database.url()).await;
    let (leader, standby) =
        leader_and_standby("session_ends", test_database.url(), &[], &look).await;

    end_the_session(&look, true).await;
    standby.line(LEADING).await;
    let ended = leader.ended(tokio::time::Instant::now()).await;
    assert_eq!(ended.status.code(), Some(1), "{}: {}", ended.status, ended.stdout);
    crate::line_of(&ended.stdout, STOPPED);
    let stopped = crate::line_of(&ended.stdout, "stopped error=leader: the session that held");
    assert!(stopped.contains(" ERROR "), "{stopped}");
    until_advisory(&look, (1, 0)).await;

    standby.terminate().await.well();
}

#[tokio::test]
async fn a_standby_whose_wait_fails_waits_again() {
    let test_database = database::testing::test_database().await;
    let look = look(test_database.url()).await;
    let (leader, standby) = leader_and_standby("wait_fails", test_database.url(), &[], &look).await;

    end_the_session(&look, false).await;
    let failed = standby.line("no wait for the leader's lock").await;
    assert!(failed.contains(" WARN ") && failed.contains(" retry_seconds=5"), "{failed}");
    until_advisory(&look, (1, 0)).await;
    until_advisory(&look, (1, 1)).await;
    let ready = crate::booted::rest(standby.rest_address, "GET", "/readyz", &[], "").await;
    assert!(ready.starts_with("HTTP/1.1 200 OK\r\n"), "{ready}");

    let standby = standby.terminate().await;
    let leader = leader.terminate().await;
    leader.well();
    standby.well();
    assert!(!standby.stdout.contains(LEADING), "{}", standby.stdout);
}

#[tokio::test]
async fn at_sigkill_to_the_leader_the_standby_takes_the_lock_once_the_server_sees_it_gone() {
    let test_database = database::testing::test_database().await;
    let look = look(test_database.url()).await;
    let (leader, standby) = leader_and_standby("killed", test_database.url(), &[], &look).await;

    let killed = leader.signal("KILL").await;
    let ended = leader.ended(killed).await;
    assert_eq!(ended.status.code(), None, "{}", ended.status);
    assert!(!ended.stdout.contains(STOPPED), "{}", ended.stdout);
    standby.line(LEADING).await;
    until_advisory(&look, (1, 0)).await;

    standby.terminate().await.well();
}

#[tokio::test]
async fn the_gauges_come_from_the_leader_alone() {
    let test_database = database::testing::test_database().await;
    let maker = crate::booted::Booted::start("gauge_maker", test_database.url(), &[]).await;
    let created = crate::booted::rest(
        maker.rest_address,
        "POST",
        "/samples",
        &[],
        &crate::booted::sample_json("a"),
    )
    .await;
    assert!(created.starts_with("HTTP/1.1 201 Created\r\n"), "{created}");
    maker.terminate().await.well();

    let collector = crate::collector::Collector::start().await;
    let endpoint = collector.endpoint();
    let environment = [("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str())];
    let look = look(test_database.url()).await;
    let messages = "DELETE FROM outbox;
                    INSERT INTO outbox (
                      address, payload, created_at, attempts, available_at, last_error, dead_at,
                      expires_at, expired_at, tries_max, pause_first_ms, pause_max_ms, revivals,
                      kind, concurrency
                    ) VALUES
                      ('sample-created', '{}', now(), 0, now() + INTERVAL '1 day', NULL, NULL, NULL,
                       NULL, 12, 1000, 600000, 0, 'lasting', 'concurrent'),
                      ('sample-created', '{}', now(), 12, now(), 'refused', now(), NULL, NULL, 12,
                       1000, 600000, 0, 'lasting', 'concurrent'),
                      ('sample-created', '{}', now(), 0, now(), NULL, NULL,
                       now() + INTERVAL '1 second', now() + INTERVAL '1 second', 12, 1000, 600000,
                       0, 'expiring', 'concurrent'),
                      ('a-removed-message', '{}', now(), 0, now(), NULL, NULL, NULL, NULL, 12,
                       1000, 600000, 0, 'lasting', 'concurrent')";
    look.batch_execute(messages).await.unwrap();
    let (leader, standby) =
        leader_and_standby("gauge", test_database.url(), &environment, &look).await;
    let listed = crate::booted::rest(standby.rest_address, "GET", "/samples", &[], "").await;
    assert!(listed.starts_with("HTTP/1.1 200 OK\r\n"), "{listed}");
    standby.terminate().await.well();
    leader.terminate().await.well();

    let instance = |resource: &opentelemetry_proto::tonic::resource::v1::Resource| {
        crate::collector::attribute(&resource.attributes, "service.instance.id")
    };
    let logs = collector.logs();
    let leading = logs.iter().find(|(_, record)| crate::collector::body(record) == "leading");
    let leader_instance = instance(&leading.unwrap().0).unwrap();
    let metrics = collector.metrics();
    let instances: Vec<_> = metrics.iter().filter_map(|(resource, _)| instance(resource)).collect();
    assert!(instances.iter().any(|exported| *exported != leader_instance), "{instances:?}");

    let last_points = |name: &str, keys: &[&str]| {
        let gauges: Vec<_> = metrics.iter().filter(|(_, metric)| metric.name == name).collect();
        assert_ne!(gauges.len(), 0, "{name}: {metrics:?}");
        for (resource, _) in &gauges {
            assert_eq!(instance(resource).as_deref(), Some(leader_instance.as_str()), "{name}");
        }
        let (_, last) = gauges.last().unwrap();
        let Some(opentelemetry_proto::tonic::metrics::v1::metric::Data::Gauge(gauge)) = &last.data
        else {
            panic!("{last:?}")
        };
        let mut points: Vec<(Vec<String>, i64)> = gauge
            .data_points
            .iter()
            .map(|point| {
                let attribute = |key| crate::collector::attribute(&point.attributes, key).unwrap();
                let Some(opentelemetry_proto::tonic::metrics::v1::number_data_point::Value::AsInt(
                    count,
                )) = point.value
                else {
                    panic!("{point:?}")
                };
                (keys.iter().copied().map(attribute).collect(), count)
            })
            .collect();
        points.sort();
        points
    };
    let samples = last_points("scaffold.samples", &["sample.state"]);
    assert_eq!(samples, [(vec!["active".to_owned()], 1), (vec!["archived".to_owned()], 0)]);
    let outbox = last_points("scaffold.outbox", &["message.state", "message.address"]);
    let each = [
        ("dead", "sample-created", 1),
        ("expired", "sample-created", 1),
        ("unhandled", "a-removed-message", 1),
        ("waiting", "sample-created", 1),
    ];
    let each =
        each.map(|(state, address, count)| (vec![state.to_owned(), address.to_owned()], count));
    assert_eq!(outbox, each);
}
