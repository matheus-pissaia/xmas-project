const WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(10);

const PENDING_FOR: std::time::Duration = std::time::Duration::from_millis(500);

const DEFERRABLE_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(30);

fn locks(
    url: &str,
) -> Result<(database_runtime::Sessions, database_runtime::Closer), database_runtime::BuildError> {
    let url: database_runtime::Url = url.parse()?;
    Ok(database_runtime::Sessions::new(&url))
}

async fn connect(url: &str) -> Result<tokio_postgres::Client, tokio_postgres::Error> {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls).await?;
    tokio::spawn(connection);
    Ok(client)
}

async fn advisory(client: &tokio_postgres::Client) -> Result<(i64, i64), tokio_postgres::Error> {
    let row = client
        .query_one(
            "SELECT count(*) FILTER (WHERE granted), count(*) FILTER (WHERE NOT granted)
             FROM pg_locks
             WHERE locktype = 'advisory' AND database = (
               SELECT oid FROM pg_database WHERE datname = current_database()
             )",
            &[],
        )
        .await?;
    Ok((row.try_get(0)?, row.try_get(1)?))
}

async fn until_advisory(
    client: &tokio_postgres::Client,
    expected: (i64, i64),
) -> Result<(), tokio_postgres::Error> {
    let waited = tokio::time::timeout(WAIT_MAX, async {
        while advisory(client).await? != expected {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Ok(())
    });
    match waited.await {
        Ok(waited) => waited,
        Err(_elapsed) => {
            let found = advisory(client).await?;
            assert_eq!(found, expected, "after {WAIT_MAX:?}");
            Ok(())
        },
    }
}

#[tokio::test]
async fn a_lock_waits_while_another_session_holds_it_and_is_taken_once_that_goes() {
    let test_database = database_runtime::testing::test_database().await;
    let (database, _close) = locks(test_database.url()).unwrap();
    let observer = connect(test_database.url()).await.unwrap();
    let held = database.acquire(database_runtime::lock::Lock::Leader).await.unwrap();
    assert_eq!(advisory(&observer).await.unwrap(), (1, 0));

    let waiter = database.clone();
    let mut waiting =
        tokio::spawn(async move { waiter.acquire(database_runtime::lock::Lock::Leader).await });
    assert!(tokio::time::timeout(PENDING_FOR, &mut waiting).await.is_err());
    assert_eq!(advisory(&observer).await.unwrap(), (1, 1));

    drop(held);
    let _next = tokio::time::timeout(WAIT_MAX, waiting).await.unwrap().unwrap().unwrap();
    assert_eq!(advisory(&observer).await.unwrap(), (1, 0));
}

#[tokio::test]
async fn a_wait_for_a_lock_holds_no_serializable_transaction_open() {
    let test_database = database_runtime::testing::test_database().await;
    let (database, _close) = locks(test_database.url()).unwrap();
    let observer = connect(test_database.url()).await.unwrap();
    let _held = database.acquire(database_runtime::lock::Lock::Leader).await.unwrap();
    let waiter = database.clone();
    let _waiting =
        tokio::spawn(async move { waiter.acquire(database_runtime::lock::Lock::Leader).await });
    until_advisory(&observer, (1, 1)).await.unwrap();

    let deferrable = observer
        .batch_execute("BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY DEFERRABLE; SELECT 1; COMMIT");
    let started = tokio::time::timeout(DEFERRABLE_WAIT_MAX, deferrable).await;
    started.expect("a serializable transaction stayed open, as a wait's would").unwrap();
    assert_eq!(advisory(&observer).await.unwrap(), (1, 1), "the wait went on");
}

#[tokio::test]
async fn each_lock_is_its_own() {
    let test_database = database_runtime::testing::test_database().await;
    let (database, _close) = locks(test_database.url()).unwrap();
    let observer = connect(test_database.url()).await.unwrap();

    let migrate = database.acquire(database_runtime::lock::Lock::Migrations).await.unwrap();
    let leader =
        tokio::time::timeout(WAIT_MAX, database.acquire(database_runtime::lock::Lock::Leader))
            .await;
    let leader = leader.unwrap().unwrap();
    assert_eq!(advisory(&observer).await.unwrap(), (2, 0));

    drop((migrate, leader));
    until_advisory(&observer, (0, 0)).await.unwrap();
}

#[tokio::test]
async fn a_dropped_wait_leaves_no_session_waiting() {
    let test_database = database_runtime::testing::test_database().await;
    let (database, _close) = locks(test_database.url()).unwrap();
    let observer = connect(test_database.url()).await.unwrap();
    let held = database.acquire(database_runtime::lock::Lock::Leader).await.unwrap();

    let given_up =
        tokio::time::timeout(PENDING_FOR, database.acquire(database_runtime::lock::Lock::Leader))
            .await;
    assert!(given_up.is_err());
    until_advisory(&observer, (1, 0)).await.unwrap();

    drop(held);
    until_advisory(&observer, (0, 0)).await.unwrap();
    let _next =
        tokio::time::timeout(WAIT_MAX, database.acquire(database_runtime::lock::Lock::Leader))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(advisory(&observer).await.unwrap(), (1, 0));
}

#[tokio::test]
async fn no_limit_that_the_database_sets_ends_a_wait_or_a_held_lock() {
    let test_database = database_runtime::testing::test_database().await;
    let admin = connect(test_database.url()).await.unwrap();
    admin
        .batch_execute(
            "DO $$
             DECLARE setting text;
             BEGIN
               FOREACH setting IN ARRAY ARRAY[
                 'statement_timeout', 'lock_timeout', 'transaction_timeout', 'idle_session_timeout'
               ] LOOP
                 EXECUTE format(
                   'ALTER DATABASE %I SET %I = %L', current_database(), setting, '100ms'
                 );
               END LOOP;
             END $$",
        )
        .await
        .unwrap();
    let (database, _close) = locks(test_database.url()).unwrap();
    let mut held = database.acquire(database_runtime::lock::Lock::Leader).await.unwrap();

    let waiter = database.clone();
    let mut waiting =
        tokio::spawn(async move { waiter.acquire(database_runtime::lock::Lock::Leader).await });
    assert!(tokio::time::timeout(PENDING_FOR, held.lost()).await.is_err());
    assert!(tokio::time::timeout(PENDING_FOR, &mut waiting).await.is_err());

    drop(held);
    let _next = tokio::time::timeout(WAIT_MAX, waiting).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn a_held_lock_sees_its_session_end() {
    let test_database = database_runtime::testing::test_database().await;
    let (database, _close) = locks(test_database.url()).unwrap();
    let observer = connect(test_database.url()).await.unwrap();
    let mut held = database.acquire(database_runtime::lock::Lock::Leader).await.unwrap();
    assert!(tokio::time::timeout(PENDING_FOR, held.lost()).await.is_err());

    let ended = observer
        .query_one(
            "SELECT pg_terminate_backend(pid) FROM pg_locks
             WHERE locktype = 'advisory' AND granted AND database = (
               SELECT oid FROM pg_database WHERE datname = current_database()
             )",
            &[],
        )
        .await
        .unwrap();
    assert!(ended.get::<_, bool>(0));

    let lost = tokio::time::timeout(WAIT_MAX, held.lost()).await.unwrap();
    assert!(lost.to_string().starts_with("the session that held the lock ended"), "{lost}");
    let _next =
        tokio::time::timeout(WAIT_MAX, database.acquire(database_runtime::lock::Lock::Leader))
            .await
            .unwrap()
            .unwrap();
}

#[tokio::test]
async fn the_migrations_run_once_under_their_lock_which_goes_with_them() {
    let test_database = database_runtime::testing::empty_test_database().await;
    let (database, _close) = locks(test_database.url()).unwrap();
    let observer = connect(test_database.url()).await.unwrap();

    let migrate = database.acquire(database_runtime::lock::Lock::Migrations).await.unwrap();
    let ran = migrate.migrate().await.unwrap();
    assert_ne!(ran.len(), 0);
    let recorded: Vec<String> = observer
        .query("SELECT version FROM __diesel_schema_migrations ORDER BY version", &[])
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(recorded, ran);
    until_advisory(&observer, (0, 0)).await.unwrap();

    let again = database.acquire(database_runtime::lock::Lock::Migrations).await.unwrap();
    assert_eq!(again.migrate().await.unwrap(), Vec::<String>::new());
}

#[tokio::test]
async fn each_migration_runs_serializable_on_the_session_that_waited_read_committed() {
    let test_database = database_runtime::testing::empty_test_database().await;
    let (database, _close) = locks(test_database.url()).unwrap();
    let observer = connect(test_database.url()).await.unwrap();
    observer
        .batch_execute(
            "CREATE TABLE isolations (isolation text NOT NULL);
             CREATE FUNCTION keep_isolation() RETURNS event_trigger LANGUAGE plpgsql AS $$
               BEGIN
                 INSERT INTO isolations VALUES (current_setting('transaction_isolation'));
               END $$;
             CREATE EVENT TRIGGER keep_isolation ON ddl_command_end
               EXECUTE FUNCTION keep_isolation();",
        )
        .await
        .unwrap();

    let migrate = database.acquire(database_runtime::lock::Lock::Migrations).await.unwrap();
    assert_ne!(migrate.migrate().await.unwrap().len(), 0);
    let isolations: Vec<String> = observer
        .query("SELECT DISTINCT isolation FROM isolations", &[])
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(isolations, ["serializable"]);
}

#[tokio::test]
async fn the_pending_migrations_are_those_that_the_migrations_run() {
    let test_database = database_runtime::testing::empty_test_database().await;
    let (database, _close) = locks(test_database.url()).unwrap();

    let pending = database.pending_migrations().await.unwrap();

    let client = connect(test_database.url()).await.unwrap();
    let table = "SELECT to_regclass('__diesel_schema_migrations')::text";
    let table: Option<String> = client.query_one(table, &[]).await.unwrap().get(0);
    assert_eq!(table, None);
    let migrate = database.acquire(database_runtime::lock::Lock::Migrations).await.unwrap();
    let ran = migrate.migrate().await.unwrap();
    assert_ne!(ran.len(), 0);
    assert_eq!(pending, ran);
    assert_eq!(database.pending_migrations().await.unwrap(), Vec::<String>::new());
}

#[tokio::test]
async fn the_template_leaves_no_migration_to_run() {
    let test_database = database_runtime::testing::test_database().await;
    let (database, _close) = locks(test_database.url()).unwrap();
    let migrate = database.acquire(database_runtime::lock::Lock::Migrations).await.unwrap();
    assert_eq!(migrate.migrate().await.unwrap(), Vec::<String>::new());
}

#[tokio::test]
#[should_panic = "the migrations run under their own lock"]
async fn the_migrations_run_only_under_their_lock() {
    let test_database = database_runtime::testing::test_database().await;
    let (database, _close) = locks(test_database.url()).unwrap();
    let leader = database.acquire(database_runtime::lock::Lock::Leader).await.unwrap();
    let _unreached = leader.migrate().await;
}

#[tokio::test]
async fn a_lock_on_no_server_fails_to_connect() {
    let (database, _close) = locks("postgres://scaffold@127.0.0.1:1/scaffold").unwrap();
    let failed = database.acquire(database_runtime::lock::Lock::Leader).await;
    let Err(error) = failed else { panic!("a lock on no server") };
    assert!(matches!(error, database_runtime::lock::Error::Connect(_)), "{error:?}");
}

#[tokio::test]
async fn closed_sessions_refuse_new_locks_migrations_and_capacity_checks() {
    let test_database = database_runtime::testing::test_database().await;
    let (sessions, closer) = database_runtime::Sessions::new(test_database.database_url());
    assert!(sessions.usable_connections().await.unwrap() > 0);
    closer.close();

    assert!(matches!(
        sessions.acquire(database_runtime::lock::Lock::Leader).await,
        Err(database_runtime::lock::Error::Closed)
    ));
    assert!(matches!(
        sessions.listen(database_runtime::listen::Channel::Outbox).await,
        Err(database_runtime::listen::Error::Closed)
    ));
    assert!(matches!(
        sessions.usable_connections().await,
        Err(database_runtime::lock::Error::Closed)
    ));
    let pending = sessions.pending_migrations().await.unwrap_err().to_string();
    assert!(pending.contains("closed"), "{pending}");
}

#[tokio::test]
async fn usable_connections_uses_the_session_role_even_after_set_role() {
    let test_database = database_runtime::testing::test_database().await;
    let admin = connect(test_database.url()).await.unwrap();
    let database_name: String =
        admin.query_one("SELECT current_database()", &[]).await.unwrap().get(0);
    let login = format!("{database_name}_login");
    let switched = format!("{database_name}_switched");
    admin
        .batch_execute(&format!(
            "CREATE ROLE {login} LOGIN NOINHERIT CONNECTION LIMIT 12;
             CREATE ROLE {switched} NOLOGIN CONNECTION LIMIT 50;
             GRANT {switched} TO {login};
             ALTER ROLE {login} SET role = {switched};"
        ))
        .await
        .unwrap();

    let url = test_database.url();
    let rest = url.strip_prefix("postgres://postgres@").unwrap();
    let login_url = format!("postgres://{login}@{rest}");
    let (sessions, closer) = locks(&login_url).unwrap();
    let usable = sessions.usable_connections().await;
    closer.close();

    admin.batch_execute(&format!("DROP ROLE {login}, {switched}")).await.unwrap();
    assert_eq!(usable.unwrap(), 12);
}
