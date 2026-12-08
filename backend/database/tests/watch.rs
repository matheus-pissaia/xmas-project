#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

const WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(30);

const POLL_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);

async fn setup() -> Result<
    (
        database::testing::TestDatabase,
        tokio_postgres::Client,
        database_runtime::Database,
        database_runtime::Sessions,
    ),
    Box<dyn std::error::Error>,
> {
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await?;
    tokio::spawn(connection);
    client.batch_execute("SET default_transaction_isolation = 'read committed'").await?;
    let (database, _close_pool) = database_runtime::Database::build_with_budgeting(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
        database::Budgeting::WhenScoped,
    );
    let (sessions, _close_sessions) = database_runtime::Sessions::new(test_database.database_url());
    Ok((test_database, client, database, sessions))
}

async fn notify(
    database: &database_runtime::Database,
    payloads: &[&str],
) -> Result<(), database::Error> {
    let written = database.write(async |connection| {
        for payload in payloads {
            let channel = database::listen::Channel::Watch;
            database::listen::notify(connection, channel, payload).await?;
        }
        Ok(())
    });
    written.await
}

#[tokio::test]
async fn a_write_that_commits_notifies_its_payload_and_one_rolled_back_nothing() {
    let (_database, _client, database, sessions) = setup().await.unwrap();
    let mut listener = sessions.listen(database::listen::Channel::Watch).await.unwrap();

    notify(&database, &["sample first"]).await.unwrap();
    let heard = tokio::time::timeout(WAIT_MAX, listener.next()).await.unwrap().unwrap();
    assert_eq!(heard, "sample first");

    let rolled_back = database.write(async |connection| {
        let channel = database::listen::Channel::Watch;
        database::listen::notify(connection, channel, "sample rolled-back").await?;
        let found = database::Found::Exactly(0);
        Err::<(), _>(database::Error::RowCount { expected: 1..=1, found })
    });
    assert!(matches!(rolled_back.await, Err(database::Error::RowCount { .. })));

    notify(&database, &["sample second", "sample third"]).await.unwrap();
    let mut heard = Vec::new();
    for _ in 0..2 {
        heard.push(tokio::time::timeout(WAIT_MAX, listener.next()).await.unwrap().unwrap());
    }
    assert_eq!(heard, ["sample second", "sample third"]);
}

#[tokio::test]
async fn a_notification_that_came_already_is_given_without_a_wait() {
    let (_database, _client, database, sessions) = setup().await.unwrap();
    let mut listener = sessions.listen(database::listen::Channel::Watch).await.unwrap();
    assert!(listener.try_next().is_none());

    notify(&database, &["sample first"]).await.unwrap();
    notify(&database, &["sample second"]).await.unwrap();
    tokio::time::timeout(WAIT_MAX, listener.notified()).await.unwrap().unwrap();
    let given = tokio::time::timeout(WAIT_MAX, async {
        loop {
            if let Some(given) = listener.try_next() {
                return given;
            }
            tokio::time::sleep(POLL_PAUSE).await;
        }
    });
    let given = given.await.expect("try_next gave no notification in time");
    assert_eq!(given.unwrap(), "sample second");
    assert!(listener.try_next().is_none());

    notify(&database, &["sample third"]).await.unwrap();
    notify(&database, &["sample fourth"]).await.unwrap();
    let mut drained = 0;
    let waited = tokio::time::timeout(WAIT_MAX, async {
        loop {
            drained += listener.drain().unwrap();
            if drained >= 2 {
                return;
            }
            tokio::time::sleep(POLL_PAUSE).await;
        }
    });
    let waited = waited.await;
    assert!(waited.is_ok(), "drained {drained} of 2 notifications in time");
    assert_eq!(drained, 2);
    assert_eq!(listener.drain().unwrap(), 0);
}

#[tokio::test]
async fn a_watch_listener_is_named_and_its_end_is_given() {
    let (_database, client, _database_pool, sessions) = setup().await.unwrap();
    let mut listener = sessions.listen(database::listen::Channel::Watch).await.unwrap();
    let ended = client
        .query_one(
            "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
             WHERE application_name = 'watch listener' AND datname = current_database()",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(ended.get::<_, i64>(0), 1);
    let next = tokio::time::timeout(WAIT_MAX, listener.next()).await.unwrap();
    let ended = next.unwrap_err().to_string();
    assert!(ended.starts_with("the session that listened ended"), "{ended}");
    assert_eq!(database::listen::Channel::Watch.name(), "watch");
}
