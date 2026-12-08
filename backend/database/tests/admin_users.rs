#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

const NOW_NANOSECONDS: i128 = 1_762_600_000_123_456_000;

fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp_nanos(NOW_NANOSECONDS)
        .unwrap_or_else(|error| unreachable!("a time of 2026: {error}"))
}

async fn setup()
-> Result<(database::testing::TestDatabase, database_runtime::Database), database::BuildError> {
    let test_database = database::testing::test_database().await;
    let (database, _close) = database_runtime::Database::build_with_clock(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
        std::sync::Arc::new(now),
        database::Budgeting::WhenScoped,
    );
    Ok((test_database, database))
}

fn tag(email: &str) -> database::queries::admin_users::EmailBlindIndex {
    database::queries::admin_users::EmailBlindIndex::generate(
        &blind_index::testing::indexes(),
        email,
    )
}

async fn create(
    database: &database_runtime::Database,
    email: &str,
) -> Result<
    Result<database::queries::admin_users::Created, database::Error>,
    Box<dyn std::error::Error>,
> {
    let parsed = database::queries::admin_users::Email::try_from(email.to_owned())?;
    let sealed = database::queries::admin_users::SealedEmail::seal(
        &seal::testing::cipher(),
        &blind_index::testing::indexes(),
        &parsed,
    )?;
    let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
    let hash = hasher.slot()?.hash(&password::Password::generate()?)?;
    let host =
        database::queries::admin_users::Host::try_from("scaffold-7d9f8b6c4-x2k8q".to_owned())?;
    let created = database.write(async move |connection| {
        database::queries::admin_users::create(connection, &sealed, &hash, &host).await
    });
    Ok(created.await)
}

async fn exists(
    database: &database_runtime::Database,
    email: &str,
) -> Result<bool, database::Error> {
    let tag = tag(email);
    database
        .read(async move |connection| {
            database::queries::admin_users::exists_by_email_blind_index(connection, &tag).await
        })
        .await
}

#[tokio::test]
async fn an_admin_is_stored_at_the_transaction_s_time_and_found_by_its_email_s_tag() {
    let (_test_database, database) = setup().await.unwrap();
    assert!(!exists(&database, "admin@example.com").await.unwrap());

    let created = create(&database, "admin@example.com").await.unwrap().unwrap();

    assert_eq!(created.created_at, now());
    let (seconds, nanoseconds) = created.public_id.get_timestamp().unwrap().to_unix();
    assert_eq!((seconds, nanoseconds / 1_000_000), (1_762_600_000, 123));
    assert!(exists(&database, "admin@example.com").await.unwrap());
    assert!(exists(&database, "ADMIN@example.com").await.unwrap());
    assert!(!exists(&database, "other@example.com").await.unwrap());
}

#[tokio::test]
async fn a_second_admin_of_one_email_s_tag_is_refused() {
    let (_test_database, database) = setup().await.unwrap();
    create(&database, "admin@example.com").await.unwrap().unwrap();

    let refused = create(&database, "Admin@Example.com").await.unwrap().unwrap_err();

    assert!(
        matches!(
            refused,
            database::Error::Query(diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::UniqueViolation,
                _
            ))
        ),
        "{refused:?}",
    );
    create(&database, "other@example.com").await.unwrap().unwrap();
}

#[tokio::test]
async fn a_host_is_taken_exactly_where_the_table_takes_it() {
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    let longest = "a".repeat(database::queries::admin_users::HOST_SIZE_MAX);
    let longer = "a".repeat(database::queries::admin_users::HOST_SIZE_MAX + 1);
    let hosts: [(&str, Result<(), database::queries::admin_users::HostError>); 16] = [
        ("scaffold-7d9f8b6c4-x2k8q", Ok(())),
        ("localhost", Ok(())),
        ("Lorenzo-PC", Ok(())),
        ("0", Ok(())),
        ("node-1.cluster.local", Ok(())),
        ("a-", Ok(())),
        (&longest, Ok(())),
        ("", Err(database::queries::admin_users::HostError::Empty)),
        (&longer, Err(database::queries::admin_users::HostError::TooLong)),
        ("-a", Err(database::queries::admin_users::HostError::NotOfAHostname)),
        (".a", Err(database::queries::admin_users::HostError::NotOfAHostname)),
        ("a_b", Err(database::queries::admin_users::HostError::NotOfAHostname)),
        ("a b", Err(database::queries::admin_users::HostError::NotOfAHostname)),
        ("localhost\n", Err(database::queries::admin_users::HostError::NotOfAHostname)),
        ("são-paulo", Err(database::queries::admin_users::HostError::NotOfAHostname)),
        ("a;DROP", Err(database::queries::admin_users::HostError::NotOfAHostname)),
    ];

    let mut wrong = Vec::new();
    for (text, expected) in hosts {
        let host = database::queries::admin_users::Host::try_from(text.to_owned())
            .map(|host| host.to_string());
        let stored = client.query_one("SELECT $1::text::hostname", &[&text]).await;
        if host != expected.map(|()| text.to_owned()) || stored.is_ok() != expected.is_ok() {
            wrong.push(format!("{text:?}: {host:?}, stored {stored:?}"));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}
