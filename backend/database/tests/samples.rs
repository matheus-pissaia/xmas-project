#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

use database::Run as _;
use diesel::query_dsl::QueryDsl as _;

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

fn stepping_clock() -> std::sync::Arc<database::Clock> {
    let reads = std::sync::atomic::AtomicI64::new(0);
    std::sync::Arc::new(move || {
        let read = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_762_600_000 + read)
    })
}

async fn setup()
-> Result<(database::testing::TestDatabase, database_runtime::Database), database::BuildError> {
    let test_database = database::testing::test_database().await;
    let clock = stepping_clock();
    let (database, _close) = database_runtime::Database::build_with_clock(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
        clock,
        database::Budgeting::WhenScoped,
    );
    Ok((test_database, database))
}

fn sample(text: &str) -> Result<database::queries::samples::NewSample, Box<dyn std::error::Error>> {
    let v7 = uuid::Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0000);
    Ok(database::queries::samples::NewSample {
        non_empty_text: database::types::NonEmptyText::try_from(text.to_owned())?,
        non_empty_bytea: database::types::NonEmptyBytea::try_from(vec![0])?,
        positive_smallint: database::types::PositiveSmallint::try_from(1)?,
        positive_integer: database::types::PositiveInteger::try_from(1)?,
        positive_bigint: database::types::PositiveBigint::try_from(1)?,
        non_negative_smallint: database::types::NonNegativeSmallint::try_from(0)?,
        non_negative_integer: database::types::NonNegativeInteger::try_from(0)?,
        non_negative_bigint: database::types::NonNegativeBigint::try_from(0)?,
        tautology: database::types::Tautology,
        uuidv7: database::types::Uuidv7::try_from(v7)?,
    })
}

fn tag(secret: &str) -> database::queries::samples::SecretBlindIndex {
    database::queries::samples::SecretBlindIndex::generate(&blind_index::testing::indexes(), secret)
}

async fn create(
    database: &database_runtime::Database,
    text: &str,
) -> Result<database::queries::samples::Sample, Box<dyn std::error::Error>> {
    let sample = sample(text)?;
    let secret = database::queries::samples::SealedSecret::seal(
        &seal::testing::cipher(),
        &blind_index::testing::indexes(),
        &sample.non_empty_text,
    )?;
    let created = database.write(async |connection| {
        database::queries::samples::create(connection, &sample, &secret, None).await
    });
    Ok(created.await?)
}

async fn archive(
    database: &database_runtime::Database,
    public_id: database::types::Uuidv7,
) -> Result<Option<database::queries::samples::Sample>, database::Error> {
    database
        .write(async |connection| {
            let Some(target) =
                database::queries::samples::find_archive_target_by_public_id(connection, public_id)
                    .await?
            else {
                return Ok(None);
            };
            database::queries::samples::archive_by_id(connection, target.id).await.map(Some)
        })
        .await
}

#[tokio::test]
async fn an_archive_target_holds_its_row_s_id_and_that_id_finds_it() {
    let (test_database, database) = setup().await.unwrap();
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    let mut created = Vec::new();
    for text in ["first", "second"] {
        created.push(create(&database, text).await.unwrap());
    }

    let mut ids = Vec::new();
    for sample in &created {
        let public_id = sample.public_id;
        let target = database.read(async |connection| {
            database::queries::samples::find_archive_target_by_public_id(connection, public_id)
                .await
        });
        ids.push(target.await.unwrap().unwrap().id);
    }

    let rows = client.query("SELECT id FROM samples ORDER BY id", &[]).await.unwrap();
    let stored: Vec<i32> = rows.iter().map(|row| row.get(0)).collect();
    assert_eq!(ids.iter().map(|id| **id).collect::<Vec<_>>(), stored);
    for (id, sample) in ids.into_iter().zip(&created) {
        let found = database.read(async |connection| {
            let find = database::schema::samples::table
                .find(id)
                .select(database::schema::samples::public_id);
            find.load_one::<database::types::Uuidv7>(connection).await
        });
        assert_eq!(found.await.unwrap(), sample.public_id);
    }
}

#[tokio::test]
async fn lists_at_most_its_size_in_the_order_of_public_ids_after_the_one_given() {
    let (_test_database, database) = setup().await.unwrap();
    let mut created = Vec::new();
    for text in ["a", "b", "c", "d"] {
        created.push(create(&database, text).await.unwrap());
    }
    created[1] = archive(&database, created[1].public_id).await.unwrap().unwrap();
    let mut by_public_id = created.clone();
    by_public_id.sort_by_key(|sample| sample.public_id);
    assert_eq!(by_public_id, created);
    let list = async |after, size| {
        let size = std::num::NonZeroU16::new(size).unwrap();
        let list = database.read(async |connection| {
            database::queries::samples::list_after_public_id(connection, after, size).await
        });
        let page = list.await.unwrap();
        let more_after = page.more_after().map(|last| last.public_id);
        (page.into_rows(), more_after)
    };
    let ids = |samples: &[database::queries::samples::Sample]| samples.to_vec();

    assert_eq!(list(None, 3).await, (ids(&created[..3]), Some(created[2].public_id)));
    assert_eq!(list(None, 4).await, (ids(&created), None));
    assert_eq!(list(None, u16::MAX).await, (ids(&created), None));
    let after_first = list(Some(created[0].public_id), 2).await;
    assert_eq!(after_first, (ids(&created[1..3]), Some(created[2].public_id)));
    assert_eq!(list(Some(created[1].public_id), 5).await, (ids(&created[2..]), None));
    assert_eq!(list(Some(created[3].public_id), 5).await, (vec![], None));
}

#[tokio::test]
async fn archive_by_id_leaves_an_archived_sample_s_time_as_it_was() {
    let (_test_database, database) = setup().await.unwrap();
    let sample = create(&database, "a").await.unwrap();

    let archived = archive(&database, sample.public_id).await.unwrap().unwrap();
    let again = archive(&database, sample.public_id).await;

    let none =
        matches!(again, Err(database::Error::RowCount { found: database::Found::Exactly(0), .. }));
    assert!(none, "{again:?}");
    let found = database.read(async |connection| {
        database::queries::samples::find_by_public_id(connection, sample.public_id).await
    });
    assert_eq!(found.await.unwrap(), Some(archived));
}

#[tokio::test]
async fn finds_whether_each_sample_named_is_archived() {
    let (_test_database, database) = setup().await.unwrap();
    let active = create(&database, "a").await.unwrap();
    let archived = create(&database, "b").await.unwrap();
    create(&database, "c").await.unwrap();
    let archived = archive(&database, archived.public_id).await.unwrap().unwrap();
    let missing = database::types::Uuidv7::try_from(uuid::Uuid::from_u128(
        0x0190_0000_0000_7000_8000_0000_0000_0001,
    ));
    let missing = missing.unwrap();
    let find = async |public_ids: Vec<database::types::Uuidv7>| {
        let find = database.read(async |connection| {
            database::queries::samples::find_archived_by_public_ids(connection, &public_ids).await
        });
        let mut found = find.await.unwrap();
        found.sort_by_key(|sample| sample.public_id);
        found
    };

    let named = vec![missing, archived.public_id, active.public_id];
    let expected = [
        database::queries::samples::Archived { public_id: active.public_id, archived_at: None },
        database::queries::samples::Archived {
            public_id: archived.public_id,
            archived_at: archived.archived_at,
        },
    ];
    assert!(archived.archived_at.is_some(), "{archived:?}");
    assert_eq!(find(named).await, expected);
    assert_eq!(find(vec![missing]).await, []);
    assert_eq!(find(vec![]).await, []);
}

#[tokio::test]
async fn counts_each_sample_in_its_state() {
    let (_test_database, database) = setup().await.unwrap();
    let count = async || {
        database
            .read(async |connection| database::queries::samples::count_by_state(connection).await)
            .await
            .unwrap()
    };
    assert_eq!(count().await, database::queries::samples::Counts { active: 0, archived: 0 });

    let mut created = Vec::new();
    for text in ["a", "b", "c"] {
        created.push(create(&database, text).await.unwrap());
    }
    assert_eq!(count().await, database::queries::samples::Counts { active: 3, archived: 0 });
    archive(&database, created[1].public_id).await.unwrap().unwrap();
    assert_eq!(count().await, database::queries::samples::Counts { active: 2, archived: 1 });
}

#[tokio::test]
async fn finds_a_sample_by_its_secret_s_tag() {
    let (_test_database, database) = setup().await.unwrap();
    let first = create(&database, "São Paulo").await.unwrap();
    let second = create(&database, "Rio").await.unwrap();
    let second = archive(&database, second.public_id).await.unwrap().unwrap();
    let find = async |secret: &str| {
        let secret_blind_index = tag(secret);
        database
            .read(async |connection| {
                database::queries::samples::find_by_secret_blind_index(
                    connection,
                    &secret_blind_index,
                )
                .await
            })
            .await
            .unwrap()
    };

    assert_eq!(find("São Paulo").await, Some(first.clone()));
    assert_eq!(find("SÃO PAULO").await, Some(first));
    assert_eq!(find("rio").await, Some(second));
    assert_eq!(find("Recife").await, None);
}

#[tokio::test]
async fn a_secret_s_tag_exists_where_a_sample_holds_it() {
    let (_test_database, database) = setup().await.unwrap();
    create(&database, "São Paulo").await.unwrap();
    let archived = create(&database, "Rio").await.unwrap();
    archive(&database, archived.public_id).await.unwrap().unwrap();
    let exists = async |secret: &str| {
        let secret_blind_index = tag(secret);
        let exists = database.read(async |connection| {
            database::queries::samples::exists_by_secret_blind_index(
                connection,
                &secret_blind_index,
            )
            .await
        });
        exists.await.unwrap()
    };

    for secret in ["São Paulo", "SÃO PAULO", "rio"] {
        assert!(exists(secret).await, "{secret}");
    }
    assert!(!exists("Recife").await);
}

#[tokio::test]
async fn a_second_sample_with_the_first_s_secret_is_refused_by_the_unique_index() {
    let (_test_database, database) = setup().await.unwrap();
    let first = create(&database, "São Paulo").await.unwrap();

    let refused = create(&database, "SÃO PAULO").await.unwrap_err();

    let refused = refused.downcast::<database::Error>().unwrap();
    let database::Error::Query(diesel::result::Error::DatabaseError(
        diesel::result::DatabaseErrorKind::UniqueViolation,
        info,
    )) = *refused
    else {
        panic!("{refused:?}");
    };
    assert_eq!(info.constraint_name(), Some("samples_secret_blind_index_unique"));
    let count = database
        .read(async |connection| database::queries::samples::count_by_state(connection).await)
        .await
        .unwrap();
    assert_eq!(count, database::queries::samples::Counts { active: 1, archived: 0 });
    let found = database.read(async |connection| {
        database::queries::samples::find_by_secret_blind_index(connection, &tag("são paulo")).await
    });
    assert_eq!(found.await.unwrap(), Some(first));
}

#[tokio::test]
async fn deletes_only_the_samples_archived_before_the_time() {
    let (_test_database, database) = setup().await.unwrap();
    let mut created = Vec::new();
    for text in ["a", "b", "c", "d"] {
        created.push(create(&database, text).await.unwrap());
    }
    let first = archive(&database, created[1].public_id).await.unwrap().unwrap();
    let second = archive(&database, created[2].public_id).await.unwrap().unwrap();
    let batch = std::num::NonZeroU16::new(10).unwrap();
    let delete = async |before| {
        let deleted = database.write(async |connection| {
            database::queries::samples::delete_archived_before(connection, before, batch).await
        });
        deleted.await.unwrap()
    };
    let left = async || {
        let size = std::num::NonZeroU16::new(10).unwrap();
        let list = database.read(async |connection| {
            database::queries::samples::list_after_public_id(connection, None, size).await
        });
        list.await.unwrap().into_rows()
    };

    assert_eq!(delete(first.archived_at.unwrap()).await, 0);
    assert_eq!(delete(second.archived_at.unwrap()).await, 1);
    assert_eq!(left().await, [created[0].clone(), second, created[3].clone()]);
    assert_eq!(delete(time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(100_000)).await, 1);
    assert_eq!(left().await, [created[0].clone(), created[3].clone()]);
}

#[tokio::test]
async fn deletes_a_batch_of_the_samples_archived_longest_ago_at_most() {
    let (_test_database, database) = setup().await.unwrap();
    let mut created = Vec::new();
    for text in ["a", "b", "c"] {
        created.push(create(&database, text).await.unwrap());
    }
    for index in [2, 0, 1] {
        archive(&database, created[index].public_id).await.unwrap().unwrap();
    }
    let batch = std::num::NonZeroU16::new(2).unwrap();
    let delete = async || {
        let before = time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(100_000);
        let deleted = database.write(async |connection| {
            database::queries::samples::delete_archived_before(connection, before, batch).await
        });
        deleted.await.unwrap()
    };
    let left = async || {
        let size = std::num::NonZeroU16::new(10).unwrap();
        let list = database.read(async |connection| {
            database::queries::samples::list_after_public_id(connection, None, size).await
        });
        list.await.unwrap().into_rows()
    };

    assert_eq!(delete().await, 2);
    let ids: Vec<_> = left().await.iter().map(|sample| sample.public_id).collect();
    assert_eq!(ids, [created[1].public_id]);
    assert_eq!(delete().await, 1);
    assert_eq!(delete().await, 0);
    assert_eq!(left().await, []);
}
