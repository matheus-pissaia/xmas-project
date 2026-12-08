#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

use seal::Seal as _;
const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

async fn setup()
-> Result<(database::testing::TestDatabase, database_runtime::Database), database::BuildError> {
    let test_database = database::testing::test_database().await;
    let (database, _close) = database_runtime::Database::build_with_budgeting(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
        database::Budgeting::WhenScoped,
    );
    Ok((test_database, database))
}

async fn create(
    database: &database_runtime::Database,
    value: &[u8],
) -> Result<database::queries::key_checks::KeyChecks, Box<dyn std::error::Error>> {
    let cipher = seal::testing::cipher();
    let (sensitive, regular, totp, admin_log): (
        seal::Ciphertext<seal::Sensitive>,
        seal::Ciphertext<seal::Regular>,
        seal::Ciphertext<seal::Totp>,
        seal::Ciphertext<seal::AdminLog>,
    ) = cipher.seal(&(value, value, value, value))?;
    let tag = blind_index::KeyCheckBlindIndex::generate(&blind_index::testing::indexes());
    let written = database::queries::key_checks::KeyChecks {
        sensitive: database::types::SealedBytea::from(&sensitive),
        regular: database::types::SealedBytea::from(&regular),
        totp: database::types::SealedBytea::from(&totp),
        admin_log: database::types::SealedBytea::from(&admin_log),
        blind_index: database::types::BlindIndex::from(&tag),
    };
    database
        .write(async |connection| {
            database::queries::key_checks::create(
                connection, &sensitive, &regular, &totp, &admin_log, &tag,
            )
            .await
        })
        .await?;
    Ok(written)
}

#[tokio::test]
async fn the_row_is_none_until_created_and_then_as_written() {
    let (_test_database, database) = setup().await.unwrap();
    let found = database
        .read(async |connection| database::queries::key_checks::find(connection).await)
        .await
        .unwrap();
    assert_eq!(found, None);

    let written = create(&database, b"a").await.unwrap();

    let found = database
        .read(async |connection| database::queries::key_checks::find(connection).await)
        .await
        .unwrap();
    assert_eq!(found, Some(written));
}

#[tokio::test]
async fn a_second_row_is_refused_by_the_primary_key() {
    let (_test_database, database) = setup().await.unwrap();
    let first = create(&database, b"a").await.unwrap();

    let refused = create(&database, b"b").await.unwrap_err();

    let refused = refused.downcast::<database::Error>().unwrap();
    let database::Error::Query(diesel::result::Error::DatabaseError(
        diesel::result::DatabaseErrorKind::UniqueViolation,
        info,
    )) = *refused
    else {
        panic!("{refused:?}");
    };
    assert_eq!(info.constraint_name(), Some("key_checks_pkey"));
    let found = database
        .read(async |connection| database::queries::key_checks::find(connection).await)
        .await
        .unwrap();
    assert_eq!(found, Some(first));
}
