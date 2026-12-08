use tracing::Instrument as _;
const VALUE: &[u8] = b"key check";

#[derive(Debug, PartialEq)]
pub(crate) enum Checked {
    Recorded,
    Matched,
}

#[derive(Debug)]
pub(crate) enum KeyCheckError {
    Database(database::Error),
    Seal(seal::SealError),
    OtherKey(seal::KeyId, seal::OpenError),
    NotTheValue(seal::KeyId),
    OtherBlindIndexKey,
}

impl std::fmt::Display for KeyCheckError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "the key checks: {error}"),
            Self::Seal(error) => write!(formatter, "the key checks: {error}"),
            Self::OtherKey(id, error) => write!(
                formatter,
                "{}: not the key that the database's values are sealed under, as it didn't open \
                 what the first boot sealed: {error}",
                crate::environment::key_setting(*id)
            ),
            Self::NotTheValue(id) => write!(
                formatter,
                "{}: opens the database's key check to another value, which no boot wrote",
                crate::environment::key_setting(*id)
            ),
            Self::OtherBlindIndexKey => formatter.write_str(
                "BLIND_INDEX_KEY: not the key that the database's tags are under, as it makes \
                 another tag of the key check than the first boot did",
            ),
        }
    }
}

impl std::error::Error for KeyCheckError {}

pub(crate) async fn check(
    database: &database_runtime::Database,
    cipher: &(impl seal::Seal + seal::Open),
    indexes: &blind_index::Indexes,
) -> Result<Checked, KeyCheckError> {
    let checked = async {
        let (sensitive, regular, totp, admin_log): (
            seal::Ciphertext<seal::Sensitive>,
            seal::Ciphertext<seal::Regular>,
            seal::Ciphertext<seal::Totp>,
            seal::Ciphertext<seal::AdminLog>,
        ) = cipher.seal(&(VALUE, VALUE, VALUE, VALUE)).map_err(KeyCheckError::Seal)?;
        let tag = blind_index::KeyCheckBlindIndex::generate(indexes);
        let ours = database::types::BlindIndex::from(&tag);
        let recorded = database::within(
            database::Budget::of(1),
            database.write(async move |connection| {
                let recorded = database::queries::key_checks::find(connection).await?;

                if let Some(recorded) = recorded {
                    return Ok(std::ops::ControlFlow::Continue(recorded));
                }

                database::queries::key_checks::create(
                    connection, &sensitive, &regular, &totp, &admin_log, &tag,
                )
                .await?;

                Ok(std::ops::ControlFlow::Break(()))
            }),
        );
        let std::ops::ControlFlow::Continue(recorded) =
            recorded.await.map_err(KeyCheckError::Database)?
        else {
            return Ok(Checked::Recorded);
        };
        opens(cipher, &recorded.sensitive)?;
        opens(cipher, &recorded.regular)?;
        opens(cipher, &recorded.totp)?;
        opens(cipher, &recorded.admin_log)?;
        if recorded.blind_index != ours {
            return Err(KeyCheckError::OtherBlindIndexKey);
        }
        Ok(Checked::Matched)
    };
    checked.instrument(tracing::info_span!("key check")).await
}

fn opens<C: seal::Class>(
    cipher: &impl seal::Open,
    sealed: &database::types::SealedBytea<C>,
) -> Result<(), KeyCheckError> {
    match cipher.open::<_, Vec<u8>, _>(sealed) {
        Ok(value) if value == VALUE => Ok(()),
        Ok(_) => Err(KeyCheckError::NotTheValue(C::ID)),
        Err(error) => Err(KeyCheckError::OtherKey(C::ID, error)),
    }
}

#[cfg(test)]
mod tests {
    use seal::Seal as _;
    const CONNECTION_WAIT_MAX: database::WaitTimeout =
        database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

    async fn setup() -> (database::testing::TestDatabase, database_runtime::Database) {
        let test_database = database::testing::test_database().await;
        let (database, _close) = database_runtime::Database::build(
            test_database.database_url(),
            database_runtime::PoolOptions::new(
                "test",
                std::num::NonZeroU16::MIN,
                CONNECTION_WAIT_MAX,
            ),
        );
        (test_database, database)
    }

    fn key(text: &str) -> seal::Key {
        text.parse().unwrap()
    }

    #[tokio::test]
    async fn the_first_boot_records_the_keys_and_each_after_matches_them() {
        let (_test_database, database) = setup().await;
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());

        assert_eq!(
            crate::keys::check(&database, &cipher, &indexes).await.unwrap(),
            crate::keys::Checked::Recorded
        );
        assert_eq!(
            crate::keys::check(&database, &cipher, &indexes).await.unwrap(),
            crate::keys::Checked::Matched
        );
        assert_eq!(
            crate::keys::check(&database, &cipher, &indexes).await.unwrap(),
            crate::keys::Checked::Matched
        );
    }

    #[tokio::test]
    async fn a_boot_under_another_key_fails_naming_its_setting() {
        let (_test_database, database) = setup().await;
        let indexes = blind_index::testing::indexes();
        crate::keys::check(&database, &seal::testing::cipher(), &indexes).await.unwrap();

        for (id, setting) in [
            (seal::KeyId::Sensitive, "CIPHER_KEY_SENSITIVE"),
            (seal::KeyId::Regular, "CIPHER_KEY_REGULAR"),
            (seal::KeyId::Totp, "CIPHER_KEY_TOTP"),
            (seal::KeyId::AdminLog, "CIPHER_KEY_ADMIN_LOG"),
        ] {
            let zeros = || key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
            let sensitive = "U1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1M=";
            let regular = "UlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlJSUlI=";
            let totp = "VFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFQ=";
            let admin_log = "TExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEw=";
            let key_of = |of: seal::KeyId, text: &str| if of == id { zeros() } else { key(text) };
            let cipher = seal::Cipher::new(seal::Keys {
                sensitive: key_of(seal::KeyId::Sensitive, sensitive),
                regular: key_of(seal::KeyId::Regular, regular),
                totp: key_of(seal::KeyId::Totp, totp),
                admin_log: key_of(seal::KeyId::AdminLog, admin_log),
            })
            .unwrap();
            let error = crate::keys::check(&database, &cipher, &indexes).await.unwrap_err();
            let crate::keys::KeyCheckError::OtherKey(found, seal::OpenError::TagMismatch) = error
            else {
                panic!("{error:?}");
            };
            assert_eq!(found, id);
            assert_eq!(
                error.to_string(),
                format!(
                    "{setting}: not the key that the database's values are sealed under, as it \
                     didn't open what the first boot sealed: a ciphertext whose tag doesn't match"
                ),
            );
        }

        let theirs = blind_index::Indexes::new(&format!("{}==", "A".repeat(86)).parse().unwrap());
        let error =
            crate::keys::check(&database, &seal::testing::cipher(), &theirs).await.unwrap_err();
        assert!(matches!(error, crate::keys::KeyCheckError::OtherBlindIndexKey), "{error:?}");
        assert_eq!(
            error.to_string(),
            "BLIND_INDEX_KEY: not the key that the database's tags are under, as it makes another \
             tag of the key check than the first boot did",
        );

        let checked =
            crate::keys::check(&database, &seal::testing::cipher(), &indexes).await.unwrap();
        assert_eq!(checked, crate::keys::Checked::Matched);
    }

    #[tokio::test]
    async fn a_key_check_of_another_value_is_refused() {
        let (test_database, database) = setup().await;
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        crate::keys::check(&database, &cipher, &indexes).await.unwrap();
        let other: seal::Ciphertext<seal::Sensitive> = cipher.seal(b"another value").unwrap();
        assert_ne!(crate::keys::VALUE, b"another value");
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        client
            .batch_execute("ALTER TABLE key_checks DISABLE TRIGGER key_checks_fixed")
            .await
            .unwrap();
        let update = "UPDATE key_checks SET sensitive = $1::bytea";
        client.execute(update, &[&other.as_bytes()]).await.unwrap();

        let error = crate::keys::check(&database, &cipher, &indexes).await.unwrap_err();
        assert!(
            matches!(error, crate::keys::KeyCheckError::NotTheValue(seal::KeyId::Sensitive)),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "CIPHER_KEY_SENSITIVE: opens the database's key check to another value, which no boot \
             wrote",
        );

        client
            .batch_execute("ALTER TABLE key_checks ENABLE TRIGGER key_checks_fixed")
            .await
            .unwrap();
        let deleted = client.batch_execute("DELETE FROM key_checks").await.unwrap_err();
        assert_eq!(deleted.code(), Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION));
    }
}
