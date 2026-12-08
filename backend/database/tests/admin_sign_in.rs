#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

const START_MICROSECONDS: i64 = 1_762_600_000_123_456;

const MICROSECOND: std::time::Duration = std::time::Duration::from_micros(1);

const IDLE_BUT_A_MICROSECOND: std::time::Duration =
    database::queries::admin_sessions::IDLE_MAX.checked_sub(MICROSECOND).unwrap();

type Failed = Box<dyn std::error::Error>;

fn client_address() -> database::queries::admin_user_auth_attempts::ClientAddress {
    let address = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));
    database::queries::admin_user_auth_attempts::ClientAddress::from(address)
}

fn at(microseconds: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::UNIX_EPOCH + time::Duration::microseconds(microseconds)
}

fn start() -> time::OffsetDateTime {
    at(START_MICROSECONDS)
}

fn microseconds(duration: std::time::Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or_else(|_| unreachable!("{duration:?}"))
}

struct Setup {
    test_database: database::testing::TestDatabase,
    database: database_runtime::Database,
    clock: std::sync::Arc<std::sync::atomic::AtomicI64>,
}

impl Setup {
    fn pass(&self, by: std::time::Duration) {
        self.clock.fetch_add(microseconds(by), std::sync::atomic::Ordering::SeqCst);
    }

    fn now(&self) -> time::OffsetDateTime {
        at(self.clock.load(std::sync::atomic::Ordering::SeqCst))
    }

    async fn admin(&self, email: &str) -> Result<database::queries::admin_users::Admin, Failed> {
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
        let created = self.database.write(async move |connection| {
            database::queries::admin_users::create(connection, &sealed, &hash, &host).await
        });
        created.await?;
        self.find(email).await?.ok_or_else(|| "no admin of the email just made".into())
    }

    async fn find(
        &self,
        email: &str,
    ) -> Result<Option<database::queries::admin_users::Admin>, database::Error> {
        let tag = tag(email);
        self.database
            .read(async move |connection| {
                database::queries::admin_users::find_by_email_blind_index(connection, &tag).await
            })
            .await
    }

    async fn reread(
        &self,
        id: database::types::AdminUserId,
    ) -> Result<database::queries::admin_users::Admin, database::Error> {
        self.database
            .read(async move |connection| {
                database::queries::admin_users::find(connection, id).await
            })
            .await
    }

    async fn attempt(
        &self,
        id: database::types::AdminUserId,
        attempt: database::queries::admin_user_auth_attempts::Attempt<
            database::queries::admin_user_auth_attempts::SignIn,
        >,
    ) -> Result<Option<time::OffsetDateTime>, database::Error> {
        let recorded = self.database.write(async move |connection| {
            database::queries::admin_user_auth_attempts::record(
                connection,
                id,
                attempt,
                client_address(),
            )
            .await
        });
        recorded.await?;
        self.locked_until(id).await
    }

    async fn fail(
        &self,
        id: database::types::AdminUserId,
    ) -> Result<Option<time::OffsetDateTime>, database::Error> {
        self.attempt(
            id,
            signed_in(open(), database::queries::admin_user_auth_attempts::PasswordCheck::Wrong),
        )
        .await
    }

    async fn locked_until(
        &self,
        id: database::types::AdminUserId,
    ) -> Result<Option<time::OffsetDateTime>, database::Error> {
        self.database
            .read(async move |connection| {
                database::queries::admin_user_auth_attempts::locked_until(connection, Some(id))
                    .await
            })
            .await
    }

    async fn locked(&self, id: database::types::AdminUserId) -> Result<bool, database::Error> {
        let locked_until = self.locked_until(id).await?;
        let gate = self.database.read(async move |connection| {
            Ok(database::queries::admin_user_auth_attempts::active_gate(
                locked_until,
                connection.now(),
            ))
        });
        Ok(gate.await? == database::queries::admin_user_auth_attempts::ActiveGate::LockedOut)
    }

    async fn session(
        &self,
        admin: database::types::AdminUserId,
        token: u8,
    ) -> Result<database::types::AdminSessionId, database::Error> {
        let digest = digest(token);
        self.database
            .write(async move |connection| {
                let admin = database::queries::admin_users::find(connection, admin).await?;
                let recorded = database::queries::admin_user_auth_attempts::record_sign_in(
                    connection,
                    &admin,
                    None,
                    database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
                    database::queries::admin_user_auth_attempts::SecondFactor::NotAsked,
                    client_address(),
                )
                .await?;
                let database::queries::admin_user_auth_attempts::SignInRecorded::Succeeded {
                    sign_in,
                    ..
                } = recorded
                else {
                    unreachable!("an open gate with a matching password succeeds");
                };
                database::queries::admin_sessions::create(connection, sign_in, &digest).await
            })
            .await
    }

    async fn weaker_held(
        &self,
        id: database::types::AdminUserId,
    ) -> Result<password::Rehashed, Failed> {
        let parameters = argon2::Params::new(19 * 1024, 2, 1, Some(password::HASH_BYTES))?;
        let argon2 =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, parameters);
        let salt = [7; password::SALT_BYTES];
        let weaker = argon2::PasswordHasher::hash_password_with_salt(&argon2, b"password", &salt)?;
        let weaker = weaker.to_string();
        let client = self.look().await?;
        client
            .batch_execute("ALTER DOMAIN argon2id_hash DROP CONSTRAINT argon2id_hash_phc")
            .await?;
        let held = "UPDATE admin_user_passwords SET password_hash = $1::text::argon2id_hash \
                    WHERE admin_user_id = $2";
        let rows = client.execute(held, &[&weaker, &*id]).await?;
        assert_eq!(rows, 1);
        let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
        let password = password::Password::try_from("password".to_owned())?;
        let password::Verified::Weaker(weaker) = hasher.slot()?.verify(password, &weaker)? else {
            return Err("the password matched no weaker hash".into());
        };
        Ok(hasher.slot()?.rehash(weaker)?)
    }

    async fn look(&self) -> Result<tokio_postgres::Client, tokio_postgres::Error> {
        let url = self.test_database.url();
        let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls).await?;
        tokio::spawn(connection);
        Ok(client)
    }

    async fn touch(&self, id: database::types::AdminSessionId) -> Result<(), database::Error> {
        self.database
            .write(async move |connection| {
                database::queries::admin_sessions::touch(connection, id).await
            })
            .await
    }

    async fn find_session(
        &self,
        token: u8,
    ) -> Result<Option<database::queries::admin_sessions::Session>, database::Error> {
        let digest = digest(token);
        self.database
            .read(async move |connection| {
                database::queries::admin_sessions::find_by_token(connection, &digest).await
            })
            .await
    }

    async fn timed_out(
        &self,
        token: u8,
    ) -> Result<Option<database::queries::admin_sessions::Timeout>, Failed> {
        let session = self.find_session(token).await?.ok_or("no session of the token")?;
        let timed_out = self
            .database
            .read(async move |connection| Ok(session.timed_out(connection.now())))
            .await;
        Ok(timed_out?)
    }

    async fn last_seen_due(&self, token: u8) -> Result<bool, Failed> {
        let session = self.find_session(token).await?.ok_or("no session of the token")?;
        let due = self
            .database
            .read(async move |connection| Ok(session.last_seen_due(connection.now())))
            .await;
        Ok(due?)
    }

    async fn tokens(&self, tokens: &[u8]) -> Result<Vec<u8>, database::Error> {
        let mut found = Vec::new();
        for &token in tokens {
            if self.find_session(token).await?.is_some() {
                found.push(token);
            }
        }
        Ok(found)
    }
}

fn tag(email: &str) -> database::queries::admin_users::EmailBlindIndex {
    database::queries::admin_users::EmailBlindIndex::generate(
        &blind_index::testing::indexes(),
        email,
    )
}

fn digest(token: u8) -> database::queries::admin_sessions::TokenDigest {
    database::queries::admin_sessions::TokenDigest::digest(
        &[token; database::queries::admin_sessions::TOKEN_BYTES],
    )
}

const fn open() -> database::queries::admin_user_auth_attempts::Gate {
    database::queries::admin_user_auth_attempts::Gate::Active(
        database::queries::admin_user_auth_attempts::ActiveGate::Open,
    )
}

const fn signed_in(
    gate: database::queries::admin_user_auth_attempts::Gate,
    password: database::queries::admin_user_auth_attempts::PasswordCheck,
) -> database::queries::admin_user_auth_attempts::Attempt<
    database::queries::admin_user_auth_attempts::SignIn,
> {
    database::queries::admin_user_auth_attempts::Attempt::sign_in(
        gate,
        password,
        database::queries::admin_user_auth_attempts::SecondFactor::NotAsked,
    )
}

async fn setup() -> Result<Setup, database::BuildError> {
    let test_database = database::testing::test_database().await;
    let clock = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(START_MICROSECONDS));
    let read = std::sync::Arc::clone(&clock);
    let (database, _close) = database_runtime::Database::build_with_clock(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
        std::sync::Arc::new(move || at(read.load(std::sync::atomic::Ordering::SeqCst))),
        database::Budgeting::WhenScoped,
    );
    Ok(Setup { test_database, database, clock })
}

#[tokio::test]
async fn a_new_admin_is_found_by_its_email_s_tag_with_no_failure_lockout_or_deactivation() {
    let setup = setup().await.unwrap();
    assert!(setup.find("admin@example.com").await.unwrap().is_none());

    let admin = setup.admin("admin@example.com").await.unwrap();

    assert_eq!(admin.created_at, start());
    assert_eq!(admin.password.set_at, start());
    assert_eq!(admin.password.source, database::queries::admin_user_passwords::Source::Issued);
    assert_eq!(admin.deactivated_at, None);
    assert_eq!(setup.locked_until(admin.id).await.unwrap(), None);
    assert!(admin.password.hash.as_str().starts_with("$argon2id$v=19$m=65536,t=3,p=4$"));
    assert_eq!(format!("{:?}", admin.password.hash), "StoredHash(..)");
    let found = setup.find("ADMIN@example.com").await.unwrap().unwrap();
    assert_eq!((found.id, found.public_id), (admin.id, admin.public_id));
    assert_eq!(
        setup.reread(admin.id).await.unwrap().password.hash.as_str(),
        admin.password.hash.as_str()
    );
    assert!(setup.find("other@example.com").await.unwrap().is_none());
    let active = setup.reread(admin.id).await.unwrap().active().unwrap();
    assert_eq!(
        (active.id(), active.public_id(), active.password().hash.as_str()),
        (admin.id, admin.public_id, admin.password.hash.as_str())
    );
}

#[tokio::test]
async fn the_wrong_passwords_since_the_last_success_lock_the_admin_out_from_the_fifth() {
    let setup = setup().await.unwrap();
    let id = setup.admin("admin@example.com").await.unwrap().id;
    let other = setup.admin("other@example.com").await.unwrap().id;

    for _ in 1..=4 {
        setup.pass(std::time::Duration::from_secs(1));
        assert_eq!(setup.fail(id).await.unwrap(), None);
    }
    setup.pass(std::time::Duration::from_secs(1));
    let locked_until = setup.fail(id).await.unwrap();

    assert_eq!(locked_until, Some(setup.now() + std::time::Duration::from_mins(1)));
    assert_eq!(setup.locked_until(other).await.unwrap(), None);
    setup.pass(std::time::Duration::from_mins(1));
    setup.session(id, 1).await.unwrap();
    assert_eq!(setup.locked_until(id).await.unwrap(), None);
    for _ in 1..=4 {
        assert_eq!(setup.fail(id).await.unwrap(), None);
    }
    let ended = setup.database.write(async move |connection| {
        let end = database::queries::admin_sessions::End::SignedOut;
        database::queries::admin_sessions::end_of(connection, id, end).await
    });
    ended.await.unwrap();
    setup.session(id, 2).await.unwrap();
    for _ in 1..=4 {
        assert_eq!(setup.fail(id).await.unwrap(), None);
    }
    assert_eq!(
        setup.fail(id).await.unwrap(),
        Some(setup.now() + std::time::Duration::from_mins(1))
    );
}

#[tokio::test]
async fn an_attempt_during_a_lockout_is_recorded_and_isn_t_counted() {
    let setup = setup().await.unwrap();
    let id = setup.admin("admin@example.com").await.unwrap().id;
    for _ in 1..=5 {
        setup.fail(id).await.unwrap();
    }
    let locked = signed_in(
        database::queries::admin_user_auth_attempts::Gate::Active(
            database::queries::admin_user_auth_attempts::ActiveGate::LockedOut,
        ),
        database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
    );

    let locked_until = setup.attempt(id, locked).await.unwrap();

    assert_eq!(locked_until, Some(start() + std::time::Duration::from_mins(1)));
    let outcomes = "SELECT outcome::text FROM admin_user_auth_attempts ORDER BY id";
    let outcomes = setup.look().await.unwrap().query(outcomes, &[]).await.unwrap();
    let outcomes: Vec<String> = outcomes.iter().map(|row| row.get(0)).collect();
    let mut expected = vec!["wrong_password"; 5];
    expected.push("locked_out");
    assert_eq!(outcomes, expected);
}

#[tokio::test]
async fn each_failure_past_the_fifth_doubles_the_lockout_and_the_eleventh_reaches_the_hour() {
    let setup = setup().await.unwrap();
    let id = setup.admin("admin@example.com").await.unwrap().id;
    for _ in 1..=5 {
        setup.fail(id).await.unwrap();
    }
    let mut lockout = std::time::Duration::from_mins(1);
    for count in 6..=13 {
        setup.pass(lockout);
        lockout = (lockout * 2).min(std::time::Duration::from_hours(1));

        let locked_until = setup.fail(id).await.unwrap();

        assert_eq!(locked_until, Some(setup.now() + lockout), "{count}");
    }
}

#[tokio::test]
async fn an_email_of_no_admin_has_its_attempts_recorded_by_its_tag_and_counted_for_nothing() {
    let setup = setup().await.unwrap();
    let id = setup.admin("admin@example.com").await.unwrap().id;
    let mapped = std::net::Ipv4Addr::new(198, 51, 100, 4).to_ipv6_mapped();
    let mapped = database::queries::admin_user_auth_attempts::ClientAddress::from(
        std::net::IpAddr::V6(mapped),
    );
    assert_eq!(mapped.get(), std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 4)));
    let unknown = tag("other@example.com");

    for _ in 1..=6 {
        let recorded = setup.database.write(async |connection| {
            database::queries::admin_user_auth_attempts::record_of_no_admin(
                connection,
                &unknown,
                database::queries::admin_user_auth_attempts::Method::Password,
                mapped,
            )
            .await
        });
        recorded.await.unwrap();
    }

    let found = setup.database.read(async |connection| {
        database::queries::admin_user_auth_attempts::find_for_sign_in(connection, &unknown).await
    });
    let found = found.await.unwrap();
    assert!(found.admin.is_none());
    assert_eq!(found.locked_until, None);
    assert!(found.totp.is_none());
    assert!(!setup.locked(id).await.unwrap());
    let rows = "SELECT admin_user_id IS NULL, email_blind_index::bytea, kind::text, \
                  method::text, outcome::text, client_address::text, \
                  (extract(epoch FROM at) * 1000000)::int8 = $1 \
                FROM admin_user_auth_attempts";
    let rows = setup.look().await.unwrap().query(rows, &[&START_MICROSECONDS]).await.unwrap();
    assert_eq!(rows.len(), 6);
    let row = &rows[0];
    assert!(row.get::<_, bool>(0));
    assert_eq!(row.get::<_, Vec<u8>>(1), blind_index::Tag::as_bytes(&unknown).as_slice());
    let texts: Vec<String> = (2..=5).map(|column| row.get(column)).collect();
    assert_eq!(texts, ["sign_in", "password", "no_admin", "198.51.100.4/32"]);
    assert!(row.get::<_, bool>(6));
}

#[tokio::test]
async fn an_admin_s_attempt_stores_its_kind_and_an_ipv6_address_whole() {
    let setup = setup().await.unwrap();
    let id = setup.admin("admin@example.com").await.unwrap().id;
    let v6 = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
    let v6 =
        database::queries::admin_user_auth_attempts::ClientAddress::from(std::net::IpAddr::V6(v6));

    let recorded = setup.database.write(async |connection| {
        let wrong = database::queries::admin_user_auth_attempts::Attempt::change_password(
            database::queries::admin_user_auth_attempts::ActiveGate::Open,
            database::queries::admin_user_auth_attempts::PasswordCheck::Wrong,
            database::queries::admin_user_auth_attempts::SecondFactor::NotAsked,
        );
        database::queries::admin_user_auth_attempts::record(connection, id, wrong, v6).await
    });
    let attempt = recorded.await.unwrap();

    let row = "SELECT id, admin_user_id, email_blind_index IS NULL, kind::text, outcome::text, \
                 client_address::text \
               FROM admin_user_auth_attempts";
    let row = setup.look().await.unwrap().query_one(row, &[]).await.unwrap();
    assert_eq!((row.get::<_, i64>(0), row.get::<_, i32>(1)), (*attempt, *id));
    assert!(row.get::<_, bool>(2));
    let texts: Vec<String> = (3..=5).map(|column| row.get(column)).collect();
    assert_eq!(texts, ["change_password", "wrong_password", "2001:db8::9/128"]);
}

#[tokio::test]
async fn a_deactivated_admin_s_sign_in_is_recorded_as_deactivated() {
    let setup = setup().await.unwrap();
    let id = setup.admin("admin@example.com").await.unwrap().id;
    let deactivated = setup.database.write(async move |connection| {
        database::queries::admin_users::deactivate(connection, id).await
    });
    deactivated.await.unwrap();

    let attempt = signed_in(
        database::queries::admin_user_auth_attempts::Gate::Deactivated,
        database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
    );
    let locked_until = setup.attempt(id, attempt).await.unwrap();

    assert_eq!(locked_until, None);
    let outcomes = "SELECT kind::text, outcome::text FROM admin_user_auth_attempts";
    let row = setup.look().await.unwrap().query_one(outcomes, &[]).await.unwrap();
    let row: (String, String) = (row.get(0), row.get(1));
    assert_eq!(row, ("sign_in".to_owned(), "deactivated".to_owned()));
}

#[tokio::test]
async fn a_sign_in_finds_the_admin_and_its_lockout_or_neither() {
    let setup = setup().await.unwrap();
    let id = setup.admin("admin@example.com").await.unwrap().id;
    for _ in 1..=5 {
        setup.fail(id).await.unwrap();
    }
    let find = async |email: &str| {
        let tag = tag(email);
        let found = setup.database.read(async move |connection| {
            database::queries::admin_user_auth_attempts::find_for_sign_in(connection, &tag).await
        });
        found.await.unwrap()
    };

    let found = find("Admin@Example.com").await;
    assert_eq!(found.admin.map(|admin| admin.id), Some(id));
    assert_eq!(found.locked_until, Some(start() + std::time::Duration::from_mins(1)));
    assert!(found.totp.is_none());
    let found = find("other@example.com").await;
    assert!(found.admin.is_none());
    assert_eq!(found.locked_until, None);
    assert!(found.totp.is_none());
}

#[tokio::test]
async fn an_admin_is_locked_out_until_its_lockout_ends_and_not_a_microsecond_more() {
    let setup = setup().await.unwrap();
    let id = setup.admin("admin@example.com").await.unwrap().id;
    for _ in 1..=4 {
        setup.fail(id).await.unwrap();
        assert!(!setup.locked(id).await.unwrap());
    }

    setup.fail(id).await.unwrap();

    assert!(setup.locked(id).await.unwrap());
    let first = std::time::Duration::from_mins(1);
    setup.pass(first.checked_sub(MICROSECOND).unwrap());
    assert!(setup.locked(id).await.unwrap());
    setup.pass(MICROSECOND);
    assert!(!setup.locked(id).await.unwrap());
}

#[tokio::test]
async fn a_chosen_password_stores_its_hash_at_the_transaction_s_time() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
    let hash = hasher.slot().unwrap().hash(&password::Password::generate().unwrap()).unwrap();
    let id = admin.id;
    let held = admin.password.hash;
    let at_once = setup.database.write(async |connection| {
        database::queries::admin_user_passwords::choose(connection, id, &held, &hash).await
    });
    let at_once = at_once.await.unwrap_err();
    assert!(matches!(at_once, database::Error::RowCount { .. }), "{at_once:?}");
    setup.pass(std::time::Duration::from_secs(1));

    let stored = hash.as_str().to_owned();
    let changed = setup.database.write(async move |connection| {
        let succeeded = database::queries::admin_user_auth_attempts::Attempt::change_password(
            database::queries::admin_user_auth_attempts::ActiveGate::Open,
            database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
            database::queries::admin_user_auth_attempts::SecondFactor::NotAsked,
        );
        database::queries::admin_user_auth_attempts::record(
            connection,
            id,
            succeeded,
            client_address(),
        )
        .await?;
        database::queries::admin_user_passwords::choose(connection, id, &held, &hash).await
    });
    changed.await.unwrap();

    let changed = setup.reread(id).await.unwrap();
    assert_eq!(changed.password.hash.as_str(), stored);
    assert_eq!(changed.password.set_at, start() + std::time::Duration::from_secs(1));
    assert_eq!(changed.password.source, database::queries::admin_user_passwords::Source::Chosen);
    assert_eq!(changed.created_at, start());
}

#[tokio::test]
async fn a_rehash_stores_its_hash_and_keeps_when_and_how_the_password_was_set() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    let id = admin.id;
    let rehashed = setup.weaker_held(id).await.unwrap();
    setup.pass(std::time::Duration::from_secs(1));

    let stored = rehashed.hash().as_str().to_owned();
    let written = setup.database.write(async |connection| {
        database::queries::admin_user_passwords::rehash(connection, id, &rehashed).await
    });
    written.await.unwrap();

    let rehashed = setup.reread(id).await.unwrap();
    assert_eq!(rehashed.password.hash.as_str(), stored);
    assert_eq!(rehashed.password.set_at, start());
    assert_eq!(rehashed.password.source, database::queries::admin_user_passwords::Source::Issued);
}

#[tokio::test]
async fn a_password_is_neither_chosen_nor_rehashed_from_a_hash_it_no_longer_holds() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    let id = admin.id;
    let rehashed = setup.weaker_held(id).await.unwrap();
    let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
    let hash = || hasher.slot().unwrap().hash(&password::Password::generate().unwrap()).unwrap();
    let (chosen, later) = (hash(), hash());
    let stored = chosen.as_str().to_owned();
    let held = setup.reread(id).await.unwrap().password.hash;
    setup.pass(std::time::Duration::from_secs(1));
    let changed = setup.database.write(async |connection| {
        database::queries::admin_user_passwords::choose(connection, id, &held, &chosen).await
    });
    changed.await.unwrap();
    setup.pass(std::time::Duration::from_secs(1));

    let chosen_again = setup.database.write(async |connection| {
        database::queries::admin_user_passwords::choose(connection, id, &held, &later).await
    });
    let chosen_again = chosen_again.await.unwrap_err();
    let written = setup.database.write(async |connection| {
        database::queries::admin_user_passwords::rehash(connection, id, &rehashed).await
    });
    let written = written.await.unwrap_err();

    assert!(matches!(chosen_again, database::Error::RowCount { .. }), "{chosen_again:?}");
    assert!(matches!(written, database::Error::RowCount { .. }), "{written:?}");
    let kept = setup.reread(id).await.unwrap();
    assert_eq!(kept.password.hash.as_str(), stored);
    assert_eq!(kept.password.set_at, start() + std::time::Duration::from_secs(1));
}

#[tokio::test]
async fn a_deactivation_is_stored_at_the_transaction_s_time_and_the_admin_is_no_longer_active() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    setup.session(admin.id, 1).await.unwrap();
    setup.pass(std::time::Duration::from_secs(1));

    let id = admin.id;
    let deactivated = setup.database.write(async move |connection| {
        database::queries::admin_users::deactivate(connection, id).await
    });
    deactivated.await.unwrap();

    let reread = setup.reread(id).await.unwrap();
    assert_eq!(reread.deactivated_at, Some(start() + std::time::Duration::from_secs(1)));
    assert!(reread.active().is_none());
    let active = setup.database.read(async move |connection| {
        database::queries::admin_users::find_active(connection, id).await
    });
    assert!(matches!(active.await, Err(database::Error::RowCount { .. })));
    assert!(setup.find_session(1).await.unwrap().is_none());
    let again = setup.database.write(async move |connection| {
        database::queries::admin_users::deactivate(connection, id).await
    });
    let again = again.await.unwrap_err();
    assert!(matches!(again, database::Error::RowCount { .. }), "{again:?}");
}

#[tokio::test]
async fn a_session_is_found_by_its_token_s_digest_and_seen_at_the_transaction_s_time() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();

    let id = setup.session(admin.id, 1).await.unwrap();

    let session = setup.find_session(1).await.unwrap().unwrap();
    assert_eq!((session.id(), session.admin_user_id()), (id, admin.id));
    assert_eq!((session.created_at(), session.last_seen_at()), (start(), start()));
    assert!(setup.find_session(2).await.unwrap().is_none());
    assert_eq!(format!("{:?}", digest(1)), "TokenDigest(..)");
    setup.pass(std::time::Duration::from_mins(1));
    setup.touch(id).await.unwrap();
    let seen = setup.find_session(1).await.unwrap().unwrap();
    assert_eq!(seen.last_seen_at(), start() + std::time::Duration::from_mins(1));
    assert_eq!(seen.created_at(), start());
    let end = async || {
        let ended = setup.database.write(async move |connection| {
            database::queries::admin_sessions::end(
                connection,
                id,
                database::queries::admin_sessions::End::SignedOut,
            )
            .await
        });
        ended.await
    };
    end().await.unwrap();
    assert!(setup.find_session(1).await.unwrap().is_none());
    assert!(end().await.is_err());
    let seen_ended = setup.touch(id).await.unwrap_err();
    assert!(matches!(seen_ended, database::Error::RowCount { .. }), "{seen_ended:?}");
}

#[tokio::test]
async fn a_session_times_out_30_minutes_idle_and_expires_8_hours_after_it_was_made() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    setup.session(admin.id, 1).await.unwrap();

    assert_eq!(setup.timed_out(1).await.unwrap(), None);
    setup.pass(IDLE_BUT_A_MICROSECOND);
    assert_eq!(setup.timed_out(1).await.unwrap(), None);
    setup.pass(MICROSECOND);
    assert_eq!(
        setup.timed_out(1).await.unwrap(),
        Some(database::queries::admin_sessions::Timeout::Idle)
    );

    let other = setup.admin("other@example.com").await.unwrap();
    let id = setup.session(other.id, 2).await.unwrap();
    let made = setup.now();
    while setup.now() + database::queries::admin_sessions::IDLE_MAX
        < made + database::queries::admin_sessions::LIFE_MAX
    {
        setup.pass(std::time::Duration::from_mins(10));
        setup.touch(id).await.unwrap();
    }
    let end = made + database::queries::admin_sessions::LIFE_MAX;
    setup.pass(std::time::Duration::try_from(end - MICROSECOND - setup.now()).unwrap());
    assert_eq!(setup.timed_out(2).await.unwrap(), None);
    setup.pass(MICROSECOND);
    assert_eq!(
        setup.timed_out(2).await.unwrap(),
        Some(database::queries::admin_sessions::Timeout::Expired)
    );
}

#[tokio::test]
async fn touch_refuses_an_idle_an_expired_or_a_later_seen_session_and_reads_refuse_corrupt_rows() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    let id = setup.session(admin.id, 1).await.unwrap();

    setup.pass(database::queries::admin_sessions::IDLE_MAX);
    let idle = setup.touch(id).await.unwrap_err();
    assert!(matches!(idle, database::Error::RowCount { .. }), "{idle:?}");
    assert_eq!(setup.find_session(1).await.unwrap().unwrap().last_seen_at(), start());

    let other = setup.admin("other@example.com").await.unwrap();
    let other_id = setup.session(other.id, 2).await.unwrap();
    let made = setup.now();
    while setup.now() + database::queries::admin_sessions::IDLE_MAX
        < made + database::queries::admin_sessions::LIFE_MAX
    {
        setup.pass(std::time::Duration::from_mins(10));
        setup.touch(other_id).await.unwrap();
    }
    let last = setup.now();
    setup.clock.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    let backwards = setup.touch(other_id).await.unwrap_err();
    assert!(matches!(backwards, database::Error::RowCount { .. }), "{backwards:?}");
    assert_eq!(setup.find_session(2).await.unwrap().unwrap().last_seen_at(), last);

    let end = made + database::queries::admin_sessions::LIFE_MAX;
    setup.pass(std::time::Duration::try_from(end - setup.now()).unwrap());
    let expired = setup.touch(other_id).await.unwrap_err();
    assert!(matches!(expired, database::Error::RowCount { .. }), "{expired:?}");
    assert_eq!(setup.find_session(2).await.unwrap().unwrap().last_seen_at(), last);

    let client = setup.look().await.unwrap();
    client
        .batch_execute(
            "ALTER TABLE admin_sessions DROP CONSTRAINT admin_sessions_seen_within_its_life;
             UPDATE admin_sessions SET last_seen_at = created_at - INTERVAL '1 microsecond'",
        )
        .await
        .unwrap();
    let corrupt = setup.find_session(1).await.unwrap_err();
    assert!(
        matches!(corrupt, database::Error::Query(diesel::result::Error::DeserializationError(_))),
        "{corrupt:?}"
    );
}

#[tokio::test]
async fn a_session_is_due_to_be_seen_again_a_step_after_it_was_last_seen() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    let id = setup.session(admin.id, 1).await.unwrap();
    let step = database::queries::admin_sessions::LAST_SEEN_STEP;

    assert!(!setup.last_seen_due(1).await.unwrap());
    setup.pass(step.checked_sub(MICROSECOND).unwrap());
    assert!(!setup.last_seen_due(1).await.unwrap());
    setup.pass(MICROSECOND);
    assert!(setup.last_seen_due(1).await.unwrap());

    setup.touch(id).await.unwrap();

    assert!(!setup.last_seen_due(1).await.unwrap());
    setup.pass(step);
    assert!(setup.last_seen_due(1).await.unwrap());
}

#[tokio::test]
async fn the_session_of_an_admin_ends_and_no_other_s() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    let other = setup.admin("other@example.com").await.unwrap();
    setup.session(admin.id, 1).await.unwrap();
    setup.session(other.id, 2).await.unwrap();
    let id = admin.id;
    let end = async || {
        let ended = setup.database.write(async move |connection| {
            database::queries::admin_sessions::end_of(
                connection,
                id,
                database::queries::admin_sessions::End::Replaced,
            )
            .await
        });
        ended.await.unwrap();
    };

    end().await;

    assert_eq!(setup.tokens(&[1, 2]).await.unwrap(), [2]);
    end().await;
    assert_eq!(setup.tokens(&[1, 2]).await.unwrap(), [2]);
    setup.session(admin.id, 3).await.unwrap();
    assert_eq!(setup.tokens(&[1, 2, 3]).await.unwrap(), [2, 3]);
}

#[tokio::test]
async fn a_session_ends_once_and_an_end_of_an_ended_one_changes_nothing() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    let id = setup.session(admin.id, 1).await.unwrap();
    let end = async |end: database::queries::admin_sessions::End| {
        let ended = setup.database.write(async move |connection| {
            database::queries::admin_sessions::end(connection, id, end).await
        });
        ended.await
    };
    end(database::queries::admin_sessions::End::SignedOut).await.unwrap();
    setup.pass(std::time::Duration::from_secs(1));

    let again = end(database::queries::admin_sessions::End::Replaced).await.unwrap_err();

    assert!(matches!(again, database::Error::RowCount { .. }), "{again:?}");
    let ended = "SELECT concat_ws(' ', ended_by, ended_at = created_at) FROM admin_sessions";
    let ended: String = setup.look().await.unwrap().query_one(ended, &[]).await.unwrap().get(0);
    assert_eq!(ended, "signed_out t");
}

#[tokio::test]
async fn a_session_that_timed_out_ends_for_its_timeout_whatever_the_reason_given() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    let other = setup.admin("other@example.com").await.unwrap();
    setup.session(admin.id, 1).await.unwrap();
    setup.pass(IDLE_BUT_A_MICROSECOND);
    setup.session(other.id, 2).await.unwrap();
    setup.pass(MICROSECOND);
    let end_of = async |id| {
        let ended = setup.database.write(async move |connection| {
            let end = database::queries::admin_sessions::End::Replaced;
            database::queries::admin_sessions::end_of(connection, id, end).await
        });
        ended.await.unwrap();
    };

    end_of(admin.id).await;
    end_of(other.id).await;

    assert_eq!(setup.tokens(&[1, 2]).await.unwrap(), Vec::<u8>::new());
    let url = setup.test_database.url();
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    let ends = "SELECT ended_by::text FROM admin_sessions ORDER BY id";
    let ends = client.query(ends, &[]).await.unwrap();
    let ends: Vec<String> = ends.iter().map(|row| row.get(0)).collect();
    assert_eq!(ends, ["idle", "replaced"]);
}
