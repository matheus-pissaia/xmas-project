pub use database::queries::admin_users::EMAIL_BYTES_MAX;
pub use database::queries::admin_users::EMAIL_BYTES_MIN;
pub use database::queries::admin_users::Email;
pub use database::queries::admin_users::EmailError;

pub(crate) fn open_email(
    cipher: &impl seal::Open,
    indexes: &blind_index::Indexes,
    stored: &database::queries::admin_users::StoredEmail,
) -> Result<database::queries::admin_users::Email, crate::admin_sessions::Error> {
    stored.open(cipher, indexes).map_err(|error| match error {
        database::queries::admin_users::OpenEmailError::Open(error) => {
            crate::admin_sessions::Error::Open(error)
        },
        database::queries::admin_users::OpenEmailError::NotAnEmail(error) => {
            crate::admin_sessions::Error::NotAnEmail(error)
        },
        database::queries::admin_users::OpenEmailError::TagNotEmail => {
            crate::admin_sessions::Error::TagNotEmail
        },
    })
}

#[derive(Debug)]
pub enum Error {
    Database(database::Error),
    Seal(seal::SealError),
    NoRandomness(password::GenerateError),
    Busy(password::Busy),
    Hash(password::HashError),
    HashCancelled(tokio::task::JoinError),
}

impl From<database::Error> for Error {
    fn from(error: database::Error) -> Self {
        Self::Database(error)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(error) => error.fmt(formatter),
            Self::Seal(error) => write!(formatter, "an admin's email didn't seal: {error}"),
            Self::NoRandomness(error) => error.fmt(formatter),
            Self::Busy(error) => write!(formatter, "an admin's password didn't hash: {error}"),
            Self::Hash(error) => write!(formatter, "an admin's password didn't hash: {error}"),
            Self::HashCancelled(error) => {
                write!(formatter, "an admin's password hash was cancelled: {error}")
            },
        }
    }
}

impl std::error::Error for Error {}

pub struct Created {
    pub public_id: database::types::Uuidv7,
    pub created_at: time::OffsetDateTime,
    pub may_grant: bool,
}

pub struct Prepared {
    password: password::Password,
    hash: password::Hash,
    email: database::queries::admin_users::SealedEmail,
}

impl Prepared {
    #[must_use]
    pub fn password(&self) -> &password::Password {
        &self.password
    }
}

#[must_use]
pub enum PrepareOutcome {
    Prepared(Prepared),
    EmailTaken,
}

#[must_use]
pub enum CreateOutcome {
    Created(Created),
    EmailTaken,
}

pub async fn prepare(
    database: &database::Pool,
    hasher: &password::Hasher,
    cipher: &impl seal::Seal,
    indexes: &blind_index::Indexes,
    email: &database::queries::admin_users::Email,
) -> Result<PrepareOutcome, Error> {
    let slot = hasher.slot().map_err(Error::Busy)?;
    let tag = email.blind_index(indexes);
    let taken = database
        .read(async |connection| {
            database::queries::admin_users::exists_by_email_blind_index(connection, &tag).await
        })
        .await?;
    if taken {
        return Ok(PrepareOutcome::EmailTaken);
    }
    let password = password::Password::generate().map_err(Error::NoRandomness)?;
    let (password, hash) = off_the_workers(move || {
        let hash = slot.hash(&password);
        (password, hash)
    })
    .await
    .map_err(|Cancelled(error)| Error::HashCancelled(error))?;
    let hash = hash.map_err(Error::Hash)?;
    let email = database::queries::admin_users::SealedEmail::seal(cipher, indexes, email)
        .map_err(Error::Seal)?;
    Ok(PrepareOutcome::Prepared(Prepared { password, hash, email }))
}

pub async fn create(
    database: &database::Pool,
    prepared: Prepared,
    host: &database::queries::admin_users::Host,
) -> Result<CreateOutcome, Error> {
    let Prepared { password: _, hash, email } = prepared;
    let outcome = database.write(async move |connection| {
        let taken = database::queries::admin_users::exists_by_email_blind_index(
            connection,
            email.blind_index(),
        )
        .await?;

        if taken {
            return Ok(std::ops::ControlFlow::Break(()));
        }

        let created =
            database::queries::admin_users::create(connection, &email, &hash, host).await?;
        let grant = crate::admin_permissions::Permission::GRANT.method();
        let held =
            database::queries::admin_user_permissions::held_by_an_active_admin(connection, grant);
        let may_grant = !held.await?;
        if may_grant {
            let granted = database::queries::admin_user_permissions::grant_at_creation(
                connection, created.id,
            );
            granted.await?;
        }

        Ok(std::ops::ControlFlow::Continue((created, may_grant)))
    });
    let std::ops::ControlFlow::Continue((created, may_grant)) = outcome.await? else {
        return Ok(CreateOutcome::EmailTaken);
    };
    let database::queries::admin_users::Created { id: _, public_id, created_at } = created;
    Ok(CreateOutcome::Created(Created { public_id, created_at, may_grant }))
}

pub(crate) struct Cancelled(pub(crate) tokio::task::JoinError);

pub(crate) async fn off_the_workers<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Cancelled> {
    match tokio::task::spawn_blocking(work).await {
        Ok(done) => Ok(done),
        Err(error) => match error.try_into_panic() {
            Ok(panicked) => std::panic::resume_unwind(panicked),
            Err(cancelled) => Err(Cancelled(cancelled)),
        },
    }
}

#[cfg(test)]
mod tests {
    use seal::Open as _;

    const CONNECTION_WAIT_MAX: database::WaitTimeout =
        database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

    fn now() -> time::OffsetDateTime {
        time::OffsetDateTime::from_unix_timestamp_nanos(1_762_600_000_123_456_000).unwrap()
    }

    type Setup = (database::testing::TestDatabase, database::Pool, tokio_postgres::Client);

    async fn setup() -> Setup {
        let test_database = database::testing::test_database().await;
        let database = database::testing::pool_with_clock(
            test_database.url(),
            std::num::NonZeroU16::MIN,
            CONNECTION_WAIT_MAX,
            std::sync::Arc::new(now),
        )
        .unwrap();
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        (test_database, database, client)
    }

    fn host() -> database::queries::admin_users::Host {
        database::queries::admin_users::Host::try_from("scaffold-7d9f8b6c4-x2k8q".to_owned())
            .unwrap()
    }

    fn hasher() -> password::Hasher {
        password::Hasher::new(std::num::NonZeroU8::MIN)
    }

    async fn prepare_with(
        database: &database::Pool,
        hasher: &password::Hasher,
        email: &str,
    ) -> Result<crate::admins::PrepareOutcome, crate::admins::Error> {
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let email = crate::admins::Email::try_from(email.to_owned()).unwrap();
        crate::admins::prepare(database, hasher, &cipher, &indexes, &email).await
    }

    fn prepared(outcome: crate::admins::PrepareOutcome) -> crate::admins::Prepared {
        let crate::admins::PrepareOutcome::Prepared(prepared) = outcome else {
            panic!("refused before the hash: the email is taken");
        };
        prepared
    }

    struct Made {
        created: crate::admins::Created,
        password: password::Password,
    }

    async fn create_with(
        database: &database::Pool,
        hasher: &password::Hasher,
        email: &str,
    ) -> Result<Option<Made>, crate::admins::Error> {
        let crate::admins::PrepareOutcome::Prepared(prepared) =
            prepare_with(database, hasher, email).await?
        else {
            return Ok(None);
        };
        let password =
            password::Password::try_from(prepared.password().expose().to_owned()).unwrap();
        let crate::admins::CreateOutcome::Created(created) =
            crate::admins::create(database, prepared, &host()).await?
        else {
            panic!("refused past the read: the email is taken");
        };
        Ok(Some(Made { created, password }))
    }

    async fn create(database: &database::Pool, email: &str) -> Option<Made> {
        create_with(database, &hasher(), email).await.unwrap()
    }

    fn made(made: Option<Made>) -> Made {
        made.expect("refused: the email is taken")
    }

    async fn rows(
        client: &tokio_postgres::Client,
    ) -> Vec<(String, Vec<u8>, Vec<u8>, String, String)> {
        let select = "SELECT public_id::text, email::bytea, email_blind_index::bytea, \
                      password_hash::text, created_on_host::text \
                      FROM admin_users JOIN admin_user_passwords ON admin_user_id = id ORDER BY id";
        let rows = client.query(select, &[]).await.unwrap();
        rows.iter()
            .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4)))
            .collect()
    }

    #[tokio::test]
    async fn an_admin_s_row_holds_neither_its_email_nor_its_password() {
        let (_test_database, database, client) = setup().await;

        let admin = made(create(&database, "Admin@Example.com").await);

        assert_eq!(admin.created.created_at, now());
        let [(public_id, email, email_blind_index, password_hash, created_on_host)] =
            <[_; 1]>::try_from(rows(&client).await).unwrap();
        assert_eq!(public_id, admin.created.public_id.to_string());
        assert_eq!(created_on_host, "scaffold-7d9f8b6c4-x2k8q");
        for clear in
            [&b"Admin@Example.com"[..], b"admin@example.com", admin.password.expose().as_bytes()]
        {
            for row in [&email, &email_blind_index, password_hash.as_bytes()] {
                assert!(!row.windows(clear.len()).any(|window| window == clear));
            }
        }
        let email = database::types::SealedBytea::<seal::Sensitive>::try_from(email).unwrap();
        let opened: String = seal::testing::cipher().open(&email).unwrap();
        assert_eq!(opened, "Admin@Example.com");
        let tag = blind_index::AdminEmailLowerBlindIndex::generate(
            &blind_index::testing::indexes(),
            "admin@example.com",
        );
        assert_eq!(email_blind_index, blind_index::Tag::as_bytes(&tag));
        let hasher = hasher();
        let verified = hasher.slot().unwrap().verify(admin.password, &password_hash);
        assert!(matches!(verified, Ok(password::Verified::Current)), "{verified:?}");
        let other = password::Password::generate().unwrap();
        let verified = hasher.slot().unwrap().verify(other, &password_hash);
        assert!(matches!(verified, Ok(password::Verified::Wrong)), "{verified:?}");
    }

    #[tokio::test]
    async fn an_admin_is_refused_while_every_slot_of_the_hasher_is_held() {
        let (_test_database, database, client) = setup().await;
        let hasher = hasher();
        let held = hasher.slot().unwrap();

        let refused = create_with(&database, &hasher, "admin@example.com").await;

        assert!(matches!(refused, Err(crate::admins::Error::Busy(password::Busy))));
        assert_eq!(rows(&client).await.len(), 0);
        drop(held);
        let admin = made(create_with(&database, &hasher, "admin@example.com").await.unwrap());
        assert_eq!(rows(&client).await[0].0, admin.created.public_id.to_string());
    }

    #[tokio::test]
    async fn a_second_admin_of_one_email_in_any_case_is_refused_and_writes_nothing() {
        let (_test_database, database, client) = setup().await;
        let first = made(create(&database, "admin@example.com").await);

        for spelling in ["admin@example.com", "ADMIN@EXAMPLE.COM", "Admin@example.com"] {
            let refused = create(&database, spelling).await;
            assert!(refused.is_none(), "{spelling}");
        }
        let second = made(create(&database, "other@example.com").await);

        assert_ne!(first.password.expose(), second.password.expose());
        let rows = rows(&client).await;
        let public_ids: Vec<_> = rows.into_iter().map(|row| row.0).collect();
        let made = [first.created.public_id.to_string(), second.created.public_id.to_string()];
        assert_eq!(public_ids, made);
    }

    #[tokio::test]
    async fn an_admin_prepared_while_the_email_was_free_is_refused_once_it_is_taken() {
        let (_test_database, database, client) = setup().await;
        let hasher = password::Hasher::new(std::num::NonZeroU8::new(2).unwrap());
        let first = prepared(prepare_with(&database, &hasher, "admin@example.com").await.unwrap());
        let second = prepared(prepare_with(&database, &hasher, "Admin@Example.com").await.unwrap());

        let made = crate::admins::create(&database, first, &host()).await.unwrap();
        let refused = crate::admins::create(&database, second, &host()).await.unwrap();

        let crate::admins::CreateOutcome::Created(made) = made else {
            panic!("refused: the email is taken")
        };
        assert!(matches!(refused, crate::admins::CreateOutcome::EmailTaken));
        let [(public_id, ..)] = <[_; 1]>::try_from(rows(&client).await).unwrap();
        assert_eq!(public_id, made.public_id.to_string());
    }

    #[tokio::test]
    async fn a_prepared_admin_writes_nothing_until_it_is_created() {
        let (_test_database, database, client) = setup().await;

        let outcome = prepare_with(&database, &hasher(), "admin@example.com").await.unwrap();
        let prepared = prepared(outcome);

        assert_eq!(rows(&client).await.len(), 0);
        let made = crate::admins::create(&database, prepared, &host()).await.unwrap();
        let crate::admins::CreateOutcome::Created(made) = made else {
            panic!("refused: the email is taken")
        };
        let [(public_id, ..)] = <[_; 1]>::try_from(rows(&client).await).unwrap();
        assert_eq!(public_id, made.public_id.to_string());
    }

    fn email(text: &str) -> Result<crate::admins::Email, crate::admins::EmailError> {
        crate::admins::Email::try_from(text.to_owned())
    }

    #[test]
    fn an_email_has_one_at_with_something_on_each_side() {
        let longest = format!(
            "{}@example.com",
            "a".repeat(crate::admins::EMAIL_BYTES_MAX - "@example.com".len())
        );
        for text in
            ["admin@example.com", "a@b", "Admin+1@Example.com", "a!#$%&'*/=?^`{|}~@b", &longest]
        {
            assert_eq!(email(text).unwrap().as_str(), text);
        }
        assert_eq!(format!("{:?}", email("admin@example.com").unwrap()), "Email(..)");
    }

    #[test]
    fn an_email_that_breaks_a_rule_is_refused_for_it() {
        let longer = format!(
            "{}@example.com",
            "a".repeat(crate::admins::EMAIL_BYTES_MAX + 1 - "@example.com".len())
        );
        let refused: [(&str, crate::admins::EmailError); 14] = [
            (&longer, crate::admins::EmailError::TooLong),
            ("", crate::admins::EmailError::NotOneAt),
            ("admin", crate::admins::EmailError::NotOneAt),
            ("a@b@c", crate::admins::EmailError::NotOneAt),
            ("@example.com", crate::admins::EmailError::EmptyPart),
            ("admin@", crate::admins::EmailError::EmptyPart),
            ("@", crate::admins::EmailError::EmptyPart),
            ("admin @example.com", crate::admins::EmailError::NotPrintableAscii),
            ("admin@example.com\n", crate::admins::EmailError::NotPrintableAscii),
            ("admin\t@example.com", crate::admins::EmailError::NotPrintableAscii),
            ("admin\0@example.com", crate::admins::EmailError::NotPrintableAscii),
            ("admin\u{7f}@example.com", crate::admins::EmailError::NotPrintableAscii),
            ("admin\u{a0}@example.com", crate::admins::EmailError::NotPrintableAscii),
            ("são@paulo.br", crate::admins::EmailError::NotPrintableAscii),
        ];
        for (text, error) in refused {
            assert_eq!(email(text), Err(error), "{text:?}");
        }
    }

    #[test]
    fn opening_a_stored_email_refuses_non_emails_and_mismatched_tags() {
        use seal::Seal as _;

        let cipher = seal::testing::cipher();
        let indexes = blind_index::testing::indexes();
        let stored_of = |text: &str, tagged_as: &str| {
            let sealed: seal::Ciphertext<database::queries::admin_users::EmailClass> =
                cipher.seal(text).unwrap();
            let tag =
                database::queries::admin_users::EmailBlindIndex::generate(&indexes, tagged_as);
            database::queries::admin_users::StoredEmail {
                email: database::types::SealedBytea::from(&sealed),
                email_blind_index: database::types::BlindIndex::from(&tag),
            }
        };

        let valid = stored_of("Admin@Example.com", "admin@example.com");
        assert_eq!(
            crate::admins::open_email(&cipher, &indexes, &valid).unwrap().as_str(),
            "Admin@Example.com"
        );

        let not_email = stored_of("not an email", "not an email");
        assert!(matches!(
            crate::admins::open_email(&cipher, &indexes, &not_email),
            Err(crate::admin_sessions::Error::NotAnEmail(
                crate::admins::EmailError::NotPrintableAscii
            ))
        ));

        let wrong_tag = stored_of("admin@example.com", "other@example.com");
        assert!(matches!(
            crate::admins::open_email(&cipher, &indexes, &wrong_tag),
            Err(crate::admin_sessions::Error::TagNotEmail)
        ));
    }
}

#[cfg(test)]
mod lifecycle {
    use proptest::strategy::Strategy as _;

    const CONNECTION_WAIT_MAX: database::WaitTimeout =
        database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

    const ADMINS_COUNT: usize = 3;

    const WRONG: &str = "a password of nobody at all";

    const WAITS_SECONDS: [std::num::NonZeroU64; 9] = [
        std::num::NonZeroU64::new(30).unwrap(),
        std::num::NonZeroU64::new(61).unwrap(),
        std::num::NonZeroU64::new(299).unwrap(),
        std::num::NonZeroU64::new(301).unwrap(),
        std::num::NonZeroU64::new(601).unwrap(),
        std::num::NonZeroU64::new(1_799).unwrap(),
        std::num::NonZeroU64::new(1_801).unwrap(),
        std::num::NonZeroU64::new(3_600).unwrap(),
        std::num::NonZeroU64::new(28_800).unwrap(),
    ];

    const ONE_SECOND: std::num::NonZeroU64 = std::num::NonZeroU64::new(1).unwrap();

    const STEP_SECONDS: u64 = 30;

    const LAST_SEEN_STEP_SECONDS: u64 = 60;

    const IDLE_SECONDS_MAX: u64 = 30 * 60;

    const LIFE_SECONDS_MAX: u64 = 8 * 60 * 60;

    const CHALLENGE_LIFE_SECONDS: std::num::NonZeroU64 = std::num::NonZeroU64::new(5 * 60).unwrap();

    const ENROLMENT_LIFE_SECONDS: u64 = 10 * 60;

    const FAILURES_TO_LOCK_OUT: usize = 5;

    const FAILURES_READ_MAX: usize = 11;

    const LOCKOUT_SECONDS_FIRST: u64 = 60;

    const LOCKOUT_SECONDS_MAX: u64 = 60 * 60;

    const EXPIRES_IN_SECONDS: u64 = 60 * 60;

    const EXPIRY_SECONDS_MAX: u64 = 8_760 * 60 * 60;

    const RECOVERY_CODES_COUNT: usize = totp::RECOVERY_CODES;

    const WRONG_STEP_OFFSET: i8 = 5;

    const PASSKEYS_LIVE_MAX: usize = 10;

    const MICROSECONDS_PER_SECOND: i64 = 1_000_000;

    const AUTHENTICATOR_COUNTER_OFFSET: usize = 33;

    const AUTHENTICATOR_COUNTER_BYTES: usize = 4;

    const START_ACTIONS_MAX: usize = 3;

    const STEP_ACTIONS_MAX: usize = 12;

    const ACTIONS_MAX: usize = START_ACTIONS_MAX + STEP_ACTIONS_MAX;

    const SESSIONS_MAX: usize = ACTIONS_MAX;

    const SEEDED_ATTEMPTS: usize = 6;

    const ATTEMPTS_MAX: usize = SEEDED_ATTEMPTS + ACTIONS_MAX * (FAILURES_TO_LOCK_OUT + 1);

    const ENROLMENTS_MAX: usize = ACTIONS_MAX;

    const TOTPS_MAX: usize = ACTIONS_MAX;

    const PASSKEYS_MAX: usize = 1 + ACTIONS_MAX;

    const GRANTS_MAX: usize = 4 + ACTIONS_MAX;

    const LOGS_MAX: usize = ACTIONS_MAX;

    const _: () = assert!(ADMINS_COUNT == AdminId::ALL.len());
    const _: () = assert!(WAITS_SECONDS.len() > 6);
    const _: () = assert!(FAILURES_TO_LOCK_OUT > 0);
    const _: () = assert!(FAILURES_READ_MAX > FAILURES_TO_LOCK_OUT);
    const _: () = assert!(FAILURES_READ_MAX - FAILURES_TO_LOCK_OUT < 63);
    const _: () = assert!(
        (LOCKOUT_SECONDS_FIRST << (FAILURES_READ_MAX - FAILURES_TO_LOCK_OUT))
            >= LOCKOUT_SECONDS_MAX
    );
    const _: () = assert!(
        (LOCKOUT_SECONDS_FIRST << (FAILURES_READ_MAX - FAILURES_TO_LOCK_OUT - 1))
            < LOCKOUT_SECONDS_MAX
    );
    const _: () = assert!(STEP_SECONDS == totp::STEP_SECONDS);
    const _: () = assert!(
        LAST_SEEN_STEP_SECONDS == database::queries::admin_sessions::LAST_SEEN_STEP.as_secs()
    );
    const _: () =
        assert!(IDLE_SECONDS_MAX == database::queries::admin_sessions::IDLE_MAX.as_secs());
    const _: () =
        assert!(LIFE_SECONDS_MAX == database::queries::admin_sessions::LIFE_MAX.as_secs());
    const _: () =
        assert!(CHALLENGE_LIFE_SECONDS.get() == crate::admin_passkeys::CHALLENGE_LIFE.as_secs());
    const _: () = assert!(
        ENROLMENT_LIFE_SECONDS == database::queries::admin_user_totps::ENROLMENT_LIFE.as_secs()
    );
    const _: () = assert!(
        LOCKOUT_SECONDS_FIRST
            == database::queries::admin_user_auth_attempts::LOCKOUT_FIRST.as_secs()
    );
    const _: () = assert!(
        LOCKOUT_SECONDS_MAX == database::queries::admin_user_auth_attempts::LOCKOUT_MAX.as_secs()
    );
    const _: () = assert!(
        EXPIRY_SECONDS_MAX
            == database::queries::admin_user_permissions::EXPIRY_MAX.whole_seconds().unsigned_abs()
    );
    const _: () = assert!(RECOVERY_CODES_COUNT == 10);
    const _: () = assert!(database::queries::admin_user_auth_attempts::FAILURES_TO_LOCK_OUT == 5);
    const _: () = assert!(crate::admin_passkeys::LIVE_MAX == 10);

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum AdminId {
        Root,
        Second,
        Issued,
    }

    impl AdminId {
        const ALL: [Self; ADMINS_COUNT] = [Self::Root, Self::Second, Self::Issued];

        const fn index(self) -> usize {
            match self {
                Self::Root => 0,
                Self::Second => 1,
                Self::Issued => 2,
            }
        }

        const fn email_str(self) -> &'static str {
            match self {
                Self::Root => "root@example.com",
                Self::Second => "second@example.com",
                Self::Issued => "issued@example.com",
            }
        }
    }

    const fn named_email_str(admin: Option<AdminId>) -> &'static str {
        match admin {
            Some(admin) => admin.email_str(),
            None => "nobody@example.com",
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum PasswordSlot {
        First,
        Second,
    }

    impl PasswordSlot {
        const fn other(self) -> Self {
            match self {
                Self::First => Self::Second,
                Self::Second => Self::First,
            }
        }

        const fn as_str(self) -> &'static str {
            match self {
                Self::First => "correct horse battery staple",
                Self::Second => "a second password of its own",
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum PasskeyLabel {
        Laptop,
        Phone,
    }

    impl PasskeyLabel {
        const fn as_str(self) -> &'static str {
            match self {
                Self::Laptop => "Laptop",
                Self::Phone => "Phone",
            }
        }

        fn parse(text: &str) -> Self {
            match text {
                "Laptop" => Self::Laptop,
                "Phone" => Self::Phone,
                other => panic!("{other}: unexpected passkey label"),
            }
        }

        fn name(self) -> database::queries::admin_user_passkeys::Name {
            database::queries::admin_user_passkeys::Name::try_from(self.as_str().to_owned())
                .unwrap()
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TestPermission {
        List,
        Revoke,
        Grant,
    }

    impl TestPermission {
        const fn permission(self) -> crate::admin_permissions::Permission {
            match self {
                Self::List => crate::admin_permissions::Permission::LIST,
                Self::Revoke => crate::admin_permissions::Permission::REVOKE,
                Self::Grant => crate::admin_permissions::Permission::GRANT,
            }
        }

        const fn method(self) -> database::queries::admin_user_permissions::PermissionMethod {
            self.permission().method()
        }

        const fn rpc(self) -> crate::admin_permissions::Rpc {
            match self {
                Self::List => crate::admin_permissions::Rpc::ListPermissions,
                Self::Revoke => crate::admin_permissions::Rpc::RevokePermission,
                Self::Grant => crate::admin_permissions::Rpc::GrantPermission,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    struct SessionIdx(usize);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct EnrolmentIdx(usize);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct TotpIdx(usize);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct PasskeyIdx(usize);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct RecoverySlot(u8);

    impl RecoverySlot {
        const ALL: [Self; RECOVERY_CODES_COUNT] = [
            Self(0),
            Self(1),
            Self(2),
            Self(3),
            Self(4),
            Self(5),
            Self(6),
            Self(7),
            Self(8),
            Self(9),
        ];

        fn index(self) -> usize {
            usize::from(self.0)
        }
    }

    #[derive(Debug, Clone, Copy)]
    enum Token {
        Open(proptest::sample::Index),
        Enrolling(proptest::sample::Index),
        WithTotp(proptest::sample::Index),
        Latest(AdminId),
        Earlier(proptest::sample::Index),
        Forged,
    }

    #[derive(Debug, Clone, Copy)]
    enum Offered {
        Fitting,
        Nothing,
        Code(i8),
        Recovery(proptest::sample::Index),
        AnyRecovery(proptest::sample::Index),
    }

    #[derive(Debug, Clone, Copy)]
    enum Key {
        Own(proptest::sample::Index),
        Any(proptest::sample::Index),
        Stranger,
    }

    #[derive(Debug, Clone, Copy)]
    enum PasskeyStepUp {
        Unbegun,
        Begun { key: Key, late: bool },
    }

    #[derive(Debug, Clone, Copy)]
    enum Proof {
        Fitting(proptest::sample::Index),
        Password { right: bool, offered: Offered },
        Passkey(PasskeyStepUp),
    }

    #[derive(Debug, Clone, Copy)]
    enum ResolvedProof {
        Password { right: bool, offered: Offered },
        Passkey(PasskeyStepUp),
    }

    #[derive(Debug, Clone, Copy)]
    enum Expiry {
        Never,
        InAnHour,
        Now,
        PastTheMax,
    }

    #[derive(Debug, Clone, Copy)]
    enum Credential {
        New,
        Live(proptest::sample::Index),
    }

    #[derive(Debug, Clone, Copy)]
    enum Target {
        Own(proptest::sample::Index),
        Any(proptest::sample::Index),
        Never,
    }

    #[derive(Debug, Clone, Copy)]
    enum Action {
        Wait(std::num::NonZeroU64),
        SignIn {
            admin: Option<AdminId>,
            right: bool,
            offered: Offered,
        },
        LockOut(AdminId),
        PasskeySignIn {
            key: Key,
            replay: bool,
        },
        SignOut(Token),
        Authenticate(Token),
        ChangePassword {
            token: Token,
            right: bool,
            offered: Offered,
            same: bool,
        },
        Enrol(Token),
        Confirm {
            token: Token,
            right: bool,
            code: Option<i8>,
        },
        RemoveTotp {
            token: Token,
            proof: Proof,
        },
        AddPasskey {
            token: Token,
            proof: Proof,
            name: PasskeyLabel,
            credential: Credential,
            begun: bool,
        },
        RemovePasskey {
            token: Token,
            proof: Proof,
            target: Target,
        },
        Grant {
            token: Token,
            proof: Proof,
            admin: Option<AdminId>,
            permission: TestPermission,
            expiry: Expiry,
        },
        Revoke {
            token: Token,
            proof: Proof,
            admin: Option<AdminId>,
            permission: TestPermission,
        },
        Check {
            token: Token,
            permission: TestPermission,
        },
        Deactivate(Option<AdminId>),
        RemoveAll(Option<AdminId>),
    }

    fn index() -> impl proptest::strategy::Strategy<Value = proptest::sample::Index> {
        proptest::arbitrary::any::<proptest::sample::Index>()
    }

    fn acting() -> impl proptest::strategy::Strategy<Value = AdminId> {
        proptest::prop_oneof![
            5 => proptest::strategy::Just(AdminId::Root),
            3 => proptest::strategy::Just(AdminId::Second),
            2 => proptest::strategy::Just(AdminId::Issued),
        ]
    }

    fn named() -> impl proptest::strategy::Strategy<Value = Option<AdminId>> {
        proptest::prop_oneof![
            9 => acting().prop_map(Some),
            1 => proptest::strategy::Just(None),
        ]
    }

    fn permission() -> impl proptest::strategy::Strategy<Value = TestPermission> {
        proptest::sample::select(vec![
            TestPermission::List,
            TestPermission::Revoke,
            TestPermission::Grant,
        ])
    }

    fn passkey_label() -> impl proptest::strategy::Strategy<Value = PasskeyLabel> {
        proptest::sample::select(vec![PasskeyLabel::Laptop, PasskeyLabel::Phone])
    }

    fn token() -> proptest::strategy::BoxedStrategy<Token> {
        proptest::prop_oneof![
            12 => index().prop_map(Token::Open),
            3 => acting().prop_map(Token::Latest),
            1 => index().prop_map(Token::Earlier),
            1 => proptest::strategy::Just(Token::Forged),
        ]
        .boxed()
    }

    fn toward(
        focused: impl proptest::strategy::Strategy<Value = Token> + 'static,
    ) -> proptest::strategy::BoxedStrategy<Token> {
        proptest::prop_oneof![7 => focused, 3 => token()].boxed()
    }

    fn offered() -> proptest::strategy::BoxedStrategy<Offered> {
        proptest::prop_oneof![
            8 => proptest::strategy::Just(Offered::Fitting),
            1 => proptest::strategy::Just(Offered::Nothing),
            2 => (-2..=1_i8).prop_map(Offered::Code),
            2 => index().prop_map(Offered::Recovery),
            1 => index().prop_map(Offered::AnyRecovery),
        ]
        .boxed()
    }

    fn key() -> proptest::strategy::BoxedStrategy<Key> {
        proptest::prop_oneof![
            6 => index().prop_map(Key::Own),
            5 => index().prop_map(Key::Any),
            5 => proptest::strategy::Just(Key::Stranger),
        ]
        .boxed()
    }

    fn passkey_step_up() -> proptest::strategy::BoxedStrategy<PasskeyStepUp> {
        proptest::prop_oneof![
            85 => (key(), proptest::bool::weighted(0.2))
                .prop_map(|(key, late)| PasskeyStepUp::Begun { key, late }),
            15 => proptest::strategy::Just(PasskeyStepUp::Unbegun),
        ]
        .boxed()
    }

    fn proof() -> proptest::strategy::BoxedStrategy<Proof> {
        proptest::prop_oneof![
            10 => index().prop_map(Proof::Fitting),
            2 => (proptest::bool::weighted(0.6), offered())
                .prop_map(|(right, offered)| Proof::Password { right, offered }),
            6 => passkey_step_up().prop_map(Proof::Passkey),
        ]
        .boxed()
    }

    fn expiry() -> impl proptest::strategy::Strategy<Value = Expiry> {
        proptest::prop_oneof![
            6 => proptest::strategy::Just(Expiry::Never),
            2 => proptest::strategy::Just(Expiry::InAnHour),
            1 => proptest::strategy::Just(Expiry::Now),
            1 => proptest::strategy::Just(Expiry::PastTheMax),
        ]
    }

    fn sessions() -> proptest::strategy::BoxedStrategy<Action> {
        let deactivated = proptest::prop_oneof![
            1 => acting().prop_map(Some),
            1 => proptest::strategy::Just(None),
        ];
        let holder = proptest::prop_oneof![
            2 => proptest::strategy::Just(Some(AdminId::Root)),
            4 => proptest::strategy::Just(Some(AdminId::Second)),
            1 => proptest::strategy::Just(Some(AdminId::Issued)),
            1 => proptest::strategy::Just(None),
        ];
        let wait = proptest::prop_oneof![
            6 => proptest::sample::select(WAITS_SECONDS[..3].to_vec()),
            2 => proptest::sample::select(WAITS_SECONDS[3..6].to_vec()),
            1 => proptest::sample::select(WAITS_SECONDS[6..].to_vec()),
        ]
        .prop_map(Action::Wait);
        proptest::prop_oneof![
            6 => wait,
            2 => (named(), proptest::bool::weighted(0.7), offered())
                .prop_map(|(admin, right, offered)| Action::SignIn { admin, right, offered }),
            10 => (key(), proptest::bool::weighted(0.1))
                .prop_map(|(key, replay)| Action::PasskeySignIn { key, replay }),
            4 => token().prop_map(Action::SignOut),
            6 => token().prop_map(Action::Authenticate),
            3 => (token(), proptest::bool::weighted(0.8), offered(), proptest::bool::weighted(0.2))
                .prop_map(|(token, right, offered, same)| {
                    Action::ChangePassword { token, right, offered, same }
                }),
            2 => deactivated.prop_map(Action::Deactivate),
            3 => holder.prop_map(Action::RemoveAll),
        ]
        .boxed()
    }

    fn factors() -> proptest::strategy::BoxedStrategy<Action> {
        let code = proptest::option::weighted(0.8, -1..=1_i8);
        let credential = proptest::prop_oneof![
            9 => proptest::strategy::Just(Credential::New),
            1 => index().prop_map(Credential::Live),
        ];
        let target = proptest::prop_oneof![
            8 => index().prop_map(Target::Own),
            1 => index().prop_map(Target::Any),
            2 => proptest::strategy::Just(Target::Never),
        ];
        let granting = proptest::prop_oneof![
            3 => proptest::strategy::Just(Token::Latest(AdminId::Root)),
            4 => proptest::strategy::Just(Token::Latest(AdminId::Second)),
            3 => token(),
        ];
        let receiving = proptest::prop_oneof![
            1 => proptest::strategy::Just(Some(AdminId::Root)),
            3 => proptest::strategy::Just(Some(AdminId::Second)),
            4 => proptest::strategy::Just(Some(AdminId::Issued)),
            1 => proptest::strategy::Just(None),
        ];
        let revoker = toward(proptest::strategy::Just(Token::Latest(AdminId::Second)));
        let enrolling = toward(index().prop_map(Token::Enrolling));
        let with_totp = proptest::prop_oneof![
            9 => index().prop_map(Token::WithTotp),
            1 => token(),
        ];
        proptest::prop_oneof![
            8 => token().prop_map(Action::Enrol),
            5 => (enrolling, proptest::bool::weighted(0.85), code)
                .prop_map(|(token, right, code)| Action::Confirm { token, right, code }),
            10 => (with_totp, proof())
                .prop_map(|(token, proof)| Action::RemoveTotp { token, proof }),
            10 => (
                token(),
                proof(),
                passkey_label(),
                credential,
                proptest::bool::weighted(0.9),
            )
                .prop_map(|(token, proof, name, credential, begun)| {
                    Action::AddPasskey { token, proof, name, credential, begun }
                }),
            6 => (token(), proof(), target)
                .prop_map(|(token, proof, target)| Action::RemovePasskey { token, proof, target }),
            10 => (granting, proof(), receiving, permission(), expiry()).prop_map(
                |(token, proof, admin, permission, expiry)| {
                    Action::Grant { token, proof, admin, permission, expiry }
                }
            ),
            9 => (revoker, proof(), named(), permission()).prop_map(
                |(token, proof, admin, permission)| {
                    Action::Revoke { token, proof, admin, permission }
                }
            ),
            7 => (token(), permission())
                .prop_map(|(token, permission)| Action::Check { token, permission }),
        ]
        .boxed()
    }

    fn sign_in_action(admin: AdminId) -> Action {
        Action::SignIn { admin: Some(admin), right: true, offered: Offered::Fitting }
    }

    fn start() -> impl proptest::strategy::Strategy<Value = Vec<Action>> {
        let passkey = |index| Action::PasskeySignIn { key: Key::Own(index), replay: false };
        let totp = |code| {
            let token = Token::Latest(AdminId::Root);
            let confirm = Action::Confirm { token, right: true, code: Some(code) };
            vec![sign_in_action(AdminId::Root), Action::Enrol(token), confirm]
        };
        proptest::prop_oneof![
            6 => index().prop_map(move |index| vec![passkey(index)]),
            2 => proptest::strategy::Just(vec![sign_in_action(AdminId::Root)]),
            2 => index().prop_map(move |index| vec![sign_in_action(AdminId::Root), passkey(index)]),
            3 => (-1..=1_i8).prop_map(totp),
            1 => proptest::strategy::Just(vec![sign_in_action(AdminId::Issued)]),
            1 => index()
                .prop_map(move |index| vec![sign_in_action(AdminId::Issued), passkey(index)]),
            1 => proptest::strategy::Just(Vec::new()),
        ]
    }

    fn actions() -> impl proptest::strategy::Strategy<Value = Vec<Action>> {
        let lock_out = acting().prop_map(Action::LockOut);
        let action_step = proptest::prop_oneof![100 => sessions(), 130 => factors(), 2 => lock_out];
        let steps = proptest::collection::vec(action_step, 1..=STEP_ACTIONS_MAX);
        (start(), steps).prop_map(|(mut start, steps)| {
            assert!(start.len() <= START_ACTIONS_MAX);
            assert!(steps.len() <= STEP_ACTIONS_MAX);
            start.extend(steps);
            assert!(start.len() <= ACTIONS_MAX);
            start
        })
    }

    #[derive(Debug, Clone, Copy)]
    enum PickedFactor {
        Nothing,
        Code(u64),
        Recovery(Option<(TotpIdx, RecoverySlot)>),
    }

    #[derive(Debug, Clone, Copy)]
    enum Given {
        Nothing,
        Code { matched_step: Option<u64> },
        Recovery(Option<(TotpIdx, RecoverySlot)>),
    }

    const fn method_of(given: Given) -> database::queries::admin_user_auth_attempts::Method {
        match given {
            Given::Nothing => database::queries::admin_user_auth_attempts::Method::Password,
            Given::Code { .. } => {
                database::queries::admin_user_auth_attempts::Method::PasswordAndTotp
            },
            Given::Recovery(_) => {
                database::queries::admin_user_auth_attempts::Method::PasswordAndRecoveryCode
            },
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Spend {
        Step(TotpIdx, u64),
        Recovery(TotpIdx, RecoverySlot),
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Second {
        NotAsked,
        Missing,
        Wrong,
        Matched(Spend),
    }

    #[derive(Debug, Clone, Copy)]
    enum Plan {
        Password { right: bool, given: Given },
        UnbegunPasskey,
        Passkey { key: Option<PasskeyIdx>, counter: std::num::NonZeroU32 },
    }

    #[derive(Debug, Clone, Copy)]
    enum Passed {
        Password {
            method: database::queries::admin_user_auth_attempts::Method,
            spend: Option<Spend>,
        },
        Passkey {
            row: PasskeyIdx,
            counter: std::num::NonZeroU32,
        },
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Seen {
        NoSession,
        Ended(SessionIdx),
        Open(SessionIdx),
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum FreshRefused {
        NoSession,
        MustChangePassword,
    }

    impl FreshRefused {
        const fn step_up(self) -> crate::admin_step_up::Refused {
            match self {
                Self::NoSession => crate::admin_step_up::Refused::NoSession,
                Self::MustChangePassword => crate::admin_step_up::Refused::MustChangePassword,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TotpStepUpStopped {
        Refused(crate::admin_step_up::Refused),
        TotpOff,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum PresentedChallenge {
        Unbegun,
        Begun,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum PasswordFailure {
        LockedOut,
        WrongPassword,
        MissingSecondFactor,
        WrongSecondFactor,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum AttemptMethod {
        Password(database::queries::admin_user_auth_attempts::Method),
        Passkey,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum PasswordOutcome {
        Succeeded,
        Failed(PasswordFailure),
        Deactivated,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum FreshPasswordOutcome {
        Succeeded,
        Failed(PasswordFailure),
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ConfirmAttemptOutcome {
        Succeeded,
        WrongPassword,
        WrongSecondFactor,
        LockedOut,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum PasskeySignInOutcome {
        Succeeded,
        WrongPasskey,
        Deactivated,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum PasskeyStepUpOutcome {
        Succeeded,
        WrongPasskey,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum AttemptDetail {
        NoAdmin {
            method: AttemptMethod,
        },
        PasswordSignIn {
            admin: AdminId,
            method: database::queries::admin_user_auth_attempts::Method,
            outcome: PasswordOutcome,
        },
        PasswordChange {
            admin: AdminId,
            method: database::queries::admin_user_auth_attempts::Method,
            outcome: FreshPasswordOutcome,
        },
        ConfirmTotp {
            admin: AdminId,
            outcome: ConfirmAttemptOutcome,
        },
        PasswordStepUp {
            admin: AdminId,
            step_up: database::queries::admin_user_auth_attempts::StepUp,
            method: database::queries::admin_user_auth_attempts::Method,
            outcome: FreshPasswordOutcome,
        },
        PasskeySignIn {
            admin: AdminId,
            outcome: PasskeySignInOutcome,
        },
        PasskeyStepUp {
            admin: AdminId,
            step_up: database::queries::admin_user_auth_attempts::StepUp,
            outcome: PasskeyStepUpOutcome,
        },
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SignInResult {
        SignedIn { must_change: bool },
        Refused,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum AuthResult {
        Full(AdminId),
        MustChangePassword,
        NoSession,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ChangePasswordResult {
        Changed,
        NoSession,
        WrongPassword,
        SamePassword,
        LockedOut,
        ChangedMeanwhile,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum EnrolResult {
        Enrolled,
        NoSession,
        MustChangePassword,
        TotpOn,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ConfirmResult {
        Confirmed,
        NoSession,
        MustChangePassword,
        NoEnrolment,
        Expired,
        Refused,
        LockedOut,
        ChangedMeanwhile,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum RemoveTotpResult {
        Removed,
        TotpOff,
        Refused(crate::admin_step_up::Refused),
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum BeginAddResult {
        Begun,
        NoSession,
        MustChangePassword,
        TooMany,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum BeginStepUpResult {
        Begun,
        NoSession,
        MustChangePassword,
        NoPasskey,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum DeactivateResult {
        Deactivated,
        NotFound,
        AlreadyDeactivated,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum CoverageKind {
        AddPasskeyAdded,
        AddPasskeyRefused,
        AuthenticateFull,
        AuthenticateRefused,
        BeginAddPasskeyBegun,
        BeginAddPasskeyRefused,
        BeginStepUpBegun,
        BeginStepUpRefused,
        ChangePasswordChanged,
        ChangePasswordRefused,
        CheckForbidden,
        CheckPermitted,
        CheckRefused,
        ConfirmTotpConfirmed,
        ConfirmTotpRefused,
        DeactivateDeactivated,
        DeactivateRefused,
        EnrolEnrolled,
        EnrolRefused,
        GrantGranted,
        GrantRefused,
        LockOutTried,
        PasskeySignInRefused,
        PasskeySignInSucceeded,
        RemoveAllPasskeysRefused,
        RemoveAllPasskeysRemoved,
        RemovePasskeyRefused,
        RemovePasskeyRemoved,
        RemoveTotpRefused,
        RemoveTotpRemoved,
        RevokeRefused,
        RevokeRevoked,
        SignInLockedOut,
        SignInRefused,
        SignInSucceeded,
        SignOutRefused,
        SignOutSignedOut,
        StepUpRefusedBeforeProof,
        StepUpRefusedForChallenge,
        StepUpRefusedWrongCredentials,
        StepUpRefusedWrongPasskey,
        WaitWaited,
    }

    impl CoverageKind {
        const ALL: [Self; 42] = [
            Self::AddPasskeyAdded,
            Self::AddPasskeyRefused,
            Self::AuthenticateFull,
            Self::AuthenticateRefused,
            Self::BeginAddPasskeyBegun,
            Self::BeginAddPasskeyRefused,
            Self::BeginStepUpBegun,
            Self::BeginStepUpRefused,
            Self::ChangePasswordChanged,
            Self::ChangePasswordRefused,
            Self::CheckForbidden,
            Self::CheckPermitted,
            Self::CheckRefused,
            Self::ConfirmTotpConfirmed,
            Self::ConfirmTotpRefused,
            Self::DeactivateDeactivated,
            Self::DeactivateRefused,
            Self::EnrolEnrolled,
            Self::EnrolRefused,
            Self::GrantGranted,
            Self::GrantRefused,
            Self::LockOutTried,
            Self::PasskeySignInRefused,
            Self::PasskeySignInSucceeded,
            Self::RemoveAllPasskeysRefused,
            Self::RemoveAllPasskeysRemoved,
            Self::RemovePasskeyRefused,
            Self::RemovePasskeyRemoved,
            Self::RemoveTotpRefused,
            Self::RemoveTotpRemoved,
            Self::RevokeRefused,
            Self::RevokeRevoked,
            Self::SignInLockedOut,
            Self::SignInRefused,
            Self::SignInSucceeded,
            Self::SignOutRefused,
            Self::SignOutSignedOut,
            Self::StepUpRefusedBeforeProof,
            Self::StepUpRefusedForChallenge,
            Self::StepUpRefusedWrongCredentials,
            Self::StepUpRefusedWrongPasskey,
            Self::WaitWaited,
        ];
    }

    #[derive(Debug, Clone, Copy)]
    struct Admin {
        password: PasswordSlot,
        source: database::queries::admin_user_passwords::Source,
        deactivated: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SessionState {
        Open,
        Ended { at: u64, by: database::queries::admin_sessions::End },
    }

    #[derive(Debug, Clone, Copy)]
    struct Session {
        admin: AdminId,
        created: u64,
        last_seen: u64,
        state: SessionState,
    }

    #[derive(Debug, Clone, Copy)]
    struct Attempt {
        detail: AttemptDetail,
        at: u64,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum EnrolmentState {
        Pending,
        Ended(database::queries::admin_user_totps::EnrolmentEnd),
    }

    #[derive(Debug, Clone, Copy)]
    struct Enrolment {
        admin: AdminId,
        created: u64,
        state: EnrolmentState,
    }

    #[derive(Debug, Clone, Copy)]
    enum TotpState {
        Active { last_step: u64, used: [bool; RECOVERY_CODES_COUNT] },
        Removed { last_step: u64, used_count: u8 },
    }

    #[derive(Debug, Clone, Copy)]
    struct Totp {
        admin: AdminId,
        enrolment: EnrolmentIdx,
        state: TotpState,
    }

    #[derive(Debug, Clone, Copy)]
    struct Passkey {
        admin: AdminId,
        name: PasskeyLabel,
        removed: bool,
        counter: u32,
    }

    #[derive(Debug, Clone, Copy)]
    enum GrantOrigin {
        AtCreation,
        ByAdmin { by: AdminId, expires: Option<u64> },
    }

    #[derive(Debug, Clone, Copy)]
    struct Grant {
        holder: AdminId,
        permission: TestPermission,
        origin: GrantOrigin,
        revoked_by: Option<AdminId>,
    }

    #[derive(Debug, Clone, Copy, Default)]
    struct AdminChallenges {
        add_passkey: Option<u64>,
        step_up: Option<u64>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SnapshotSessionState {
        Open,
        Ended { at: i64, by: database::queries::admin_sessions::End },
    }

    #[derive(Debug, PartialEq, Eq)]
    struct SessionRow {
        admin: AdminId,
        created: i64,
        last_seen: i64,
        state: SnapshotSessionState,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct AttemptRow {
        detail: AttemptDetail,
        at: i64,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct EnrolmentRow {
        admin: AdminId,
        created: i64,
        state: EnrolmentState,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SnapshotTotpState {
        Active { last_step: u64, usable: u8, used: u8 },
        Removed { last_step: u64, used: u8 },
    }

    #[derive(Debug, PartialEq, Eq)]
    struct TotpRow {
        admin: AdminId,
        state: SnapshotTotpState,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct PasskeyRow {
        admin: AdminId,
        name: PasskeyLabel,
        removed: bool,
        counter: u32,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SnapshotGrantOrigin {
        AtCreation,
        ByAdmin { by: AdminId, expires: Option<i64> },
    }

    #[derive(Debug, PartialEq, Eq)]
    struct GrantRow {
        holder: AdminId,
        method: database::queries::admin_user_permissions::PermissionMethod,
        origin: SnapshotGrantOrigin,
        revoked_by: Option<AdminId>,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ChallengeRow {
        admin: AdminId,
        ceremony: database::queries::admin_passkey_challenges::Ceremony,
        created: i64,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Snapshot {
        admins: Vec<(bool, database::queries::admin_user_passwords::Source)>,
        sessions: Vec<SessionRow>,
        attempts: Vec<AttemptRow>,
        enrolments: Vec<EnrolmentRow>,
        totps: Vec<TotpRow>,
        passkeys: Vec<PasskeyRow>,
        grants: Vec<GrantRow>,
        challenges: Vec<ChallengeRow>,
        logs: Vec<Option<SessionIdx>>,
    }

    fn microseconds_at(seconds: u64) -> i64 {
        crate::admin_sessions::tests::micros(crate::admin_sessions::tests::start())
            + i64::try_from(seconds).unwrap() * MICROSECONDS_PER_SECOND
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum LockoutEntry {
        Failed,
        Succeeded,
    }

    fn lockout_entry(attempt: &Attempt, target: AdminId) -> Option<LockoutEntry> {
        match attempt.detail {
            AttemptDetail::PasswordSignIn { admin, outcome, .. } if admin == target => {
                match outcome {
                    PasswordOutcome::Succeeded => Some(LockoutEntry::Succeeded),
                    PasswordOutcome::Failed(
                        PasswordFailure::WrongPassword
                        | PasswordFailure::WrongSecondFactor
                        | PasswordFailure::MissingSecondFactor,
                    ) => Some(LockoutEntry::Failed),
                    PasswordOutcome::Failed(PasswordFailure::LockedOut)
                    | PasswordOutcome::Deactivated => None,
                }
            },
            AttemptDetail::PasswordChange { admin, outcome, .. }
            | AttemptDetail::PasswordStepUp { admin, outcome, .. }
                if admin == target =>
            {
                match outcome {
                    FreshPasswordOutcome::Succeeded => Some(LockoutEntry::Succeeded),
                    FreshPasswordOutcome::Failed(
                        PasswordFailure::WrongPassword
                        | PasswordFailure::WrongSecondFactor
                        | PasswordFailure::MissingSecondFactor,
                    ) => Some(LockoutEntry::Failed),
                    FreshPasswordOutcome::Failed(PasswordFailure::LockedOut) => None,
                }
            },
            AttemptDetail::ConfirmTotp { admin, outcome } if admin == target => match outcome {
                ConfirmAttemptOutcome::Succeeded => Some(LockoutEntry::Succeeded),
                ConfirmAttemptOutcome::WrongPassword | ConfirmAttemptOutcome::WrongSecondFactor => {
                    Some(LockoutEntry::Failed)
                },
                ConfirmAttemptOutcome::LockedOut => None,
            },
            AttemptDetail::NoAdmin { .. }
            | AttemptDetail::PasswordSignIn { .. }
            | AttemptDetail::PasswordChange { .. }
            | AttemptDetail::ConfirmTotp { .. }
            | AttemptDetail::PasswordStepUp { .. }
            | AttemptDetail::PasskeySignIn { .. }
            | AttemptDetail::PasskeyStepUp { .. } => None,
        }
    }

    #[derive(Debug)]
    struct Model {
        seconds: u64,
        admins: [Admin; ADMINS_COUNT],
        sessions: Vec<Session>,
        attempts: Vec<Attempt>,
        enrolments: Vec<Enrolment>,
        totps: Vec<Totp>,
        passkeys: Vec<Passkey>,
        grants: Vec<Grant>,
        challenges: [AdminChallenges; ADMINS_COUNT],
        logs: Vec<Option<SessionIdx>>,
    }

    impl Model {
        fn new() -> Self {
            let chosen = Admin {
                password: PasswordSlot::First,
                source: database::queries::admin_user_passwords::Source::Chosen,
                deactivated: false,
            };
            let issued =
                Admin { source: database::queries::admin_user_passwords::Source::Issued, ..chosen };
            let root_grant = Grant {
                holder: AdminId::Root,
                permission: TestPermission::Grant,
                origin: GrantOrigin::AtCreation,
                revoked_by: None,
            };
            let granted = |permission: TestPermission| Grant {
                holder: AdminId::Second,
                permission,
                origin: GrantOrigin::ByAdmin { by: AdminId::Root, expires: None },
                revoked_by: None,
            };
            let password_method = database::queries::admin_user_auth_attempts::Method::Password;
            let seeded_change = |admin: AdminId| Attempt {
                detail: AttemptDetail::PasswordChange {
                    admin,
                    method: password_method,
                    outcome: FreshPasswordOutcome::Succeeded,
                },
                at: 0,
            };
            let seeded_step_up =
                |admin: AdminId, step_up: database::queries::admin_user_auth_attempts::StepUp| {
                    Attempt {
                        detail: AttemptDetail::PasswordStepUp {
                            admin,
                            step_up,
                            method: password_method,
                            outcome: FreshPasswordOutcome::Succeeded,
                        },
                        at: 0,
                    }
                };
            let laptop = Passkey {
                admin: AdminId::Second,
                name: PasskeyLabel::Laptop,
                removed: false,
                counter: 0,
            };
            let mut attempts = Vec::with_capacity(ATTEMPTS_MAX);
            attempts.push(seeded_change(AdminId::Root));
            attempts.push(seeded_change(AdminId::Second));
            attempts.push(seeded_step_up(
                AdminId::Second,
                database::queries::admin_user_auth_attempts::StepUp::AddPasskey,
            ));
            for _ in 0..3 {
                attempts.push(seeded_step_up(
                    AdminId::Root,
                    database::queries::admin_user_auth_attempts::StepUp::GrantPermission,
                ));
            }
            let mut passkeys = Vec::with_capacity(PASSKEYS_MAX);
            passkeys.push(laptop);
            let mut grants = Vec::with_capacity(GRANTS_MAX);
            grants.push(root_grant);
            grants.push(granted(TestPermission::Revoke));
            grants.push(granted(TestPermission::List));
            grants.push(granted(TestPermission::Grant));
            Self {
                seconds: 0,
                admins: [chosen, chosen, issued],
                sessions: Vec::with_capacity(SESSIONS_MAX),
                attempts,
                enrolments: Vec::with_capacity(ENROLMENTS_MAX),
                totps: Vec::with_capacity(TOTPS_MAX),
                passkeys,
                grants,
                challenges: [AdminChallenges::default(); ADMINS_COUNT],
                logs: Vec::with_capacity(LOGS_MAX),
            }
        }

        fn admin(&self, admin: AdminId) -> &Admin {
            &self.admins[admin.index()]
        }

        fn admin_mut(&mut self, admin: AdminId) -> &mut Admin {
            &mut self.admins[admin.index()]
        }

        fn step(&self) -> u64 {
            let start =
                u64::try_from(crate::admin_sessions::tests::start().unix_timestamp()).unwrap();
            (start + self.seconds) / STEP_SECONDS
        }

        fn open_session_at(&self, index: proptest::sample::Index) -> Option<SessionIdx> {
            assert!(self.sessions.len() <= SESSIONS_MAX);
            let open: Vec<SessionIdx> = self
                .sessions
                .iter()
                .enumerate()
                .filter_map(|(pos, session)| {
                    (session.state == SessionState::Open).then_some(SessionIdx(pos))
                })
                .collect();
            if open.is_empty() {
                self.sessions.len().checked_sub(1).map(SessionIdx)
            } else {
                Some(open[index.index(open.len())])
            }
        }

        fn session_of(&self, token: Token) -> Option<SessionIdx> {
            assert!(self.sessions.len() <= SESSIONS_MAX);
            match token {
                Token::Open(index) => self.open_session_at(index),
                Token::Enrolling(index) => {
                    self.open_where(index, |admin| self.pending(admin).is_some())
                },
                Token::WithTotp(index) => {
                    self.open_where(index, |admin| self.totp_on(admin).is_some())
                },
                Token::Latest(admin) => {
                    self.sessions.iter().rposition(|session| session.admin == admin).map(SessionIdx)
                },
                Token::Earlier(index) => (!self.sessions.is_empty())
                    .then(|| SessionIdx(index.index(self.sessions.len()))),
                Token::Forged => None,
            }
        }

        fn open_where(
            &self,
            index: proptest::sample::Index,
            holds: impl Fn(AdminId) -> bool,
        ) -> Option<SessionIdx> {
            assert!(self.sessions.len() <= SESSIONS_MAX);
            let open: Vec<SessionIdx> = self
                .sessions
                .iter()
                .enumerate()
                .filter_map(|(pos, session)| {
                    (session.state == SessionState::Open && holds(session.admin))
                        .then_some(SessionIdx(pos))
                })
                .collect();
            if open.is_empty() {
                self.open_session_at(index)
            } else {
                Some(open[index.index(open.len())])
            }
        }

        fn active(&self, admin: AdminId) -> AdminId {
            if self.admin(admin).deactivated {
                AdminId::ALL
                    .into_iter()
                    .find(|other| !self.admin(*other).deactivated)
                    .unwrap_or(admin)
            } else {
                admin
            }
        }

        fn actor(&self, session: Option<SessionIdx>) -> AdminId {
            if let Some(session) = session {
                assert!(session.0 < self.sessions.len());
                self.sessions[session.0].admin
            } else {
                AdminId::Root
            }
        }

        fn password_of(&self, admin: Option<AdminId>) -> &'static str {
            match admin {
                None => PasswordSlot::First.as_str(),
                Some(admin) => self.admin(admin).password.as_str(),
            }
        }

        fn totp_on(&self, admin: AdminId) -> Option<(TotpIdx, u64, [bool; RECOVERY_CODES_COUNT])> {
            assert!(self.totps.len() <= TOTPS_MAX);
            self.totps.iter().enumerate().find_map(|(pos, totp)| {
                if totp.admin != admin {
                    return None;
                }
                match totp.state {
                    TotpState::Active { last_step, used } => Some((TotpIdx(pos), last_step, used)),
                    TotpState::Removed { .. } => None,
                }
            })
        }

        fn pending(&self, admin: AdminId) -> Option<EnrolmentIdx> {
            assert!(self.enrolments.len() <= ENROLMENTS_MAX);
            self.enrolments
                .iter()
                .position(|enrolment| {
                    enrolment.admin == admin && enrolment.state == EnrolmentState::Pending
                })
                .map(EnrolmentIdx)
        }

        fn live(&self, admin: AdminId) -> usize {
            assert!(self.passkeys.len() <= PASSKEYS_MAX);
            self.passkeys
                .iter()
                .filter(|passkey| passkey.admin == admin && !passkey.removed)
                .count()
        }

        fn live_grant(&self, admin: AdminId, permission: TestPermission) -> Option<usize> {
            assert!(self.grants.len() <= GRANTS_MAX);
            self.grants.iter().position(|grant| {
                let not_expired = match grant.origin {
                    GrantOrigin::AtCreation => true,
                    GrantOrigin::ByAdmin { expires, .. } => {
                        expires.is_none_or(|expires| expires > self.seconds)
                    },
                };
                grant.holder == admin
                    && grant.permission == permission
                    && grant.revoked_by.is_none()
                    && not_expired
            })
        }

        fn any_recovery(&self, index: proptest::sample::Index) -> PickedFactor {
            assert!(self.totps.len() <= TOTPS_MAX);
            let issued: Vec<(TotpIdx, RecoverySlot)> = (0..self.totps.len())
                .flat_map(|totp| {
                    RecoverySlot::ALL.into_iter().map(move |slot| (TotpIdx(totp), slot))
                })
                .collect();
            if issued.is_empty() {
                PickedFactor::Recovery(None)
            } else {
                PickedFactor::Recovery(Some(issued[index.index(issued.len())]))
            }
        }

        fn pick_factor(&self, admin: Option<AdminId>, offered: Offered) -> PickedFactor {
            let on = admin.and_then(|admin| self.totp_on(admin));
            match offered {
                Offered::Nothing => PickedFactor::Nothing,
                Offered::Fitting => match on {
                    None => PickedFactor::Nothing,
                    Some((_, last_step, _)) => {
                        let now = self.step();
                        match (now - 1..=now + 1).find(|step| *step > last_step) {
                            Some(step) => PickedFactor::Code(step),
                            None => PickedFactor::Code(now + 1),
                        }
                    },
                },
                Offered::Code(offset) => {
                    PickedFactor::Code(self.step().checked_add_signed(i64::from(offset)).unwrap())
                },
                Offered::Recovery(index) => {
                    let unused: Vec<(TotpIdx, RecoverySlot)> = on
                        .into_iter()
                        .flat_map(|(totp, _, used)| {
                            RecoverySlot::ALL
                                .into_iter()
                                .filter(move |slot| !used[slot.index()])
                                .map(move |slot| (totp, slot))
                        })
                        .collect();
                    if unused.is_empty() {
                        self.any_recovery(index)
                    } else {
                        PickedFactor::Recovery(Some(unused[index.index(unused.len())]))
                    }
                },
                Offered::AnyRecovery(index) => self.any_recovery(index),
            }
        }

        fn key_of(&self, actor: Option<AdminId>, key: Key) -> Option<PasskeyIdx> {
            assert!(self.passkeys.len() <= PASSKEYS_MAX);
            let own: Vec<PasskeyIdx> = self
                .passkeys
                .iter()
                .enumerate()
                .filter_map(|(pos, passkey)| {
                    (!passkey.removed && actor.is_none_or(|admin| passkey.admin == admin))
                        .then_some(PasskeyIdx(pos))
                })
                .collect();
            match key {
                Key::Own(index) if !own.is_empty() => Some(own[index.index(own.len())]),
                Key::Own(index) | Key::Any(index) => (!self.passkeys.is_empty())
                    .then(|| PasskeyIdx(index.index(self.passkeys.len()))),
                Key::Stranger => None,
            }
        }

        fn target_of(&self, actor: AdminId, target: Target) -> Option<PasskeyIdx> {
            match target {
                Target::Own(index) => self.key_of(Some(actor), Key::Own(index)),
                Target::Any(index) => self.key_of(Some(actor), Key::Any(index)),
                Target::Never => None,
            }
        }

        fn credential_of(&self, credential: Credential) -> Option<PasskeyIdx> {
            assert!(self.passkeys.len() <= PASSKEYS_MAX);
            let Credential::Live(index) = credential else {
                return None;
            };
            let live: Vec<PasskeyIdx> = self
                .passkeys
                .iter()
                .enumerate()
                .filter_map(|(pos, passkey)| (!passkey.removed).then_some(PasskeyIdx(pos)))
                .collect();
            (!live.is_empty()).then(|| live[index.index(live.len())])
        }

        fn locked(&self, admin: AdminId) -> bool {
            assert!(self.attempts.len() <= ATTEMPTS_MAX);
            let counted: Vec<(&Attempt, LockoutEntry)> = self
                .attempts
                .iter()
                .rev()
                .filter_map(|attempt| lockout_entry(attempt, admin).map(|entry| (attempt, entry)))
                .take(FAILURES_READ_MAX)
                .collect();
            let failures =
                counted.iter().take_while(|(_, entry)| *entry == LockoutEntry::Failed).count();
            assert!(failures <= FAILURES_READ_MAX);
            let Some(doublings) = failures.checked_sub(FAILURES_TO_LOCK_OUT) else {
                return false;
            };
            assert!(!counted.is_empty());
            assert!(doublings <= FAILURES_READ_MAX - FAILURES_TO_LOCK_OUT);
            assert!(self.seconds >= counted[0].0.at);
            let lockout = (LOCKOUT_SECONDS_FIRST << doublings).min(LOCKOUT_SECONDS_MAX);
            self.seconds < counted[0].0.at + lockout
        }

        fn record_attempt(&mut self, detail: AttemptDetail) {
            assert!(self.attempts.len() < ATTEMPTS_MAX);
            self.attempts.push(Attempt { detail, at: self.seconds });
        }

        fn timed_out(&self, session: SessionIdx) -> Option<database::queries::admin_sessions::End> {
            assert!(session.0 < self.sessions.len());
            let Session { created, last_seen, state, .. } = self.sessions[session.0];
            assert_eq!(state, SessionState::Open);
            assert!(self.seconds >= created);
            assert!(last_seen >= created);
            if self.seconds >= created + LIFE_SECONDS_MAX {
                Some(database::queries::admin_sessions::End::Expired)
            } else if self.seconds >= last_seen + IDLE_SECONDS_MAX {
                Some(database::queries::admin_sessions::End::Idle)
            } else {
                None
            }
        }

        fn end(&mut self, session: SessionIdx, by: database::queries::admin_sessions::End) {
            assert!(session.0 < self.sessions.len());
            assert_eq!(self.sessions[session.0].state, SessionState::Open);
            assert!(self.seconds >= self.sessions[session.0].created);
            self.sessions[session.0].state = SessionState::Ended { at: self.seconds, by };
        }

        fn end_of(&mut self, admin: AdminId, by: database::queries::admin_sessions::End) {
            assert!(self.sessions.len() <= SESSIONS_MAX);
            let open = self
                .sessions
                .iter()
                .position(|session| session.admin == admin && session.state == SessionState::Open)
                .map(SessionIdx);
            if let Some(session) = open {
                match self.timed_out(session) {
                    Some(timed_out) => self.end(session, timed_out),
                    None => self.end(session, by),
                }
            }
            assert!(
                self.sessions
                    .iter()
                    .all(|session| session.admin != admin || session.state != SessionState::Open)
            );
        }

        fn open_session(&mut self, admin: AdminId) {
            assert!(!self.admin(admin).deactivated);
            assert!(self.sessions.len() < SESSIONS_MAX);
            self.end_of(admin, database::queries::admin_sessions::End::Replaced);
            let now = self.seconds;
            self.sessions.push(Session {
                admin,
                created: now,
                last_seen: now,
                state: SessionState::Open,
            });
            assert_eq!(
                self.sessions
                    .iter()
                    .filter(|session| session.admin == admin && session.state == SessionState::Open)
                    .count(),
                1
            );
        }

        fn seen(&mut self, session: Option<SessionIdx>) -> Seen {
            if let Some(session) = session {
                assert!(session.0 < self.sessions.len());
            }
            let Some(session) =
                session.filter(|session| self.sessions[session.0].state == SessionState::Open)
            else {
                return Seen::NoSession;
            };
            assert!(self.seconds >= self.sessions[session.0].created);
            assert!(self.seconds >= self.sessions[session.0].last_seen);
            if let Some(by) = self.timed_out(session) {
                self.end(session, by);
                return Seen::Ended(session);
            }
            if self.seconds >= self.sessions[session.0].last_seen + LAST_SEEN_STEP_SECONDS {
                self.sessions[session.0].last_seen = self.seconds;
            }
            Seen::Open(session)
        }

        fn fresh(&mut self, session: Option<SessionIdx>) -> Result<AdminId, FreshRefused> {
            let Seen::Open(session) = self.seen(session) else {
                return Err(FreshRefused::NoSession);
            };
            let admin = self.sessions[session.0].admin;
            match self.admin(admin).source {
                database::queries::admin_user_passwords::Source::Chosen => Ok(admin),
                database::queries::admin_user_passwords::Source::Issued => {
                    Err(FreshRefused::MustChangePassword)
                },
            }
        }

        fn signed_in_result(&self, admin: AdminId) -> SignInResult {
            let must_change =
                self.admin(admin).source == database::queries::admin_user_passwords::Source::Issued;
            SignInResult::SignedIn { must_change }
        }

        fn second(&self, admin: AdminId, right: bool, given: Given) -> Second {
            let Some((totp, last_step, used)) = self.totp_on(admin) else {
                return if matches!(given, Given::Nothing) {
                    Second::NotAsked
                } else {
                    Second::Wrong
                };
            };
            match given {
                Given::Nothing => Second::Missing,
                Given::Code { matched_step: Some(step) } if right && step > last_step => {
                    assert!(step.abs_diff(self.step()) <= 1);
                    Second::Matched(Spend::Step(totp, step))
                },
                Given::Recovery(Some((issued, slot))) if issued == totp && !used[slot.index()] => {
                    Second::Matched(Spend::Recovery(totp, slot))
                },
                Given::Code { .. } | Given::Recovery(_) => Second::Wrong,
            }
        }

        fn asked(&self, admin: AdminId, second: Second) -> Second {
            if second == Second::NotAsked && self.live(admin) > 0 {
                Second::Missing
            } else {
                second
            }
        }

        fn judged(
            &self,
            admin: AdminId,
            right: bool,
            second: Second,
        ) -> Result<Option<Spend>, PasswordFailure> {
            if self.locked(admin) {
                return Err(PasswordFailure::LockedOut);
            }
            if !right {
                return Err(PasswordFailure::WrongPassword);
            }
            match second {
                Second::NotAsked => Ok(None),
                Second::Matched(spend) => Ok(Some(spend)),
                Second::Missing => Err(PasswordFailure::MissingSecondFactor),
                Second::Wrong => Err(PasswordFailure::WrongSecondFactor),
            }
        }

        fn spend(&mut self, spend: Option<Spend>) {
            match spend {
                None => {},
                Some(Spend::Step(totp, step)) => {
                    assert!(totp.0 < self.totps.len());
                    let TotpState::Active { last_step, .. } = &mut self.totps[totp.0].state else {
                        panic!("spending a step on a removed TOTP");
                    };
                    assert!(step > *last_step);
                    *last_step = step;
                },
                Some(Spend::Recovery(totp, slot)) => {
                    assert!(totp.0 < self.totps.len());
                    let TotpState::Active { used, .. } = &mut self.totps[totp.0].state else {
                        panic!("spending a recovery code on a removed TOTP");
                    };
                    assert!(!used[slot.index()]);
                    used[slot.index()] = true;
                },
            }
        }

        fn sign_in(
            &mut self,
            admin: Option<AdminId>,
            right: bool,
            given: Given,
        ) -> (SignInResult, CoverageKind) {
            let method = method_of(given);
            let Some(admin) = admin else {
                self.record_attempt(AttemptDetail::NoAdmin {
                    method: AttemptMethod::Password(method),
                });
                return (SignInResult::Refused, CoverageKind::SignInRefused);
            };
            if self.admin(admin).deactivated {
                self.record_attempt(AttemptDetail::PasswordSignIn {
                    admin,
                    method,
                    outcome: PasswordOutcome::Deactivated,
                });
                return (SignInResult::Refused, CoverageKind::SignInRefused);
            }
            let second = self.asked(admin, self.second(admin, right, given));
            match self.judged(admin, right, second) {
                Ok(spend) => {
                    self.record_attempt(AttemptDetail::PasswordSignIn {
                        admin,
                        method,
                        outcome: PasswordOutcome::Succeeded,
                    });
                    self.spend(spend);
                    self.open_session(admin);
                    (self.signed_in_result(admin), CoverageKind::SignInSucceeded)
                },
                Err(failure) => {
                    self.record_attempt(AttemptDetail::PasswordSignIn {
                        admin,
                        method,
                        outcome: PasswordOutcome::Failed(failure),
                    });
                    let coverage = if failure == PasswordFailure::LockedOut {
                        CoverageKind::SignInLockedOut
                    } else {
                        CoverageKind::SignInRefused
                    };
                    (SignInResult::Refused, coverage)
                },
            }
        }

        fn passkey_sign_in(
            &mut self,
            key: Option<PasskeyIdx>,
            replay: bool,
            counter: std::num::NonZeroU32,
        ) -> (SignInResult, CoverageKind) {
            if let Some(row) = key {
                assert!(row.0 < self.passkeys.len());
            }
            if replay {
                return (SignInResult::Refused, CoverageKind::PasskeySignInRefused);
            }
            let Some(row) = key.filter(|row| !self.passkeys[row.0].removed) else {
                self.record_attempt(AttemptDetail::NoAdmin { method: AttemptMethod::Passkey });
                return (SignInResult::Refused, CoverageKind::PasskeySignInRefused);
            };
            let admin = self.passkeys[row.0].admin;
            if self.admin(admin).deactivated {
                self.record_attempt(AttemptDetail::PasskeySignIn {
                    admin,
                    outcome: PasskeySignInOutcome::Deactivated,
                });
                return (SignInResult::Refused, CoverageKind::PasskeySignInRefused);
            }
            assert!(counter.get() > self.passkeys[row.0].counter);
            self.record_attempt(AttemptDetail::PasskeySignIn {
                admin,
                outcome: PasskeySignInOutcome::Succeeded,
            });
            self.passkeys[row.0].counter = counter.get();
            self.open_session(admin);
            (self.signed_in_result(admin), CoverageKind::PasskeySignInSucceeded)
        }

        fn sign_out(
            &mut self,
            session: Option<SessionIdx>,
        ) -> crate::admin_sessions::SignOutOutcome {
            if let Some(session) = session {
                assert!(session.0 < self.sessions.len());
            }
            let Some(session) =
                session.filter(|session| self.sessions[session.0].state == SessionState::Open)
            else {
                return crate::admin_sessions::SignOutOutcome::NoSession;
            };
            if let Some(by) = self.timed_out(session) {
                self.end(session, by);
                return crate::admin_sessions::SignOutOutcome::NoSession;
            }
            self.end(session, database::queries::admin_sessions::End::SignedOut);
            crate::admin_sessions::SignOutOutcome::SignedOut
        }

        fn authenticate(&mut self, session: Option<SessionIdx>) -> AuthResult {
            let Seen::Open(session) = self.seen(session) else {
                return AuthResult::NoSession;
            };
            let admin = self.sessions[session.0].admin;
            match self.admin(admin).source {
                database::queries::admin_user_passwords::Source::Chosen => AuthResult::Full(admin),
                database::queries::admin_user_passwords::Source::Issued => {
                    AuthResult::MustChangePassword
                },
            }
        }

        fn change_password(
            &mut self,
            session: Option<SessionIdx>,
            right: bool,
            given: Given,
            same: bool,
        ) -> ChangePasswordResult {
            if same {
                return ChangePasswordResult::SamePassword;
            }
            let Seen::Open(open) = self.seen(session) else {
                return ChangePasswordResult::NoSession;
            };
            let admin = self.sessions[open.0].admin;
            if self.locked(admin) {
                return ChangePasswordResult::LockedOut;
            }
            assert_eq!(self.seen(session), Seen::Open(open));
            let method = method_of(given);
            let second = self.second(admin, right, given);
            match self.judged(admin, right, second) {
                Ok(spend) => {
                    self.record_attempt(AttemptDetail::PasswordChange {
                        admin,
                        method,
                        outcome: FreshPasswordOutcome::Succeeded,
                    });
                    self.spend(spend);
                    let entry = self.admin_mut(admin);
                    entry.password = entry.password.other();
                    entry.source = database::queries::admin_user_passwords::Source::Chosen;
                    ChangePasswordResult::Changed
                },
                Err(failure) => {
                    self.record_attempt(AttemptDetail::PasswordChange {
                        admin,
                        method,
                        outcome: FreshPasswordOutcome::Failed(failure),
                    });
                    if failure == PasswordFailure::LockedOut {
                        ChangePasswordResult::LockedOut
                    } else {
                        ChangePasswordResult::WrongPassword
                    }
                },
            }
        }

        fn enrol(&mut self, session: Option<SessionIdx>) -> EnrolResult {
            let admin = match self.fresh(session) {
                Ok(admin) => admin,
                Err(FreshRefused::NoSession) => return EnrolResult::NoSession,
                Err(FreshRefused::MustChangePassword) => return EnrolResult::MustChangePassword,
            };
            if self.totp_on(admin).is_some() {
                return EnrolResult::TotpOn;
            }
            if let Some(pending) = self.pending(admin) {
                assert_eq!(self.enrolments[pending.0].state, EnrolmentState::Pending);
                let expired =
                    self.seconds >= self.enrolments[pending.0].created + ENROLMENT_LIFE_SECONDS;
                let end = if expired {
                    database::queries::admin_user_totps::EnrolmentEnd::Expired
                } else {
                    database::queries::admin_user_totps::EnrolmentEnd::Replaced
                };
                self.enrolments[pending.0].state = EnrolmentState::Ended(end);
            }
            assert!(self.pending(admin).is_none());
            assert!(self.enrolments.len() < ENROLMENTS_MAX);
            let created = self.seconds;
            self.enrolments.push(Enrolment { admin, created, state: EnrolmentState::Pending });
            assert!(self.pending(admin).is_some());
            EnrolResult::Enrolled
        }

        fn confirm(
            &mut self,
            session: Option<SessionIdx>,
            right: bool,
            matched_step: Option<u64>,
        ) -> ConfirmResult {
            let admin = match self.fresh(session) {
                Ok(admin) => admin,
                Err(FreshRefused::NoSession) => return ConfirmResult::NoSession,
                Err(FreshRefused::MustChangePassword) => return ConfirmResult::MustChangePassword,
            };
            let Some(pending) = self.pending(admin) else {
                return ConfirmResult::NoEnrolment;
            };
            assert_eq!(self.enrolments[pending.0].state, EnrolmentState::Pending);
            if self.seconds >= self.enrolments[pending.0].created + ENROLMENT_LIFE_SECONDS {
                self.enrolments[pending.0].state = EnrolmentState::Ended(
                    database::queries::admin_user_totps::EnrolmentEnd::Expired,
                );
                return ConfirmResult::Expired;
            }
            if self.locked(admin) {
                return ConfirmResult::LockedOut;
            }
            let again = self.fresh(session);
            assert_eq!(again, Ok(admin), "a session holds within one action");
            if let Some(step) = matched_step {
                assert!(step.abs_diff(self.step()) <= 1);
            }
            match (right, matched_step) {
                (true, Some(step)) => {
                    assert!(self.totp_on(admin).is_none());
                    assert!(self.totps.len() < TOTPS_MAX);
                    self.record_attempt(AttemptDetail::ConfirmTotp {
                        admin,
                        outcome: ConfirmAttemptOutcome::Succeeded,
                    });
                    self.totps.push(Totp {
                        admin,
                        enrolment: pending,
                        state: TotpState::Active {
                            last_step: step,
                            used: [false; RECOVERY_CODES_COUNT],
                        },
                    });
                    self.enrolments[pending.0].state = EnrolmentState::Ended(
                        database::queries::admin_user_totps::EnrolmentEnd::Confirmed,
                    );
                    ConfirmResult::Confirmed
                },
                (true, None) => {
                    self.record_attempt(AttemptDetail::ConfirmTotp {
                        admin,
                        outcome: ConfirmAttemptOutcome::WrongSecondFactor,
                    });
                    ConfirmResult::Refused
                },
                (false, _) => {
                    self.record_attempt(AttemptDetail::ConfirmTotp {
                        admin,
                        outcome: ConfirmAttemptOutcome::WrongPassword,
                    });
                    ConfirmResult::Refused
                },
            }
        }

        fn begin_step_up(&mut self, session: Option<SessionIdx>) -> BeginStepUpResult {
            let admin = match self.fresh(session) {
                Ok(admin) => admin,
                Err(FreshRefused::NoSession) => return BeginStepUpResult::NoSession,
                Err(FreshRefused::MustChangePassword) => {
                    return BeginStepUpResult::MustChangePassword;
                },
            };
            if self.live(admin) == 0 {
                return BeginStepUpResult::NoPasskey;
            }
            self.challenges[admin.index()].step_up = Some(self.seconds);
            BeginStepUpResult::Begun
        }

        fn begin_add(&mut self, session: Option<SessionIdx>) -> BeginAddResult {
            let admin = match self.fresh(session) {
                Ok(admin) => admin,
                Err(FreshRefused::NoSession) => return BeginAddResult::NoSession,
                Err(FreshRefused::MustChangePassword) => {
                    return BeginAddResult::MustChangePassword;
                },
            };
            if self.live(admin) >= PASSKEYS_LIVE_MAX {
                return BeginAddResult::TooMany;
            }
            self.challenges[admin.index()].add_passkey = Some(self.seconds);
            BeginAddResult::Begun
        }

        fn stepped_for_admin(
            &mut self,
            session: Option<SessionIdx>,
            plan: Plan,
        ) -> Result<AdminId, crate::admin_step_up::Refused> {
            let checked = if let Plan::Password { .. } = plan {
                let admin = self.fresh(session).map_err(FreshRefused::step_up)?;
                if self.locked(admin) {
                    return Err(crate::admin_step_up::Refused::LockedOut);
                }
                Some(admin)
            } else {
                None
            };
            let admin = self.fresh(session).map_err(FreshRefused::step_up)?;
            if let Some(first) = checked {
                assert_eq!(admin, first);
            }
            Ok(admin)
        }

        fn stepped_for_totp(
            &mut self,
            session: Option<SessionIdx>,
            plan: Plan,
        ) -> Result<(AdminId, TotpIdx), TotpStepUpStopped> {
            let checked = if let Plan::Password { .. } = plan {
                let admin = self
                    .fresh(session)
                    .map_err(|refused| TotpStepUpStopped::Refused(refused.step_up()))?;
                let (totp, _, _) = self.totp_on(admin).ok_or(TotpStepUpStopped::TotpOff)?;
                if self.locked(admin) {
                    return Err(TotpStepUpStopped::Refused(
                        crate::admin_step_up::Refused::LockedOut,
                    ));
                }
                Some((admin, totp))
            } else {
                None
            };
            let admin = self
                .fresh(session)
                .map_err(|refused| TotpStepUpStopped::Refused(refused.step_up()))?;
            let (totp, _, _) = self.totp_on(admin).ok_or(TotpStepUpStopped::TotpOff)?;
            if let Some((first_admin, first_totp)) = checked {
                assert_eq!(admin, first_admin);
                assert_eq!(totp, first_totp);
            }
            Ok((admin, totp))
        }

        fn judge(
            &mut self,
            admin: AdminId,
            step_up: database::queries::admin_user_auth_attempts::StepUp,
            plan: Plan,
        ) -> Result<Passed, crate::admin_step_up::Refused> {
            match plan {
                Plan::Password { right, given } => {
                    let method = method_of(given);
                    let second = self.asked(admin, self.second(admin, right, given));
                    match self.judged(admin, right, second) {
                        Ok(spend) => Ok(Passed::Password { method, spend }),
                        Err(failure) => {
                            self.record_attempt(AttemptDetail::PasswordStepUp {
                                admin,
                                step_up,
                                method,
                                outcome: FreshPasswordOutcome::Failed(failure),
                            });
                            let refused = if failure == PasswordFailure::LockedOut {
                                crate::admin_step_up::Refused::LockedOut
                            } else {
                                crate::admin_step_up::Refused::WrongCredentials
                            };
                            Err(refused)
                        },
                    }
                },
                Plan::UnbegunPasskey => Err(crate::admin_step_up::Refused::NoChallenge),
                Plan::Passkey { key, counter } => {
                    let Some(created) = self.challenges[admin.index()].step_up.take() else {
                        return Err(crate::admin_step_up::Refused::NoChallenge);
                    };
                    assert!(self.seconds >= created);
                    if self.seconds >= created + CHALLENGE_LIFE_SECONDS.get() {
                        return Err(crate::admin_step_up::Refused::ChallengeExpired);
                    }
                    let owned = key.filter(|row| {
                        !self.passkeys[row.0].removed && self.passkeys[row.0].admin == admin
                    });
                    if let Some(row) = owned {
                        Ok(Passed::Passkey { row, counter })
                    } else {
                        self.record_attempt(AttemptDetail::PasskeyStepUp {
                            admin,
                            step_up,
                            outcome: PasskeyStepUpOutcome::WrongPasskey,
                        });
                        Err(crate::admin_step_up::Refused::WrongPasskey)
                    }
                },
            }
        }

        fn record_passed(
            &mut self,
            admin: AdminId,
            step_up: database::queries::admin_user_auth_attempts::StepUp,
            passed: Passed,
        ) {
            match passed {
                Passed::Password { method, spend } => {
                    self.record_attempt(AttemptDetail::PasswordStepUp {
                        admin,
                        step_up,
                        method,
                        outcome: FreshPasswordOutcome::Succeeded,
                    });
                    self.spend(spend);
                },
                Passed::Passkey { row, counter } => {
                    assert!(row.0 < self.passkeys.len());
                    assert!(!self.passkeys[row.0].removed);
                    assert_eq!(self.passkeys[row.0].admin, admin);
                    assert!(counter.get() > self.passkeys[row.0].counter);
                    self.record_attempt(AttemptDetail::PasskeyStepUp {
                        admin,
                        step_up,
                        outcome: PasskeyStepUpOutcome::Succeeded,
                    });
                    self.passkeys[row.0].counter = counter.get();
                },
            }
        }

        fn remove_totp(&mut self, session: Option<SessionIdx>, plan: Plan) -> RemoveTotpResult {
            let (admin, totp) = match self.stepped_for_totp(session, plan) {
                Ok(found) => found,
                Err(TotpStepUpStopped::Refused(refused)) => {
                    return RemoveTotpResult::Refused(refused);
                },
                Err(TotpStepUpStopped::TotpOff) => return RemoveTotpResult::TotpOff,
            };
            let step_up = database::queries::admin_user_auth_attempts::StepUp::RemoveTotp;
            let passed = match self.judge(admin, step_up, plan) {
                Ok(passed) => passed,
                Err(refused) => return RemoveTotpResult::Refused(refused),
            };
            self.record_passed(admin, step_up, passed);
            let TotpState::Active { last_step, used } = self.totps[totp.0].state else {
                panic!("a TOTP stepped up for is active");
            };
            let used_count = u8::try_from(used.iter().filter(|flag| **flag).count()).unwrap();
            self.totps[totp.0].state = TotpState::Removed { last_step, used_count };
            assert!(self.totp_on(admin).is_none());
            RemoveTotpResult::Removed
        }

        fn finish_add(
            &mut self,
            session: Option<SessionIdx>,
            plan: Plan,
            presented: PresentedChallenge,
            name: PasskeyLabel,
            credential: Option<PasskeyIdx>,
        ) -> crate::admin_passkeys::AddOutcome {
            if let Some(row) = credential {
                assert!(row.0 < self.passkeys.len());
            }
            let admin = match self.stepped_for_admin(session, plan) {
                Ok(admin) => admin,
                Err(refused) => return crate::admin_passkeys::AddOutcome::Refused(refused),
            };
            if presented == PresentedChallenge::Unbegun {
                return crate::admin_passkeys::AddOutcome::NoChallenge;
            }
            let Some(created) = self.challenges[admin.index()].add_passkey.take() else {
                return crate::admin_passkeys::AddOutcome::NoChallenge;
            };
            assert!(self.seconds >= created);
            if self.seconds >= created + CHALLENGE_LIFE_SECONDS.get() {
                return crate::admin_passkeys::AddOutcome::Expired;
            }
            let step_up = database::queries::admin_user_auth_attempts::StepUp::AddPasskey;
            let passed = match self.judge(admin, step_up, plan) {
                Ok(passed) => passed,
                Err(refused) => return crate::admin_passkeys::AddOutcome::Refused(refused),
            };
            if self.live(admin) >= PASSKEYS_LIVE_MAX {
                return crate::admin_passkeys::AddOutcome::TooMany;
            }
            let taken = self
                .passkeys
                .iter()
                .any(|passkey| passkey.admin == admin && !passkey.removed && passkey.name == name);
            if taken {
                return crate::admin_passkeys::AddOutcome::NameTaken;
            }
            if credential.is_some_and(|row| !self.passkeys[row.0].removed) {
                return crate::admin_passkeys::AddOutcome::CredentialTaken;
            }
            assert!(self.passkeys.len() < PASSKEYS_MAX);
            self.record_passed(admin, step_up, passed);
            self.passkeys.push(Passkey { admin, name, removed: false, counter: 0 });
            assert!(self.live(admin) <= PASSKEYS_LIVE_MAX);
            crate::admin_passkeys::AddOutcome::Added
        }

        fn remove_passkey(
            &mut self,
            session: Option<SessionIdx>,
            plan: Plan,
            target: Option<PasskeyIdx>,
        ) -> crate::admin_passkeys::RemoveOutcome {
            if let Some(row) = target {
                assert!(row.0 < self.passkeys.len());
            }
            let admin = match self.stepped_for_admin(session, plan) {
                Ok(admin) => admin,
                Err(refused) => return crate::admin_passkeys::RemoveOutcome::Refused(refused),
            };
            let step_up = database::queries::admin_user_auth_attempts::StepUp::RemovePasskey;
            let passed = match self.judge(admin, step_up, plan) {
                Ok(passed) => passed,
                Err(refused) => return crate::admin_passkeys::RemoveOutcome::Refused(refused),
            };
            let owned = target
                .filter(|row| !self.passkeys[row.0].removed && self.passkeys[row.0].admin == admin);
            let Some(row) = owned else {
                return crate::admin_passkeys::RemoveOutcome::NoPasskey;
            };
            assert!(!self.passkeys[row.0].removed);
            assert_eq!(self.passkeys[row.0].admin, admin);
            self.record_passed(admin, step_up, passed);
            self.passkeys[row.0].removed = true;
            crate::admin_passkeys::RemoveOutcome::Removed
        }

        fn grant(
            &mut self,
            session: Option<SessionIdx>,
            plan: Plan,
            holder: Option<AdminId>,
            permission: TestPermission,
            expiry: Expiry,
        ) -> crate::admin_permissions::GrantOutcome {
            let admin = match self.stepped_for_admin(session, plan) {
                Ok(admin) => admin,
                Err(refused) => {
                    return crate::admin_permissions::GrantOutcome::Refused(
                        crate::admin_permissions::Refused::StepUp(refused),
                    );
                },
            };
            if self.live_grant(admin, TestPermission::Grant).is_none() {
                return crate::admin_permissions::GrantOutcome::Refused(
                    crate::admin_permissions::Refused::Forbidden,
                );
            }
            let step_up = database::queries::admin_user_auth_attempts::StepUp::GrantPermission;
            let passed = match self.judge(admin, step_up, plan) {
                Ok(passed) => passed,
                Err(refused) => {
                    return crate::admin_permissions::GrantOutcome::Refused(
                        crate::admin_permissions::Refused::StepUp(refused),
                    );
                },
            };
            let expires = match expiry {
                Expiry::Never => None,
                Expiry::InAnHour => Some(self.seconds + EXPIRES_IN_SECONDS),
                Expiry::Now => {
                    return crate::admin_permissions::GrantOutcome::Expiry(
                        database::queries::admin_user_permissions::NotAnExpiry::NotAfterNow,
                    );
                },
                Expiry::PastTheMax => {
                    return crate::admin_permissions::GrantOutcome::Expiry(
                        database::queries::admin_user_permissions::NotAnExpiry::PastTheMax,
                    );
                },
            };
            let Some(holder) = holder else {
                return crate::admin_permissions::GrantOutcome::NoAdmin;
            };
            if self.admin(holder).deactivated {
                return crate::admin_permissions::GrantOutcome::NoAdmin;
            }
            if holder == admin {
                return crate::admin_permissions::GrantOutcome::ToOneself;
            }
            if self.live_grant(holder, permission).is_some() {
                return crate::admin_permissions::GrantOutcome::AlreadyGranted;
            }
            assert!(self.grants.len() < GRANTS_MAX);
            self.record_passed(admin, step_up, passed);
            self.grants.push(Grant {
                holder,
                permission,
                origin: GrantOrigin::ByAdmin { by: admin, expires },
                revoked_by: None,
            });
            assert!(self.live_grant(holder, permission).is_some());
            crate::admin_permissions::GrantOutcome::Granted
        }

        fn revoke(
            &mut self,
            session: Option<SessionIdx>,
            plan: Plan,
            holder: Option<AdminId>,
            permission: TestPermission,
        ) -> crate::admin_permissions::RevokeOutcome {
            let admin = match self.stepped_for_admin(session, plan) {
                Ok(admin) => admin,
                Err(refused) => {
                    return crate::admin_permissions::RevokeOutcome::Refused(
                        crate::admin_permissions::Refused::StepUp(refused),
                    );
                },
            };
            if self.live_grant(admin, TestPermission::Revoke).is_none() {
                return crate::admin_permissions::RevokeOutcome::Refused(
                    crate::admin_permissions::Refused::Forbidden,
                );
            }
            let step_up = database::queries::admin_user_auth_attempts::StepUp::RevokePermission;
            let passed = match self.judge(admin, step_up, plan) {
                Ok(passed) => passed,
                Err(refused) => {
                    return crate::admin_permissions::RevokeOutcome::Refused(
                        crate::admin_permissions::Refused::StepUp(refused),
                    );
                },
            };
            let Some(holder) = holder else {
                return crate::admin_permissions::RevokeOutcome::NoAdmin;
            };
            if self.admin(holder).deactivated {
                return crate::admin_permissions::RevokeOutcome::NoAdmin;
            }
            let Some(grant) = self.live_grant(holder, permission) else {
                return crate::admin_permissions::RevokeOutcome::NoLiveGrant;
            };
            assert!(self.grants[grant].revoked_by.is_none());
            self.record_passed(admin, step_up, passed);
            self.grants[grant].revoked_by = Some(admin);
            assert!(self.live_grant(holder, permission).is_none());
            crate::admin_permissions::RevokeOutcome::Revoked
        }

        fn check(
            &mut self,
            session: Option<SessionIdx>,
            permission: TestPermission,
        ) -> crate::admin_permissions::Check {
            assert!(self.logs.len() < LOGS_MAX);
            match self.seen(session) {
                Seen::NoSession => {
                    self.logs.push(None);
                    crate::admin_permissions::Check::NoSession
                },
                Seen::Ended(ended) => {
                    self.logs.push(Some(ended));
                    crate::admin_permissions::Check::NoSession
                },
                Seen::Open(open) => {
                    self.logs.push(Some(open));
                    let admin = self.sessions[open.0].admin;
                    match self.admin(admin).source {
                        database::queries::admin_user_passwords::Source::Chosen => {
                            if self.live_grant(admin, permission).is_some() {
                                crate::admin_permissions::Check::Permitted
                            } else {
                                crate::admin_permissions::Check::Forbidden
                            }
                        },
                        database::queries::admin_user_passwords::Source::Issued => {
                            crate::admin_permissions::Check::MustChangePassword
                        },
                    }
                },
            }
        }

        fn deactivate(&mut self, admin: Option<AdminId>) -> DeactivateResult {
            let Some(admin) = admin else {
                return DeactivateResult::NotFound;
            };
            if self.admin(admin).deactivated {
                return DeactivateResult::AlreadyDeactivated;
            }
            self.end_of(admin, database::queries::admin_sessions::End::Deactivated);
            self.challenges[admin.index()] = AdminChallenges::default();
            self.admin_mut(admin).deactivated = true;
            assert!(self.admin(admin).deactivated);
            assert!(self.challenges[admin.index()].add_passkey.is_none());
            assert!(self.challenges[admin.index()].step_up.is_none());
            DeactivateResult::Deactivated
        }

        fn remove_all(
            &mut self,
            admin: Option<AdminId>,
        ) -> crate::admin_passkeys::RemoveAllOutcome {
            let Some(admin) = admin else {
                return crate::admin_passkeys::RemoveAllOutcome::NotFound;
            };
            if self.admin(admin).deactivated {
                return crate::admin_passkeys::RemoveAllOutcome::Deactivated;
            }
            let live = self.live(admin);
            if live == 0 {
                return crate::admin_passkeys::RemoveAllOutcome::NoPasskey;
            }
            assert!(self.passkeys.len() <= PASSKEYS_MAX);
            for passkey in &mut self.passkeys {
                if passkey.admin == admin {
                    passkey.removed = true;
                }
            }
            self.end_of(admin, database::queries::admin_sessions::End::PasskeysRemoved);
            assert_eq!(self.live(admin), 0);
            crate::admin_passkeys::RemoveAllOutcome::Removed(live)
        }

        fn snapshot(&self) -> Snapshot {
            let mut challenges = Vec::new();
            for admin in AdminId::ALL {
                let pending = self.challenges[admin.index()];
                if let Some(created) = pending.add_passkey {
                    challenges.push(ChallengeRow {
                        admin,
                        ceremony: database::queries::admin_passkey_challenges::Ceremony::AddPasskey,
                        created: microseconds_at(created),
                    });
                }
                if let Some(created) = pending.step_up {
                    challenges.push(ChallengeRow {
                        admin,
                        ceremony: database::queries::admin_passkey_challenges::Ceremony::StepUp,
                        created: microseconds_at(created),
                    });
                }
            }
            Snapshot {
                admins: self.admins.iter().map(|admin| (admin.deactivated, admin.source)).collect(),
                sessions: self
                    .sessions
                    .iter()
                    .map(|session| SessionRow {
                        admin: session.admin,
                        created: microseconds_at(session.created),
                        last_seen: microseconds_at(session.last_seen),
                        state: match session.state {
                            SessionState::Open => SnapshotSessionState::Open,
                            SessionState::Ended { at, by } => {
                                SnapshotSessionState::Ended { at: microseconds_at(at), by }
                            },
                        },
                    })
                    .collect(),
                attempts: self
                    .attempts
                    .iter()
                    .map(|attempt| AttemptRow {
                        detail: attempt.detail,
                        at: microseconds_at(attempt.at),
                    })
                    .collect(),
                enrolments: self
                    .enrolments
                    .iter()
                    .map(|enrolment| EnrolmentRow {
                        admin: enrolment.admin,
                        created: microseconds_at(enrolment.created),
                        state: enrolment.state,
                    })
                    .collect(),
                totps: self
                    .totps
                    .iter()
                    .map(|totp| TotpRow {
                        admin: totp.admin,
                        state: match totp.state {
                            TotpState::Active { last_step, used } => {
                                let used = u8::try_from(used.iter().filter(|flag| **flag).count())
                                    .unwrap();
                                let total = u8::try_from(RECOVERY_CODES_COUNT).unwrap();
                                SnapshotTotpState::Active { last_step, usable: total - used, used }
                            },
                            TotpState::Removed { last_step, used_count } => {
                                SnapshotTotpState::Removed { last_step, used: used_count }
                            },
                        },
                    })
                    .collect(),
                passkeys: self
                    .passkeys
                    .iter()
                    .map(|passkey| PasskeyRow {
                        admin: passkey.admin,
                        name: passkey.name,
                        removed: passkey.removed,
                        counter: passkey.counter,
                    })
                    .collect(),
                grants: self
                    .grants
                    .iter()
                    .map(|grant| GrantRow {
                        holder: grant.holder,
                        method: grant.permission.method(),
                        origin: match grant.origin {
                            GrantOrigin::AtCreation => SnapshotGrantOrigin::AtCreation,
                            GrantOrigin::ByAdmin { by, expires } => SnapshotGrantOrigin::ByAdmin {
                                by,
                                expires: expires.map(microseconds_at),
                            },
                        },
                        revoked_by: grant.revoked_by,
                    })
                    .collect(),
                challenges,
                logs: self.logs.clone(),
            }
        }
    }

    fn parse_password_source(text: &str) -> database::queries::admin_user_passwords::Source {
        match text {
            "issued" => database::queries::admin_user_passwords::Source::Issued,
            "chosen" => database::queries::admin_user_passwords::Source::Chosen,
            other => panic!("{other}: unexpected admin_password_source"),
        }
    }

    fn parse_session_end(text: &str) -> database::queries::admin_sessions::End {
        match text {
            "signed_out" => database::queries::admin_sessions::End::SignedOut,
            "replaced" => database::queries::admin_sessions::End::Replaced,
            "idle" => database::queries::admin_sessions::End::Idle,
            "expired" => database::queries::admin_sessions::End::Expired,
            "deactivated" => database::queries::admin_sessions::End::Deactivated,
            "passkeys_removed" => database::queries::admin_sessions::End::PasskeysRemoved,
            other => panic!("{other}: unexpected admin_session_end"),
        }
    }

    fn parse_enrolment_end(text: &str) -> database::queries::admin_user_totps::EnrolmentEnd {
        match text {
            "confirmed" => database::queries::admin_user_totps::EnrolmentEnd::Confirmed,
            "replaced" => database::queries::admin_user_totps::EnrolmentEnd::Replaced,
            "expired" => database::queries::admin_user_totps::EnrolmentEnd::Expired,
            other => panic!("{other}: unexpected admin_totp_enrolment_end"),
        }
    }

    fn parse_ceremony(text: &str) -> database::queries::admin_passkey_challenges::Ceremony {
        match text {
            "add_passkey" => database::queries::admin_passkey_challenges::Ceremony::AddPasskey,
            "step_up" => database::queries::admin_passkey_challenges::Ceremony::StepUp,
            other => panic!("{other}: unexpected admin_passkey_ceremony"),
        }
    }

    fn parse_password_method(text: &str) -> database::queries::admin_user_auth_attempts::Method {
        match text {
            "password" => database::queries::admin_user_auth_attempts::Method::Password,
            "password_and_totp" => {
                database::queries::admin_user_auth_attempts::Method::PasswordAndTotp
            },
            "password_and_recovery_code" => {
                database::queries::admin_user_auth_attempts::Method::PasswordAndRecoveryCode
            },
            other => panic!("{other}: unexpected password auth method"),
        }
    }

    fn parse_attempt_method(text: &str) -> AttemptMethod {
        match text {
            "passkey" => AttemptMethod::Passkey,
            other => AttemptMethod::Password(parse_password_method(other)),
        }
    }

    fn parse_password_failure(text: &str) -> PasswordFailure {
        match text {
            "locked_out" => PasswordFailure::LockedOut,
            "wrong_password" => PasswordFailure::WrongPassword,
            "missing_second_factor" => PasswordFailure::MissingSecondFactor,
            "wrong_second_factor" => PasswordFailure::WrongSecondFactor,
            other => panic!("{other}: unexpected password failure outcome"),
        }
    }

    fn parse_fresh_password_outcome(text: &str) -> FreshPasswordOutcome {
        match text {
            "succeeded" => FreshPasswordOutcome::Succeeded,
            other => FreshPasswordOutcome::Failed(parse_password_failure(other)),
        }
    }

    fn parse_step_up(text: &str) -> database::queries::admin_user_auth_attempts::StepUp {
        match text {
            "remove_totp" => database::queries::admin_user_auth_attempts::StepUp::RemoveTotp,
            "grant_permission" => {
                database::queries::admin_user_auth_attempts::StepUp::GrantPermission
            },
            "revoke_permission" => {
                database::queries::admin_user_auth_attempts::StepUp::RevokePermission
            },
            "add_passkey" => database::queries::admin_user_auth_attempts::StepUp::AddPasskey,
            "remove_passkey" => database::queries::admin_user_auth_attempts::StepUp::RemovePasskey,
            other => panic!("{other}: unexpected step-up kind"),
        }
    }

    fn parse_attempt_detail(
        admin: Option<AdminId>,
        kind: &str,
        method: &str,
        outcome: &str,
    ) -> AttemptDetail {
        let Some(admin) = admin else {
            assert_eq!(kind, "sign_in", "no_admin attempt must be sign_in");
            assert_eq!(outcome, "no_admin", "attempt with no admin must have outcome no_admin");
            return AttemptDetail::NoAdmin { method: parse_attempt_method(method) };
        };
        match (kind, method) {
            ("sign_in", "passkey") => {
                let outcome = match outcome {
                    "succeeded" => PasskeySignInOutcome::Succeeded,
                    "wrong_passkey" => PasskeySignInOutcome::WrongPasskey,
                    "deactivated" => PasskeySignInOutcome::Deactivated,
                    other => panic!("{other}: unexpected passkey sign-in outcome"),
                };
                AttemptDetail::PasskeySignIn { admin, outcome }
            },
            ("sign_in", password_method) => {
                let outcome = match outcome {
                    "succeeded" => PasswordOutcome::Succeeded,
                    "deactivated" => PasswordOutcome::Deactivated,
                    other => PasswordOutcome::Failed(parse_password_failure(other)),
                };
                AttemptDetail::PasswordSignIn {
                    admin,
                    method: parse_password_method(password_method),
                    outcome,
                }
            },
            ("change_password", password_method) => AttemptDetail::PasswordChange {
                admin,
                method: parse_password_method(password_method),
                outcome: parse_fresh_password_outcome(outcome),
            },
            ("confirm_totp", "password_and_totp") => {
                let outcome = match outcome {
                    "succeeded" => ConfirmAttemptOutcome::Succeeded,
                    "wrong_password" => ConfirmAttemptOutcome::WrongPassword,
                    "wrong_second_factor" => ConfirmAttemptOutcome::WrongSecondFactor,
                    "locked_out" => ConfirmAttemptOutcome::LockedOut,
                    other => panic!("{other}: unexpected confirm_totp outcome"),
                };
                AttemptDetail::ConfirmTotp { admin, outcome }
            },
            (step_up, "passkey") => {
                let outcome = match outcome {
                    "succeeded" => PasskeyStepUpOutcome::Succeeded,
                    "wrong_passkey" => PasskeyStepUpOutcome::WrongPasskey,
                    other => panic!("{other}: unexpected passkey step-up outcome"),
                };
                AttemptDetail::PasskeyStepUp { admin, step_up: parse_step_up(step_up), outcome }
            },
            (step_up, password_method) => AttemptDetail::PasswordStepUp {
                admin,
                step_up: parse_step_up(step_up),
                method: parse_password_method(password_method),
                outcome: parse_fresh_password_outcome(outcome),
            },
        }
    }

    const RESET_ADMIN_TABLES: &str = "
        BEGIN;
        ALTER TABLE admin_logs DISABLE TRIGGER admin_logs_kept_truncate;
        ALTER TABLE admin_log_answers DISABLE TRIGGER admin_log_answers_kept_truncate;
        ALTER TABLE admin_user_permissions DISABLE TRIGGER admin_user_permissions_kept_truncate;
        ALTER TABLE crons DISABLE TRIGGER crons_kept_truncate;
        TRUNCATE admin_log_answers, admin_logs, admin_passkey_challenges, admin_sessions,
          admin_user_auth_attempts, admin_user_passkeys, admin_user_passwords,
          admin_user_permissions, admin_user_recovery_codes, admin_user_totp_enrolments,
          admin_user_totps, admin_users, cron_runs, crons RESTART IDENTITY;
        ALTER TABLE admin_logs ENABLE TRIGGER admin_logs_kept_truncate;
        ALTER TABLE admin_log_answers ENABLE TRIGGER admin_log_answers_kept_truncate;
        ALTER TABLE admin_user_permissions ENABLE TRIGGER admin_user_permissions_kept_truncate;
        ALTER TABLE crons ENABLE TRIGGER crons_kept_truncate;
        COMMIT;";

    struct Harness {
        database: database::Pool,
        client: tokio_postgres::Client,
        connection: tokio::task::JoinHandle<()>,
        clock: std::sync::Arc<std::sync::Mutex<time::OffsetDateTime>>,
        cipher: std::sync::Arc<seal::Cipher>,
        indexes: std::sync::Arc<blind_index::Indexes>,
        relying_party: webauthn::RelyingParty,
        hasher: password::Hasher,
        issued_hash: password::Hash,
        chosen_hash: password::Hash,
        forged: crate::admin_sessions::Token,
        stranger: totp::Secret,
        test_database: database::testing::TestDatabase,
    }

    impl Harness {
        async fn new() -> Self {
            let test_database = database::testing::test_database().await;
            let created_at = crate::admin_sessions::tests::start() - time::Duration::seconds(1);
            let clock = std::sync::Arc::new(std::sync::Mutex::new(created_at));
            let read = std::sync::Arc::clone(&clock);
            let database = database::testing::pool_with_clock(
                test_database.url(),
                std::num::NonZeroU16::MIN,
                CONNECTION_WAIT_MAX,
                std::sync::Arc::new(move || *read.lock().unwrap()),
            )
            .unwrap();
            let (client, connection) =
                tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
            let connection = tokio::spawn(async move {
                if let Err(error) = connection.await {
                    panic!("test postgres connection failed: {error}");
                }
            });
            let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
            let first =
                password::Password::try_from(PasswordSlot::First.as_str().to_owned()).unwrap();
            let issued_hash = hasher.slot().unwrap().hash(&first).unwrap();
            let chosen_hash = hasher.slot().unwrap().hash(&first).unwrap();
            Self {
                database,
                client,
                connection,
                clock,
                cipher: std::sync::Arc::new(seal::testing::cipher()),
                indexes: std::sync::Arc::new(blind_index::testing::indexes()),
                relying_party: crate::admin_passkeys::tests::relying_party(),
                hasher,
                issued_hash,
                chosen_hash,
                forged: crate::admin_sessions::Token::from_text(&"A".repeat(43)).unwrap(),
                stranger: totp::Secret::generate().unwrap(),
                test_database,
            }
        }

        async fn close(self) {
            let Self { database, client, connection, test_database, .. } = self;
            drop(database);
            drop(client);
            connection.await.unwrap();
            drop(test_database);
        }
    }

    struct Case<'harness> {
        harness: &'harness Harness,
        ids: [database::types::AdminUserId; ADMINS_COUNT],
        public_ids: [database::types::Uuidv7; ADMINS_COUNT],
        tokens: Vec<crate::admin_sessions::Token>,
        secrets: Vec<totp::Secret>,
        codes: Vec<[zeroize::Zeroizing<String>; RECOVERY_CODES_COUNT]>,
        authenticators: Vec<webauthn::testing::Authenticator>,
        last_sign_in_challenge: Option<webauthn::Challenge>,
    }

    fn host() -> database::queries::admin_users::Host {
        database::queries::admin_users::Host::try_from("scaffold-7d9f8b6c4-x2k8q".to_owned())
            .unwrap()
    }

    fn email(admin: Option<AdminId>) -> crate::admins::Email {
        crate::admins::Email::try_from(named_email_str(admin).to_owned()).unwrap()
    }

    fn unknown() -> database::types::Uuidv7 {
        let uuid = uuid::Uuid::parse_str("01900000-0000-7000-8000-000000000000").unwrap();
        database::types::Uuidv7::try_from(uuid).unwrap()
    }

    fn advance_clock(case: &Case<'_>, model: &mut Model, seconds: std::num::NonZeroU64) {
        model.seconds += seconds.get();
        case.at(model.seconds);
    }

    impl<'harness> Case<'harness> {
        async fn new(harness: &'harness Harness) -> Self {
            harness.client.batch_execute(RESET_ADMIN_TABLES).await.unwrap();
            *harness.clock.lock().unwrap() =
                crate::admin_sessions::tests::start() - time::Duration::seconds(1);
            let mut public_ids = Vec::with_capacity(ADMINS_COUNT);
            for admin in AdminId::ALL {
                let email = email(Some(admin));
                let prepared = crate::admins::Prepared {
                    password: password::Password::try_from(PasswordSlot::First.as_str().to_owned())
                        .unwrap(),
                    hash: harness.issued_hash.clone(),
                    email: database::queries::admin_users::SealedEmail::seal(
                        harness.cipher.as_ref(),
                        harness.indexes.as_ref(),
                        &email,
                    )
                    .unwrap(),
                };
                let created =
                    crate::admins::create(&harness.database, prepared, &host()).await.unwrap();
                let crate::admins::CreateOutcome::Created(created) = created else {
                    panic!("{}: the email is taken", admin.email_str());
                };
                assert_eq!(created.may_grant, admin == AdminId::Root, "{}", admin.email_str());
                public_ids.push(created.public_id);
            }
            let public_ids =
                <[database::types::Uuidv7; ADMINS_COUNT]>::try_from(public_ids).unwrap();
            *harness.clock.lock().unwrap() = crate::admin_sessions::tests::start();
            let laptop = crate::admin_passkeys::tests::authenticator()
                .naming(public_ids[AdminId::Second.index()].as_bytes());
            let challenge = webauthn::Challenge::generate().unwrap();
            let registered = laptop.register(&harness.relying_party, &challenge);
            let registration = webauthn::Registration {
                client_data_json: &registered.client_data_json,
                attestation_object: &registered.attestation_object,
            };
            let credential =
                harness.relying_party.verify_registration(&challenge, &registration).unwrap();
            let client_ip = crate::admin_sessions::tests::client_address();
            let chosen_hash = harness.chosen_hash.clone();
            let ids = harness
                .database
                .write(async move |connection| {
                    let root = database::queries::admin_users::find_by_public_id(
                        connection,
                        public_ids[AdminId::Root.index()],
                    )
                    .await?
                    .unwrap();
                    let second = database::queries::admin_users::find_by_public_id(
                        connection,
                        public_ids[AdminId::Second.index()],
                    )
                    .await?
                    .unwrap();
                    let issued = database::queries::admin_users::find_by_public_id(
                        connection,
                        public_ids[AdminId::Issued.index()],
                    )
                    .await?
                    .unwrap();
                    let change_attempt =
                        database::queries::admin_user_auth_attempts::Attempt::change_password(
                            database::queries::admin_user_auth_attempts::ActiveGate::Open,
                            database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
                            database::queries::admin_user_auth_attempts::SecondFactor::NotAsked,
                        )
                        .judged()
                        .unwrap();
                    for admin in [&root, &second] {
                        database::queries::admin_user_auth_attempts::record(
                            connection,
                            admin.id,
                            change_attempt,
                            client_ip,
                        )
                        .await?;
                        database::queries::admin_user_passwords::choose(
                            connection,
                            admin.id,
                            &admin.password.hash,
                            &chosen_hash,
                        )
                        .await?;
                    }
                    let add_attempt =
                        database::queries::admin_user_auth_attempts::Attempt::step_up(
                            database::queries::admin_user_auth_attempts::StepUp::AddPasskey,
                            database::queries::admin_user_auth_attempts::ActiveGate::Open,
                            database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
                            database::queries::admin_user_auth_attempts::SecondFactor::NotAsked,
                        )
                        .judged()
                        .unwrap();
                    let added_by = database::queries::admin_user_auth_attempts::record(
                        connection,
                        second.id,
                        add_attempt,
                        client_ip,
                    )
                    .await?;
                    database::queries::admin_user_passkeys::add(
                        connection,
                        second.id,
                        &PasskeyLabel::Laptop.name(),
                        &credential,
                        added_by,
                    )
                    .await?;
                    let grant_attempt =
                        database::queries::admin_user_auth_attempts::Attempt::step_up(
                            database::queries::admin_user_auth_attempts::StepUp::GrantPermission,
                            database::queries::admin_user_auth_attempts::ActiveGate::Open,
                            database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
                            database::queries::admin_user_auth_attempts::SecondFactor::NotAsked,
                        )
                        .judged()
                        .unwrap();
                    for permission in
                        [TestPermission::Revoke, TestPermission::List, TestPermission::Grant]
                    {
                        database::queries::admin_user_auth_attempts::record(
                            connection,
                            root.id,
                            grant_attempt,
                            client_ip,
                        )
                        .await?;
                        database::queries::admin_user_permissions::grant(
                            connection,
                            second.id,
                            permission.method(),
                            root.id,
                            None,
                        )
                        .await?;
                    }
                    Ok([root.id, second.id, issued.id])
                })
                .await
                .unwrap();
            let mut authenticators = Vec::with_capacity(PASSKEYS_MAX);
            authenticators.push(laptop);
            Self {
                harness,
                ids,
                public_ids,
                tokens: Vec::with_capacity(SESSIONS_MAX),
                secrets: Vec::with_capacity(ENROLMENTS_MAX),
                codes: Vec::with_capacity(TOTPS_MAX),
                authenticators,
                last_sign_in_challenge: None,
            }
        }

        fn at(&self, seconds: u64) {
            let next = crate::admin_sessions::tests::start()
                + time::Duration::seconds(i64::try_from(seconds).unwrap());
            let mut clock = self.harness.clock.lock().unwrap();
            assert!(next >= *clock);
            *clock = next;
        }

        fn now(&self) -> time::OffsetDateTime {
            *self.harness.clock.lock().unwrap()
        }

        fn public_id(&self, admin: Option<AdminId>) -> database::types::Uuidv7 {
            match admin {
                Some(admin) => self.public_ids[admin.index()],
                None => unknown(),
            }
        }

        fn admin_id(&self, id: i32) -> AdminId {
            AdminId::ALL
                .into_iter()
                .find(|admin| *self.ids[admin.index()] == id)
                .unwrap_or_else(|| panic!("{id}: unknown admin_user_id"))
        }

        fn token(&self, session: Option<SessionIdx>) -> &crate::admin_sessions::Token {
            if let Some(session) = session {
                assert!(session.0 < self.tokens.len());
                &self.tokens[session.0]
            } else {
                &self.harness.forged
            }
        }

        fn offer(
            &self,
            model: &Model,
            admin: Option<AdminId>,
            offered: Offered,
        ) -> (crate::admin_totp::Offered, Given) {
            match model.pick_factor(admin, offered) {
                PickedFactor::Nothing => (crate::admin_totp::Offered::Nothing, Given::Nothing),
                PickedFactor::Code(step) => {
                    let on = admin.and_then(|admin| model.totp_on(admin));
                    let secret = on.map_or(&self.harness.stranger, |(totp, _, _)| {
                        &self.secrets[model.totps[totp.0].enrolment.0]
                    });
                    let code = totp::testing::code(secret, totp::Step::new(step));
                    let matched_step = on.and_then(|_| {
                        secret.matched(&code, totp::Step::new(model.step())).map(totp::Step::get)
                    });
                    (crate::admin_totp::Offered::Totp(code), Given::Code { matched_step })
                },
                PickedFactor::Recovery(Some((totp, slot))) => {
                    assert!(totp.0 < self.codes.len());
                    let code =
                        totp::RecoveryCode::from_text(&self.codes[totp.0][slot.index()]).unwrap();
                    (
                        crate::admin_totp::Offered::RecoveryCode(code),
                        Given::Recovery(Some((totp, slot))),
                    )
                },
                PickedFactor::Recovery(None) => {
                    let [code, ..] = totp::RecoveryCode::generate_all().unwrap();
                    (crate::admin_totp::Offered::RecoveryCode(code), Given::Recovery(None))
                },
            }
        }

        fn asserted(
            &mut self,
            row: Option<PasskeyIdx>,
            challenge: &webauthn::Challenge,
        ) -> (crate::admin_passkeys::Asserted, std::num::NonZeroU32) {
            if let Some(row) = row {
                assert!(row.0 < self.authenticators.len());
            }
            let mut stranger = crate::admin_passkeys::tests::authenticator();
            let authenticator = match row {
                Some(row) => &mut self.authenticators[row.0],
                None => &mut stranger,
            };
            let asserted = crate::admin_passkeys::tests::asserted(authenticator, challenge);
            let counter_end = AUTHENTICATOR_COUNTER_OFFSET + AUTHENTICATOR_COUNTER_BYTES;
            assert!(asserted.authenticator_data.len() >= counter_end);
            let counter_bytes: [u8; AUTHENTICATOR_COUNTER_BYTES] = asserted.authenticator_data
                [AUTHENTICATOR_COUNTER_OFFSET..counter_end]
                .try_into()
                .unwrap();
            let counter = std::num::NonZeroU32::new(u32::from_be_bytes(counter_bytes)).unwrap();
            (asserted, counter)
        }

        async fn snapshot(&self) -> Snapshot {
            let admins = "SELECT u.deactivated_at IS NOT NULL, p.source::text
                          FROM admin_users AS u JOIN admin_user_passwords AS p
                            ON p.admin_user_id = u.id
                          ORDER BY u.id";
            let sessions = "SELECT admin_user_id, (extract(epoch FROM created_at) * 1000000)::int8,
                              (extract(epoch FROM last_seen_at) * 1000000)::int8,
                              (extract(epoch FROM ended_at) * 1000000)::int8,
                              ended_by::text, token_sha256 IS NULL
                            FROM admin_sessions ORDER BY id";
            let attempts = "SELECT admin_user_id, kind::text, method::text, outcome::text,
                              (extract(epoch FROM at) * 1000000)::int8
                            FROM admin_user_auth_attempts ORDER BY id";
            let enrolments =
                "SELECT admin_user_id, (extract(epoch FROM created_at) * 1000000)::int8,
                                ended_by::text, secret IS NULL
                              FROM admin_user_totp_enrolments ORDER BY id";
            let totps = "SELECT t.admin_user_id, t.removed_at IS NOT NULL, t.last_step::int8,
                           count(r.slot) FILTER (WHERE r.code_blind_index IS NOT NULL),
                           count(r.slot) FILTER (WHERE r.used_by_attempt_id IS NOT NULL)
                         FROM admin_user_totps AS t
                           LEFT JOIN admin_user_recovery_codes AS r ON r.admin_user_totp_id = t.id
                         GROUP BY t.id ORDER BY t.id";
            let passkeys = "SELECT admin_user_id, name::text, removed_at IS NOT NULL, counter::int8
                            FROM admin_user_passkeys ORDER BY id";
            let grants = "SELECT admin_user_id, method::text, granted_by_admin_user_id,
                            (extract(epoch FROM expires_at) * 1000000)::int8,
                            revoked_by_admin_user_id
                          FROM admin_user_permissions ORDER BY id";
            let challenges = "SELECT admin_user_id, ceremony::text,
                                (extract(epoch FROM created_at) * 1000000)::int8
                              FROM admin_passkey_challenges ORDER BY admin_user_id, ceremony::text";
            let logs = "SELECT CASE WHEN l.admin_session_id IS NULL THEN NULL ELSE (
                          SELECT count(*) FROM admin_sessions AS s WHERE s.id < l.admin_session_id
                        ) END
                        FROM admin_logs AS l ORDER BY l.id";
            let read = tokio::join!(
                self.harness.client.query(admins, &[]),
                self.harness.client.query(sessions, &[]),
                self.harness.client.query(attempts, &[]),
                self.harness.client.query(enrolments, &[]),
                self.harness.client.query(totps, &[]),
                self.harness.client.query(passkeys, &[]),
                self.harness.client.query(grants, &[]),
                self.harness.client.query(challenges, &[]),
                self.harness.client.query(logs, &[]),
            );
            let (admins, sessions, attempts, enrolled, totps, passkeys, grants, challenges, logs) =
                read;
            Snapshot {
                admins: admins
                    .unwrap()
                    .iter()
                    .map(|row| {
                        let source: String = row.get(1);
                        (row.get(0), parse_password_source(&source))
                    })
                    .collect(),
                sessions: sessions
                    .unwrap()
                    .iter()
                    .map(|row| {
                        let ended_at: Option<i64> = row.get(3);
                        let ended_by: Option<String> = row.get(4);
                        let token_wiped: bool = row.get(5);
                        let state = match (ended_at, ended_by, token_wiped) {
                            (None, None, false) => SnapshotSessionState::Open,
                            (Some(at), Some(by), true) => {
                                SnapshotSessionState::Ended { at, by: parse_session_end(&by) }
                            },
                            (ended_at, ended_by, token_wiped) => panic!(
                                "inconsistent admin_sessions row: ended_at={ended_at:?}, \
                                 ended_by={ended_by:?}, token_wiped={token_wiped}"
                            ),
                        };
                        SessionRow {
                            admin: self.admin_id(row.get(0)),
                            created: row.get(1),
                            last_seen: row.get(2),
                            state,
                        }
                    })
                    .collect(),
                attempts: attempts
                    .unwrap()
                    .iter()
                    .map(|row| {
                        let id: Option<i32> = row.get(0);
                        let kind: String = row.get(1);
                        let method: String = row.get(2);
                        let outcome: String = row.get(3);
                        AttemptRow {
                            detail: parse_attempt_detail(
                                id.map(|id| self.admin_id(id)),
                                &kind,
                                &method,
                                &outcome,
                            ),
                            at: row.get(4),
                        }
                    })
                    .collect(),
                enrolments: enrolled
                    .unwrap()
                    .iter()
                    .map(|row| {
                        let ended_by: Option<String> = row.get(2);
                        let secret_wiped: bool = row.get(3);
                        let state = match (ended_by, secret_wiped) {
                            (None, false) => EnrolmentState::Pending,
                            (Some(by), true) => EnrolmentState::Ended(parse_enrolment_end(&by)),
                            (ended_by, secret_wiped) => panic!(
                                "inconsistent admin_user_totp_enrolments row: \
                                 ended_by={ended_by:?}, secret_wiped={secret_wiped}"
                            ),
                        };
                        EnrolmentRow {
                            admin: self.admin_id(row.get(0)),
                            created: row.get(1),
                            state,
                        }
                    })
                    .collect(),
                totps: totps
                    .unwrap()
                    .iter()
                    .map(|row| {
                        let removed: bool = row.get(1);
                        let last_step = u64::try_from(row.get::<_, i64>(2)).unwrap();
                        let usable = u8::try_from(row.get::<_, i64>(3)).unwrap();
                        let used = u8::try_from(row.get::<_, i64>(4)).unwrap();
                        let state = if removed {
                            assert_eq!(usable, 0, "a removed TOTP wipes all unused recovery codes");
                            SnapshotTotpState::Removed { last_step, used }
                        } else {
                            assert_eq!(
                                usize::from(usable) + usize::from(used),
                                RECOVERY_CODES_COUNT,
                                "an active TOTP holds ten recovery code slots"
                            );
                            SnapshotTotpState::Active { last_step, usable, used }
                        };
                        TotpRow { admin: self.admin_id(row.get(0)), state }
                    })
                    .collect(),
                passkeys: passkeys
                    .unwrap()
                    .iter()
                    .map(|row| {
                        let name: String = row.get(1);
                        let counter = u32::try_from(row.get::<_, i64>(3)).unwrap();
                        PasskeyRow {
                            admin: self.admin_id(row.get(0)),
                            name: PasskeyLabel::parse(&name),
                            removed: row.get(2),
                            counter,
                        }
                    })
                    .collect(),
                grants: grants
                    .unwrap()
                    .iter()
                    .map(|row| {
                        let holder = self.admin_id(row.get(0));
                        let path: String = row.get(1);
                        let method = crate::admin_permissions::Permission::from_path(&path)
                            .unwrap()
                            .method();
                        let granter: Option<AdminId> =
                            row.get::<_, Option<i32>>(2).map(|id| self.admin_id(id));
                        let expires: Option<i64> = row.get(3);
                        let revoker: Option<AdminId> =
                            row.get::<_, Option<i32>>(4).map(|id| self.admin_id(id));
                        let origin = match (granter, expires) {
                            (None, None) => SnapshotGrantOrigin::AtCreation,
                            (Some(by), expires) => {
                                assert_ne!(by, holder, "no admin grants to themselves");
                                SnapshotGrantOrigin::ByAdmin { by, expires }
                            },
                            (None, Some(expires)) => {
                                panic!("at-creation grant has expires_at={expires}");
                            },
                        };
                        GrantRow { holder, method, origin, revoked_by: revoker }
                    })
                    .collect(),
                challenges: challenges
                    .unwrap()
                    .iter()
                    .map(|row| {
                        let ceremony: String = row.get(1);
                        ChallengeRow {
                            admin: self.admin_id(row.get(0)),
                            ceremony: parse_ceremony(&ceremony),
                            created: row.get(2),
                        }
                    })
                    .collect(),
                logs: logs
                    .unwrap()
                    .iter()
                    .map(|row| {
                        let index: Option<i64> = row.get(0);
                        index.map(|index| SessionIdx(usize::try_from(index).unwrap()))
                    })
                    .collect(),
            }
        }
    }

    fn step_up_coverage(refused: crate::admin_step_up::Refused) -> CoverageKind {
        match refused {
            crate::admin_step_up::Refused::NoSession
            | crate::admin_step_up::Refused::MustChangePassword
            | crate::admin_step_up::Refused::LockedOut => CoverageKind::StepUpRefusedBeforeProof,
            crate::admin_step_up::Refused::NoChallenge
            | crate::admin_step_up::Refused::ChallengeExpired => {
                CoverageKind::StepUpRefusedForChallenge
            },
            crate::admin_step_up::Refused::WrongCredentials => {
                CoverageKind::StepUpRefusedWrongCredentials
            },
            crate::admin_step_up::Refused::WrongPasskey => CoverageKind::StepUpRefusedWrongPasskey,
            crate::admin_step_up::Refused::ChangedMeanwhile => {
                panic!("sequential test cannot trigger ChangedMeanwhile")
            },
        }
    }

    fn permission_coverage(
        refused: crate::admin_permissions::Refused,
        forbidden: CoverageKind,
    ) -> CoverageKind {
        match refused {
            crate::admin_permissions::Refused::StepUp(refused) => step_up_coverage(refused),
            crate::admin_permissions::Refused::Forbidden => forbidden,
        }
    }

    fn sign_in_result(
        outcome: crate::admin_sessions::SignInOutcome,
    ) -> (SignInResult, Option<crate::admin_sessions::Token>) {
        match outcome {
            crate::admin_sessions::SignInOutcome::SignedIn(signed_in) => (
                SignInResult::SignedIn { must_change: signed_in.password_must_change },
                Some(signed_in.token),
            ),
            crate::admin_sessions::SignInOutcome::Refused => (SignInResult::Refused, None),
        }
    }

    type Kinds = std::cell::RefCell<std::collections::BTreeSet<CoverageKind>>;

    enum AddBegin {
        Refused,
        Unbegun,
        Begun { user_handle: database::types::Uuidv7, challenge: webauthn::Challenge },
    }

    async fn prepare_proof(
        case: &mut Case<'_>,
        model: &mut Model,
        session: Option<SessionIdx>,
        proof: Proof,
        seen: &Kinds,
    ) -> Result<(crate::admin_step_up::Proof, Plan), proptest::test_runner::TestCaseError> {
        let actor = model.actor(session);
        let resolved = match proof {
            Proof::Fitting(index) if model.live(actor) > 0 => {
                ResolvedProof::Passkey(PasskeyStepUp::Begun { key: Key::Own(index), late: false })
            },
            Proof::Fitting(_) => ResolvedProof::Password { right: true, offered: Offered::Fitting },
            Proof::Password { right, offered } => ResolvedProof::Password { right, offered },
            Proof::Passkey(step_up) => ResolvedProof::Passkey(step_up),
        };
        match resolved {
            ResolvedProof::Password { right, offered } => {
                let (offered, given) = case.offer(model, Some(actor), offered);
                let password = if right { model.password_of(Some(actor)) } else { WRONG };
                let credentials = crate::admin_step_up::Credentials {
                    password: password::Password::try_from(password.to_owned()).unwrap(),
                    offered,
                    client_address: crate::admin_sessions::tests::client_address(),
                };
                let plan = Plan::Password { right, given };
                Ok((crate::admin_step_up::Proof::Password(credentials), plan))
            },
            ResolvedProof::Passkey(PasskeyStepUp::Unbegun) => {
                let challenge = webauthn::Challenge::generate().unwrap();
                let (asserted, _) = case.asserted(None, &challenge);
                let proof = crate::admin_step_up::PasskeyProof {
                    asserted,
                    client_address: crate::admin_sessions::tests::client_address(),
                };
                Ok((crate::admin_step_up::Proof::Passkey(proof), Plan::UnbegunPasskey))
            },
            ResolvedProof::Passkey(PasskeyStepUp::Begun { key, late }) => {
                let outcome = crate::admin_passkeys::begin_step_up(
                    &case.harness.database,
                    case.token(session),
                );
                let (result, challenge) = match outcome.await.unwrap() {
                    crate::admin_passkeys::BeginStepUpOutcome::Begun(begun) => {
                        (BeginStepUpResult::Begun, Some(begun.challenge))
                    },
                    crate::admin_passkeys::BeginStepUpOutcome::NoSession => {
                        (BeginStepUpResult::NoSession, None)
                    },
                    crate::admin_passkeys::BeginStepUpOutcome::MustChangePassword => {
                        (BeginStepUpResult::MustChangePassword, None)
                    },
                    crate::admin_passkeys::BeginStepUpOutcome::NoPasskey => {
                        (BeginStepUpResult::NoPasskey, None)
                    },
                };
                proptest::prop_assert_eq!(result, model.begin_step_up(session));
                let coverage = if result == BeginStepUpResult::Begun {
                    CoverageKind::BeginStepUpBegun
                } else {
                    CoverageKind::BeginStepUpRefused
                };
                seen.borrow_mut().insert(coverage);
                if late {
                    advance_clock(case, model, CHALLENGE_LIFE_SECONDS);
                }
                let row = model.key_of(Some(actor), key);
                let (asserted, plan) = if let Some(challenge) = challenge {
                    let (asserted, counter) = case.asserted(row, &challenge);
                    (asserted, Plan::Passkey { key: row, counter })
                } else {
                    let challenge = webauthn::Challenge::generate().unwrap();
                    let (asserted, _) = case.asserted(row, &challenge);
                    (asserted, Plan::UnbegunPasskey)
                };
                let proof = crate::admin_step_up::PasskeyProof {
                    asserted,
                    client_address: crate::admin_sessions::tests::client_address(),
                };
                Ok((crate::admin_step_up::Proof::Passkey(proof), plan))
            },
        }
    }

    async fn drive_sign_in(
        case: &mut Case<'_>,
        model: &mut Model,
        admin: Option<AdminId>,
        right: bool,
        offered: Offered,
    ) -> Result<CoverageKind, proptest::test_runner::TestCaseError> {
        let (offered, given) = case.offer(model, admin, offered);
        let password = if right { model.password_of(admin) } else { WRONG };
        let email = email(admin);
        let outcome = crate::admin_sessions::sign_in(
            &case.harness.database,
            &case.harness.hasher,
            case.harness.cipher.as_ref(),
            case.harness.indexes.as_ref(),
            &email,
            password::Password::try_from(password.to_owned()).unwrap(),
            offered,
            crate::admin_sessions::tests::client_address(),
        );
        let (actual, token) = sign_in_result(outcome.await.unwrap());
        let (expected, coverage) = model.sign_in(admin, right, given);
        proptest::prop_assert_eq!(actual, expected, "a sign-in of {:?} with {:?}", admin, given);
        if let Some(token) = token {
            assert!(case.tokens.len() < SESSIONS_MAX);
            case.tokens.push(token);
        }
        Ok(coverage)
    }

    async fn run(
        actions: &[Action],
        harness: &Harness,
        seen: &Kinds,
    ) -> Result<(), proptest::test_runner::TestCaseError> {
        assert!(actions.len() <= ACTIONS_MAX);
        let mut case = Box::pin(Case::new(harness)).await;
        let mut model = Model::new();
        let keys = crate::admin_step_up::Keys {
            hasher: &harness.hasher,
            cipher: harness.cipher.as_ref(),
            indexes: harness.indexes.as_ref(),
            relying_party: &harness.relying_party,
        };
        proptest::prop_assert_eq!(case.snapshot().await, model.snapshot(), "at the start");
        for action in actions {
            advance_clock(&case, &mut model, ONE_SECOND);
            let coverage = match *action {
                Action::Wait(seconds) => {
                    advance_clock(&case, &mut model, seconds);
                    CoverageKind::WaitWaited
                },
                Action::SignIn { admin, right, offered } => {
                    drive_sign_in(&mut case, &mut model, admin, right, offered).await?
                },
                Action::LockOut(admin) => {
                    let admin = model.active(admin);
                    for attempt in 0..=FAILURES_TO_LOCK_OUT {
                        if attempt > 0 {
                            advance_clock(&case, &mut model, ONE_SECOND);
                        }
                        let coverage = drive_sign_in(
                            &mut case,
                            &mut model,
                            Some(admin),
                            false,
                            Offered::Nothing,
                        )
                        .await?;
                        seen.borrow_mut().insert(coverage);
                    }
                    CoverageKind::LockOutTried
                },
                Action::PasskeySignIn { key, replay } => {
                    let row = model.key_of(None, key);
                    let replay = replay && case.last_sign_in_challenge.is_some();
                    let challenge =
                        if let (true, Some(challenge)) = (replay, &case.last_sign_in_challenge) {
                            challenge.clone()
                        } else {
                            crate::admin_passkey_sign_in::begin(
                                &harness.database,
                                harness.indexes.as_ref(),
                            )
                            .unwrap()
                        };
                    let (asserted, counter) = case.asserted(row, &challenge);
                    case.last_sign_in_challenge = Some(challenge);
                    let signing_in = crate::admin_passkey_sign_in::SigningIn {
                        asserted,
                        client_address: crate::admin_sessions::tests::client_address(),
                    };
                    let finished = crate::admin_passkey_sign_in::finish(
                        &harness.database,
                        harness.indexes.as_ref(),
                        &harness.relying_party,
                        signing_in,
                    );
                    let (actual, token) = sign_in_result(finished.await.unwrap());
                    let (expected, coverage) = model.passkey_sign_in(row, replay, counter);
                    proptest::prop_assert_eq!(actual, expected, "{:?}", action);
                    if let Some(token) = token {
                        assert!(case.tokens.len() < SESSIONS_MAX);
                        case.tokens.push(token);
                    }
                    coverage
                },
                Action::SignOut(token) => {
                    let session = model.session_of(token);
                    let actual =
                        crate::admin_sessions::sign_out(&harness.database, case.token(session))
                            .await
                            .unwrap();
                    proptest::prop_assert_eq!(&actual, &model.sign_out(session), "{:?}", action);
                    match actual {
                        crate::admin_sessions::SignOutOutcome::SignedOut => {
                            CoverageKind::SignOutSignedOut
                        },
                        crate::admin_sessions::SignOutOutcome::NoSession => {
                            CoverageKind::SignOutRefused
                        },
                    }
                },
                Action::Authenticate(token) => {
                    let session = model.session_of(token);
                    let authenticated =
                        crate::admin_sessions::authenticate(&harness.database, case.token(session));
                    let actual = match authenticated.await.unwrap() {
                        crate::admin_sessions::AuthenticateOutcome::Full(full) => {
                            let found = AdminId::ALL
                                .into_iter()
                                .find(|admin| case.public_ids[admin.index()] == full.public_id())
                                .unwrap();
                            AuthResult::Full(found)
                        },
                        crate::admin_sessions::AuthenticateOutcome::MustChangePassword => {
                            AuthResult::MustChangePassword
                        },
                        crate::admin_sessions::AuthenticateOutcome::NoSession => {
                            AuthResult::NoSession
                        },
                    };
                    proptest::prop_assert_eq!(actual, model.authenticate(session), "{:?}", action);
                    match actual {
                        AuthResult::Full(_) => CoverageKind::AuthenticateFull,
                        AuthResult::MustChangePassword | AuthResult::NoSession => {
                            CoverageKind::AuthenticateRefused
                        },
                    }
                },
                Action::ChangePassword { token, right, offered, same } => {
                    let session = model.session_of(token);
                    let actor = model.actor(session);
                    let (offered, given) = case.offer(&model, Some(actor), offered);
                    let current = if right { model.password_of(Some(actor)) } else { WRONG };
                    let new =
                        if same { current } else { model.admin(actor).password.other().as_str() };
                    let changed = crate::admin_sessions::change_password(
                        &harness.database,
                        &harness.hasher,
                        harness.cipher.as_ref(),
                        harness.indexes.as_ref(),
                        case.token(session),
                        password::Password::try_from(current.to_owned()).unwrap(),
                        offered,
                        password::Password::chosen(new.to_owned()).unwrap(),
                        crate::admin_sessions::tests::client_address(),
                    );
                    let actual = match changed.await.unwrap() {
                        crate::admin_sessions::ChangePasswordOutcome::Changed => {
                            ChangePasswordResult::Changed
                        },
                        crate::admin_sessions::ChangePasswordOutcome::NoSession => {
                            ChangePasswordResult::NoSession
                        },
                        crate::admin_sessions::ChangePasswordOutcome::WrongPassword => {
                            ChangePasswordResult::WrongPassword
                        },
                        crate::admin_sessions::ChangePasswordOutcome::SamePassword => {
                            ChangePasswordResult::SamePassword
                        },
                        crate::admin_sessions::ChangePasswordOutcome::LockedOut => {
                            ChangePasswordResult::LockedOut
                        },
                        crate::admin_sessions::ChangePasswordOutcome::ChangedMeanwhile => {
                            ChangePasswordResult::ChangedMeanwhile
                        },
                    };
                    let expected = model.change_password(session, right, given, same);
                    proptest::prop_assert_eq!(actual, expected, "{:?}", action);
                    if actual == ChangePasswordResult::Changed {
                        CoverageKind::ChangePasswordChanged
                    } else {
                        CoverageKind::ChangePasswordRefused
                    }
                },
                Action::Enrol(token) => {
                    let session = model.session_of(token);
                    let enrolled = crate::admin_totp::enrol(
                        &harness.database,
                        std::sync::Arc::clone(&harness.cipher),
                        std::sync::Arc::clone(&harness.indexes),
                        case.token(session),
                    );
                    let (actual, secret) = match enrolled.await.unwrap() {
                        crate::admin_totp::EnrolOutcome::Enrolled(enrolled) => (
                            EnrolResult::Enrolled,
                            Some(totp::testing::secret_of_uri(&enrolled.uri)),
                        ),
                        crate::admin_totp::EnrolOutcome::NoSession => {
                            (EnrolResult::NoSession, None)
                        },
                        crate::admin_totp::EnrolOutcome::MustChangePassword => {
                            (EnrolResult::MustChangePassword, None)
                        },
                        crate::admin_totp::EnrolOutcome::TotpOn => (EnrolResult::TotpOn, None),
                    };
                    proptest::prop_assert_eq!(actual, model.enrol(session), "{:?}", action);
                    if let Some(secret) = secret {
                        assert!(case.secrets.len() < ENROLMENTS_MAX);
                        case.secrets.push(secret);
                    }
                    if actual == EnrolResult::Enrolled {
                        CoverageKind::EnrolEnrolled
                    } else {
                        CoverageKind::EnrolRefused
                    }
                },
                Action::Confirm { token, right, code } => {
                    let session = model.session_of(token);
                    let actor = model.actor(session);
                    let pending = model.pending(actor);
                    let secret =
                        pending.map_or(&harness.stranger, |pending| &case.secrets[pending.0]);
                    let offset = code.unwrap_or(WRONG_STEP_OFFSET);
                    let step = totp::Step::new(
                        model.step().checked_add_signed(i64::from(offset)).unwrap(),
                    );
                    let totp_code = totp::testing::code(secret, step);
                    let matched_step = pending.and_then(|_| {
                        secret
                            .matched(&totp_code, totp::Step::new(model.step()))
                            .map(totp::Step::get)
                    });
                    let password = if right { model.password_of(Some(actor)) } else { WRONG };
                    let confirmed = crate::admin_totp::confirm(
                        &harness.database,
                        &harness.hasher,
                        harness.cipher.as_ref(),
                        harness.indexes.as_ref(),
                        case.token(session),
                        password::Password::try_from(password.to_owned()).unwrap(),
                        totp_code,
                        crate::admin_sessions::tests::client_address(),
                    );
                    let (actual, codes) = match confirmed.await.unwrap() {
                        crate::admin_totp::ConfirmOutcome::Confirmed(confirmed) => {
                            (ConfirmResult::Confirmed, Some(confirmed.recovery_codes))
                        },
                        crate::admin_totp::ConfirmOutcome::Unconfirmed(unconfirmed) => {
                            let result = match unconfirmed {
                                crate::admin_totp::Unconfirmed::NoSession => {
                                    ConfirmResult::NoSession
                                },
                                crate::admin_totp::Unconfirmed::MustChangePassword => {
                                    ConfirmResult::MustChangePassword
                                },
                                crate::admin_totp::Unconfirmed::NoEnrolment => {
                                    ConfirmResult::NoEnrolment
                                },
                                crate::admin_totp::Unconfirmed::Expired => ConfirmResult::Expired,
                                crate::admin_totp::Unconfirmed::Refused => ConfirmResult::Refused,
                                crate::admin_totp::Unconfirmed::LockedOut => {
                                    ConfirmResult::LockedOut
                                },
                                crate::admin_totp::Unconfirmed::ChangedMeanwhile => {
                                    ConfirmResult::ChangedMeanwhile
                                },
                            };
                            (result, None)
                        },
                    };
                    proptest::prop_assert_eq!(
                        actual,
                        model.confirm(session, right, matched_step),
                        "{:?}",
                        action
                    );
                    if let Some(codes) = codes {
                        assert!(case.codes.len() < TOTPS_MAX);
                        case.codes.push(*codes);
                    }
                    if actual == ConfirmResult::Confirmed {
                        CoverageKind::ConfirmTotpConfirmed
                    } else {
                        CoverageKind::ConfirmTotpRefused
                    }
                },
                Action::RemoveTotp { token, proof } => {
                    let session = model.session_of(token);
                    let (proof, plan) =
                        prepare_proof(&mut case, &mut model, session, proof, seen).await?;
                    let removed = crate::admin_totp::remove(
                        &harness.database,
                        &keys,
                        case.token(session),
                        proof,
                    );
                    let actual = match removed.await.unwrap() {
                        crate::admin_totp::RemoveOutcome::Removed => RemoveTotpResult::Removed,
                        crate::admin_totp::RemoveOutcome::TotpOff => RemoveTotpResult::TotpOff,
                        crate::admin_totp::RemoveOutcome::Refused(refused) => {
                            RemoveTotpResult::Refused(refused)
                        },
                    };
                    proptest::prop_assert_eq!(
                        actual,
                        model.remove_totp(session, plan),
                        "{:?}",
                        action
                    );
                    match actual {
                        RemoveTotpResult::Removed => CoverageKind::RemoveTotpRemoved,
                        RemoveTotpResult::TotpOff => CoverageKind::RemoveTotpRefused,
                        RemoveTotpResult::Refused(refused) => step_up_coverage(refused),
                    }
                },
                Action::AddPasskey { token, proof, name, credential, begun } => {
                    let session = model.session_of(token);
                    let began = if begun {
                        let started = crate::admin_passkeys::begin_add(
                            &harness.database,
                            std::sync::Arc::clone(&harness.cipher),
                            std::sync::Arc::clone(&harness.indexes),
                            case.token(session),
                        );
                        let (actual, began) = match started.await.unwrap() {
                            crate::admin_passkeys::BeginOutcome::Begun(made) => (
                                BeginAddResult::Begun,
                                AddBegin::Begun {
                                    user_handle: made.user_handle,
                                    challenge: made.challenge,
                                },
                            ),
                            crate::admin_passkeys::BeginOutcome::NoSession => {
                                (BeginAddResult::NoSession, AddBegin::Refused)
                            },
                            crate::admin_passkeys::BeginOutcome::MustChangePassword => {
                                (BeginAddResult::MustChangePassword, AddBegin::Refused)
                            },
                            crate::admin_passkeys::BeginOutcome::TooMany => {
                                (BeginAddResult::TooMany, AddBegin::Refused)
                            },
                        };
                        proptest::prop_assert_eq!(actual, model.begin_add(session), "{:?}", action);
                        let start_coverage = if actual == BeginAddResult::Begun {
                            CoverageKind::BeginAddPasskeyBegun
                        } else {
                            CoverageKind::BeginAddPasskeyRefused
                        };
                        seen.borrow_mut().insert(start_coverage);
                        began
                    } else {
                        AddBegin::Unbegun
                    };
                    let proceed = match began {
                        AddBegin::Refused => None,
                        AddBegin::Unbegun => Some((
                            case.public_ids[model.actor(session).index()],
                            PresentedChallenge::Unbegun,
                            webauthn::Challenge::generate().unwrap(),
                        )),
                        AddBegin::Begun { user_handle, challenge } => {
                            Some((user_handle, PresentedChallenge::Begun, challenge))
                        },
                    };
                    match proceed {
                        None => CoverageKind::AddPasskeyRefused,
                        Some((user_handle, presented, challenge)) => {
                            let (proof, plan) =
                                prepare_proof(&mut case, &mut model, session, proof, seen).await?;
                            let row = model.credential_of(credential);
                            let authenticator = match row {
                                Some(row) => case.authenticators[row.0].clone(),
                                None => crate::admin_passkeys::tests::authenticator()
                                    .naming(user_handle.as_bytes()),
                            };
                            let adding = crate::admin_passkeys::tests::adding(
                                name.as_str(),
                                &challenge,
                                &authenticator,
                            );
                            let added = crate::admin_passkeys::finish_add(
                                &harness.database,
                                &keys,
                                case.token(session),
                                proof,
                                adding,
                            )
                            .await
                            .unwrap();
                            let expected = model.finish_add(session, plan, presented, name, row);
                            proptest::prop_assert_eq!(added, expected, "{:?}", action);
                            if added == crate::admin_passkeys::AddOutcome::Added {
                                assert!(case.authenticators.len() < PASSKEYS_MAX);
                                case.authenticators.push(authenticator);
                            }
                            match added {
                                crate::admin_passkeys::AddOutcome::Added => {
                                    CoverageKind::AddPasskeyAdded
                                },
                                crate::admin_passkeys::AddOutcome::Refused(refused) => {
                                    step_up_coverage(refused)
                                },
                                crate::admin_passkeys::AddOutcome::Registration(_)
                                | crate::admin_passkeys::AddOutcome::NoChallenge
                                | crate::admin_passkeys::AddOutcome::Expired
                                | crate::admin_passkeys::AddOutcome::TooMany
                                | crate::admin_passkeys::AddOutcome::NameTaken
                                | crate::admin_passkeys::AddOutcome::CredentialTaken => {
                                    CoverageKind::AddPasskeyRefused
                                },
                            }
                        },
                    }
                },
                Action::RemovePasskey { token, proof, target } => {
                    let session = model.session_of(token);
                    let row = model.target_of(model.actor(session), target);
                    let (proof, plan) =
                        prepare_proof(&mut case, &mut model, session, proof, seen).await?;
                    let credential = match row {
                        Some(row) => case.authenticators[row.0].credential_id().to_vec(),
                        None => {
                            crate::admin_passkeys::tests::authenticator().credential_id().to_vec()
                        },
                    };
                    let credential = webauthn::CredentialId::from_bytes(&credential).unwrap();
                    let actual = crate::admin_passkeys::remove(
                        &harness.database,
                        &keys,
                        case.token(session),
                        proof,
                        credential,
                    )
                    .await
                    .unwrap();
                    let expected = model.remove_passkey(session, plan, row);
                    proptest::prop_assert_eq!(actual, expected, "{:?}", action);
                    match actual {
                        crate::admin_passkeys::RemoveOutcome::Removed => {
                            CoverageKind::RemovePasskeyRemoved
                        },
                        crate::admin_passkeys::RemoveOutcome::Refused(refused) => {
                            step_up_coverage(refused)
                        },
                        crate::admin_passkeys::RemoveOutcome::NoPasskey => {
                            CoverageKind::RemovePasskeyRefused
                        },
                    }
                },
                Action::Grant { token, proof, admin, permission, expiry } => {
                    let session = model.session_of(token);
                    let (proof, plan) =
                        prepare_proof(&mut case, &mut model, session, proof, seen).await?;
                    let now = case.now();
                    let at = |seconds: u64| {
                        database::queries::admin_user_permissions::Expiry::At(
                            now + time::Duration::seconds(i64::try_from(seconds).unwrap()),
                        )
                    };
                    let asked = match expiry {
                        Expiry::Never => database::queries::admin_user_permissions::Expiry::Never,
                        Expiry::InAnHour => at(EXPIRES_IN_SECONDS),
                        Expiry::Now => at(0),
                        Expiry::PastTheMax => at(EXPIRY_SECONDS_MAX + 1),
                    };
                    let grant = crate::admin_permissions::Grant {
                        admin: case.public_id(admin),
                        permission: permission.permission(),
                        expiry: asked,
                    };
                    let actual = crate::admin_permissions::grant(
                        &harness.database,
                        &keys,
                        case.token(session),
                        proof,
                        grant,
                    )
                    .await
                    .unwrap();
                    let expected = model.grant(session, plan, admin, permission, expiry);
                    proptest::prop_assert_eq!(actual, expected, "{:?}", action);
                    match actual {
                        crate::admin_permissions::GrantOutcome::Granted => {
                            CoverageKind::GrantGranted
                        },
                        crate::admin_permissions::GrantOutcome::Refused(refused) => {
                            permission_coverage(refused, CoverageKind::GrantRefused)
                        },
                        crate::admin_permissions::GrantOutcome::NoAdmin
                        | crate::admin_permissions::GrantOutcome::ToOneself
                        | crate::admin_permissions::GrantOutcome::AlreadyGranted
                        | crate::admin_permissions::GrantOutcome::Expiry(_) => {
                            CoverageKind::GrantRefused
                        },
                    }
                },
                Action::Revoke { token, proof, admin, permission } => {
                    let session = model.session_of(token);
                    let (proof, plan) =
                        prepare_proof(&mut case, &mut model, session, proof, seen).await?;
                    let revoke = crate::admin_permissions::Revoke {
                        admin: case.public_id(admin),
                        permission: permission.permission(),
                    };
                    let actual = crate::admin_permissions::revoke(
                        &harness.database,
                        &keys,
                        case.token(session),
                        proof,
                        revoke,
                    )
                    .await
                    .unwrap();
                    let expected = model.revoke(session, plan, admin, permission);
                    proptest::prop_assert_eq!(actual, expected, "{:?}", action);
                    match actual {
                        crate::admin_permissions::RevokeOutcome::Revoked => {
                            CoverageKind::RevokeRevoked
                        },
                        crate::admin_permissions::RevokeOutcome::Refused(refused) => {
                            permission_coverage(refused, CoverageKind::RevokeRefused)
                        },
                        crate::admin_permissions::RevokeOutcome::NoAdmin
                        | crate::admin_permissions::RevokeOutcome::NoLiveGrant => {
                            CoverageKind::RevokeRefused
                        },
                    }
                },
                Action::Check { token, permission } => {
                    let session = model.session_of(token);
                    let call = crate::admin_logs::Call {
                        token: Some(case.token(session)),
                        method: permission.rpc().method(),
                        body: b"",
                        trace_id: None,
                    };
                    let opened = crate::admin_logs::open_permissioned(
                        &harness.database,
                        harness.cipher.as_ref(),
                        call,
                        permission.permission(),
                    );
                    let (opened, check) = opened.await.unwrap();
                    let code = database::queries::admin_logs::Code::Ok;
                    crate::admin_logs::answer(&harness.database, opened, code).await.unwrap();
                    proptest::prop_assert_eq!(
                        check,
                        model.check(session, permission),
                        "{:?}",
                        action
                    );
                    match check {
                        crate::admin_permissions::Check::Permitted => CoverageKind::CheckPermitted,
                        crate::admin_permissions::Check::Forbidden => CoverageKind::CheckForbidden,
                        crate::admin_permissions::Check::NoSession
                        | crate::admin_permissions::Check::MustChangePassword => {
                            CoverageKind::CheckRefused
                        },
                    }
                },
                Action::Deactivate(admin) => {
                    let email = email(admin);
                    let deactivated = crate::admin_sessions::deactivate(
                        &harness.database,
                        harness.indexes.as_ref(),
                        &email,
                    );
                    let actual = match deactivated.await.unwrap() {
                        crate::admin_sessions::DeactivateOutcome::Deactivated => {
                            DeactivateResult::Deactivated
                        },
                        crate::admin_sessions::DeactivateOutcome::NotFound => {
                            DeactivateResult::NotFound
                        },
                        crate::admin_sessions::DeactivateOutcome::AlreadyDeactivated => {
                            DeactivateResult::AlreadyDeactivated
                        },
                    };
                    proptest::prop_assert_eq!(actual, model.deactivate(admin), "{:?}", action);
                    if actual == DeactivateResult::Deactivated {
                        CoverageKind::DeactivateDeactivated
                    } else {
                        CoverageKind::DeactivateRefused
                    }
                },
                Action::RemoveAll(admin) => {
                    let (email, host) = (email(admin), host());
                    let actual = crate::admin_passkeys::remove_all(
                        &harness.database,
                        harness.indexes.as_ref(),
                        &email,
                        &host,
                    )
                    .await
                    .unwrap();
                    proptest::prop_assert_eq!(actual, model.remove_all(admin), "{:?}", action);
                    match actual {
                        crate::admin_passkeys::RemoveAllOutcome::Removed(_) => {
                            CoverageKind::RemoveAllPasskeysRemoved
                        },
                        crate::admin_passkeys::RemoveAllOutcome::NotFound
                        | crate::admin_passkeys::RemoveAllOutcome::Deactivated
                        | crate::admin_passkeys::RemoveAllOutcome::NoPasskey => {
                            CoverageKind::RemoveAllPasskeysRefused
                        },
                    }
                },
            };
            seen.borrow_mut().insert(coverage);
            proptest::prop_assert_eq!(case.tokens.len(), model.sessions.len());
            proptest::prop_assert_eq!(case.secrets.len(), model.enrolments.len());
            proptest::prop_assert_eq!(case.codes.len(), model.totps.len());
            proptest::prop_assert_eq!(case.authenticators.len(), model.passkeys.len());
            proptest::prop_assert_eq!(
                case.snapshot().await,
                model.snapshot(),
                "after {:?}",
                action
            );
        }
        Ok(())
    }

    #[test]
    fn sign_ins_factors_passkeys_grants_and_deactivations_in_any_order_leave_admins_the_model_s() {
        let config = proptest::test_runner::Config {
            failure_persistence: None,
            ..proptest::test_runner::Config::default()
        };
        let mut runner = proptest::test_runner::TestRunner::new(config);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let harness = runtime.block_on(Harness::new());
        let seen = Kinds::default();
        let result = runner
            .run(&actions(), |actions| runtime.block_on(Box::pin(run(&actions, &harness, &seen))));
        runtime.block_on(harness.close());
        result.unwrap();

        assert_eq!(seen.into_inner(), CoverageKind::ALL.into_iter().collect());
    }
}
