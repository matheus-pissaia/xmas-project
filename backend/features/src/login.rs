use base64::Engine as _;
use sha2::Digest as _;

pub const CODE_DIGITS: usize = 6;

pub const REQUESTS_WINDOW: time::Duration = time::Duration::minutes(15);

pub const REQUESTS_PER_EMAIL_MAX: u64 = 3;

pub const REQUESTS_PER_IP_MAX: u64 = 10;

const CODE_SPACE: u32 = 1_000_000;

const CODE_UNBIASED_BELOW: u32 = u32::MAX - u32::MAX % CODE_SPACE;

const TOKEN_BYTES: usize = 32;

const EMAIL_BYTES_MAX: usize = 254;

#[derive(Debug)]
pub enum Error {
    Database(database::Error),
    Seal(seal::SealError),
    Open(seal::OpenError),
    NoRandomness(getrandom::Error),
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
            Self::Seal(error) => write!(formatter, "a login code didn't seal: {error}"),
            Self::Open(error) => write!(formatter, "a login code didn't open: {error}"),
            Self::NoRandomness(error) => {
                write!(formatter, "no randomness for a login code or token: {error}")
            },
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, PartialEq, Eq)]
pub enum EmailError {
    TooLong,
    NotAscii,
    NotAnAddress,
}

impl std::fmt::Display for EmailError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::TooLong => "is longer than 254 bytes",
            Self::NotAscii => "holds a character that isn't ASCII",
            Self::NotAnAddress => "isn't an email address",
        })
    }
}

impl std::error::Error for EmailError {}

pub fn normalize_ascii_email(raw: &str) -> Result<database::types::NonEmptyText, EmailError> {
    let email = raw.trim();
    if email.len() > EMAIL_BYTES_MAX {
        return Err(EmailError::TooLong);
    }
    if !email.is_ascii() {
        return Err(EmailError::NotAscii);
    }
    if email.bytes().any(|byte| byte.is_ascii_control() || byte == b' ') {
        return Err(EmailError::NotAnAddress);
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err(EmailError::NotAnAddress);
    };
    if local.is_empty() || domain.contains('@') || !domain.contains('.') {
        return Err(EmailError::NotAnAddress);
    }
    if domain.starts_with('.') || domain.ends_with('.') {
        return Err(EmailError::NotAnAddress);
    }
    database::types::NonEmptyText::try_from(email.to_ascii_lowercase())
        .map_err(|_| EmailError::NotAnAddress)
}

#[must_use]
pub fn is_code(text: &str) -> bool {
    text.len() == CODE_DIGITS && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn random_code() -> Result<String, getrandom::Error> {
    loop {
        let mut bytes = [0_u8; 4];
        getrandom::fill(&mut bytes)?;
        let number = u32::from_le_bytes(bytes);
        if number < CODE_UNBIASED_BELOW {
            let code = format!("{:06}", number % CODE_SPACE);
            assert!(is_code(&code), "{code}");
            return Ok(code);
        }
    }
}

#[derive(PartialEq, Eq)]
pub struct SessionToken(String);

impl std::fmt::Debug for SessionToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SessionToken(..)")
    }
}

impl SessionToken {
    fn generate() -> Result<Self, getrandom::Error> {
        let mut bytes = [0_u8; TOKEN_BYTES];
        getrandom::fill(&mut bytes)?;
        Ok(Self(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn token_hash(token: &str) -> [u8; database::queries::login::TOKEN_HASH_BYTES] {
    sha2::Sha256::digest(token.as_bytes()).into()
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CodeRequested {
    pub code_id: uuid::Uuid,
}

impl crate::outbox::Message for CodeRequested {
    const ADDRESS: crate::outbox::Address = crate::outbox::Address::new("login-code-requested");
    const KIND: crate::outbox::Kind = crate::outbox::Kind::Expiring(
        crate::outbox::TimeToLive::new(std::time::Duration::from_mins(10)),
    );
    const CONCURRENCY: crate::outbox::Concurrency = crate::outbox::Concurrency::concurrent(1);
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum RequestOutcome {
    Sent,
    RateLimited,
}

pub async fn request_code(
    database: &database::Pool,
    cipher: &impl seal::Seal,
    email: database::types::NonEmptyText,
    ip: database::types::NonEmptyText,
) -> Result<RequestOutcome, Error> {
    let code = random_code().map_err(Error::NoRandomness)?;
    let sealed: seal::Ciphertext<database::queries::login::CodeClass> =
        cipher.seal(code.as_str()).map_err(Error::Seal)?;
    let outcome = database.write(async move |connection| {
        let since = connection.now().get() - REQUESTS_WINDOW;
        let by_email =
            database::queries::login::count_codes_since_by_email(connection, &email, since).await?;
        let by_ip =
            database::queries::login::count_codes_since_by_ip(connection, &ip, since).await?;
        if by_email >= REQUESTS_PER_EMAIL_MAX || by_ip >= REQUESTS_PER_IP_MAX {
            return Ok(RequestOutcome::RateLimited);
        }
        let id = database::queries::login::create_code(connection, &email, &ip, &sealed).await?;
        let requested = crate::outbox::Outgoing::new(&CodeRequested { code_id: *id });
        let requested = requested.unwrap_or_else(|error| unreachable!("a uuid is JSON: {error}"));
        crate::outbox::send(connection, &requested).await?;
        Ok(RequestOutcome::Sent)
    });
    Ok(outcome.await?)
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum VerifyOutcome {
    SignedIn(SessionToken),
    Wrong,
    NoLiveCode,
}

pub async fn verify_code(
    database: &database::Pool,
    cipher: &impl seal::Open,
    email: database::types::NonEmptyText,
    submitted: &str,
) -> Result<VerifyOutcome, Error> {
    if !is_code(submitted) {
        return Ok(VerifyOutcome::Wrong);
    }
    let attempted = email.clone();
    let attempt = database.write(async move |connection| {
        database::queries::login::take_attempt(connection, &attempted).await
    });
    let Some(stored) = attempt.await? else {
        return Ok(VerifyOutcome::NoLiveCode);
    };
    let opened: String = cipher.open(&stored.code).map_err(Error::Open)?;
    if opened != submitted {
        return Ok(VerifyOutcome::Wrong);
    }
    let token = SessionToken::generate().map_err(Error::NoRandomness)?;
    let hash = token_hash(token.as_str());
    let id = stored.id;
    let signed_in = database.write(async move |connection| {
        if !database::queries::login::use_code(connection, id).await? {
            return Ok(false);
        }
        database::queries::login::create_session(connection, &email, &hash).await?;
        Ok(true)
    });
    if signed_in.await? {
        Ok(VerifyOutcome::SignedIn(token))
    } else {
        Ok(VerifyOutcome::NoLiveCode)
    }
}

#[derive(Debug, PartialEq)]
#[must_use]
pub enum SessionOutcome {
    Active { email: database::types::NonEmptyText },
    SignedOut,
}

pub async fn current(database: &database::Pool, token: &str) -> Result<SessionOutcome, Error> {
    let hash = token_hash(token);
    let found = database
        .read(async move |connection| {
            database::queries::login::find_session_email(connection, &hash).await
        })
        .await?;
    Ok(found.map_or(SessionOutcome::SignedOut, |email| SessionOutcome::Active { email }))
}

pub async fn sign_out(database: &database::Pool, token: &str) -> Result<(), Error> {
    let hash = token_hash(token);
    database
        .write(async move |connection| {
            database::queries::login::delete_session(connection, hash).await
        })
        .await?;
    Ok(())
}

#[derive(Debug, PartialEq)]
#[must_use]
pub enum PendingOutcome {
    Pending { email: database::types::NonEmptyText, code: String },
    Gone,
}

pub async fn pending_code(
    database: &database::Pool,
    cipher: &impl seal::Open,
    code_id: database::types::Uuidv7,
) -> Result<PendingOutcome, Error> {
    let found = database
        .read(async move |connection| {
            let now = connection.now().get();
            let found = database::queries::login::find_code_by_id(connection, code_id).await?;
            Ok(found.filter(|code| code.used_at.is_none() && code.expires_at > now))
        })
        .await?;
    let Some(stored) = found else {
        return Ok(PendingOutcome::Gone);
    };
    let code: String = cipher.open(&stored.code).map_err(Error::Open)?;
    Ok(PendingOutcome::Pending { email: stored.email, code })
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_email_is_trimmed_and_lowercased() {
        let email = crate::login::normalize_ascii_email("  Ana.Silva@Example.COM ").unwrap();
        assert_eq!(&*email, "ana.silva@example.com");
    }

    #[test]
    fn what_isn_t_an_ascii_address_is_refused() {
        let refused = |text: &str| crate::login::normalize_ascii_email(text).unwrap_err();
        assert_eq!(refused(""), crate::login::EmailError::NotAnAddress);
        assert_eq!(refused("no-at.example.com"), crate::login::EmailError::NotAnAddress);
        assert_eq!(refused("two@@example.com"), crate::login::EmailError::NotAnAddress);
        assert_eq!(refused("a@b@example.com"), crate::login::EmailError::NotAnAddress);
        assert_eq!(refused("@example.com"), crate::login::EmailError::NotAnAddress);
        assert_eq!(refused("a@nodot"), crate::login::EmailError::NotAnAddress);
        assert_eq!(refused("a b@example.com"), crate::login::EmailError::NotAnAddress);
        assert_eq!(refused("é@example.com"), crate::login::EmailError::NotAscii);
        assert_eq!(
            refused(&format!("{}@example.com", "a".repeat(250))),
            crate::login::EmailError::TooLong
        );
    }

    #[test]
    fn a_code_is_six_digits_and_nothing_else_is() {
        for _ in 0..1_000 {
            assert!(crate::login::is_code(&crate::login::random_code().unwrap()));
        }
        assert!(!crate::login::is_code("12345"));
        assert!(!crate::login::is_code("1234567"));
        assert!(!crate::login::is_code("12345a"));
        assert!(!crate::login::is_code("１２３４５６"));
    }

    #[test]
    fn a_token_is_43_url_safe_characters_that_differ_each_time() {
        let (first, second) = (
            crate::login::SessionToken::generate().unwrap(),
            crate::login::SessionToken::generate().unwrap(),
        );
        assert_eq!(first.as_str().len(), 43);
        assert!(
            first
                .as_str()
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        );
        assert_ne!(first, second);
    }

    #[test]
    fn a_token_hash_is_sha256_of_the_token() {
        let hash = crate::login::token_hash("abc");
        assert_eq!(hash[..4], [0xba, 0x78, 0x16, 0xbf]);
    }

    const CONNECTION_WAIT_MAX: database::WaitTimeout =
        database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

    const START_MICROSECONDS: i64 = 1_762_600_000_123_456;

    const MINUTE: i64 = 60;

    const DAY: i64 = 24 * 60 * MINUTE;

    struct Setup {
        test_database: database::testing::TestDatabase,
        database: database::Pool,
        seconds: std::sync::Arc<std::sync::atomic::AtomicI64>,
    }

    impl Setup {
        async fn new() -> Self {
            let test_database = database::testing::test_database().await;
            let seconds = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0));
            let read = std::sync::Arc::clone(&seconds);
            let clock = std::sync::Arc::new(move || {
                let at =
                    START_MICROSECONDS + read.load(std::sync::atomic::Ordering::SeqCst) * 1_000_000;
                time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(at) * 1_000).unwrap()
            });
            let connections = std::num::NonZeroU16::new(2).unwrap();
            let database = database::testing::pool_with_clock(
                test_database.url(),
                connections,
                CONNECTION_WAIT_MAX,
                clock,
            )
            .unwrap();
            Self { test_database, database, seconds }
        }

        fn pass(&self, seconds: i64) {
            self.seconds.fetch_add(seconds, std::sync::atomic::Ordering::SeqCst);
        }

        async fn request(&self, email: &str, ip: &str) -> crate::login::RequestOutcome {
            let cipher = seal::testing::cipher();
            let (email, ip) = (self::text(email), self::text(ip));
            crate::login::request_code(&self.database, &cipher, email, ip).await.unwrap()
        }

        async fn verify(&self, email: &str, code: &str) -> crate::login::VerifyOutcome {
            let cipher = seal::testing::cipher();
            crate::login::verify_code(&self.database, &cipher, self::text(email), code)
                .await
                .unwrap()
        }

        async fn newest_code(&self, email: &str) -> String {
            let (client, connection) =
                tokio_postgres::connect(self.test_database.url(), tokio_postgres::NoTls)
                    .await
                    .unwrap();
            tokio::spawn(connection);
            let select = "SELECT id::text FROM login_codes WHERE email = $1 ORDER BY created_at DESC LIMIT 1";
            let id: String = client.query_one(select, &[&email]).await.unwrap().get(0);
            let id: database::types::Uuidv7 = id.parse().unwrap();
            let cipher = seal::testing::cipher();
            match crate::login::pending_code(&self.database, &cipher, id).await.unwrap() {
                crate::login::PendingOutcome::Pending { code, .. } => code,
                crate::login::PendingOutcome::Gone => panic!("the newest code is gone"),
            }
        }

        async fn count(&self, select: &str) -> i64 {
            let (client, connection) =
                tokio_postgres::connect(self.test_database.url(), tokio_postgres::NoTls)
                    .await
                    .unwrap();
            tokio::spawn(connection);
            client.query_one(select, &[]).await.unwrap().get(0)
        }
    }

    fn text(text: &str) -> database::types::NonEmptyText {
        database::types::NonEmptyText::try_from(text.to_owned()).unwrap()
    }

    fn wrong_for(code: &str) -> String {
        if code == "000000" { "000001".to_owned() } else { "000000".to_owned() }
    }

    fn token_of(outcome: crate::login::VerifyOutcome) -> crate::login::SessionToken {
        let crate::login::VerifyOutcome::SignedIn(token) = outcome else {
            panic!("{outcome:?}");
        };
        token
    }

    #[tokio::test]
    async fn a_requested_code_is_one_outbox_message_and_one_stored_code() {
        let setup = Setup::new().await;

        let outcome = setup.request("ana@example.com", "203.0.113.7").await;

        assert_eq!(outcome, crate::login::RequestOutcome::Sent);
        assert_eq!(setup.count("SELECT count(*) FROM login_codes").await, 1);
        let select = "SELECT count(*) FROM outbox WHERE address = 'login-code-requested'";
        assert_eq!(setup.count(select).await, 1);
        assert!(crate::login::is_code(&setup.newest_code("ana@example.com").await));
    }

    #[tokio::test]
    async fn the_right_code_signs_in_once_and_the_session_names_the_email() {
        let setup = Setup::new().await;
        let _ = setup.request("ana@example.com", "203.0.113.7").await;
        let code = setup.newest_code("ana@example.com").await;

        let token = token_of(setup.verify("ana@example.com", &code).await);

        let current = crate::login::current(&setup.database, token.as_str()).await.unwrap();
        assert_eq!(
            current,
            crate::login::SessionOutcome::Active { email: text("ana@example.com") }
        );
        assert_eq!(
            setup.verify("ana@example.com", &code).await,
            crate::login::VerifyOutcome::NoLiveCode
        );
    }

    #[tokio::test]
    async fn a_wrong_code_is_wrong_and_a_code_of_another_email_finds_no_live_code() {
        let setup = Setup::new().await;
        let _ = setup.request("ana@example.com", "203.0.113.7").await;
        let code = setup.newest_code("ana@example.com").await;

        assert_eq!(
            setup.verify("ana@example.com", &wrong_for(&code)).await,
            crate::login::VerifyOutcome::Wrong
        );
        assert_eq!(
            setup.verify("ana@example.com", "12ab56").await,
            crate::login::VerifyOutcome::Wrong
        );
        assert_eq!(
            setup.verify("bia@example.com", &code).await,
            crate::login::VerifyOutcome::NoLiveCode
        );
        assert!(matches!(
            setup.verify("ana@example.com", &code).await,
            crate::login::VerifyOutcome::SignedIn(_)
        ));
    }

    #[tokio::test]
    async fn five_wrong_tries_spend_a_code_and_the_right_one_after_them_finds_no_live_code() {
        let setup = Setup::new().await;
        let _ = setup.request("ana@example.com", "203.0.113.7").await;
        let code = setup.newest_code("ana@example.com").await;

        for _ in 0..database::queries::login::CODE_ATTEMPTS_MAX {
            assert_eq!(
                setup.verify("ana@example.com", &wrong_for(&code)).await,
                crate::login::VerifyOutcome::Wrong
            );
        }

        assert_eq!(
            setup.verify("ana@example.com", &code).await,
            crate::login::VerifyOutcome::NoLiveCode
        );
    }

    #[tokio::test]
    async fn a_code_expires_ten_minutes_after_it_was_asked_for() {
        let setup = Setup::new().await;
        let _ = setup.request("ana@example.com", "203.0.113.7").await;
        let code = setup.newest_code("ana@example.com").await;

        setup.pass(10 * MINUTE);

        assert_eq!(
            setup.verify("ana@example.com", &code).await,
            crate::login::VerifyOutcome::NoLiveCode
        );
    }

    #[tokio::test]
    async fn only_the_newest_code_of_an_email_is_tried() {
        let setup = Setup::new().await;
        let _ = setup.request("ana@example.com", "203.0.113.7").await;
        let older = setup.newest_code("ana@example.com").await;
        setup.pass(1);
        let _ = setup.request("ana@example.com", "203.0.113.7").await;
        let newer = setup.newest_code("ana@example.com").await;
        assert_ne!(older, newer);

        assert_eq!(
            setup.verify("ana@example.com", &older).await,
            crate::login::VerifyOutcome::Wrong
        );
        assert!(matches!(
            setup.verify("ana@example.com", &newer).await,
            crate::login::VerifyOutcome::SignedIn(_)
        ));
    }

    #[tokio::test]
    async fn an_email_asks_for_three_codes_in_fifteen_minutes() {
        let setup = Setup::new().await;
        for _ in 0..crate::login::REQUESTS_PER_EMAIL_MAX {
            assert_eq!(
                setup.request("ana@example.com", "203.0.113.7").await,
                crate::login::RequestOutcome::Sent
            );
        }

        assert_eq!(
            setup.request("ana@example.com", "203.0.113.7").await,
            crate::login::RequestOutcome::RateLimited
        );
        assert_eq!(
            setup.request("bia@example.com", "203.0.113.7").await,
            crate::login::RequestOutcome::Sent
        );
        setup.pass(15 * MINUTE + 1);
        assert_eq!(
            setup.request("ana@example.com", "203.0.113.7").await,
            crate::login::RequestOutcome::Sent
        );
        assert_eq!(setup.count("SELECT count(*) FROM login_codes").await, 6);
    }

    #[tokio::test]
    async fn an_ip_asks_for_ten_codes_in_fifteen_minutes_whatever_the_emails() {
        let setup = Setup::new().await;
        for number in 0..crate::login::REQUESTS_PER_IP_MAX {
            let email = format!("user{number}@example.com");
            assert_eq!(
                setup.request(&email, "203.0.113.7").await,
                crate::login::RequestOutcome::Sent
            );
        }

        assert_eq!(
            setup.request("another@example.com", "203.0.113.7").await,
            crate::login::RequestOutcome::RateLimited
        );
        assert_eq!(
            setup.request("another@example.com", "198.51.100.1").await,
            crate::login::RequestOutcome::Sent
        );
    }

    #[tokio::test]
    async fn a_refused_request_leaves_no_code_and_no_message() {
        let setup = Setup::new().await;
        for _ in 0..crate::login::REQUESTS_PER_EMAIL_MAX {
            let _ = setup.request("ana@example.com", "203.0.113.7").await;
        }

        let refused = setup.request("ana@example.com", "203.0.113.7").await;

        assert_eq!(refused, crate::login::RequestOutcome::RateLimited);
        assert_eq!(setup.count("SELECT count(*) FROM login_codes").await, 3);
        let select = "SELECT count(*) FROM outbox WHERE address = 'login-code-requested'";
        assert_eq!(setup.count(select).await, 3);
    }

    #[tokio::test]
    async fn a_code_that_was_used_is_gone_for_its_email() {
        let setup = Setup::new().await;
        let _ = setup.request("ana@example.com", "203.0.113.7").await;
        let code = setup.newest_code("ana@example.com").await;
        let _ = token_of(setup.verify("ana@example.com", &code).await);

        let select = "SELECT id::text FROM login_codes";
        let (client, connection) =
            tokio_postgres::connect(setup.test_database.url(), tokio_postgres::NoTls)
                .await
                .unwrap();
        tokio::spawn(connection);
        let id: String = client.query_one(select, &[]).await.unwrap().get(0);
        let id: database::types::Uuidv7 = id.parse().unwrap();
        let cipher = seal::testing::cipher();

        let pending = crate::login::pending_code(&setup.database, &cipher, id).await.unwrap();

        assert_eq!(pending, crate::login::PendingOutcome::Gone);
    }

    #[tokio::test]
    async fn signing_out_ends_the_session_and_a_session_ends_after_thirty_days() {
        let setup = Setup::new().await;
        let _ = setup.request("ana@example.com", "203.0.113.7").await;
        let code = setup.newest_code("ana@example.com").await;
        let token = token_of(setup.verify("ana@example.com", &code).await);
        let active = crate::login::SessionOutcome::Active { email: text("ana@example.com") };

        assert_eq!(crate::login::current(&setup.database, token.as_str()).await.unwrap(), active);
        crate::login::sign_out(&setup.database, token.as_str()).await.unwrap();
        assert_eq!(
            crate::login::current(&setup.database, token.as_str()).await.unwrap(),
            crate::login::SessionOutcome::SignedOut
        );

        setup.pass(MINUTE);
        let _ = setup.request("ana@example.com", "203.0.113.7").await;
        let code = setup.newest_code("ana@example.com").await;
        let token = token_of(setup.verify("ana@example.com", &code).await);
        setup.pass(30 * DAY - 1);
        assert_eq!(crate::login::current(&setup.database, token.as_str()).await.unwrap(), active);
        setup.pass(1);
        assert_eq!(
            crate::login::current(&setup.database, token.as_str()).await.unwrap(),
            crate::login::SessionOutcome::SignedOut
        );
    }

    #[tokio::test]
    async fn a_token_nobody_was_given_is_signed_out() {
        let setup = Setup::new().await;

        let current = crate::login::current(&setup.database, "made-up").await.unwrap();

        assert_eq!(current, crate::login::SessionOutcome::SignedOut);
    }
}
