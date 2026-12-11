impl crate::outbox::Outside for features::samples::Created {
    const TRANSACTIONS: database::Budget = database::Budget::of(0);

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "a stand-in for a call outside, which a copy's handler awaits"
    )]
    async fn handle(
        _context: crate::outbox::Context,
        id: crate::outbox::MessageId,
        created: Self,
    ) -> Result<(), crate::outbox::Error> {
        let public_id = created.public_id;
        tracing::info!(message.id = %*id, sample.public_id = %public_id, "a sample was created");
        Ok(())
    }
}

pub static HANDLERS: &[crate::outbox::Handler] = &[
    crate::outbox::Handler::outside::<features::samples::Created>(),
    crate::outbox::Handler::outside::<features::login::CodeRequested>(),
];

#[derive(Debug, PartialEq, Eq)]
pub enum LoginCodeMailError {
    NotAnId(uuid::Uuid),
}

impl std::fmt::Display for LoginCodeMailError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAnId(id) => write!(formatter, "{id} isn't a version 7 uuid"),
        }
    }
}

impl std::error::Error for LoginCodeMailError {}

#[must_use]
pub fn login_code_email(
    email: &database::types::NonEmptyText,
    code: &str,
    code_id: uuid::Uuid,
) -> crate::email::Email {
    crate::email::Email {
        to: (**email).to_owned(),
        subject: format!("{code} is your login code"),
        text: format!(
            "Your login code is {code}.\n\nIt works once and expires in {} minutes. If you didn't ask for it, ignore this email.\n",
            database::queries::login::CODE_LIFETIME.whole_minutes(),
        ),
        idempotency_key: format!("login-code-{code_id}"),
    }
}

impl crate::outbox::Outside for features::login::CodeRequested {
    const TRANSACTIONS: database::Budget = database::Budget::of(1);

    async fn handle(
        context: crate::outbox::Context,
        _id: crate::outbox::MessageId,
        requested: Self,
    ) -> Result<(), crate::outbox::Error> {
        let code_id = database::types::Uuidv7::try_from(requested.code_id)
            .map_err(|_| LoginCodeMailError::NotAnId(requested.code_id))?;
        let pool = context.database.pool();
        let pending = features::login::pending_code(&pool, &*context.cipher, code_id).await?;
        match pending {
            features::login::PendingOutcome::Pending { email, code } => {
                let email = login_code_email(&email, &code, requested.code_id);
                context.mailer.send(email).await
            },
            features::login::PendingOutcome::Gone => {
                tracing::info!(code_id = %requested.code_id, "a login code was used or expired before its email");
                Ok(())
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::outbox::Outside as _;

    #[derive(Default)]
    struct Recorded(std::sync::Mutex<Vec<crate::email::Email>>);

    impl crate::email::Mailer for Recorded {
        fn send(&self, email: crate::email::Email) -> crate::email::Sending<'_> {
            self.0.lock().unwrap().push(email);
            Box::pin(std::future::ready(Ok(())))
        }
    }

    struct Down;

    impl crate::email::Mailer for Down {
        fn send(&self, _email: crate::email::Email) -> crate::email::Sending<'_> {
            Box::pin(std::future::ready(Err("resend is down".into())))
        }
    }

    #[test]
    fn the_handlers_fit_in_a_pod() {
        assert!(crate::outbox::Outbox::new(crate::messages::HANDLERS).is_ok());
    }

    #[test]
    fn the_email_has_the_code_in_its_subject_and_text_and_one_key_per_code() {
        let to = database::types::NonEmptyText::try_from("ana@example.com".to_owned()).unwrap();
        let id = uuid::Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0001);

        let email = crate::messages::login_code_email(&to, "042517", id);

        assert_eq!(email.to, "ana@example.com");
        assert!(email.subject.contains("042517"), "{}", email.subject);
        assert!(email.text.contains("042517"), "{}", email.text);
        assert!(email.text.contains("10 minutes"), "{}", email.text);
        assert_eq!(email.idempotency_key, format!("login-code-{id}"));
    }

    struct Fixture {
        test_database: database::testing::TestDatabase,
        database: database_runtime::Database,
        _closer: database_runtime::Closer,
    }

    async fn fixture() -> Fixture {
        let test_database = database::testing::test_database().await;
        let wait = database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();
        let connections = std::num::NonZeroU16::new(2).unwrap();
        let options = database_runtime::PoolOptions::new("test", connections, wait);
        let (database, closer) =
            database_runtime::Database::build(test_database.database_url(), options);
        Fixture { test_database, database, _closer: closer }
    }

    fn context(
        fixture: &Fixture,
        mailer: std::sync::Arc<dyn crate::email::Mailer>,
    ) -> crate::outbox::Context {
        crate::outbox::Context {
            database: fixture.database.clone(),
            cipher: std::sync::Arc::new(seal::testing::cipher()),
            mailer,
        }
    }

    fn text(text: &str) -> database::types::NonEmptyText {
        database::types::NonEmptyText::try_from(text.to_owned()).unwrap()
    }

    async fn request_code(fixture: &Fixture, email: &str) -> (database::types::Uuidv7, String) {
        let cipher = seal::testing::cipher();
        let pool = fixture.database.pool();
        let outcome =
            features::login::request_code(&pool, &cipher, text(email), text("203.0.113.7")).await;
        assert_eq!(outcome.unwrap(), features::login::RequestOutcome::Sent);
        let (client, connection) =
            tokio_postgres::connect(fixture.test_database.url(), tokio_postgres::NoTls)
                .await
                .unwrap();
        tokio::spawn(connection);
        let select = "SELECT id::text FROM login_codes ORDER BY created_at DESC LIMIT 1";
        let id: String = client.query_one(select, &[]).await.unwrap().get(0);
        let id: database::types::Uuidv7 = id.parse().unwrap();
        let pending = features::login::pending_code(&pool, &cipher, id).await.unwrap();
        let features::login::PendingOutcome::Pending { code, .. } = pending else {
            panic!("{pending:?}");
        };
        (id, code)
    }

    fn message_id() -> crate::outbox::MessageId {
        crate::outbox::MessageId::try_from(1).unwrap()
    }

    #[tokio::test]
    async fn a_pending_code_is_mailed_to_its_email_with_the_code_in_it() {
        let fixture = fixture().await;
        let (id, code) = request_code(&fixture, "ana@example.com").await;
        let recorded = std::sync::Arc::new(Recorded::default());

        features::login::CodeRequested::handle(
            context(&fixture, recorded.clone()),
            message_id(),
            features::login::CodeRequested { code_id: *id },
        )
        .await
        .unwrap();

        let sent = recorded.0.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].to, "ana@example.com");
        assert!(sent[0].text.contains(&code), "{}", sent[0].text);
        assert_eq!(sent[0].idempotency_key, format!("login-code-{}", *id));
    }

    #[tokio::test]
    async fn a_code_that_was_used_before_its_email_goes_sends_nothing() {
        let fixture = fixture().await;
        let (id, code) = request_code(&fixture, "ana@example.com").await;
        let cipher = seal::testing::cipher();
        let pool = fixture.database.pool();
        let verified =
            features::login::verify_code(&pool, &cipher, text("ana@example.com"), &code).await;
        assert!(matches!(verified.unwrap(), features::login::VerifyOutcome::SignedIn(_)));
        let recorded = std::sync::Arc::new(Recorded::default());

        features::login::CodeRequested::handle(
            context(&fixture, recorded.clone()),
            message_id(),
            features::login::CodeRequested { code_id: *id },
        )
        .await
        .unwrap();

        assert!(recorded.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_mailer_that_fails_fails_the_message_so_the_outbox_retries_it() {
        let fixture = fixture().await;
        let (id, _code) = request_code(&fixture, "ana@example.com").await;

        let handled = features::login::CodeRequested::handle(
            context(&fixture, std::sync::Arc::new(Down)),
            message_id(),
            features::login::CodeRequested { code_id: *id },
        )
        .await;

        assert_eq!(handled.unwrap_err().to_string(), "resend is down");
    }

    #[tokio::test]
    async fn a_message_of_no_uuid_v7_is_an_error_and_not_a_panic() {
        let fixture = fixture().await;
        let recorded = std::sync::Arc::new(Recorded::default());

        let handled = features::login::CodeRequested::handle(
            context(&fixture, recorded.clone()),
            message_id(),
            features::login::CodeRequested { code_id: uuid::Uuid::nil() },
        )
        .await;

        assert!(handled.is_err());
        assert!(recorded.0.lock().unwrap().is_empty());
    }
}
