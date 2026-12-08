#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

use seal::Open as _;
use seal::Seal as _;

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

const START_MICROSECONDS: i64 = 1_762_600_000_123_456;

const MICROSECOND: std::time::Duration = std::time::Duration::from_micros(1);

const MINUTE_BUT_A_MICROSECOND: std::time::Duration =
    std::time::Duration::from_mins(1).checked_sub(MICROSECOND).unwrap();

const LIFE_BUT_A_MICROSECOND: std::time::Duration =
    database::queries::admin_user_totps::ENROLMENT_LIFE.checked_sub(MICROSECOND).unwrap();

type Failed = Box<dyn std::error::Error>;

fn client_address() -> database::queries::admin_user_auth_attempts::ClientAddress {
    let address = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));
    database::queries::admin_user_auth_attempts::ClientAddress::from(address)
}

fn at(microseconds: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::UNIX_EPOCH + time::Duration::microseconds(microseconds)
}

fn microseconds(duration: std::time::Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or_else(|_| unreachable!("{duration:?}"))
}

fn tag(email: &str) -> database::queries::admin_users::EmailBlindIndex {
    database::queries::admin_users::EmailBlindIndex::generate(
        &blind_index::testing::indexes(),
        email,
    )
}

fn code_tag(byte: u8) -> database::queries::admin_user_totps::RecoveryCodeBlindIndex {
    blind_index::AdminRecoveryCodeBlindIndex::generate(
        &blind_index::testing::indexes(),
        &[byte; 10],
    )
}

fn step(setup: &Setup) -> totp::Step {
    let now = setup.now().unix_timestamp();
    totp::Step::at(now).unwrap_or_else(|| unreachable!("{now}: a time after the epoch"))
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

    async fn admin(&self, email: &str) -> Result<database::types::AdminUserId, Failed> {
        let email = database::queries::admin_users::Email::try_from(email.to_owned())?;
        let sealed = database::queries::admin_users::SealedEmail::seal(
            &seal::testing::cipher(),
            &blind_index::testing::indexes(),
            &email,
        )?;
        let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
        let hash = hasher.slot()?.hash(&password::Password::generate()?)?;
        let host =
            database::queries::admin_users::Host::try_from("scaffold-7d9f8b6c4-x2k8q".to_owned())?;
        let created = self.database.write(async move |connection| {
            database::queries::admin_users::create(connection, &sealed, &hash, &host).await
        });
        created.await?;
        let tag = email.blind_index(&blind_index::testing::indexes());
        let found = self.database.read(async move |connection| {
            database::queries::admin_users::find_by_email_blind_index(connection, &tag).await
        });
        Ok(found.await?.ok_or("no admin of the email just made")?.id)
    }

    async fn enrol(
        &self,
        admin: database::types::AdminUserId,
        byte: u8,
    ) -> Result<database::types::AdminTotpEnrolmentId, Failed> {
        let secret = seal::testing::cipher().seal(&[byte; 20])?;
        self.database
            .write(async move |connection| {
                database::queries::admin_user_totps::enrol(connection, admin, &secret).await
            })
            .await
            .map_err(Failed::from)
    }

    async fn pending(
        &self,
        admin: database::types::AdminUserId,
    ) -> Result<Option<database::queries::admin_user_totps::Enrolment>, database::Error> {
        self.database
            .read(async move |connection| {
                database::queries::admin_user_totps::pending_enrolment(connection, admin).await
            })
            .await
    }

    async fn totp(
        &self,
        admin: Option<database::types::AdminUserId>,
    ) -> Result<Option<database::queries::admin_user_totps::Totp>, database::Error> {
        self.database
            .read(async move |connection| {
                database::queries::admin_user_totps::find_on(connection, admin).await
            })
            .await
    }

    async fn confirm(
        &self,
        admin: database::types::AdminUserId,
    ) -> Result<database::queries::admin_user_totps::Totp, Failed> {
        let enrolment = self.pending(admin).await?.ok_or("no pending enrolment")?;
        let step = step(self);
        let confirmed = self.database.write(async move |connection| {
            let attempt = database::queries::admin_user_auth_attempts::Attempt::confirm_totp(
                database::queries::admin_user_auth_attempts::ActiveGate::Open,
                database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
                Some(step),
            );
            record(connection, admin, attempt).await?;
            database::queries::admin_user_totps::confirm(
                connection,
                admin,
                &enrolment,
                step,
                &std::array::from_fn(|index| {
                    code_tag(
                        u8::try_from(index).unwrap_or_else(|_| unreachable!("{index}: one of 10")),
                    )
                }),
            )
            .await
        });
        confirmed.await?;
        Ok(self.totp(Some(admin)).await?.ok_or("no TOTP on once confirmed")?)
    }

    async fn look(&self) -> Result<tokio_postgres::Client, tokio_postgres::Error> {
        let url = self.test_database.url();
        let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls).await?;
        tokio::spawn(connection);
        Ok(client)
    }

    async fn texts(&self, select: &str) -> Result<Vec<String>, tokio_postgres::Error> {
        let rows = self.look().await?.query(select, &[]).await?;
        Ok(rows.iter().map(|row| row.get(0)).collect())
    }
}

async fn record<Outcome: database::queries::admin_user_auth_attempts::Recorded>(
    connection: &mut database::WriteConnection<'_>,
    admin: database::types::AdminUserId,
    attempt: database::queries::admin_user_auth_attempts::Attempt<Outcome>,
) -> Result<database::types::AdminAuthAttemptId, database::Error> {
    database::queries::admin_user_auth_attempts::record(
        connection,
        admin,
        attempt,
        client_address(),
    )
    .await
}

type Fresh = fn(
    database::queries::admin_user_auth_attempts::ActiveGate,
    database::queries::admin_user_auth_attempts::PasswordCheck,
    database::queries::admin_user_auth_attempts::SecondFactor,
) -> database::queries::admin_user_auth_attempts::Attempt<
    database::queries::admin_user_auth_attempts::FreshSignIn,
>;

const fn matched(
    spend: database::queries::admin_user_totps::Spend,
) -> database::queries::admin_user_auth_attempts::SecondFactor {
    database::queries::admin_user_auth_attempts::SecondFactor::Matched(spend)
}

async fn spend_step(
    connection: &mut database::WriteConnection<'_>,
    admin: database::types::AdminUserId,
    totp: database::types::AdminTotpId,
    fresh: Fresh,
    step: totp::Step,
) -> Result<(), database::Error> {
    let second = matched(database::queries::admin_user_totps::Spend::Step(totp, step));
    let attempt = fresh(
        database::queries::admin_user_auth_attempts::ActiveGate::Open,
        database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
        second,
    );
    record(connection, admin, attempt).await?;
    database::queries::admin_user_totps::advance(connection, totp, step).await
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

const ENROLMENTS: &str = "SELECT concat_ws(' ', coalesce(ended_by::text, 'pending'),
                            secret IS NOT NULL)
                          FROM admin_user_totp_enrolments ORDER BY id";

#[tokio::test]
async fn an_enrolment_is_pending_with_its_secret_until_the_next_replaces_it_or_finds_it_expired() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    assert!(setup.pending(admin).await.unwrap().is_none());

    let first = setup.enrol(admin, 1).await.unwrap();

    let pending = setup.pending(admin).await.unwrap().unwrap();
    assert_eq!((pending.id, pending.created_at), (first, setup.now()));
    let opened: Vec<u8> = seal::testing::cipher().open(&pending.secret).unwrap();
    assert_eq!(opened, [1; 20]);
    setup.pass(LIFE_BUT_A_MICROSECOND);
    let second = setup.enrol(admin, 2).await.unwrap();
    assert_eq!(setup.texts(ENROLMENTS).await.unwrap(), ["replaced f", "pending t"]);
    assert_eq!(setup.pending(admin).await.unwrap().map(|pending| pending.id), Some(second));
    let ended_again = setup.database.write(async move |connection| {
        let expired = database::queries::admin_user_totps::EnrolmentEnd::Expired;
        database::queries::admin_user_totps::end_enrolment(connection, first, expired).await
    });
    let ended_again = ended_again.await.unwrap_err();
    assert!(matches!(ended_again, database::Error::RowCount { .. }), "{ended_again:?}");
    assert_eq!(setup.texts(ENROLMENTS).await.unwrap(), ["replaced f", "pending t"]);
    setup.pass(database::queries::admin_user_totps::ENROLMENT_LIFE);
    setup.enrol(admin, 3).await.unwrap();
    assert_eq!(setup.texts(ENROLMENTS).await.unwrap(), ["replaced f", "expired f", "pending t"]);
}

#[tokio::test]
async fn an_enrolment_expires_at_its_tenth_minute_and_not_a_microsecond_before() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    setup.enrol(admin, 1).await.unwrap();
    let pending = setup.pending(admin).await.unwrap().unwrap();
    let expired = async || {
        let pending = &pending;
        let expired =
            setup.database.read(async move |connection| Ok(pending.expired(connection.now())));
        expired.await.unwrap()
    };

    assert!(!expired().await);
    setup.pass(LIFE_BUT_A_MICROSECOND);
    assert!(!expired().await);
    setup.pass(MICROSECOND);
    assert!(expired().await);
}

#[tokio::test]
async fn the_cron_s_expiry_ends_the_oldest_enrolments_past_their_life_at_most_its_rows() {
    let setup = setup().await.unwrap();
    let mut admins = Vec::new();
    for email in ["a@example.com", "b@example.com", "c@example.com"] {
        let admin = setup.admin(email).await.unwrap();
        setup.enrol(admin, 1).await.unwrap();
        admins.push(admin);
        setup.pass(std::time::Duration::from_mins(1));
    }
    let expire = async |rows_max: u16| {
        let rows_max = std::num::NonZeroU16::new(rows_max).unwrap();
        let expired = setup.database.write(async move |connection| {
            database::queries::admin_user_totps::expire_enrolments(connection, rows_max).await
        });
        expired.await.unwrap()
    };
    setup.pass(std::time::Duration::from_mins(7));

    assert_eq!(expire(5).await, 1);
    assert_eq!(setup.texts(ENROLMENTS).await.unwrap(), ["expired f", "pending t", "pending t"]);
    setup.pass(std::time::Duration::from_mins(1));
    assert_eq!(expire(1).await, 1);
    assert_eq!(setup.texts(ENROLMENTS).await.unwrap(), ["expired f", "expired f", "pending t"]);
    setup.pass(MINUTE_BUT_A_MICROSECOND);
    assert_eq!(expire(5).await, 0);
    setup.pass(MICROSECOND);
    assert_eq!(expire(5).await, 1);
    assert!(setup.pending(admins[2]).await.unwrap().is_none());
}

#[tokio::test]
async fn a_confirmed_totp_holds_its_enrolment_s_secret_and_step_and_ten_unused_codes() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    let other = setup.admin("other@example.com").await.unwrap();
    setup.enrol(admin, 7).await.unwrap();
    let enrolment = setup.pending(admin).await.unwrap().unwrap();
    setup.pass(LIFE_BUT_A_MICROSECOND);

    let totp = setup.confirm(admin).await.unwrap();

    assert_eq!(totp.secret, enrolment.secret);
    assert_eq!(totp.last_step, step(&setup));
    assert!(setup.pending(admin).await.unwrap().is_none());
    assert_eq!(setup.texts(ENROLMENTS).await.unwrap(), ["confirmed f"]);
    assert!(setup.totp(Some(other)).await.unwrap().is_none());
    assert!(setup.totp(None).await.unwrap().is_none());
    let codes = "SELECT concat_ws(' ', slot, code_blind_index::bytea = (
                   SELECT code_blind_index::bytea FROM admin_user_recovery_codes WHERE slot = 1
                 ), used_by_attempt_id IS NULL)
                 FROM admin_user_recovery_codes ORDER BY slot";
    let mut expected = vec!["1 t t".to_owned()];
    expected.extend((2..=10).map(|slot| format!("{slot} f t")));
    assert_eq!(setup.texts(codes).await.unwrap(), expected);
}

#[tokio::test]
async fn a_totp_s_last_step_moves_only_forward() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    setup.enrol(admin, 1).await.unwrap();
    let totp = setup.confirm(admin).await.unwrap();
    let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
    let advance = async |step: u64| {
        let hash = hasher.slot().unwrap().hash(&password::Password::generate().unwrap()).unwrap();
        setup.pass(std::time::Duration::from_secs(totp::STEP_SECONDS));
        let advanced = setup.database.write(async |connection| {
            let fresh: Fresh =
                database::queries::admin_user_auth_attempts::Attempt::change_password;
            spend_step(connection, admin, totp.id, fresh, totp::Step::new(step)).await?;
            let held = database::queries::admin_users::find(connection, admin).await?.password.hash;
            database::queries::admin_user_passwords::choose(connection, admin, &held, &hash).await
        });
        advanced.await
    };
    let last = totp.last_step.get();

    advance(last + 1).await.unwrap();

    assert_eq!(setup.totp(Some(admin)).await.unwrap().unwrap().last_step.get(), last + 1);
    assert!(advance(last + 1).await.is_err());
    assert!(advance(last).await.is_err());
    advance(last + 3).await.unwrap();
    assert_eq!(setup.totp(Some(admin)).await.unwrap().unwrap().last_step.get(), last + 3);
    let at_once = setup.database.write(async |connection| {
        let fresh: Fresh = database::queries::admin_user_auth_attempts::Attempt::change_password;
        spend_step(connection, admin, totp.id, fresh, totp::Step::new(last + 4)).await
    });
    let at_once = at_once.await.unwrap_err();
    assert!(matches!(at_once, database::Error::RowCount { .. }), "{at_once:?}");
    assert!(advance(last + 7).await.is_err());
    assert_eq!(setup.totp(Some(admin)).await.unwrap().unwrap().last_step.get(), last + 3);
    let row = "SELECT concat_ws(' ', last_step = floor(extract(epoch FROM last_step_at) / 30) - 1,
                 last_step_at = confirmed_at + INTERVAL '2 minutes')
               FROM admin_user_totps";
    assert_eq!(setup.texts(row).await.unwrap(), ["t t"]);
}

#[tokio::test]
async fn a_recovery_code_is_found_by_its_tag_in_its_own_totp_and_used_once() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    setup.enrol(admin, 1).await.unwrap();
    let totp = setup.confirm(admin).await.unwrap();
    let find = async |totp_id: database::types::AdminTotpId, byte: u8| {
        let found = setup.database.read(async move |connection| {
            let tag = code_tag(byte);
            database::queries::admin_user_totps::find_recovery_code(connection, totp_id, &tag).await
        });
        found.await.unwrap()
    };
    let probe = async |byte: u8| {
        setup
            .database
            .read(async move |connection| {
                let tag = code_tag(byte);
                database::queries::admin_user_totps::probe_no_recovery_code(connection, &tag).await
            })
            .await
    };
    let hash = password::Hasher::new(std::num::NonZeroU8::MIN)
        .slot()
        .unwrap()
        .hash(&password::Password::generate().unwrap())
        .unwrap();
    let use_slot = async |slot: database::queries::admin_user_totps::RecoveryCodeSlot| {
        setup.pass(std::time::Duration::from_secs(1));
        let used = setup.database.write(async |connection| {
            let attempt = database::queries::admin_user_auth_attempts::Attempt::change_password(
                database::queries::admin_user_auth_attempts::ActiveGate::Open,
                database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
                matched(database::queries::admin_user_totps::Spend::RecoveryCode(totp.id, slot)),
            );
            let attempt = record(connection, admin, attempt).await?;
            database::queries::admin_user_totps::use_recovery_code(
                connection, totp.id, slot, attempt,
            )
            .await?;
            let held = database::queries::admin_users::find(connection, admin).await?.password.hash;
            database::queries::admin_user_passwords::choose(connection, admin, &held, &hash).await
        });
        used.await
    };

    let slot = find(totp.id, 2).await.unwrap();

    assert_eq!(slot.get(), 3);
    probe(2).await.unwrap();
    assert_eq!(find(totp.id, 10).await, None);
    use_slot(slot).await.unwrap();
    assert_eq!(find(totp.id, 2).await, None);
    assert!(use_slot(slot).await.is_err());
    assert_eq!(
        find(totp.id, 9).await.map(database::queries::admin_user_totps::RecoveryCodeSlot::get),
        Some(10)
    );
    let used = "SELECT concat_ws(' ', slot, attempts.kind, attempts.method, attempts.at = (
                  SELECT max(at) FROM admin_user_auth_attempts
                ))
                FROM admin_user_recovery_codes
                JOIN admin_user_auth_attempts AS attempts ON attempts.id = used_by_attempt_id
                WHERE code_blind_index IS NULL";
    assert_eq!(
        setup.texts(used).await.unwrap(),
        ["3 change_password password_and_recovery_code t"]
    );
    setup
        .look()
        .await
        .unwrap()
        .batch_execute("DROP TABLE admin_user_recovery_codes")
        .await
        .unwrap();
    assert!(matches!(probe(2).await, Err(database::Error::Query(_))));
}

#[tokio::test]
async fn a_removed_totp_keeps_its_row_and_its_codes_without_secret_or_tags() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    setup.enrol(admin, 1).await.unwrap();
    let totp = setup.confirm(admin).await.unwrap();
    setup.pass(std::time::Duration::from_secs(1));

    let step = totp::Step::new(totp.last_step.get() + 1);
    let removed = setup.database.write(async |connection| {
        let fresh: Fresh = |gate, password, second| {
            database::queries::admin_user_auth_attempts::Attempt::step_up(
                database::queries::admin_user_auth_attempts::StepUp::RemoveTotp,
                gate,
                password,
                second,
            )
        };
        spend_step(connection, admin, totp.id, fresh, step).await?;
        database::queries::admin_user_totps::remove(connection, totp.id).await
    });
    removed.await.unwrap();

    assert!(setup.totp(Some(admin)).await.unwrap().is_none());
    let row =
        "SELECT concat_ws(' ', secret IS NULL, removed_at = confirmed_at + INTERVAL '1 second')
               FROM admin_user_totps";
    assert_eq!(setup.texts(row).await.unwrap(), ["t t"]);
    let tags =
        "SELECT count(*)::text FROM admin_user_recovery_codes WHERE code_blind_index IS NULL";
    assert_eq!(setup.texts(tags).await.unwrap(), ["10"]);
    setup.pass(std::time::Duration::from_secs(1));
    let removed_again = setup.database.write(async |connection| {
        database::queries::admin_user_totps::remove(connection, totp.id).await
    });
    let removed_again = removed_again.await.unwrap_err();
    assert!(matches!(removed_again, database::Error::RowCount { .. }), "{removed_again:?}");
    assert_eq!(setup.texts(row).await.unwrap(), ["t t"]);
    setup.enrol(admin, 2).await.unwrap();
    assert!(setup.pending(admin).await.unwrap().is_some());
}

#[tokio::test]
async fn an_attempt_records_its_kind_method_and_outcome() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    let unknown = tag("other@example.com");
    let open = database::queries::admin_user_auth_attempts::ActiveGate::Open;
    let right = database::queries::admin_user_auth_attempts::PasswordCheck::Matches;
    let wrong = database::queries::admin_user_auth_attempts::PasswordCheck::Wrong;

    let recorded = setup.database.write(async |connection| {
        let totp = database::queries::admin_user_auth_attempts::SecondFactor::Wrong(
            database::queries::admin_user_auth_attempts::Given::Totp,
        );
        let sign_in = database::queries::admin_user_auth_attempts::Attempt::sign_in(
            database::queries::admin_user_auth_attempts::Gate::Active(open),
            right,
            totp,
        );
        record(connection, admin, sign_in).await?;
        let code = database::queries::admin_user_auth_attempts::SecondFactor::Wrong(
            database::queries::admin_user_auth_attempts::Given::RecoveryCode,
        );
        record(
            connection,
            admin,
            database::queries::admin_user_auth_attempts::Attempt::change_password(
                open, right, code,
            ),
        )
        .await?;
        record(
            connection,
            admin,
            database::queries::admin_user_auth_attempts::Attempt::confirm_totp(open, wrong, None),
        )
        .await?;
        database::queries::admin_user_auth_attempts::record_of_no_admin(
            connection,
            &unknown,
            database::queries::admin_user_auth_attempts::Given::RecoveryCode.method(),
            client_address(),
        )
        .await
    });
    recorded.await.unwrap();

    let select = "SELECT concat_ws(' ', kind, method, outcome) FROM admin_user_auth_attempts
                  ORDER BY id";
    assert_eq!(
        setup.texts(select).await.unwrap(),
        [
            "sign_in password_and_totp wrong_second_factor",
            "change_password password_and_recovery_code wrong_second_factor",
            "confirm_totp password_and_totp wrong_password",
            "sign_in password_and_recovery_code no_admin",
        ]
    );
}

#[tokio::test]
async fn a_missing_second_factor_and_a_removal_are_recorded_while_the_totp_is_on() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();
    setup.enrol(admin, 1).await.unwrap();
    setup.confirm(admin).await.unwrap();

    let recorded = setup.database.write(async |connection| {
        let open = database::queries::admin_user_auth_attempts::ActiveGate::Open;
        let right = database::queries::admin_user_auth_attempts::PasswordCheck::Matches;
        let missing = database::queries::admin_user_auth_attempts::SecondFactor::Missing;
        record(
            connection,
            admin,
            database::queries::admin_user_auth_attempts::Attempt::sign_in(
                database::queries::admin_user_auth_attempts::Gate::Active(open),
                right,
                missing,
            ),
        )
        .await?;
        record(
            connection,
            admin,
            database::queries::admin_user_auth_attempts::Attempt::step_up(
                database::queries::admin_user_auth_attempts::StepUp::RemoveTotp,
                open,
                right,
                missing,
            )
            .judged()
            .unwrap_err(),
        )
        .await
    });
    recorded.await.unwrap();

    let select = "SELECT concat_ws(' ', kind, method, outcome) FROM admin_user_auth_attempts
                  WHERE outcome = 'missing_second_factor' ORDER BY id";
    assert_eq!(
        setup.texts(select).await.unwrap(),
        ["sign_in password missing_second_factor", "remove_totp password missing_second_factor",]
    );
}

#[tokio::test]
async fn an_admin_s_email_is_read_sealed() {
    let setup = setup().await.unwrap();
    let admin = setup.admin("admin@example.com").await.unwrap();

    let stored = setup
        .database
        .read(async |connection| database::queries::admin_users::email(connection, admin).await);
    let stored = stored.await.unwrap();

    let opened: String = seal::testing::cipher().open(&stored.email).unwrap();
    assert_eq!(opened, "admin@example.com");
    assert_eq!(stored.email_blind_index, database::types::BlindIndex::from(&tag(&opened)));
}

#[test]
fn a_step_up_passes_exactly_when_it_succeeds() {
    let open = database::queries::admin_user_auth_attempts::ActiveGate::Open;
    let right = database::queries::admin_user_auth_attempts::PasswordCheck::Matches;
    let not_asked = database::queries::admin_user_auth_attempts::SecondFactor::NotAsked;
    let cases = [
        (open, right, not_asked, Ok(database::queries::admin_user_auth_attempts::Passed::NotAsked)),
        (
            open,
            right,
            database::queries::admin_user_auth_attempts::SecondFactor::Missing,
            Err(database::queries::admin_user_auth_attempts::FreshFailed::MissingSecondFactor),
        ),
        (
            open,
            right,
            database::queries::admin_user_auth_attempts::SecondFactor::Wrong(
                database::queries::admin_user_auth_attempts::Given::Totp,
            ),
            Err(database::queries::admin_user_auth_attempts::FreshFailed::WrongSecondFactor),
        ),
        (
            open,
            database::queries::admin_user_auth_attempts::PasswordCheck::Wrong,
            not_asked,
            Err(database::queries::admin_user_auth_attempts::FreshFailed::WrongPassword),
        ),
        (
            database::queries::admin_user_auth_attempts::ActiveGate::LockedOut,
            right,
            not_asked,
            Err(database::queries::admin_user_auth_attempts::FreshFailed::LockedOut),
        ),
    ];
    let step_ups = [
        database::queries::admin_user_auth_attempts::StepUp::RemoveTotp,
        database::queries::admin_user_auth_attempts::StepUp::GrantPermission,
        database::queries::admin_user_auth_attempts::StepUp::RevokePermission,
    ];
    for step_up in step_ups {
        for (gate, password, second, expected) in cases {
            let judged = database::queries::admin_user_auth_attempts::Attempt::step_up(
                step_up, gate, password, second,
            )
            .judged();
            let outcome = judged.map(|passed| passed.outcome()).map_err(|failed| failed.outcome());
            assert_eq!(outcome, expected, "{step_up:?} {gate:?} {password:?} {second:?}");
        }
    }
}

#[tokio::test]
async fn an_outcome_is_deactivated_then_locked_out_then_the_password_then_the_second_factor() {
    let setup = setup().await.unwrap();
    let id = setup.admin("admin@example.com").await.unwrap();
    setup.enrol(id, 1).await.unwrap();
    let totp = setup.confirm(id).await.unwrap();
    let found = setup
        .database
        .read(async |connection| database::queries::admin_users::find(connection, id).await);
    let mut admin = found.await.unwrap();
    let none = None;
    let locked = Some(setup.now() + std::time::Duration::from_mins(1));
    let right = database::queries::admin_user_auth_attempts::PasswordCheck::Matches;
    let wrong = database::queries::admin_user_auth_attempts::PasswordCheck::Wrong;
    let step = database::queries::admin_user_totps::Spend::Step(totp.id, totp.last_step);
    let seconds = [
        database::queries::admin_user_auth_attempts::SecondFactor::NotAsked,
        database::queries::admin_user_auth_attempts::SecondFactor::Missing,
        matched(step),
        database::queries::admin_user_auth_attempts::SecondFactor::Wrong(
            database::queries::admin_user_auth_attempts::Given::Totp,
        ),
        database::queries::admin_user_auth_attempts::SecondFactor::Wrong(
            database::queries::admin_user_auth_attempts::Given::RecoveryCode,
        ),
    ];
    let outcome =
        async |admin: &database::queries::admin_users::Admin, locked_until, password, second| {
            let decided = setup.database.read(async |connection| {
                let now = connection.now();
                let gate =
                    database::queries::admin_user_auth_attempts::gate(admin, locked_until, now);
                Ok(database::queries::admin_user_auth_attempts::Attempt::sign_in(
                    gate, password, second,
                )
                .outcome())
            });
            decided.await.unwrap()
        };

    let past_the_password = [
        database::queries::admin_user_auth_attempts::SignIn::Succeeded(
            database::queries::admin_user_auth_attempts::Passed::NotAsked,
        ),
        database::queries::admin_user_auth_attempts::SignIn::MissingSecondFactor,
        database::queries::admin_user_auth_attempts::SignIn::Succeeded(
            database::queries::admin_user_auth_attempts::Passed::Matched(step),
        ),
        database::queries::admin_user_auth_attempts::SignIn::WrongSecondFactor,
        database::queries::admin_user_auth_attempts::SignIn::WrongSecondFactor,
    ];
    for (second, expected) in seconds.into_iter().zip(past_the_password) {
        assert_eq!(outcome(&admin, none, right, second).await, expected, "{second:?}");
        assert_eq!(
            outcome(&admin, none, wrong, second).await,
            database::queries::admin_user_auth_attempts::SignIn::WrongPassword,
            "{second:?}"
        );
        for password in [right, wrong] {
            assert_eq!(
                outcome(&admin, locked, password, second).await,
                database::queries::admin_user_auth_attempts::SignIn::LockedOut
            );
        }
    }
    admin.deactivated_at = Some(setup.now());
    for second in seconds {
        for (locked_until, password) in [(none, right), (locked, right), (none, wrong)] {
            assert_eq!(
                outcome(&admin, locked_until, password, second).await,
                database::queries::admin_user_auth_attempts::SignIn::Deactivated
            );
        }
    }
    let verified = [password::Verified::Current, password::Verified::Wrong];
    let checks: Vec<_> = verified
        .iter()
        .map(database::queries::admin_user_auth_attempts::PasswordCheck::from)
        .collect();
    assert_eq!(checks, [right, wrong]);
}

#[test]
fn a_confirmation_succeeds_with_the_password_and_a_code_that_matched_outside_a_lockout() {
    let open = database::queries::admin_user_auth_attempts::ActiveGate::Open;
    let locked = database::queries::admin_user_auth_attempts::ActiveGate::LockedOut;
    let right = database::queries::admin_user_auth_attempts::PasswordCheck::Matches;
    let wrong = database::queries::admin_user_auth_attempts::PasswordCheck::Wrong;
    let step = totp::Step::new(7);
    let outcomes = [
        (
            open,
            right,
            Some(step),
            database::queries::admin_user_auth_attempts::Confirmation::Succeeded(step),
        ),
        (open, right, None, database::queries::admin_user_auth_attempts::Confirmation::WrongCode),
        (
            open,
            wrong,
            Some(step),
            database::queries::admin_user_auth_attempts::Confirmation::WrongPassword,
        ),
        (
            open,
            wrong,
            None,
            database::queries::admin_user_auth_attempts::Confirmation::WrongPassword,
        ),
        (
            locked,
            right,
            Some(step),
            database::queries::admin_user_auth_attempts::Confirmation::LockedOut,
        ),
        (locked, wrong, None, database::queries::admin_user_auth_attempts::Confirmation::LockedOut),
    ];

    for (gate, password, matched, expected) in outcomes {
        let attempt = database::queries::admin_user_auth_attempts::Attempt::confirm_totp(
            gate, password, matched,
        );
        assert_eq!(attempt.outcome(), expected, "{gate:?} {password:?} {matched:?}");
    }
}
