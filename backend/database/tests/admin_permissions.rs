#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

fn start() -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp_nanos(1_762_600_000_123_456_000)
        .unwrap_or_else(|error| unreachable!("a time of 2026: {error}"))
}

struct Setup {
    _test_database: database::testing::TestDatabase,
    database: database_runtime::Database,
    clock: std::sync::Arc<std::sync::Mutex<time::OffsetDateTime>>,
}

impl Setup {
    fn pass(&self, by: time::Duration) {
        let mut now = self.clock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *now += by;
    }

    fn now(&self) -> time::OffsetDateTime {
        *self.clock.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

async fn setup() -> Result<Setup, database::BuildError> {
    let test_database = database::testing::test_database().await;
    let clock = std::sync::Arc::new(std::sync::Mutex::new(start()));
    let read = std::sync::Arc::clone(&clock);
    let (database, _close) = database_runtime::Database::build_with_clock(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
        std::sync::Arc::new(move || {
            *read.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
        }),
        database::Budgeting::WhenScoped,
    );
    Ok(Setup { _test_database: test_database, database, clock })
}

async fn made(
    setup: &Setup,
    email: &str,
    at_creation: bool,
) -> Result<
    (database::queries::admin_users::Created, Option<database::types::AdminPermissionId>),
    Box<dyn std::error::Error>,
> {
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
    let created = setup.database.write(async move |connection| {
        let created =
            database::queries::admin_users::create(connection, &sealed, &hash, &host).await?;
        if !at_creation {
            return Ok((created, None));
        }
        let granted =
            database::queries::admin_user_permissions::grant_at_creation(connection, created.id);
        Ok((created, Some(granted.await?)))
    });
    let created = created.await?;
    setup.pass(time::Duration::seconds(1));
    Ok(created)
}

async fn admin(
    setup: &Setup,
    email: &str,
) -> Result<database::queries::admin_users::Created, Box<dyn std::error::Error>> {
    Ok(made(setup, email, false).await?.0)
}

async fn root(
    setup: &Setup,
    email: &str,
) -> Result<
    (database::queries::admin_users::Created, database::types::AdminPermissionId),
    Box<dyn std::error::Error>,
> {
    let (created, granted) = made(setup, email, true).await?;
    let granted = granted.ok_or("a root is granted at its creation")?;
    Ok((created, granted))
}

const GRANT: database::queries::admin_user_permissions::PermissionMethod =
    database::queries::admin_user_permissions::PermissionMethod::GrantPermission;

const REVOKE: database::queries::admin_user_permissions::PermissionMethod =
    database::queries::admin_user_permissions::PermissionMethod::RevokePermission;

const LIST: database::queries::admin_user_permissions::PermissionMethod =
    database::queries::admin_user_permissions::PermissionMethod::ListPermissions;

fn fresh(
    step_up: database::queries::admin_user_auth_attempts::StepUp,
) -> database::queries::admin_user_auth_attempts::Attempt<
    database::queries::admin_user_auth_attempts::Passed,
> {
    let attempt = database::queries::admin_user_auth_attempts::Attempt::step_up(
        step_up,
        database::queries::admin_user_auth_attempts::ActiveGate::Open,
        database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
        database::queries::admin_user_auth_attempts::SecondFactor::NotAsked,
    );
    attempt
        .judged()
        .unwrap_or_else(|failed| unreachable!("{failed:?}: an open gate and the password pass"))
}

fn client_address() -> database::queries::admin_user_auth_attempts::ClientAddress {
    database::queries::admin_user_auth_attempts::ClientAddress::from(std::net::IpAddr::V4(
        std::net::Ipv4Addr::new(203, 0, 113, 7),
    ))
}

async fn grant(
    setup: &Setup,
    to: database::types::AdminUserId,
    method: database::queries::admin_user_permissions::PermissionMethod,
    by: database::types::AdminUserId,
    expires_at: Option<time::OffsetDateTime>,
) -> Result<database::types::AdminPermissionId, database::Error> {
    let granted = setup.database.write(async move |connection| {
        let attempt = fresh(database::queries::admin_user_auth_attempts::StepUp::GrantPermission);
        database::queries::admin_user_auth_attempts::record(
            connection,
            by,
            attempt,
            client_address(),
        )
        .await?;
        database::queries::admin_user_permissions::grant(connection, to, method, by, expires_at)
            .await
    });
    granted.await
}

async fn live(
    setup: &Setup,
    of: database::types::AdminUserId,
    method: database::queries::admin_user_permissions::PermissionMethod,
) -> Result<Option<database::types::AdminPermissionId>, database::Error> {
    let found = setup.database.read(async move |connection| {
        database::queries::admin_user_permissions::live(connection, of, method).await
    });
    found.await
}

async fn held(
    setup: &Setup,
    method: database::queries::admin_user_permissions::PermissionMethod,
) -> Result<bool, database::Error> {
    let held = setup.database.read(async move |connection| {
        database::queries::admin_user_permissions::held_by_an_active_admin(connection, method).await
    });
    held.await
}

async fn revoke(
    setup: &Setup,
    id: database::types::AdminPermissionId,
    by: database::types::AdminUserId,
) -> Result<(), database::Error> {
    let revoked = setup.database.write(async move |connection| {
        let attempt = fresh(database::queries::admin_user_auth_attempts::StepUp::RevokePermission);
        database::queries::admin_user_auth_attempts::record(
            connection,
            by,
            attempt,
            client_address(),
        )
        .await?;
        database::queries::admin_user_permissions::revoke(connection, id, by).await
    });
    revoked.await
}

async fn granting(
    setup: &Setup,
) -> Result<
    (database::queries::admin_users::Created, database::queries::admin_users::Created),
    Box<dyn std::error::Error>,
> {
    let (first, _) = root(setup, "first@example.com").await?;
    let other = admin(setup, "other@example.com").await?;
    grant(setup, other.id, GRANT, first.id, None).await?;
    grant(setup, first.id, REVOKE, other.id, None).await?;
    Ok((first, other))
}

#[tokio::test]
async fn an_expiry_is_after_now_and_at_most_its_max_on() {
    let setup = setup().await.unwrap();
    let now = setup.now();
    let max = database::queries::admin_user_permissions::EXPIRY_MAX;
    let micro = time::Duration::microseconds(1);
    let at = database::queries::admin_user_permissions::Expiry::At;
    let never = database::queries::admin_user_permissions::Expiry::Never;
    let not_after_now = database::queries::admin_user_permissions::NotAnExpiry::NotAfterNow;
    let past_the_max = database::queries::admin_user_permissions::NotAnExpiry::PastTheMax;

    let checks = [
        (never, Ok(None)),
        (at(now - max), Err(not_after_now)),
        (at(now - micro), Err(not_after_now)),
        (at(now), Err(not_after_now)),
        (at(now + micro), Ok(Some(now + micro))),
        (at(now + max), Ok(Some(now + max))),
        (at(now + max + micro), Err(past_the_max)),
    ];

    for (expiry, expected) in checks {
        let checked =
            setup.database.read(async move |connection| Ok(expiry.check(connection.now())));
        assert_eq!(checked.await.unwrap(), expected, "{expiry:?}");
    }
    assert_eq!(max, time::Duration::hours(8760));
    assert_eq!(not_after_now.to_string(), "a grant expires after it is made");
    assert_eq!(past_the_max.to_string(), "a grant expires at most 8760 hours after it is made");
}

#[tokio::test]
async fn a_grant_is_live_for_its_admin_and_method_until_it_expires_or_is_revoked() {
    let setup = setup().await.unwrap();
    let (first, granter) = granting(&setup).await.unwrap();
    let other = admin(&setup, "third@example.com").await.unwrap();
    let soon = setup.now() + time::Duration::minutes(10);

    let expiring = grant(&setup, other.id, LIST, first.id, Some(soon)).await.unwrap();

    assert_eq!(live(&setup, other.id, LIST).await.unwrap(), Some(expiring));
    assert_eq!(live(&setup, first.id, LIST).await.unwrap(), None);
    assert_eq!(live(&setup, granter.id, LIST).await.unwrap(), None);
    assert_eq!(live(&setup, other.id, REVOKE).await.unwrap(), None);
    setup.pass(-time::Duration::microseconds(1));
    assert_eq!(live(&setup, other.id, LIST).await.unwrap(), None);
    setup.pass(time::Duration::microseconds(1));
    setup.pass(time::Duration::minutes(10) - time::Duration::microseconds(1));
    assert_eq!(live(&setup, other.id, LIST).await.unwrap(), Some(expiring));
    setup.pass(time::Duration::microseconds(1));
    assert_eq!(live(&setup, other.id, LIST).await.unwrap(), None);
    let expired = revoke(&setup, expiring, first.id).await.unwrap_err();
    assert!(matches!(expired, database::Error::RowCount { .. }), "{expired:?}");
    let lasting = grant(&setup, other.id, LIST, first.id, None).await.unwrap();
    assert_eq!(live(&setup, other.id, LIST).await.unwrap(), Some(lasting));
    revoke(&setup, lasting, first.id).await.unwrap();
    assert_eq!(live(&setup, other.id, LIST).await.unwrap(), None);
    let twice = revoke(&setup, lasting, first.id).await.unwrap_err();
    assert!(matches!(twice, database::Error::RowCount { .. }), "{twice:?}");
}

async fn granted(
    setup: &Setup,
    of: database::types::AdminUserId,
    method: database::queries::admin_user_permissions::PermissionMethod,
) -> Result<Option<database::types::AdminPermissionId>, database::Error> {
    let found = setup.database.read(async move |connection| {
        database::queries::admin_user_permissions::granted(connection, of, method).await
    });
    found.await
}

#[tokio::test]
async fn a_grant_is_granted_before_it_is_live_until_it_expires_or_is_revoked() {
    let setup = setup().await.unwrap();
    let (first, granter) = granting(&setup).await.unwrap();
    let other = admin(&setup, "third@example.com").await.unwrap();
    let soon = setup.now() + time::Duration::minutes(10);

    let expiring = grant(&setup, other.id, LIST, first.id, Some(soon)).await.unwrap();

    assert_eq!(granted(&setup, other.id, LIST).await.unwrap(), Some(expiring));
    assert_eq!(granted(&setup, first.id, LIST).await.unwrap(), None);
    assert_eq!(granted(&setup, granter.id, LIST).await.unwrap(), None);
    assert_eq!(granted(&setup, other.id, REVOKE).await.unwrap(), None);
    setup.pass(-time::Duration::microseconds(1));
    assert_eq!(live(&setup, other.id, LIST).await.unwrap(), None);
    assert_eq!(granted(&setup, other.id, LIST).await.unwrap(), Some(expiring));
    setup.pass(time::Duration::minutes(10));
    assert_eq!(granted(&setup, other.id, LIST).await.unwrap(), Some(expiring));
    setup.pass(time::Duration::microseconds(1));
    assert_eq!(granted(&setup, other.id, LIST).await.unwrap(), None);
    let lasting = grant(&setup, other.id, LIST, first.id, None).await.unwrap();
    assert_eq!(granted(&setup, other.id, LIST).await.unwrap(), Some(lasting));
    revoke(&setup, lasting, first.id).await.unwrap();
    assert_eq!(granted(&setup, other.id, LIST).await.unwrap(), None);
}

#[tokio::test]
async fn a_method_is_held_while_an_active_admin_has_a_live_grant_of_it() {
    let setup = setup().await.unwrap();

    assert!(!held(&setup, GRANT).await.unwrap());
    let (first, created) = root(&setup, "first@example.com").await.unwrap();
    let other = admin(&setup, "other@example.com").await.unwrap();
    assert_eq!(live(&setup, first.id, GRANT).await.unwrap(), Some(created));
    assert!(held(&setup, GRANT).await.unwrap());
    assert!(!held(&setup, LIST).await.unwrap());
    let soon = setup.now() + time::Duration::minutes(1);
    grant(&setup, other.id, LIST, first.id, Some(soon)).await.unwrap();
    assert!(held(&setup, LIST).await.unwrap());
    setup.pass(time::Duration::minutes(1));
    assert!(!held(&setup, LIST).await.unwrap());
    let deactivated = setup.database.write(async move |connection| {
        database::queries::admin_users::deactivate(connection, first.id).await
    });
    deactivated.await.unwrap();
    assert!(!held(&setup, GRANT).await.unwrap());
}

#[tokio::test]
async fn an_admin_is_found_by_its_public_id_and_named_by_it() {
    let setup = setup().await.unwrap();
    let first = admin(&setup, "first@example.com").await.unwrap();
    let other = admin(&setup, "other@example.com").await.unwrap();
    let unknown = uuid::Uuid::parse_str("01900000-0000-7000-8000-000000000000").unwrap();
    let unknown = database::types::Uuidv7::try_from(unknown).unwrap();

    let read = setup.database.read(async move |connection| {
        let found = database::queries::admin_users::find_by_public_id(connection, other.public_id);
        let found = found.await?.map(|admin| (admin.id, admin.public_id));
        let none = database::queries::admin_users::find_by_public_id(connection, unknown).await?;
        let named =
            database::queries::admin_users::public_ids(connection, &[first.id, other.id]).await?;
        Ok((found, none.is_none(), named))
    });
    let (found, none, mut named) = read.await.unwrap();

    assert_eq!(found, Some((other.id, other.public_id)));
    assert!(none);
    named.sort_by_key(|named| *named.id);
    let named: Vec<_> = named.iter().map(|named| (named.id, named.public_id)).collect();
    assert_eq!(named, [(first.id, first.public_id), (other.id, other.public_id)]);
}

#[tokio::test]
async fn an_admin_s_grants_are_paged_by_id_with_their_method() {
    let setup = setup().await.unwrap();
    let (first, _) = granting(&setup).await.unwrap();
    let other = admin(&setup, "third@example.com").await.unwrap();
    let rows = usize::from(database::queries::admin_user_permissions::PAGE_ROWS.get());
    for _ in 0..rows {
        let id = grant(&setup, other.id, LIST, first.id, None).await.unwrap();
        revoke(&setup, id, first.id).await.unwrap();
    }
    grant(&setup, other.id, GRANT, first.id, None).await.unwrap();

    let paged = setup.database.read(async move |connection| {
        let page =
            database::queries::admin_user_permissions::list_granted_to(connection, other.id, None)
                .await?;
        let last = page.more_after().map(|grant| *grant.id);
        let rest =
            database::queries::admin_user_permissions::list_granted_to(connection, other.id, last);
        Ok((page, last, rest.await?))
    });
    let (page, last, rest) = paged.await.unwrap();

    assert_eq!(page.rows().len(), rows);
    assert!(page.rows().iter().all(|grant| grant.method == LIST));
    assert!(page.rows().iter().all(|grant| grant.revocation.map(|by| by.by) == Some(first.id)));
    assert_eq!(last, page.rows().last().map(|grant| *grant.id));
    let [granted] = rest.rows() else {
        panic!("{} grants after the page", rest.rows().len());
    };
    assert_eq!(granted.method, GRANT);
    let never = database::queries::admin_user_permissions::Expiry::Never;
    assert_eq!(
        granted.granter,
        database::queries::admin_user_permissions::Granter::Admin { by: first.id, expiry: never }
    );
    assert_eq!(granted.revocation, None);
    assert_eq!(rest.more_after(), None);
}

#[test]
fn a_permission_method_is_named_by_one_of_its_names_and_by_nothing_else() {
    for method in database::queries::admin_user_permissions::PermissionMethod::ALL {
        let named =
            database::queries::admin_user_permissions::PermissionMethod::named(method.name());
        assert_eq!(named, Some(method));
    }
    for name in ["SignIn", "Nothing", "", "ListCron", "ListCronss", "listCrons"] {
        let named = database::queries::admin_user_permissions::PermissionMethod::named(name);
        assert_eq!(named, None, "{name}");
    }
}
