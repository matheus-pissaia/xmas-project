use crate::Run as _;
use diesel::expression::SelectableHelper as _;
use diesel::expression_methods::BoolExpressionMethods as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;
use std::io::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::ClientAddress)]
pub struct ClientAddress(std::net::IpAddr);

impl From<std::net::IpAddr> for ClientAddress {
    fn from(address: std::net::IpAddr) -> Self {
        let address = address.to_canonical();
        if let std::net::IpAddr::V6(v6) = address {
            assert!(v6.to_ipv4_mapped().is_none(), "{address}: a canonical address isn't mapped");
        }
        Self(address)
    }
}

impl ClientAddress {
    #[must_use]
    pub const fn get(self) -> std::net::IpAddr {
        self.0
    }
}

const PGSQL_AF_INET: u8 = 2;

const PGSQL_AF_INET6: u8 = 3;

const NOT_CIDR: u8 = 0;

impl diesel::serialize::ToSql<crate::schema::sql_types::ClientAddress, diesel::pg::Pg>
    for ClientAddress
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        match self.0 {
            std::net::IpAddr::V4(address) => {
                out.write_all(&[PGSQL_AF_INET, 32, NOT_CIDR, 4])?;
                out.write_all(&address.octets())?;
            },
            std::net::IpAddr::V6(address) => {
                out.write_all(&[PGSQL_AF_INET6, 128, NOT_CIDR, 16])?;
                out.write_all(&address.octets())?;
            },
        }
        Ok(diesel::serialize::IsNull::No)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::AdminAuthKind)]
enum Kind {
    SignIn,
    ChangePassword,
    ConfirmTotp,
    RemoveTotp,
    GrantPermission,
    RevokePermission,
    AddPasskey,
    RemovePasskey,
}

impl diesel::serialize::ToSql<crate::schema::sql_types::AdminAuthKind, diesel::pg::Pg> for Kind {
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        let label = match self {
            Self::SignIn => "sign_in",
            Self::ChangePassword => "change_password",
            Self::ConfirmTotp => "confirm_totp",
            Self::RemoveTotp => "remove_totp",
            Self::GrantPermission => "grant_permission",
            Self::RevokePermission => "revoke_permission",
            Self::AddPasskey => "add_passkey",
            Self::RemovePasskey => "remove_passkey",
        };
        out.write_all(label.as_bytes())?;
        Ok(diesel::serialize::IsNull::No)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Password,
    PasswordAndTotp,
    PasswordAndRecoveryCode,
}

impl Method {
    const fn stored(self) -> StoredMethod {
        match self {
            Self::Password => StoredMethod::Password,
            Self::PasswordAndTotp => StoredMethod::PasswordAndTotp,
            Self::PasswordAndRecoveryCode => StoredMethod::PasswordAndRecoveryCode,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
#[diesel(sql_type = crate::schema::sql_types::AdminAuthMethod)]
enum StoredMethod {
    Password,
    PasswordAndTotp,
    PasswordAndRecoveryCode,
    Passkey,
}

impl diesel::serialize::ToSql<crate::schema::sql_types::AdminAuthMethod, diesel::pg::Pg>
    for StoredMethod
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        let label = match self {
            Self::Password => "password",
            Self::PasswordAndTotp => "password_and_totp",
            Self::PasswordAndRecoveryCode => "password_and_recovery_code",
            Self::Passkey => "passkey",
        };
        out.write_all(label.as_bytes())?;
        Ok(diesel::serialize::IsNull::No)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passed {
    NotAsked,
    Matched(crate::queries::admin_user_totps::Spend),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignIn {
    Succeeded(Passed),
    WrongPassword,
    WrongSecondFactor,
    MissingSecondFactor,
    LockedOut,
    Deactivated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshSignIn {
    Succeeded(Passed),
    WrongPassword,
    WrongSecondFactor,
    MissingSecondFactor,
    LockedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshFailed {
    WrongPassword,
    WrongSecondFactor,
    MissingSecondFactor,
    LockedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUp {
    RemoveTotp,
    GrantPermission,
    RevokePermission,
    AddPasskey,
    RemovePasskey,
}

impl StepUp {
    const fn kind(self) -> Kind {
        match self {
            Self::RemoveTotp => Kind::RemoveTotp,
            Self::GrantPermission => Kind::GrantPermission,
            Self::RevokePermission => Kind::RevokePermission,
            Self::AddPasskey => Kind::AddPasskey,
            Self::RemovePasskey => Kind::RemovePasskey,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyUse {
    SignIn,
    StepUp(StepUp),
}

impl PasskeyUse {
    const fn kind(self) -> Kind {
        match self {
            Self::SignIn => Kind::SignIn,
            Self::StepUp(step_up) => step_up.kind(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasskeyAttempt {
    kind: Kind,
    stored: sealed::StoredOutcome,
    passkey_id: Option<crate::types::AdminPasskeyId>,
}

impl PasskeyAttempt {
    #[must_use]
    pub const fn succeeded(used: PasskeyUse, passkey_id: crate::types::AdminPasskeyId) -> Self {
        Self {
            kind: used.kind(),
            stored: sealed::StoredOutcome::Succeeded,
            passkey_id: Some(passkey_id),
        }
    }

    #[must_use]
    pub const fn wrong(used: PasskeyUse, found: Option<crate::types::AdminPasskeyId>) -> Self {
        Self { kind: used.kind(), stored: sealed::StoredOutcome::WrongPasskey, passkey_id: found }
    }

    #[must_use]
    pub const fn deactivated() -> Self {
        Self { kind: Kind::SignIn, stored: sealed::StoredOutcome::Deactivated, passkey_id: None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    Succeeded(totp::Step),
    WrongPassword,
    WrongCode,
    LockedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt<Outcome> {
    kind: Kind,
    method: Method,
    outcome: Outcome,
}

mod sealed {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::expression::AsExpression)]
    #[diesel(sql_type = crate::schema::sql_types::AdminAuthOutcome)]
    pub enum StoredOutcome {
        Succeeded,
        WrongPassword,
        WrongSecondFactor,
        MissingSecondFactor,
        WrongPasskey,
        LockedOut,
        Deactivated,
        NoAdmin,
    }

    pub trait Stored: Copy {
        fn stored(self) -> StoredOutcome;
    }
}

pub trait Recorded: sealed::Stored {}

impl<Outcome: sealed::Stored> Recorded for Outcome {}

impl sealed::Stored for SignIn {
    fn stored(self) -> sealed::StoredOutcome {
        match self {
            Self::Succeeded(_) => sealed::StoredOutcome::Succeeded,
            Self::WrongPassword => sealed::StoredOutcome::WrongPassword,
            Self::WrongSecondFactor => sealed::StoredOutcome::WrongSecondFactor,
            Self::MissingSecondFactor => sealed::StoredOutcome::MissingSecondFactor,
            Self::LockedOut => sealed::StoredOutcome::LockedOut,
            Self::Deactivated => sealed::StoredOutcome::Deactivated,
        }
    }
}

impl sealed::Stored for FreshSignIn {
    fn stored(self) -> sealed::StoredOutcome {
        match self {
            Self::Succeeded(_) => sealed::StoredOutcome::Succeeded,
            Self::WrongPassword => sealed::StoredOutcome::WrongPassword,
            Self::WrongSecondFactor => sealed::StoredOutcome::WrongSecondFactor,
            Self::MissingSecondFactor => sealed::StoredOutcome::MissingSecondFactor,
            Self::LockedOut => sealed::StoredOutcome::LockedOut,
        }
    }
}

impl sealed::Stored for Passed {
    fn stored(self) -> sealed::StoredOutcome {
        sealed::StoredOutcome::Succeeded
    }
}

impl sealed::Stored for FreshFailed {
    fn stored(self) -> sealed::StoredOutcome {
        match self {
            Self::WrongPassword => sealed::StoredOutcome::WrongPassword,
            Self::WrongSecondFactor => sealed::StoredOutcome::WrongSecondFactor,
            Self::MissingSecondFactor => sealed::StoredOutcome::MissingSecondFactor,
            Self::LockedOut => sealed::StoredOutcome::LockedOut,
        }
    }
}

impl sealed::Stored for Confirmation {
    fn stored(self) -> sealed::StoredOutcome {
        match self {
            Self::Succeeded(_) => sealed::StoredOutcome::Succeeded,
            Self::WrongPassword => sealed::StoredOutcome::WrongPassword,
            Self::WrongCode => sealed::StoredOutcome::WrongSecondFactor,
            Self::LockedOut => sealed::StoredOutcome::LockedOut,
        }
    }
}

impl<Outcome: Copy> Attempt<Outcome> {
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }
}

impl Attempt<SignIn> {
    #[must_use]
    pub const fn sign_in(gate: Gate, password: PasswordCheck, second: SecondFactor) -> Self {
        let outcome = match gate {
            Gate::Deactivated => SignIn::Deactivated,
            Gate::Active(gate) => match fresh_sign_in(gate, password, second) {
                FreshSignIn::Succeeded(passed) => SignIn::Succeeded(passed),
                FreshSignIn::WrongPassword => SignIn::WrongPassword,
                FreshSignIn::WrongSecondFactor => SignIn::WrongSecondFactor,
                FreshSignIn::MissingSecondFactor => SignIn::MissingSecondFactor,
                FreshSignIn::LockedOut => SignIn::LockedOut,
            },
        };
        Self { kind: Kind::SignIn, method: second.method(), outcome }
    }
}

impl Attempt<FreshSignIn> {
    #[must_use]
    pub const fn change_password(
        gate: ActiveGate,
        password: PasswordCheck,
        second: SecondFactor,
    ) -> Self {
        Self::fresh(Kind::ChangePassword, gate, password, second)
    }

    #[must_use]
    pub const fn step_up(
        step_up: StepUp,
        gate: ActiveGate,
        password: PasswordCheck,
        second: SecondFactor,
    ) -> Self {
        Self::fresh(step_up.kind(), gate, password, second)
    }

    const fn fresh(
        kind: Kind,
        gate: ActiveGate,
        password: PasswordCheck,
        second: SecondFactor,
    ) -> Self {
        let outcome = fresh_sign_in(gate, password, second);
        Self { kind, method: second.method(), outcome }
    }

    pub const fn judged(self) -> Result<Attempt<Passed>, Attempt<FreshFailed>> {
        let Self { kind, method, outcome } = self;
        let failed = match outcome {
            FreshSignIn::Succeeded(passed) => {
                return Ok(Attempt { kind, method, outcome: passed });
            },
            FreshSignIn::WrongPassword => FreshFailed::WrongPassword,
            FreshSignIn::WrongSecondFactor => FreshFailed::WrongSecondFactor,
            FreshSignIn::MissingSecondFactor => FreshFailed::MissingSecondFactor,
            FreshSignIn::LockedOut => FreshFailed::LockedOut,
        };
        Err(Attempt { kind, method, outcome: failed })
    }
}

impl Attempt<Confirmation> {
    #[must_use]
    pub const fn confirm_totp(
        gate: ActiveGate,
        password: PasswordCheck,
        matched: Option<totp::Step>,
    ) -> Self {
        let outcome = match (gate, password, matched) {
            (ActiveGate::LockedOut, _, _) => Confirmation::LockedOut,
            (ActiveGate::Open, PasswordCheck::Wrong, _) => Confirmation::WrongPassword,
            (ActiveGate::Open, PasswordCheck::Matches, Some(step)) => Confirmation::Succeeded(step),
            (ActiveGate::Open, PasswordCheck::Matches, None) => Confirmation::WrongCode,
        };
        Self { kind: Kind::ConfirmTotp, method: Method::PasswordAndTotp, outcome }
    }
}

impl diesel::serialize::ToSql<crate::schema::sql_types::AdminAuthOutcome, diesel::pg::Pg>
    for sealed::StoredOutcome
{
    fn to_sql<'bytes>(
        &'bytes self,
        out: &mut diesel::serialize::Output<'bytes, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        let label = match self {
            Self::Succeeded => "succeeded",
            Self::WrongPassword => "wrong_password",
            Self::WrongSecondFactor => "wrong_second_factor",
            Self::MissingSecondFactor => "missing_second_factor",
            Self::WrongPasskey => "wrong_passkey",
            Self::LockedOut => "locked_out",
            Self::Deactivated => "deactivated",
            Self::NoAdmin => "no_admin",
        };
        out.write_all(label.as_bytes())?;
        Ok(diesel::serialize::IsNull::No)
    }
}

pub const FAILURES_TO_LOCK_OUT: u16 = 5;

pub const LOCKOUT_FIRST: std::time::Duration = std::time::Duration::from_mins(1);

pub const LOCKOUT_MAX: std::time::Duration = std::time::Duration::from_hours(1);

const FAILURES_READ_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(11).unwrap();

const _: () = {
    let doublings = FAILURES_READ_MAX.get() - FAILURES_TO_LOCK_OUT;
    assert!(LOCKOUT_FIRST.as_secs() << doublings >= LOCKOUT_MAX.as_secs());
    assert!(LOCKOUT_FIRST.as_secs() << (doublings - 1) < LOCKOUT_MAX.as_secs());
};

fn lockout(failures: usize) -> Option<std::time::Duration> {
    let failures = u16::try_from(failures).unwrap_or_else(|_| unreachable!());
    assert!(failures <= FAILURES_READ_MAX.get(), "{failures} failures");
    let doublings = failures.checked_sub(FAILURES_TO_LOCK_OUT)?;
    Some((LOCKOUT_FIRST * 2_u32.pow(u32::from(doublings))).min(LOCKOUT_MAX))
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = crate::schema::admin_user_auth_attempts, check_for_backend(diesel::pg::Pg))]
struct Counted {
    #[diesel(
        select_expression = crate::schema::admin_user_auth_attempts::outcome
            .eq(sealed::StoredOutcome::Succeeded),
        select_expression_type = diesel::dsl::Eq<
            crate::schema::admin_user_auth_attempts::outcome,
            sealed::StoredOutcome,
        >,
    )]
    succeeded: bool,
    at: time::OffsetDateTime,
}

pub async fn locked_until(
    connection: &mut crate::ReadConnection<'_>,
    admin_user_id: Option<crate::types::AdminUserId>,
) -> Result<Option<time::OffsetDateTime>, crate::Error> {
    let Some(admin_user_id) = admin_user_id else {
        return Ok(None);
    };
    let succeeded =
        crate::schema::admin_user_auth_attempts::outcome.eq(sealed::StoredOutcome::Succeeded);
    let failed = crate::schema::admin_user_auth_attempts::outcome.eq_any([
        sealed::StoredOutcome::WrongPassword,
        sealed::StoredOutcome::WrongSecondFactor,
        sealed::StoredOutcome::MissingSecondFactor,
    ]);
    let without_a_passkey =
        crate::schema::admin_user_auth_attempts::method.ne(StoredMethod::Passkey);
    let counted = crate::schema::admin_user_auth_attempts::table
        .filter(crate::schema::admin_user_auth_attempts::admin_user_id.eq(admin_user_id))
        .filter(failed.or(succeeded.and(without_a_passkey)))
        .order(crate::schema::admin_user_auth_attempts::id.desc())
        .select(Counted::as_select());
    let latest: crate::Page<Counted> = counted.load_page(connection, FAILURES_READ_MAX).await?;
    let failures = latest.rows().iter().take_while(|attempt| !attempt.succeeded).count();
    let Some(lockout) = lockout(failures) else {
        return Ok(None);
    };
    Ok(Some(latest.rows()[0].at + lockout))
}

pub struct ForSignIn {
    pub admin: Option<crate::queries::admin_users::Admin>,
    pub locked_until: Option<time::OffsetDateTime>,
    pub totp: Option<crate::queries::admin_user_totps::Totp>,
}

pub async fn find_for_sign_in(
    connection: &mut crate::ReadConnection<'_>,
    email_blind_index: &crate::queries::admin_users::EmailBlindIndex,
) -> Result<ForSignIn, crate::Error> {
    let admin =
        crate::queries::admin_users::find_by_email_blind_index(connection, email_blind_index)
            .await?;
    let id = admin.as_ref().map(|admin| admin.id);
    let locked_until = locked_until(connection, id).await?;
    let totp = crate::queries::admin_user_totps::find_on(connection, id).await?;
    if admin.is_none() {
        assert_eq!(locked_until, None, "an email of no admin is locked out of nothing");
        assert!(totp.is_none(), "an email of no admin has no TOTP");
    }
    Ok(ForSignIn { admin, locked_until, totp })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveGate {
    Open,
    LockedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Active(ActiveGate),
    Deactivated,
}

#[must_use]
pub fn active_gate(
    locked_until: Option<time::OffsetDateTime>,
    now: crate::TransactionAt,
) -> ActiveGate {
    if locked_until.is_some_and(|until| now.get() < until) {
        ActiveGate::LockedOut
    } else {
        ActiveGate::Open
    }
}

#[must_use]
pub fn gate(
    admin: &crate::queries::admin_users::Admin,
    locked_until: Option<time::OffsetDateTime>,
    now: crate::TransactionAt,
) -> Gate {
    if admin.deactivated_at.is_some() {
        return Gate::Deactivated;
    }
    Gate::Active(active_gate(locked_until, now))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Given {
    Totp,
    RecoveryCode,
}

impl Given {
    #[must_use]
    pub const fn method(self) -> Method {
        match self {
            Self::Totp => Method::PasswordAndTotp,
            Self::RecoveryCode => Method::PasswordAndRecoveryCode,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondFactor {
    NotAsked,
    Missing,
    Wrong(Given),
    Matched(crate::queries::admin_user_totps::Spend),
}

impl SecondFactor {
    const fn method(self) -> Method {
        match self {
            Self::NotAsked | Self::Missing => Method::Password,
            Self::Wrong(given) => given.method(),
            Self::Matched(crate::queries::admin_user_totps::Spend::Step(..)) => {
                Method::PasswordAndTotp
            },
            Self::Matched(crate::queries::admin_user_totps::Spend::RecoveryCode(..)) => {
                Method::PasswordAndRecoveryCode
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passkeys {
    None,
    Live,
}

impl SecondFactor {
    #[must_use]
    pub const fn asked_with(self, passkeys: Passkeys) -> Self {
        match (self, passkeys) {
            (Self::NotAsked, Passkeys::Live) => Self::Missing,
            (second, Passkeys::None | Passkeys::Live) => second,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordCheck {
    Matches,
    Wrong,
}

impl From<&password::Verified> for PasswordCheck {
    fn from(verified: &password::Verified) -> Self {
        match verified {
            password::Verified::Current | password::Verified::Weaker(_) => Self::Matches,
            password::Verified::Wrong => Self::Wrong,
        }
    }
}

const fn fresh_sign_in(
    gate: ActiveGate,
    password: PasswordCheck,
    second: SecondFactor,
) -> FreshSignIn {
    match (gate, password, second) {
        (ActiveGate::LockedOut, _, _) => FreshSignIn::LockedOut,
        (ActiveGate::Open, PasswordCheck::Wrong, _) => FreshSignIn::WrongPassword,
        (ActiveGate::Open, PasswordCheck::Matches, SecondFactor::NotAsked) => {
            FreshSignIn::Succeeded(Passed::NotAsked)
        },
        (ActiveGate::Open, PasswordCheck::Matches, SecondFactor::Matched(spend)) => {
            FreshSignIn::Succeeded(Passed::Matched(spend))
        },
        (ActiveGate::Open, PasswordCheck::Matches, SecondFactor::Missing) => {
            FreshSignIn::MissingSecondFactor
        },
        (ActiveGate::Open, PasswordCheck::Matches, SecondFactor::Wrong(_)) => {
            FreshSignIn::WrongSecondFactor
        },
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct RecordedSignIn {
    attempt_id: crate::types::AdminAuthAttemptId,
    admin_user_id: crate::types::AdminUserId,
    at: crate::TransactionAt,
}

impl RecordedSignIn {
    #[must_use]
    pub const fn attempt_id(&self) -> crate::types::AdminAuthAttemptId {
        self.attempt_id
    }

    #[must_use]
    pub const fn admin_user_id(&self) -> crate::types::AdminUserId {
        self.admin_user_id
    }

    #[must_use]
    pub const fn at(&self) -> crate::TransactionAt {
        self.at
    }
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum SignInRecorded {
    Succeeded { sign_in: RecordedSignIn, passed: Passed },
    Refused,
}

pub async fn record_sign_in(
    connection: &mut crate::WriteConnection<'_>,
    admin: &crate::queries::admin_users::Admin,
    locked_until: Option<time::OffsetDateTime>,
    password: PasswordCheck,
    second: SecondFactor,
    client_address: ClientAddress,
) -> Result<SignInRecorded, crate::Error> {
    let gate = gate(admin, locked_until, connection.now());
    let attempt = Attempt::sign_in(gate, password, second);
    let attempt_id = record(connection, admin.id, attempt, client_address).await?;
    Ok(match attempt.outcome() {
        SignIn::Succeeded(passed) => {
            assert_eq!(admin.deactivated_at, None, "a deactivated admin doesn't sign in");
            SignInRecorded::Succeeded {
                sign_in: RecordedSignIn {
                    attempt_id,
                    admin_user_id: admin.id,
                    at: connection.now(),
                },
                passed,
            }
        },
        SignIn::WrongPassword
        | SignIn::WrongSecondFactor
        | SignIn::MissingSecondFactor
        | SignIn::LockedOut
        | SignIn::Deactivated => SignInRecorded::Refused,
    })
}

pub async fn record_passkey_sign_in(
    connection: &mut crate::WriteConnection<'_>,
    admin: &crate::queries::admin_users::ActiveAdmin,
    passkey_id: crate::types::AdminPasskeyId,
    challenge: &webauthn::Challenge,
    client_address: ClientAddress,
) -> Result<RecordedSignIn, crate::Error> {
    let attempt = PasskeyAttempt::succeeded(PasskeyUse::SignIn, passkey_id);
    let attempt_id =
        record_passkey(connection, admin.id(), attempt, challenge, client_address).await?;
    Ok(RecordedSignIn { attempt_id, admin_user_id: admin.id(), at: connection.now() })
}

pub async fn record<Outcome: Recorded>(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    attempt: Attempt<Outcome>,
    client_address: ClientAddress,
) -> Result<crate::types::AdminAuthAttemptId, crate::Error> {
    let Attempt { kind, method, outcome } = attempt;
    let now = connection.now();
    diesel::insert_into(crate::schema::admin_user_auth_attempts::table)
        .values((
            crate::schema::admin_user_auth_attempts::admin_user_id.eq(admin_user_id),
            crate::schema::admin_user_auth_attempts::kind.eq(kind),
            crate::schema::admin_user_auth_attempts::method.eq(method.stored()),
            crate::schema::admin_user_auth_attempts::outcome.eq(sealed::Stored::stored(outcome)),
            crate::schema::admin_user_auth_attempts::client_address.eq(client_address),
            crate::schema::admin_user_auth_attempts::at.eq(now),
        ))
        .returning(crate::schema::admin_user_auth_attempts::id)
        .get_one(connection)
        .await
}

pub async fn record_of_no_admin(
    connection: &mut crate::WriteConnection<'_>,
    email_blind_index: &crate::queries::admin_users::EmailBlindIndex,
    method: Method,
    client_address: ClientAddress,
) -> Result<(), crate::Error> {
    let now = connection.now();
    diesel::insert_into(crate::schema::admin_user_auth_attempts::table)
        .values((
            crate::schema::admin_user_auth_attempts::email_blind_index
                .eq(crate::types::BlindIndex::from(email_blind_index)),
            crate::schema::admin_user_auth_attempts::kind.eq(Kind::SignIn),
            crate::schema::admin_user_auth_attempts::method.eq(method.stored()),
            crate::schema::admin_user_auth_attempts::outcome.eq(sealed::StoredOutcome::NoAdmin),
            crate::schema::admin_user_auth_attempts::client_address.eq(client_address),
            crate::schema::admin_user_auth_attempts::at.eq(now),
        ))
        .execute_one(connection)
        .await
}

pub async fn passkey_challenge_used(
    connection: &mut crate::ReadConnection<'_>,
    challenge: &webauthn::Challenge,
) -> Result<bool, crate::Error> {
    let stored = crate::queries::admin_passkey_challenges::Stored::from_challenge(challenge);
    let used = crate::schema::admin_user_auth_attempts::table
        .filter(crate::schema::admin_user_auth_attempts::passkey_challenge.eq(stored));
    diesel::select(diesel::dsl::exists(used)).load_one(connection).await
}

pub async fn record_passkey(
    connection: &mut crate::WriteConnection<'_>,
    admin_user_id: crate::types::AdminUserId,
    attempt: PasskeyAttempt,
    challenge: &webauthn::Challenge,
    client_address: ClientAddress,
) -> Result<crate::types::AdminAuthAttemptId, crate::Error> {
    let PasskeyAttempt { kind, stored: outcome, passkey_id } = attempt;
    let now = connection.now();
    let stored = crate::queries::admin_passkey_challenges::Stored::from_challenge(challenge);
    diesel::insert_into(crate::schema::admin_user_auth_attempts::table)
        .values((
            crate::schema::admin_user_auth_attempts::admin_user_id.eq(admin_user_id),
            crate::schema::admin_user_auth_attempts::kind.eq(kind),
            crate::schema::admin_user_auth_attempts::method.eq(StoredMethod::Passkey),
            crate::schema::admin_user_auth_attempts::outcome.eq(outcome),
            crate::schema::admin_user_auth_attempts::client_address.eq(client_address),
            crate::schema::admin_user_auth_attempts::at.eq(now),
            crate::schema::admin_user_auth_attempts::passkey_challenge.eq(stored),
            crate::schema::admin_user_auth_attempts::passkey_id.eq(passkey_id),
        ))
        .returning(crate::schema::admin_user_auth_attempts::id)
        .get_one(connection)
        .await
}

pub async fn record_passkey_sign_in_of_no_admin(
    connection: &mut crate::WriteConnection<'_>,
    challenge: &webauthn::Challenge,
    client_address: ClientAddress,
) -> Result<(), crate::Error> {
    let now = connection.now();
    let stored = crate::queries::admin_passkey_challenges::Stored::from_challenge(challenge);
    diesel::insert_into(crate::schema::admin_user_auth_attempts::table)
        .values((
            crate::schema::admin_user_auth_attempts::kind.eq(Kind::SignIn),
            crate::schema::admin_user_auth_attempts::method.eq(StoredMethod::Passkey),
            crate::schema::admin_user_auth_attempts::outcome.eq(sealed::StoredOutcome::NoAdmin),
            crate::schema::admin_user_auth_attempts::client_address.eq(client_address),
            crate::schema::admin_user_auth_attempts::at.eq(now),
            crate::schema::admin_user_auth_attempts::passkey_challenge.eq(stored),
        ))
        .execute_one(connection)
        .await
}
