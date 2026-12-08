use base64::Engine as _;

pub const TOKEN_TEXT_BYTES: usize = 43;

const _: () =
    assert!(TOKEN_TEXT_BYTES == (database::queries::admin_sessions::TOKEN_BYTES * 4).div_ceil(3));

type TokenBytes = [u8; database::queries::admin_sessions::TOKEN_BYTES];

pub struct Token(Box<zeroize::Zeroizing<TokenBytes>>);

impl zeroize::ZeroizeOnDrop for Token {}

const _: fn(&Token) = |token| wipes(&*token.0);
const _: () = assert!(size_of::<Token>() == size_of::<usize>());

const fn wipes<T: zeroize::ZeroizeOnDrop>(_: &T) {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAToken;

impl std::fmt::Display for NotAToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "a session token is {TOKEN_TEXT_BYTES} characters of unpadded base64url")
    }
}

impl std::error::Error for NotAToken {}

impl Token {
    pub(crate) fn generate() -> Result<Self, getrandom::Error> {
        let mut bytes = Box::new(zeroize::Zeroizing::new([0; _]));
        getrandom::fill(&mut **bytes)?;
        Ok(Self(bytes))
    }

    pub fn from_text(text: &str) -> Result<Self, NotAToken> {
        if text.len() != TOKEN_TEXT_BYTES {
            return Err(NotAToken);
        }
        let mut bytes = Box::new(zeroize::Zeroizing::new([0; _]));
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode_slice(text, &mut **bytes)
            .map_err(|_| NotAToken)?;
        assert_eq!(
            decoded,
            database::queries::admin_sessions::TOKEN_BYTES,
            "a token's text is whole"
        );
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn to_text(&self) -> zeroize::Zeroizing<String> {
        let mut text = zeroize::Zeroizing::new(String::with_capacity(TOKEN_TEXT_BYTES));
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode_string(self.0.as_slice(), &mut text);
        assert_eq!(text.len(), TOKEN_TEXT_BYTES);
        assert_eq!(text.capacity(), TOKEN_TEXT_BYTES);
        text
    }

    pub(crate) fn digest(&self) -> database::queries::admin_sessions::TokenDigest {
        database::queries::admin_sessions::TokenDigest::digest(&self.0)
    }
}

#[derive(Debug)]
pub enum Error {
    Database(database::Error),
    Busy(password::Busy),
    Hash(password::HashError),
    HashCancelled(tokio::task::JoinError),
    Verify(password::VerifyError),
    NoRandomness(getrandom::Error),
    Generate(totp::GenerateError),
    Seal(seal::SealError),
    Open(seal::OpenError),
    NotAnEmail(crate::admins::EmailError),
    TagNotEmail,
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
            Self::Busy(error) => write!(formatter, "an admin's password wasn't checked: {error}"),
            Self::Hash(error) => write!(formatter, "an admin's password didn't hash: {error}"),
            Self::HashCancelled(error) => {
                write!(formatter, "an admin's password check was cancelled: {error}")
            },
            Self::Verify(error) => write!(formatter, "an admin's password wasn't checked: {error}"),
            Self::NoRandomness(error) => {
                write!(formatter, "the OS's RNG gave no session token: {error}")
            },
            Self::Generate(error) => error.fmt(formatter),
            Self::Seal(error) => write!(formatter, "an admin's TOTP secret didn't seal: {error}"),
            Self::Open(error) => write!(formatter, "an admin's sealed value didn't open: {error}"),
            Self::NotAnEmail(error) => {
                write!(formatter, "an admin's email opened to text that isn't one: {error}")
            },
            Self::TagNotEmail => {
                formatter.write_str("an admin's email_blind_index isn't the tag of its email")
            },
        }
    }
}

impl std::error::Error for Error {}

pub struct SignedIn {
    pub token: Token,
    pub password_must_change: bool,
}

#[must_use]
pub enum SignInOutcome {
    SignedIn(SignedIn),
    Refused,
}

pub(crate) fn password_must_change(
    password: &database::queries::admin_user_passwords::Password,
) -> bool {
    password.source == database::queries::admin_user_passwords::Source::Issued
}

struct SignInFound {
    email: database::queries::admin_users::StoredEmail,
    hash: database::queries::admin_user_passwords::StoredHash,
    may_sign_in: bool,
}

struct Found {
    hash: database::queries::admin_user_passwords::StoredHash,
    may_sign_in: bool,
}

enum Checked {
    NoAdmin {
        second: crate::admin_totp::Second,
    },
    Wrong {
        hash: database::queries::admin_user_passwords::StoredHash,
        second: crate::admin_totp::Second,
    },
    Matches {
        hash: database::queries::admin_user_passwords::StoredHash,
        rehashed: Option<password::Rehashed>,
        second: crate::admin_totp::Second,
    },
}

impl Checked {
    const fn second(&self) -> &crate::admin_totp::Second {
        match self {
            Self::NoAdmin { second }
            | Self::Wrong { second, .. }
            | Self::Matches { second, .. } => second,
        }
    }
}

fn wants_rehash(verified: &password::Verified, may_sign_in: bool) -> bool {
    may_sign_in && matches!(verified, password::Verified::Weaker(_))
}

pub async fn sign_in(
    database: &database::Pool,
    hasher: &password::Hasher,
    cipher: &impl seal::Open,
    indexes: &blind_index::Indexes,
    email: &crate::admins::Email,
    password: password::Password,
    offered: crate::admin_totp::Offered,
    client_address: database::queries::admin_user_auth_attempts::ClientAddress,
) -> Result<SignInOutcome, Error> {
    let slot = hasher.slot().map_err(Error::Busy)?;
    let factor = crate::admin_totp::Factor::blind_indexed(offered, indexes);
    let tag = || email.blind_index(indexes);
    let read_tag = tag();
    let expected_tag = database::types::BlindIndex::from(&read_tag);
    let found = database
        .read(async move |connection| {
            let found = database::queries::admin_user_auth_attempts::find_for_sign_in(
                connection, &read_tag,
            )
            .await?;
            let now = connection.now();
            let admin = found.admin.map(|admin| {
                let gate = database::queries::admin_user_auth_attempts::gate(
                    &admin,
                    found.locked_until,
                    now,
                );
                let open = database::queries::admin_user_auth_attempts::ActiveGate::Open;
                let may_sign_in =
                    gate == database::queries::admin_user_auth_attempts::Gate::Active(open);
                SignInFound { email: admin.email, hash: admin.password.hash, may_sign_in }
            });
            Ok((admin, found.totp))
        })
        .await?;
    let (found, totp) = found;
    let verified = crate::admins::off_the_workers(move || {
        let Some(found) = found else {
            drop(slot.refuse(password));
            return Ok(None);
        };
        let verified = slot.verify(password, found.hash.as_str());
        verified.map(|verified| Some((found, verified)))
    })
    .await
    .map_err(hash_cancelled)?;
    let verified = verified.map_err(Error::Verify)?;
    if let Some((found, _)) = &verified {
        assert!(
            found.email.email_blind_index == expected_tag,
            "a found admin has the email's blind index"
        );
        drop(crate::admins::open_email(cipher, indexes, &found.email)?);
    }
    let method = match factor {
        crate::admin_totp::Factor::Nothing => {
            database::queries::admin_user_auth_attempts::Method::Password
        },
        crate::admin_totp::Factor::Totp(_) => {
            database::queries::admin_user_auth_attempts::Method::PasswordAndTotp
        },
        crate::admin_totp::Factor::RecoveryCode(_) => {
            database::queries::admin_user_auth_attempts::Method::PasswordAndRecoveryCode
        },
    };
    let checked = match verified {
        None => {
            let wrong = database::queries::admin_user_auth_attempts::PasswordCheck::Wrong;
            let second = crate::admin_totp::open_for(cipher, totp.as_ref(), factor, wrong)
                .map_err(Error::Open)?;
            Checked::NoAdmin { second }
        },
        Some((found, password::Verified::Wrong)) => {
            let wrong = database::queries::admin_user_auth_attempts::PasswordCheck::Wrong;
            let second = crate::admin_totp::open_for(cipher, totp.as_ref(), factor, wrong)
                .map_err(Error::Open)?;
            Checked::Wrong { hash: found.hash, second }
        },
        Some((found, verified)) => {
            let matches = database::queries::admin_user_auth_attempts::PasswordCheck::Matches;
            let second = crate::admin_totp::open_for(cipher, totp.as_ref(), factor, matches)
                .map_err(Error::Open)?;
            let rehashed = if wants_rehash(&verified, found.may_sign_in) {
                let password::Verified::Weaker(weaker) = verified else {
                    unreachable!("only a password that matched a weaker hash is hashed again");
                };
                match hasher.slot() {
                    Ok(slot) => {
                        let made = crate::admins::off_the_workers(move || slot.rehash(weaker))
                            .await
                            .map_err(hash_cancelled)?;
                        Some(made.map_err(Error::Hash)?)
                    },
                    Err(password::Busy) => None,
                }
            } else {
                None
            };
            Checked::Matches { hash: found.hash, rehashed, second }
        },
    };
    let token = Token::generate().map_err(Error::NoRandomness)?;
    let digest = token.digest();
    let write_tag = tag();
    let signed_in = database.write(async move |connection| {
        record_sign_in(connection, &write_tag, &checked, method, &digest, client_address).await
    });
    let outcome = match signed_in.await? {
        std::ops::ControlFlow::Continue(password_must_change) => {
            SignInOutcome::SignedIn(SignedIn { token, password_must_change })
        },
        std::ops::ControlFlow::Break(()) => SignInOutcome::Refused,
    };
    Ok(outcome)
}

async fn record_sign_in(
    connection: &mut database::WriteConnection<'_>,
    tag: &database::queries::admin_users::EmailBlindIndex,
    checked: &Checked,
    method: database::queries::admin_user_auth_attempts::Method,
    digest: &database::queries::admin_sessions::TokenDigest,
    client_address: database::queries::admin_user_auth_attempts::ClientAddress,
) -> Result<std::ops::ControlFlow<(), bool>, database::Error> {
    let database::queries::admin_user_auth_attempts::ForSignIn { admin, locked_until, totp } =
        database::queries::admin_user_auth_attempts::find_for_sign_in(connection, tag).await?;
    let factor_check = match crate::admin_totp::pair_as_now(checked.second(), totp) {
        Ok(paired) => {
            let password = paired.password();
            let second = crate::admin_totp::check_second_factor(connection, &paired).await?;
            Ok((password, second))
        },
        Err(changed) => Err(changed),
    };
    let passkeys =
        crate::admin_passkeys::passkeys_of_found(connection, admin.as_ref().map(|admin| admin.id));
    let passkeys = passkeys.await?;
    let Some(admin) = admin else {
        database::queries::admin_user_auth_attempts::record_of_no_admin(
            connection,
            tag,
            method,
            client_address,
        )
        .await?;
        return Ok(std::ops::ControlFlow::Break(()));
    };
    let (hash_read, rehashed) = match checked {
        Checked::NoAdmin { .. } => return Ok(std::ops::ControlFlow::Break(())),
        Checked::Wrong { hash, .. } => (hash, None),
        Checked::Matches { hash, rehashed, .. } => (hash, rehashed.as_ref()),
    };
    if admin.password.hash != *hash_read {
        return Ok(std::ops::ControlFlow::Break(()));
    }
    let Ok((password, second)) = factor_check else {
        return Ok(std::ops::ControlFlow::Break(()));
    };
    let second = second.asked_with(passkeys);
    let recorded = database::queries::admin_user_auth_attempts::record_sign_in(
        connection,
        &admin,
        locked_until,
        password,
        second,
        client_address,
    )
    .await?;
    match recorded {
        database::queries::admin_user_auth_attempts::SignInRecorded::Succeeded {
            sign_in,
            passed,
        } => {
            crate::admin_totp::spend(connection, passed, sign_in.attempt_id()).await?;
            if let Some(hash) = rehashed {
                database::queries::admin_user_passwords::rehash(connection, admin.id, hash).await?;
            }
            open_session(connection, sign_in, digest).await?;
            Ok(std::ops::ControlFlow::Continue(password_must_change(&admin.password)))
        },
        database::queries::admin_user_auth_attempts::SignInRecorded::Refused => {
            Ok(std::ops::ControlFlow::Break(()))
        },
    }
}

pub(crate) async fn open_session(
    connection: &mut database::WriteConnection<'_>,
    sign_in: database::queries::admin_user_auth_attempts::RecordedSignIn,
    digest: &database::queries::admin_sessions::TokenDigest,
) -> Result<(), database::Error> {
    let replaced = database::queries::admin_sessions::End::Replaced;
    database::queries::admin_sessions::end_of(connection, sign_in.admin_user_id(), replaced)
        .await?;
    database::queries::admin_sessions::create(connection, sign_in, digest).await?;
    Ok(())
}

pub(crate) fn hash_cancelled(error: crate::admins::Cancelled) -> Error {
    Error::HashCancelled(error.0)
}

#[derive(Debug)]
pub struct FullSession {
    public_id: database::types::Uuidv7,
}

impl FullSession {
    #[must_use]
    pub const fn public_id(&self) -> database::types::Uuidv7 {
        self.public_id
    }
}

#[derive(Debug)]
#[must_use]
pub enum AuthenticateOutcome {
    Full(FullSession),
    MustChangePassword,
    NoSession,
}

impl AuthenticateOutcome {
    fn from_admin(admin: &database::queries::admin_users::ActiveAdmin) -> Self {
        if password_must_change(admin.password()) {
            Self::MustChangePassword
        } else {
            Self::Full(FullSession { public_id: admin.public_id() })
        }
    }
}

pub(crate) struct OpenSession {
    id: database::types::AdminSessionId,
    admin: database::queries::admin_users::ActiveAdmin,
    last_seen_due: bool,
}

impl OpenSession {
    pub(crate) const fn id(&self) -> database::types::AdminSessionId {
        self.id
    }

    pub(crate) const fn admin(&self) -> &database::queries::admin_users::ActiveAdmin {
        &self.admin
    }

    pub(crate) const fn last_seen_due(&self) -> bool {
        self.last_seen_due
    }

    pub(crate) fn into_admin(self) -> database::queries::admin_users::ActiveAdmin {
        self.admin
    }
}

pub(crate) enum Lookup {
    NoSession,
    Ends(database::types::AdminSessionId, database::queries::admin_sessions::Timeout),
    Open(OpenSession),
}

pub(crate) async fn look_up(
    connection: &mut database::ReadConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
) -> Result<Lookup, database::Error> {
    let Some(session) =
        database::queries::admin_sessions::find_by_token(connection, digest).await?
    else {
        return Ok(Lookup::NoSession);
    };
    let now = connection.now();
    if let Some(timeout) = session.timed_out(now) {
        return Ok(Lookup::Ends(session.id(), timeout));
    }
    let admin =
        database::queries::admin_users::find_active(connection, session.admin_user_id()).await?;
    Ok(Lookup::Open(OpenSession {
        id: session.id(),
        admin,
        last_seen_due: session.last_seen_due(now),
    }))
}

pub(crate) enum Seen {
    NoSession,
    Ended(database::types::AdminSessionId),
    Open(OpenSession),
}

pub(crate) async fn seen(
    connection: &mut database::WriteConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
) -> Result<Seen, database::Error> {
    match look_up(connection, digest).await? {
        Lookup::NoSession => Ok(Seen::NoSession),
        Lookup::Ends(session_id, timeout) => {
            database::queries::admin_sessions::end(connection, session_id, timeout.into()).await?;
            let found = database::queries::admin_sessions::find_by_token(connection, digest);
            assert!(found.await?.is_none(), "an ended session's token finds nothing");
            Ok(Seen::Ended(session_id))
        },
        Lookup::Open(open) => {
            if open.last_seen_due() {
                database::queries::admin_sessions::touch(connection, open.id()).await?;
            }
            Ok(Seen::Open(open))
        },
    }
}

pub(crate) async fn authenticated(
    connection: &mut database::WriteConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
) -> Result<Option<database::queries::admin_users::ActiveAdmin>, database::Error> {
    match seen(connection, digest).await? {
        Seen::NoSession | Seen::Ended(_) => Ok(None),
        Seen::Open(open) => Ok(Some(open.into_admin())),
    }
}

#[derive(Clone, Copy)]
pub(crate) enum FreshRefused {
    NoSession,
    MustChangePassword,
}

pub(crate) async fn fresh_session(
    connection: &mut database::WriteConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
) -> Result<
    std::ops::ControlFlow<FreshRefused, database::queries::admin_users::ActiveAdmin>,
    database::Error,
> {
    let Some(admin) = authenticated(connection, digest).await? else {
        return Ok(std::ops::ControlFlow::Break(FreshRefused::NoSession));
    };
    if password_must_change(admin.password()) {
        return Ok(std::ops::ControlFlow::Break(FreshRefused::MustChangePassword));
    }
    Ok(std::ops::ControlFlow::Continue(admin))
}

pub(crate) async fn gate(
    connection: &mut database::WriteConnection<'_>,
    admin: &database::queries::admin_users::ActiveAdmin,
) -> Result<database::queries::admin_user_auth_attempts::ActiveGate, database::Error> {
    let locked_until =
        database::queries::admin_user_auth_attempts::locked_until(connection, Some(admin.id()))
            .await?;
    Ok(database::queries::admin_user_auth_attempts::active_gate(locked_until, connection.now()))
}

pub(crate) async fn may_sign_in(
    connection: &mut database::WriteConnection<'_>,
    admin: &database::queries::admin_users::ActiveAdmin,
) -> Result<bool, database::Error> {
    let gate = gate(connection, admin).await?;
    Ok(gate == database::queries::admin_user_auth_attempts::ActiveGate::Open)
}

pub(crate) async fn verify<T: Send + 'static>(
    slot: password::Slot,
    password: password::Password,
    found: T,
    hash: fn(&T) -> &database::queries::admin_user_passwords::StoredHash,
) -> Result<(T, password::Verified), Error> {
    let (found, verified) = crate::admins::off_the_workers(move || {
        let verified = slot.verify(password, hash(&found).as_str());
        (found, verified)
    })
    .await
    .map_err(hash_cancelled)?;
    Ok((found, verified.map_err(Error::Verify)?))
}

enum Answer {
    Read(AuthenticateOutcome),
    Write,
}

pub async fn authenticate(
    database: &database::Pool,
    token: &Token,
) -> Result<AuthenticateOutcome, Error> {
    let digest = token.digest();
    let answer = database.read(async move |connection| {
        let answer = match look_up(connection, &digest).await? {
            Lookup::NoSession => Answer::Read(AuthenticateOutcome::NoSession),
            Lookup::Ends(..) => Answer::Write,
            Lookup::Open(open) => {
                if open.last_seen_due() {
                    Answer::Write
                } else {
                    Answer::Read(AuthenticateOutcome::from_admin(open.admin()))
                }
            },
        };
        Ok(answer)
    });
    match answer.await? {
        Answer::Read(outcome) => Ok(outcome),
        Answer::Write => {
            let digest = token.digest();
            let written = database.write(async move |connection| {
                let Some(admin) = authenticated(connection, &digest).await? else {
                    return Ok(AuthenticateOutcome::NoSession);
                };
                Ok(AuthenticateOutcome::from_admin(&admin))
            });
            Ok(written.await?)
        },
    }
}

#[derive(Debug, PartialEq)]
#[must_use]
pub enum SignOutOutcome {
    SignedOut,
    NoSession,
}

pub async fn sign_out(database: &database::Pool, token: &Token) -> Result<SignOutOutcome, Error> {
    let digest = token.digest();
    let signed_out =
        database.write(async move |connection| match look_up(connection, &digest).await? {
            Lookup::NoSession => Ok(SignOutOutcome::NoSession),
            Lookup::Ends(session_id, timeout) => {
                database::queries::admin_sessions::end(connection, session_id, timeout.into())
                    .await?;
                let found = database::queries::admin_sessions::find_by_token(connection, &digest);
                assert!(found.await?.is_none(), "an ended session's token finds nothing");
                Ok(SignOutOutcome::NoSession)
            },
            Lookup::Open(open) => {
                let end = database::queries::admin_sessions::End::SignedOut;
                database::queries::admin_sessions::end(connection, open.id(), end).await?;
                let found = database::queries::admin_sessions::find_by_token(connection, &digest);
                assert!(found.await?.is_none(), "a signed-out session's token finds nothing");
                Ok(SignOutOutcome::SignedOut)
            },
        });
    Ok(signed_out.await?)
}

#[must_use]
pub enum ChangePasswordOutcome {
    Changed,
    NoSession,
    WrongPassword,
    SamePassword,
    LockedOut,
    ChangedMeanwhile,
}

enum Change {
    WrongCurrent { second: crate::admin_totp::Second },
    To { hash: password::Hash, second: crate::admin_totp::Second },
}

impl Change {
    const fn second(&self) -> &crate::admin_totp::Second {
        match self {
            Self::WrongCurrent { second } | Self::To { second, .. } => second,
        }
    }
}

pub async fn change_password(
    database: &database::Pool,
    hasher: &password::Hasher,
    cipher: &impl seal::Open,
    indexes: &blind_index::Indexes,
    token: &Token,
    current: password::Password,
    offered: crate::admin_totp::Offered,
    new: password::Chosen,
    client_address: database::queries::admin_user_auth_attempts::ClientAddress,
) -> Result<ChangePasswordOutcome, Error> {
    if new.is(&current) {
        return Ok(ChangePasswordOutcome::SamePassword);
    }
    let factor = crate::admin_totp::Factor::blind_indexed(offered, indexes);
    let slot = hasher.slot().map_err(Error::Busy)?;
    let digest = token.digest();
    let found = database.write(async move |connection| {
        let Some(admin) = authenticated(connection, &digest).await? else {
            return Ok(std::ops::ControlFlow::Break(()));
        };
        let may_sign_in = may_sign_in(connection, &admin).await?;
        let totp =
            database::queries::admin_user_totps::find_on(connection, Some(admin.id())).await?;
        let found = Found { hash: admin.into_password().hash, may_sign_in };
        Ok(std::ops::ControlFlow::Continue((found, totp)))
    });
    let std::ops::ControlFlow::Continue((found, totp)) = found.await? else {
        return Ok(ChangePasswordOutcome::NoSession);
    };
    if !found.may_sign_in {
        return Ok(ChangePasswordOutcome::LockedOut);
    }
    let (found, verified, slot) = crate::admins::off_the_workers(move || {
        let (verified, slot) = slot.verify_and_keep(current, found.hash.as_str());
        (found, verified, slot)
    })
    .await
    .map_err(hash_cancelled)?;
    let verified = verified.map_err(Error::Verify)?;
    let change = match verified {
        password::Verified::Current | password::Verified::Weaker(_) => {
            let matches = database::queries::admin_user_auth_attempts::PasswordCheck::Matches;
            let second = crate::admin_totp::open_for(cipher, totp.as_ref(), factor, matches)
                .map_err(Error::Open)?;
            let made = crate::admins::off_the_workers(move || slot.hash(&new))
                .await
                .map_err(hash_cancelled)?;
            Change::To { hash: made.map_err(Error::Hash)?, second }
        },
        password::Verified::Wrong => {
            drop(slot);
            let wrong = database::queries::admin_user_auth_attempts::PasswordCheck::Wrong;
            let second = crate::admin_totp::open_for(cipher, totp.as_ref(), factor, wrong)
                .map_err(Error::Open)?;
            Change::WrongCurrent { second }
        },
    };
    let digest = token.digest();
    let changed = database.write(async move |connection| {
        let changing = Changing { hash_read: &found.hash, change: &change };
        record_change(connection, &digest, changing, client_address).await
    });
    Ok(changed.await?)
}

struct Changing<'changing> {
    hash_read: &'changing database::queries::admin_user_passwords::StoredHash,
    change: &'changing Change,
}

async fn record_change(
    connection: &mut database::WriteConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
    changing: Changing<'_>,
    client_address: database::queries::admin_user_auth_attempts::ClientAddress,
) -> Result<ChangePasswordOutcome, database::Error> {
    let Changing { hash_read, change } = changing;
    let Some(admin) = authenticated(connection, digest).await? else {
        return Ok(ChangePasswordOutcome::NoSession);
    };
    if admin.password().hash != *hash_read {
        return Ok(ChangePasswordOutcome::ChangedMeanwhile);
    }
    let gate = gate(connection, &admin).await?;
    let totp = database::queries::admin_user_totps::find_on(connection, Some(admin.id())).await?;
    let Ok(paired) = crate::admin_totp::pair_as_now(change.second(), totp) else {
        return Ok(ChangePasswordOutcome::ChangedMeanwhile);
    };
    let password = paired.password();
    let chosen = match change {
        Change::To { hash, .. } => Some(hash),
        Change::WrongCurrent { .. } => None,
    };
    let second = crate::admin_totp::check_second_factor(connection, &paired).await?;
    let attempt = database::queries::admin_user_auth_attempts::Attempt::change_password(
        gate, password, second,
    );
    let attempt_id = database::queries::admin_user_auth_attempts::record(
        connection,
        admin.id(),
        attempt,
        client_address,
    )
    .await?;
    let (chosen, answer) = match attempt.outcome() {
        database::queries::admin_user_auth_attempts::FreshSignIn::Succeeded(passed) => {
            (chosen.map(|hash| (hash, passed)), ChangePasswordOutcome::Changed)
        },
        database::queries::admin_user_auth_attempts::FreshSignIn::WrongPassword
        | database::queries::admin_user_auth_attempts::FreshSignIn::WrongSecondFactor
        | database::queries::admin_user_auth_attempts::FreshSignIn::MissingSecondFactor => {
            (None, ChangePasswordOutcome::WrongPassword)
        },
        database::queries::admin_user_auth_attempts::FreshSignIn::LockedOut => {
            (None, ChangePasswordOutcome::LockedOut)
        },
    };
    if let Some((hash, passed)) = chosen {
        crate::admin_totp::spend(connection, passed, attempt_id).await?;
        database::queries::admin_user_passwords::choose(connection, admin.id(), hash_read, hash)
            .await?;
    }
    Ok(answer)
}

#[must_use]
pub enum DeactivateOutcome {
    Deactivated,
    NotFound,
    AlreadyDeactivated,
}

pub async fn deactivate(
    database: &database::Pool,
    indexes: &blind_index::Indexes,
    email: &crate::admins::Email,
) -> Result<DeactivateOutcome, Error> {
    let tag = email.blind_index(indexes);
    let deactivated = database.write(async move |connection| {
        let Some(admin) =
            database::queries::admin_users::find_by_email_blind_index(connection, &tag).await?
        else {
            return Ok(DeactivateOutcome::NotFound);
        };
        if admin.deactivated_at.is_some() {
            return Ok(DeactivateOutcome::AlreadyDeactivated);
        }
        database::queries::admin_users::deactivate(connection, admin.id).await?;
        Ok(DeactivateOutcome::Deactivated)
    });
    Ok(deactivated.await?)
}

#[cfg(test)]
pub(crate) mod tests {
    const CONNECTION_WAIT_MAX: database::WaitTimeout =
        database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

    pub(crate) const EMAIL: &str = "admin@example.com";

    const SOURCE: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7));

    pub(crate) fn client_address() -> database::queries::admin_user_auth_attempts::ClientAddress {
        database::queries::admin_user_auth_attempts::ClientAddress::from(SOURCE)
    }

    pub(crate) fn start() -> time::OffsetDateTime {
        time::OffsetDateTime::from_unix_timestamp_nanos(1_762_600_000_123_456_000).unwrap()
    }

    pub(crate) struct Setup {
        pub(crate) test_database: database::testing::TestDatabase,
        pub(crate) database: database::Pool,
        pub(crate) client: tokio_postgres::Client,
        pub(crate) clock: std::sync::Arc<std::sync::Mutex<time::OffsetDateTime>>,
        pub(crate) hasher: password::Hasher,
        pub(crate) password: password::Password,
    }

    impl Setup {
        pub(crate) fn pass(&self, by: std::time::Duration) {
            let mut now = self.clock.lock().unwrap();
            *now += by;
        }

        pub(crate) async fn sign_in(&self, password: &str) -> crate::admin_sessions::SignInOutcome {
            self.sign_in_as(EMAIL, password).await.unwrap()
        }

        async fn sign_in_as(
            &self,
            email: &str,
            password: &str,
        ) -> Result<crate::admin_sessions::SignInOutcome, crate::admin_sessions::Error> {
            let nothing = crate::admin_totp::Offered::Nothing;
            self.sign_in_with(email, password, nothing).await
        }

        pub(crate) async fn sign_in_with(
            &self,
            email: &str,
            password: &str,
            offered: crate::admin_totp::Offered,
        ) -> Result<crate::admin_sessions::SignInOutcome, crate::admin_sessions::Error> {
            let email = crate::admins::Email::try_from(email.to_owned()).unwrap();
            let password = password::Password::try_from(password.to_owned()).unwrap();
            let indexes = blind_index::testing::indexes();
            crate::admin_sessions::sign_in(
                &self.database,
                &self.hasher,
                &seal::testing::cipher(),
                &indexes,
                &email,
                password,
                offered,
                client_address(),
            )
            .await
        }

        pub(crate) async fn signed_in(&self, password: &str) -> crate::admin_sessions::SignedIn {
            match self.sign_in(password).await {
                crate::admin_sessions::SignInOutcome::SignedIn(signed_in) => signed_in,
                crate::admin_sessions::SignInOutcome::Refused => panic!("refused"),
            }
        }

        pub(crate) async fn refused(&self, password: &str) -> bool {
            matches!(self.sign_in(password).await, crate::admin_sessions::SignInOutcome::Refused)
        }

        pub(crate) async fn authenticated(
            &self,
            token: &crate::admin_sessions::Token,
        ) -> crate::admin_sessions::AuthenticateOutcome {
            let authenticated = crate::admin_sessions::authenticate(&self.database, token);
            authenticated.await.unwrap()
        }

        pub(crate) async fn has_session(&self, token: &crate::admin_sessions::Token) -> bool {
            matches!(
                self.authenticated(token).await,
                crate::admin_sessions::AuthenticateOutcome::Full(_)
                    | crate::admin_sessions::AuthenticateOutcome::MustChangePassword
            )
        }

        async fn change(
            &self,
            token: &crate::admin_sessions::Token,
            current: &str,
            new: &str,
        ) -> crate::admin_sessions::ChangePasswordOutcome {
            let nothing = crate::admin_totp::Offered::Nothing;
            self.change_with(token, current, nothing, new).await
        }

        pub(crate) async fn change_with(
            &self,
            token: &crate::admin_sessions::Token,
            current: &str,
            offered: crate::admin_totp::Offered,
            new: &str,
        ) -> crate::admin_sessions::ChangePasswordOutcome {
            crate::admin_sessions::change_password(
                &self.database,
                &self.hasher,
                &seal::testing::cipher(),
                &blind_index::testing::indexes(),
                token,
                password::Password::try_from(current.to_owned()).unwrap(),
                offered,
                password::Password::chosen(new.to_owned()).unwrap(),
                client_address(),
            )
            .await
            .unwrap()
        }

        pub(crate) async fn row(&self) -> (i64, Option<i64>, String) {
            let select = "SELECT password_hash::text FROM admin_user_passwords";
            let hash = self.client.query_one(select, &[]).await.unwrap().get(0);
            let failed = "SELECT count(*) FROM admin_user_auth_attempts
                          WHERE outcome = 'wrong_password' AND id > coalesce((
                            SELECT max(id) FROM admin_user_auth_attempts
                            WHERE outcome = 'succeeded'
                          ), 0)";
            let failed = self.client.query_one(failed, &[]).await.unwrap().get(0);
            let locked_until = self.database.read(async |connection| {
                let admin = database::queries::admin_users::find_by_email_blind_index(
                    connection,
                    &database::queries::admin_users::EmailBlindIndex::generate(
                        &blind_index::testing::indexes(),
                        EMAIL,
                    ),
                )
                .await?;
                let id = admin.map(|admin| admin.id);
                database::queries::admin_user_auth_attempts::locked_until(connection, id).await
            });
            (failed, locked_until.await.unwrap().map(micros), hash)
        }

        pub(crate) async fn stored_hash(
            &self,
        ) -> database::queries::admin_user_passwords::StoredHash {
            let tag = database::queries::admin_users::EmailBlindIndex::generate(
                &blind_index::testing::indexes(),
                EMAIL,
            );
            let admin = self.database.read(async |connection| {
                database::queries::admin_users::find_by_email_blind_index(connection, &tag).await
            });
            admin.await.unwrap().unwrap().password.hash
        }

        pub(crate) async fn attempts(&self) -> Vec<String> {
            let select = "SELECT concat_ws(' ', kind, outcome, client_address) \
                          FROM admin_user_auth_attempts ORDER BY id";
            let rows = self.client.query(select, &[]).await.unwrap();
            rows.iter().map(|row| row.get(0)).collect()
        }

        pub(crate) async fn sessions(&self) -> Vec<String> {
            let ends = "SELECT coalesce(ended_by::text, 'open') FROM admin_sessions ORDER BY id";
            let rows = self.client.query(ends, &[]).await.unwrap();
            rows.iter().map(|row| row.get(0)).collect()
        }
    }

    pub(crate) async fn setup() -> Setup {
        let test_database = database::testing::test_database().await;
        let clock = std::sync::Arc::new(std::sync::Mutex::new(start()));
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
        tokio::spawn(connection);
        let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let email = crate::admins::Email::try_from(EMAIL.to_owned()).unwrap();
        let prepared = crate::admins::prepare(&database, &hasher, &cipher, &indexes, &email).await;
        let crate::admins::PrepareOutcome::Prepared(prepared) = prepared.unwrap() else {
            panic!("the email is taken");
        };
        let password =
            password::Password::try_from(prepared.password().expose().to_owned()).unwrap();
        let host =
            database::queries::admin_users::Host::try_from("scaffold-7d9f8b6c4-x2k8q".to_owned())
                .unwrap();
        let created = crate::admins::create(&database, prepared, &host).await.unwrap();
        assert!(matches!(created, crate::admins::CreateOutcome::Created(_)));
        Setup { test_database, database, client, clock, hasher, password }
    }

    pub(crate) const NEW: &str = "correct horse battery staple";

    pub(crate) fn micros(at: time::OffsetDateTime) -> i64 {
        i64::try_from(at.unix_timestamp_nanos() / 1000).unwrap()
    }

    #[tokio::test]
    async fn the_admin_s_password_signs_in_to_a_session_whose_token_is_stored_as_its_digest() {
        let setup = setup().await;

        let signed_in = setup.signed_in(setup.password.expose()).await;

        assert!(signed_in.password_must_change);
        let row = setup.client.query_one("SELECT token_sha256::bytea FROM admin_sessions", &[]);
        let stored: Vec<u8> = row.await.unwrap().get(0);
        let token = signed_in.token.to_text();
        let raw = crate::admin_sessions::Token::from_text(&token).unwrap();
        assert_eq!(stored.len(), 32);
        assert!(!stored.windows(32).any(|window| window == raw.0.as_slice()));
        let digest = <sha2::Sha256 as sha2::Digest>::digest(raw.0.as_slice());
        assert_eq!(stored, digest.as_slice());
        let authenticated = setup.authenticated(&signed_in.token).await;
        assert!(matches!(
            authenticated,
            crate::admin_sessions::AuthenticateOutcome::MustChangePassword
        ));
    }

    #[tokio::test]
    async fn an_unknown_email_and_a_wrong_password_are_refused_alike_and_each_takes_the_hasher() {
        let setup = setup().await;

        assert!(setup.refused("not the password").await);
        let unknown = setup.sign_in_as("other@example.com", setup.password.expose()).await;
        assert!(matches!(unknown, Ok(crate::admin_sessions::SignInOutcome::Refused)));
        let held = setup.hasher.slot().unwrap();
        for email in [EMAIL, "other@example.com"] {
            let busy = setup.sign_in_as(email, "not the password").await;
            assert!(
                matches!(busy, Err(crate::admin_sessions::Error::Busy(password::Busy))),
                "{email}"
            );
        }
        drop(held);
        assert_eq!(setup.row().await.0, 1);
        assert_eq!(setup.sessions().await, Vec::<String>::new());
        let attempts = setup.attempts().await;
        assert_eq!(
            attempts,
            ["sign_in wrong_password 203.0.113.7", "sign_in no_admin 203.0.113.7"]
        );
    }

    #[tokio::test]
    async fn the_fifth_failure_locks_the_admin_out_with_its_password_too_until_the_lockout_ends() {
        let setup = setup().await;
        for failed in 1..=4 {
            assert!(setup.refused("not the password").await);
            assert_eq!(setup.row().await.0, failed);
            assert_eq!(setup.row().await.1, None);
        }

        assert!(setup.refused("not the password").await);

        let (failed, locked_until, _) = setup.row().await;
        let until = micros(start() + std::time::Duration::from_mins(1));
        assert_eq!((failed, locked_until), (5, Some(until)));
        assert!(setup.refused(setup.password.expose()).await);
        assert!(setup.refused("not the password").await);
        assert_eq!(setup.row().await.0, 5);
        setup.pass(std::time::Duration::from_mins(1) - std::time::Duration::from_micros(1));
        assert!(setup.refused(setup.password.expose()).await);
        setup.pass(std::time::Duration::from_micros(1));
        setup.signed_in(setup.password.expose()).await;
        assert_eq!(setup.row().await.0, 0);
        assert_eq!(setup.row().await.1, None);
        let attempts = setup.attempts().await;
        let outcomes: Vec<&str> =
            attempts.iter().map(|attempt| attempt.split(' ').nth(1).unwrap()).collect();
        let mut expected = vec!["wrong_password"; 5];
        expected.extend(["locked_out"; 3]);
        expected.push("succeeded");
        assert_eq!(outcomes, expected);
    }

    #[tokio::test]
    async fn each_failure_past_the_fifth_locks_the_admin_out_for_twice_as_long() {
        let setup = setup().await;
        for _ in 1..=5 {
            assert!(setup.refused("not the password").await);
        }
        let mut lockout = std::time::Duration::from_mins(1);
        for failed in 6..=12 {
            setup.pass(lockout);
            lockout = (lockout * 2).min(std::time::Duration::from_hours(1));

            assert!(setup.refused("not the password").await);

            let now = *setup.clock.lock().unwrap();
            assert_eq!(setup.row().await.0, failed);
            assert_eq!(setup.row().await.1, Some(micros(now + lockout)), "{failed}");
        }
    }

    #[tokio::test]
    async fn a_session_ends_after_30_minutes_idle_or_8_hours_after_sign_in() {
        let setup = setup().await;
        let idle = setup.signed_in(setup.password.expose()).await.token;

        setup.pass(std::time::Duration::from_mins(30) - std::time::Duration::from_micros(1));
        assert!(setup.has_session(&idle).await);
        setup.pass(std::time::Duration::from_mins(30) - std::time::Duration::from_micros(1));
        assert!(setup.has_session(&idle).await);
        setup.pass(std::time::Duration::from_mins(30));
        assert!(!setup.has_session(&idle).await);
        assert_eq!(setup.sessions().await, ["idle"]);

        let busy = setup.signed_in(setup.password.expose()).await.token;
        for _ in 0..(8 * 60 / 10 - 1) {
            setup.pass(std::time::Duration::from_mins(10));
            assert!(setup.has_session(&busy).await);
        }
        setup.pass(std::time::Duration::from_mins(10) - std::time::Duration::from_micros(1));
        assert!(setup.has_session(&busy).await);
        setup.pass(std::time::Duration::from_micros(1));
        assert!(!setup.has_session(&busy).await);
        assert_eq!(setup.sessions().await, ["idle", "expired"]);
    }

    #[tokio::test]
    async fn a_sign_in_ends_the_admin_s_session_and_a_refused_one_leaves_it() {
        let setup = setup().await;
        let before = setup.signed_in(setup.password.expose()).await.token;

        let after = setup.signed_in(setup.password.expose()).await.token;

        assert_eq!(setup.sessions().await, ["replaced", "open"]);
        assert!(!setup.has_session(&before).await);
        assert!(setup.has_session(&after).await);
        assert!(setup.refused("not the password").await);
        assert!(setup.has_session(&after).await);
    }

    #[tokio::test]
    async fn a_sign_in_ends_a_session_that_timed_out_unseen_for_its_timeout() {
        let setup = setup().await;
        setup.signed_in(setup.password.expose()).await;
        setup.pass(database::queries::admin_sessions::IDLE_MAX);

        setup.signed_in(setup.password.expose()).await;

        assert_eq!(setup.sessions().await, ["idle", "open"]);
        setup.pass(database::queries::admin_sessions::LIFE_MAX);
        setup.signed_in(setup.password.expose()).await;
        assert_eq!(setup.sessions().await, ["idle", "expired", "open"]);
    }

    #[test]
    fn a_weaker_hash_is_hashed_again_only_where_the_admin_read_may_sign_in() {
        let wants = crate::admin_sessions::wants_rehash;
        let parameters = argon2::Params::new(19 * 1024, 2, 1, Some(password::HASH_BYTES)).unwrap();
        let argon2 =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, parameters);
        let salt = [7; password::SALT_BYTES];
        let stored = argon2::PasswordHasher::hash_password_with_salt(&argon2, b"password", &salt)
            .unwrap()
            .to_string();
        let password = password::Password::try_from("password".to_owned()).unwrap();
        let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
        let weaker = hasher.slot().unwrap().verify(password, &stored).unwrap();
        assert!(matches!(weaker, password::Verified::Weaker(_)), "{weaker:?}");

        assert!(wants(&weaker, true));
        assert!(!wants(&weaker, false));
        for other in [password::Verified::Current, password::Verified::Wrong] {
            assert!(!wants(&other, true), "{other:?}");
            assert!(!wants(&other, false), "{other:?}");
        }
    }

    async fn last_seen(setup: &Setup) -> i64 {
        let select =
            "SELECT (extract(epoch FROM last_seen_at) * 1000000)::int8 FROM admin_sessions";
        setup.client.query_one(select, &[]).await.unwrap().get(0)
    }

    #[tokio::test]
    async fn a_request_moves_last_seen_at_only_once_a_minute_has_passed_since_it_last_did() {
        let setup = setup().await;
        let token = setup.signed_in(setup.password.expose()).await.token;
        let step = database::queries::admin_sessions::LAST_SEEN_STEP;

        setup.pass(step.checked_sub(std::time::Duration::from_micros(1)).unwrap());
        assert!(setup.has_session(&token).await);
        assert_eq!(last_seen(&setup).await, micros(start()));
        setup.pass(std::time::Duration::from_micros(1));
        assert!(setup.has_session(&token).await);
        assert_eq!(last_seen(&setup).await, micros(start() + step));

        setup.pass(database::queries::admin_sessions::IDLE_MAX);

        assert!(!setup.has_session(&token).await);
        assert_eq!(setup.sessions().await, ["idle"]);
    }

    #[tokio::test]
    async fn a_signed_out_session_is_refused() {
        let setup = setup().await;
        let token = setup.signed_in(setup.password.expose()).await.token;

        let out = crate::admin_sessions::sign_out(&setup.database, &token);
        assert_eq!(out.await.unwrap(), crate::admin_sessions::SignOutOutcome::SignedOut);

        assert!(!setup.has_session(&token).await);
        let out = crate::admin_sessions::sign_out(&setup.database, &token);
        assert_eq!(out.await.unwrap(), crate::admin_sessions::SignOutOutcome::NoSession);
        assert_eq!(setup.sessions().await, ["signed_out"]);
    }

    #[tokio::test]
    async fn sign_out_leaves_last_seen_at_untouched_and_ends_a_timed_out_session_for_its_timeout() {
        let setup = setup().await;
        let token = setup.signed_in(setup.password.expose()).await.token;
        setup.pass(database::queries::admin_sessions::LAST_SEEN_STEP * 5);

        let out = crate::admin_sessions::sign_out(&setup.database, &token);
        assert_eq!(out.await.unwrap(), crate::admin_sessions::SignOutOutcome::SignedOut);
        assert_eq!(last_seen(&setup).await, micros(start()));
        assert_eq!(setup.sessions().await, ["signed_out"]);

        let idle = setup.signed_in(setup.password.expose()).await.token;
        setup.pass(database::queries::admin_sessions::IDLE_MAX);
        let out = crate::admin_sessions::sign_out(&setup.database, &idle);
        assert_eq!(out.await.unwrap(), crate::admin_sessions::SignOutOutcome::NoSession);
        assert_eq!(setup.sessions().await, ["signed_out", "idle"]);
    }

    #[tokio::test]
    async fn a_password_change_needs_the_current_one_and_keeps_its_session() {
        let setup = setup().await;
        let current = setup.signed_in(setup.password.expose()).await.token;

        let wrong = setup.change(&current, "not the password", NEW).await;
        assert!(matches!(wrong, crate::admin_sessions::ChangePasswordOutcome::WrongPassword));
        assert_eq!(setup.row().await.0, 1);
        let same = setup.change(&current, setup.password.expose(), setup.password.expose()).await;
        assert!(matches!(same, crate::admin_sessions::ChangePasswordOutcome::SamePassword));
        setup.pass(std::time::Duration::from_secs(1));

        let changed = setup.change(&current, setup.password.expose(), NEW).await;

        assert!(matches!(changed, crate::admin_sessions::ChangePasswordOutcome::Changed));
        assert_eq!(setup.row().await.0, 0);
        let kept = setup.authenticated(&current).await;
        assert!(matches!(kept, crate::admin_sessions::AuthenticateOutcome::Full(_)));
        assert!(setup.refused(setup.password.expose()).await);
        assert!(!setup.signed_in(NEW).await.password_must_change);
        let row = setup.client.query_one(
            "SELECT source::text, set_at - created_at = INTERVAL '1 second' \
             FROM admin_users JOIN admin_user_passwords ON admin_user_id = id",
            &[],
        );
        let row = row.await.unwrap();
        assert_eq!((row.get::<_, String>(0), row.get::<_, bool>(1)), ("chosen".to_owned(), true));
    }

    #[tokio::test]
    async fn wrong_current_passwords_lock_the_admin_out_and_a_change_then_is_refused() {
        let setup = setup().await;
        let token = setup.signed_in(setup.password.expose()).await.token;
        for _ in 1..=5 {
            let wrong = setup.change(&token, "not the password", NEW).await;
            assert!(matches!(wrong, crate::admin_sessions::ChangePasswordOutcome::WrongPassword));
        }
        let (failed, locked_until, hash) = setup.row().await;
        let until = micros(start() + std::time::Duration::from_mins(1));
        assert_eq!((failed, locked_until), (5, Some(until)));
        let attempts = setup.attempts().await.len();

        let refused = setup.change(&token, setup.password.expose(), NEW).await;

        assert!(matches!(refused, crate::admin_sessions::ChangePasswordOutcome::LockedOut));
        assert_eq!(setup.row().await, (5, Some(until), hash));
        assert_eq!(setup.attempts().await.len(), attempts);
        assert!(matches!(
            setup.authenticated(&token).await,
            crate::admin_sessions::AuthenticateOutcome::MustChangePassword
        ));
    }

    #[tokio::test]
    async fn a_password_change_checked_against_a_hash_since_replaced_changes_nothing() {
        let setup = setup().await;
        let token = setup.signed_in(setup.password.expose()).await.token;
        let hash_read = setup.stored_hash().await;
        setup.pass(std::time::Duration::from_secs(1));
        let changed = setup.change(&token, setup.password.expose(), NEW).await;
        assert!(matches!(changed, crate::admin_sessions::ChangePasswordOutcome::Changed));
        let before = setup.row().await;
        let hash = setup.hasher.slot().unwrap().hash(&password::Password::generate().unwrap());
        let second = crate::admin_totp::Second::Off {
            password: database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
            factor: crate::admin_totp::Factor::Nothing,
        };
        let change = crate::admin_sessions::Change::To { hash: hash.unwrap(), second };
        let digest = token.digest();
        let recorded = setup.database.write(async |connection| {
            let changing =
                crate::admin_sessions::Changing { hash_read: &hash_read, change: &change };
            crate::admin_sessions::record_change(connection, &digest, changing, client_address())
                .await
        });

        assert!(matches!(
            recorded.await.unwrap(),
            crate::admin_sessions::ChangePasswordOutcome::ChangedMeanwhile
        ));
        assert_eq!(setup.row().await, before);
        assert_eq!(
            setup.attempts().await,
            ["sign_in succeeded 203.0.113.7", "change_password succeeded 203.0.113.7"]
        );
    }

    #[tokio::test]
    async fn a_password_change_on_no_session_changes_nothing() {
        let setup = setup().await;
        let token = setup.signed_in(setup.password.expose()).await.token;
        let out = crate::admin_sessions::sign_out(&setup.database, &token);
        assert_eq!(out.await.unwrap(), crate::admin_sessions::SignOutOutcome::SignedOut);
        let hash = setup.row().await.2;

        let refused = setup.change(&token, setup.password.expose(), NEW).await;

        assert!(matches!(refused, crate::admin_sessions::ChangePasswordOutcome::NoSession));
        assert_eq!(setup.row().await.2, hash);
    }

    #[tokio::test]
    async fn a_deactivated_admin_has_no_session_and_signs_in_no_more() {
        let setup = setup().await;
        let token = setup.signed_in(setup.password.expose()).await.token;
        let indexes = blind_index::testing::indexes();
        let deactivate = async |email: &str| {
            let email = crate::admins::Email::try_from(email.to_owned()).unwrap();
            crate::admin_sessions::deactivate(&setup.database, &indexes, &email).await.unwrap()
        };

        let deactivated = deactivate("Admin@Example.com").await;

        assert!(matches!(deactivated, crate::admin_sessions::DeactivateOutcome::Deactivated));
        assert_eq!(setup.sessions().await, ["deactivated"]);
        assert!(!setup.has_session(&token).await);
        let other = "SELECT deactivated_at = ended_at FROM admin_users, admin_sessions";
        assert!(setup.client.query_one(other, &[]).await.unwrap().get::<_, bool>(0));
        assert!(setup.refused(setup.password.expose()).await);
        assert_eq!(setup.row().await.0, 0);
        let attempts = setup.attempts().await;
        assert_eq!(attempts.last().map(String::as_str), Some("sign_in deactivated 203.0.113.7"));
        assert!(matches!(
            deactivate(EMAIL).await,
            crate::admin_sessions::DeactivateOutcome::AlreadyDeactivated
        ));
        assert!(matches!(
            deactivate("other@example.com").await,
            crate::admin_sessions::DeactivateOutcome::NotFound
        ));
    }

    #[tokio::test]
    async fn a_sign_in_and_a_deactivation_at_once_on_two_pods_leave_no_open_session() {
        let setup = setup().await;
        let pods = [
            crate::admin_permissions::tests::pod(&setup),
            crate::admin_permissions::tests::pod(&setup),
        ];
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let email = crate::admins::Email::try_from(EMAIL.to_owned()).unwrap();
        let password = password::Password::try_from(setup.password.expose().to_owned()).unwrap();
        let barrier = tokio::sync::Barrier::new(2);
        let sign_in = async {
            barrier.wait().await;
            let signed_in = crate::admin_sessions::sign_in(
                &pods[0],
                &setup.hasher,
                &cipher,
                &indexes,
                &email,
                password,
                crate::admin_totp::Offered::Nothing,
                client_address(),
            );
            signed_in.await.unwrap()
        };
        let deactivate = async {
            barrier.wait().await;
            crate::admin_sessions::deactivate(&pods[1], &indexes, &email).await.unwrap()
        };

        let (signed_in, deactivated) = tokio::join!(sign_in, deactivate);

        assert!(matches!(deactivated, crate::admin_sessions::DeactivateOutcome::Deactivated));
        let attempts = setup.attempts().await;
        let last = attempts.last().map(String::as_str);
        match signed_in {
            crate::admin_sessions::SignInOutcome::SignedIn(signed_in) => {
                assert_eq!(setup.sessions().await, ["deactivated"]);
                assert_eq!(last, Some("sign_in succeeded 203.0.113.7"));
                assert!(!setup.has_session(&signed_in.token).await);
            },
            crate::admin_sessions::SignInOutcome::Refused => {
                assert_eq!(setup.sessions().await, [""; 0]);
                assert_eq!(last, Some("sign_in deactivated 203.0.113.7"));
            },
        }
        assert!(setup.refused(setup.password.expose()).await);
    }

    #[tokio::test]
    async fn a_hash_under_weaker_parameters_is_hashed_again_at_a_sign_in_that_succeeds() {
        let setup = setup().await;
        let parameters = argon2::Params::new(19 * 1024, 2, 1, Some(password::HASH_BYTES)).unwrap();
        let argon2 =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, parameters);
        let weaker = argon2::PasswordHasher::hash_password_with_salt(
            &argon2,
            setup.password.expose().as_bytes(),
            &[7; password::SALT_BYTES],
        )
        .unwrap()
        .to_string();
        setup
            .client
            .batch_execute("ALTER DOMAIN argon2id_hash DROP CONSTRAINT argon2id_hash_phc")
            .await
            .unwrap();
        let rehashed = "UPDATE admin_user_passwords SET password_hash = $1::text::argon2id_hash";
        setup.client.execute(rehashed, &[&weaker]).await.unwrap();

        setup.signed_in(setup.password.expose()).await;

        let stored = setup.row().await.2;
        assert!(stored.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"), "{stored}");
        let shown = password::Password::try_from(setup.password.expose().to_owned()).unwrap();
        let verified = setup.hasher.slot().unwrap().verify(shown, &stored);
        assert!(matches!(verified, Ok(password::Verified::Current)), "{verified:?}");
        let must_change = setup.signed_in(setup.password.expose()).await.password_must_change;
        assert!(must_change);
    }

    #[test]
    fn a_token_is_43_characters_of_unpadded_base64url_and_nothing_else() {
        let token = crate::admin_sessions::Token::generate().unwrap();
        let text = token.to_text();
        assert_eq!(text.len(), crate::admin_sessions::TOKEN_TEXT_BYTES);
        let again = crate::admin_sessions::Token::from_text(&text).unwrap();
        assert_eq!(again.0.as_slice(), token.0.as_slice());
        assert_ne!(crate::admin_sessions::Token::generate().unwrap().to_text(), text);

        let refused = [
            String::new(),
            text[..42].to_owned(),
            format!("{}A", text.as_str()),
            format!("{}=", &text[..42]),
            format!("{}+", &text[..42]),
            format!("{}/", &text[..42]),
            format!("{} ", &text[..42]),
            "A".repeat(42) + "B",
        ];
        for text in refused {
            let refused = crate::admin_sessions::Token::from_text(&text).err();
            assert_eq!(refused, Some(crate::admin_sessions::NotAToken), "{text}");
        }
        assert_eq!(
            crate::admin_sessions::NotAToken.to_string(),
            "a session token is 43 characters of unpadded base64url"
        );
    }

    #[tokio::test]
    async fn a_password_change_records_an_attempt_only_where_it_checks_the_current_password() {
        let setup = setup().await;
        let token = setup.signed_in(setup.password.expose()).await.token;

        assert!(matches!(
            setup.change(&token, "not the password", NEW).await,
            crate::admin_sessions::ChangePasswordOutcome::WrongPassword
        ));
        assert!(matches!(
            setup.change(&token, setup.password.expose(), setup.password.expose()).await,
            crate::admin_sessions::ChangePasswordOutcome::SamePassword
        ));
        setup.pass(std::time::Duration::from_secs(1));
        assert!(matches!(
            setup.change(&token, setup.password.expose(), NEW).await,
            crate::admin_sessions::ChangePasswordOutcome::Changed
        ));
        let out = crate::admin_sessions::sign_out(&setup.database, &token);
        assert_eq!(out.await.unwrap(), crate::admin_sessions::SignOutOutcome::SignedOut);
        assert!(matches!(
            setup.change(&token, NEW, "another new password, as long").await,
            crate::admin_sessions::ChangePasswordOutcome::NoSession
        ));

        assert_eq!(
            setup.attempts().await,
            [
                "sign_in succeeded 203.0.113.7",
                "change_password wrong_password 203.0.113.7",
                "change_password succeeded 203.0.113.7",
            ]
        );
    }

    #[tokio::test]
    async fn two_admins_signing_in_together_never_fail_each_other_and_leave_one_open_session_each()
    {
        const ROUNDS: usize = 100;
        let setup = setup().await;
        let other = "other@example.com";
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let email = crate::admins::Email::try_from(other.to_owned()).unwrap();
        let prepared =
            crate::admins::prepare(&setup.database, &setup.hasher, &cipher, &indexes, &email);
        let crate::admins::PrepareOutcome::Prepared(prepared) = prepared.await.unwrap() else {
            panic!("the email is taken");
        };
        let host = database::queries::admin_users::Host::try_from("scaffold-0".to_owned()).unwrap();
        let created = crate::admins::create(&setup.database, prepared, &host).await.unwrap();
        assert!(matches!(created, crate::admins::CreateOutcome::Created(_)));
        let connections = std::num::NonZeroU16::new(4).unwrap();
        let url = setup.test_database.url();
        let database = database::testing::pool(url, connections, CONNECTION_WAIT_MAX).unwrap();
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let sign_ins = async |email: &str| {
            let tag = database::queries::admin_users::EmailBlindIndex::generate(&indexes, email);
            let hash = database.read(async |connection| {
                let admin =
                    database::queries::admin_users::find_by_email_blind_index(connection, &tag);
                Ok(admin.await?.unwrap().password.hash)
            });
            let hash = hash.await.unwrap();
            for _ in 0..ROUNDS {
                let second = crate::admin_totp::Second::Off {
                    password: database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
                    factor: crate::admin_totp::Factor::Nothing,
                };
                let checked = crate::admin_sessions::Checked::Matches {
                    hash: hash.clone(),
                    rehashed: None,
                    second,
                };
                let digest = crate::admin_sessions::Token::generate().unwrap().digest();
                let signed_in = database.write(async |connection| {
                    attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    crate::admin_sessions::record_sign_in(
                        connection,
                        &tag,
                        &checked,
                        database::queries::admin_user_auth_attempts::Method::Password,
                        &digest,
                        client_address(),
                    )
                    .await
                });
                assert_eq!(
                    signed_in.await.unwrap(),
                    std::ops::ControlFlow::Continue(true),
                    "{email}"
                );
            }
        };

        tokio::join!(sign_ins(EMAIL), sign_ins(other));

        let attempts = attempts.into_inner();
        assert!(attempts > 2 * ROUNDS, "no sign-in was made again: {attempts} attempts");
        let sessions = setup.sessions().await;
        assert_eq!(sessions.len(), 2 * ROUNDS);
        assert_eq!(sessions.iter().filter(|session| *session == "open").count(), 2);
    }

    #[tokio::test]
    async fn a_sign_in_or_a_change_whose_totp_was_turned_on_since_its_read_is_not_recorded() {
        let setup = setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let (secret, _) = crate::admin_totp::tests::turned_on(&setup, &token).await;
        let indexes = blind_index::testing::indexes();
        let tag = database::queries::admin_users::EmailBlindIndex::generate(&indexes, EMAIL);
        let hash = setup.stored_hash().await;
        let step = crate::admin_totp::tests::now_step(&setup);
        let second = || {
            let offered = crate::admin_totp::Offered::Totp(totp::testing::code(&secret, step));
            crate::admin_totp::Second::Off {
                password: database::queries::admin_user_auth_attempts::PasswordCheck::Matches,
                factor: crate::admin_totp::Factor::blind_indexed(offered, &indexes),
            }
        };
        let checked = crate::admin_sessions::Checked::Matches {
            hash: hash.clone(),
            rehashed: None,
            second: second(),
        };
        let digest = crate::admin_sessions::Token::generate().unwrap().digest();
        let before = crate::admin_totp::tests::attempts(&setup).await;

        let signed_in = setup.database.write(async |connection| {
            crate::admin_sessions::record_sign_in(
                connection,
                &tag,
                &checked,
                database::queries::admin_user_auth_attempts::Method::PasswordAndTotp,
                &digest,
                client_address(),
            )
            .await
        });

        assert_eq!(signed_in.await.unwrap(), std::ops::ControlFlow::Break(()));
        let other =
            password::Password::try_from("another horse battery staple".to_owned()).unwrap();
        let change = crate::admin_sessions::Change::To {
            hash: setup.hasher.slot().unwrap().hash(&other).unwrap(),
            second: second(),
        };
        let session = token.digest();
        let changed = setup.database.write(async |connection| {
            let changing = crate::admin_sessions::Changing { hash_read: &hash, change: &change };
            crate::admin_sessions::record_change(connection, &session, changing, client_address())
                .await
        });
        assert!(matches!(
            changed.await.unwrap(),
            crate::admin_sessions::ChangePasswordOutcome::ChangedMeanwhile
        ));
        assert_eq!(crate::admin_totp::tests::attempts(&setup).await, before);
        let hash_now = "SELECT password_hash::text FROM admin_user_passwords";
        let hash_now: String = setup.client.query_one(hash_now, &[]).await.unwrap().get(0);
        assert_eq!(hash_now, hash.as_str());
    }

    #[tokio::test]
    async fn signing_in_refuses_an_admin_whose_stored_email_does_not_match_its_tag() {
        use seal::Seal as _;

        let setup = setup().await;
        let other: seal::Ciphertext<database::queries::admin_users::EmailClass> =
            seal::testing::cipher().seal("other@example.com").unwrap();
        setup
            .client
            .execute("UPDATE admin_users SET email = $1::bytea", &[&other.as_bytes()])
            .await
            .unwrap();

        let outcome =
            setup.sign_in_with(EMAIL, setup.password.expose(), crate::admin_totp::Offered::Nothing);
        let outcome = outcome.await;

        assert!(matches!(outcome, Err(crate::admin_sessions::Error::TagNotEmail)));
        assert_eq!(setup.sessions().await, Vec::<String>::new());
    }
}
