pub const LIVE_MAX: u16 = database::queries::admin_user_passkeys::LIVE_MAX;

pub const CHALLENGE_LIFE: std::time::Duration = database::queries::admin_passkey_challenges::LIFE;

const CEREMONY: database::queries::admin_passkey_challenges::Ceremony =
    database::queries::admin_passkey_challenges::Ceremony::AddPasskey;

pub struct Asserted {
    pub challenge: webauthn::Challenge,
    pub credential_id: webauthn::CredentialId,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
}

pub(crate) struct Used {
    id: database::types::AdminPasskeyId,
    signed: webauthn::Signed,
}

pub(crate) struct Wrong {
    found: Option<database::types::AdminPasskeyId>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Owner {
    pub(crate) id: database::types::AdminUserId,
    pub(crate) user_handle: database::types::Uuidv7,
}

impl Owner {
    pub(crate) const fn from_admin(admin: &database::queries::admin_users::ActiveAdmin) -> Self {
        Self { id: admin.id(), user_handle: admin.public_id() }
    }
}

pub(crate) enum Checked {
    Matches(Used),
    Wrong(Wrong),
}

pub(crate) async fn check(
    connection: &mut database::WriteConnection<'_>,
    relying_party: &webauthn::RelyingParty,
    owner: Owner,
    asserted: &Asserted,
) -> Result<Checked, database::Error> {
    let found = database::queries::admin_user_passkeys::find_for_assertion(
        connection,
        &asserted.credential_id,
    );
    let Some(found) = found.await?.filter(|found| found.admin_user_id == owner.id) else {
        tracing::debug!("an assertion of no live passkey of the admin");
        return Ok(Checked::Wrong(Wrong { found: None }));
    };
    Ok(check_found(relying_party, owner, &found, asserted))
}

pub(crate) fn check_found(
    relying_party: &webauthn::RelyingParty,
    owner: Owner,
    found: &database::queries::admin_user_passkeys::ForAssertion,
    asserted: &Asserted,
) -> Checked {
    assert_eq!(found.admin_user_id, owner.id, "a passkey is checked for its owner");
    let verified = relying_party.verify_assertion(
        &asserted.challenge,
        owner.user_handle.as_bytes(),
        &found.public_key,
        found.counter,
        &webauthn::Assertion {
            client_data_json: &asserted.client_data_json,
            authenticator_data: &asserted.authenticator_data,
            signature: &asserted.signature,
            user_handle: asserted.user_handle.as_deref(),
        },
    );
    let wrong = Wrong { found: Some(found.id) };
    match verified {
        Ok(signed) => Checked::Matches(Used { id: found.id, signed }),
        Err(refused @ (webauthn::Refused::Counter | webauthn::Refused::UserHandle)) => {
            tracing::warn!(
                %refused,
                passkey_id = *found.id,
                "a live passkey's assertion may be of a clone, or names another user"
            );
            Checked::Wrong(wrong)
        },
        Err(refused) => {
            tracing::debug!(%refused, passkey_id = *found.id, "a live passkey's assertion");
            Checked::Wrong(wrong)
        },
    }
}

pub(crate) struct Recording<'recording> {
    pub(crate) admin_user_id: database::types::AdminUserId,
    pub(crate) used_for: database::queries::admin_user_auth_attempts::PasskeyUse,
    pub(crate) challenge: &'recording webauthn::Challenge,
    pub(crate) client_address: database::queries::admin_user_auth_attempts::ClientAddress,
}

async fn advance_counter(
    connection: &mut database::WriteConnection<'_>,
    id: database::types::AdminPasskeyId,
    signed: webauthn::Signed,
) -> Result<(), database::Error> {
    match signed {
        webauthn::Signed::Counter(counter) => {
            database::queries::admin_user_passkeys::advance(connection, id, counter).await
        },
        webauthn::Signed::NoCounter => Ok(()),
    }
}

pub(crate) async fn record_matched(
    connection: &mut database::WriteConnection<'_>,
    recording: &Recording<'_>,
    used: Used,
) -> Result<database::types::AdminAuthAttemptId, database::Error> {
    let Used { id, signed } = used;
    let attempt = database::queries::admin_user_auth_attempts::PasskeyAttempt::succeeded(
        recording.used_for,
        id,
    );
    let attempt_id = record(connection, recording, attempt).await?;
    advance_counter(connection, id, signed).await?;
    Ok(attempt_id)
}

pub(crate) async fn record_sign_in_matched(
    connection: &mut database::WriteConnection<'_>,
    admin: &database::queries::admin_users::ActiveAdmin,
    challenge: &webauthn::Challenge,
    client_address: database::queries::admin_user_auth_attempts::ClientAddress,
    used: Used,
) -> Result<database::queries::admin_user_auth_attempts::RecordedSignIn, database::Error> {
    let Used { id, signed } = used;
    let sign_in = database::queries::admin_user_auth_attempts::record_passkey_sign_in(
        connection,
        admin,
        id,
        challenge,
        client_address,
    )
    .await?;
    advance_counter(connection, id, signed).await?;
    Ok(sign_in)
}

pub(crate) async fn record_wrong(
    connection: &mut database::WriteConnection<'_>,
    recording: &Recording<'_>,
    wrong: Wrong,
) -> Result<(), database::Error> {
    let Wrong { found } = wrong;
    let attempt = database::queries::admin_user_auth_attempts::PasskeyAttempt::wrong(
        recording.used_for,
        found,
    );
    record(connection, recording, attempt).await.map(drop)
}

async fn record(
    connection: &mut database::WriteConnection<'_>,
    recording: &Recording<'_>,
    attempt: database::queries::admin_user_auth_attempts::PasskeyAttempt,
) -> Result<database::types::AdminAuthAttemptId, database::Error> {
    database::queries::admin_user_auth_attempts::record_passkey(
        connection,
        recording.admin_user_id,
        attempt,
        recording.challenge,
        recording.client_address,
    )
    .await
}

pub(crate) async fn passkeys_of_found(
    connection: &mut database::WriteConnection<'_>,
    found: Option<database::types::AdminUserId>,
) -> Result<database::queries::admin_user_auth_attempts::Passkeys, database::Error> {
    let live = database::queries::admin_user_passkeys::any_live_of_found(connection, found);
    Ok(if live.await? {
        database::queries::admin_user_auth_attempts::Passkeys::Live
    } else {
        database::queries::admin_user_auth_attempts::Passkeys::None
    })
}

pub struct Begun {
    pub challenge: webauthn::Challenge,
    pub user_handle: database::types::Uuidv7,
    pub user_name: crate::admins::Email,
    pub excluded: Vec<webauthn::CredentialId>,
}

#[must_use]
pub enum BeginOutcome {
    Begun(Begun),
    NoSession,
    MustChangePassword,
    TooMany,
}

enum Beginning {
    Made {
        user_handle: database::types::Uuidv7,
        user_name: crate::admins::Email,
        excluded: Vec<webauthn::CredentialId>,
    },
    Refused(crate::admin_sessions::FreshRefused),
    TooMany,
    InvalidEmail(crate::admin_sessions::Error),
}

async fn record_begin_add(
    connection: &mut database::WriteConnection<'_>,
    cipher: &impl seal::Open,
    indexes: &blind_index::Indexes,
    digest: &database::queries::admin_sessions::TokenDigest,
    challenge: &webauthn::Challenge,
) -> Result<Beginning, database::Error> {
    let admin = match crate::admin_sessions::fresh_session(connection, digest).await? {
        std::ops::ControlFlow::Continue(admin) => admin,
        std::ops::ControlFlow::Break(refused) => return Ok(Beginning::Refused(refused)),
    };
    let live = database::queries::admin_user_passkeys::list_live(connection, admin.id()).await?;
    if live.len() >= usize::from(LIVE_MAX) {
        return Ok(Beginning::TooMany);
    }
    let stored = database::queries::admin_users::email(connection, admin.id()).await?;
    let user_name = match crate::admins::open_email(cipher, indexes, &stored) {
        Ok(email) => email,
        Err(error) => return Ok(Beginning::InvalidEmail(error)),
    };
    database::queries::admin_passkey_challenges::begin(connection, admin.id(), CEREMONY, challenge)
        .await?;
    let excluded = live.into_iter().map(|passkey| passkey.credential_id).collect();
    Ok(Beginning::Made { user_handle: admin.public_id(), user_name, excluded })
}

pub async fn begin_add(
    database: &database::Pool,
    cipher: std::sync::Arc<impl seal::Open>,
    indexes: std::sync::Arc<blind_index::Indexes>,
    token: &crate::admin_sessions::Token,
) -> Result<BeginOutcome, crate::admin_sessions::Error> {
    let challenge = webauthn::Challenge::generate()
        .map_err(|error| crate::admin_sessions::Error::NoRandomness(error.0))?;
    let digest = token.digest();
    let begun = challenge.clone();
    let made = database.write(async move |connection| {
        record_begin_add(connection, &*cipher, &indexes, &digest, &begun).await
    });
    let (user_handle, user_name, excluded) = match made.await? {
        Beginning::Made { user_handle, user_name, excluded } => (user_handle, user_name, excluded),
        Beginning::Refused(crate::admin_sessions::FreshRefused::NoSession) => {
            return Ok(BeginOutcome::NoSession);
        },
        Beginning::Refused(crate::admin_sessions::FreshRefused::MustChangePassword) => {
            return Ok(BeginOutcome::MustChangePassword);
        },
        Beginning::TooMany => return Ok(BeginOutcome::TooMany),
        Beginning::InvalidEmail(error) => return Err(error),
    };
    assert!(excluded.len() < usize::from(LIVE_MAX), "{}: room for one more", excluded.len());
    Ok(BeginOutcome::Begun(Begun { challenge, user_handle, user_name, excluded }))
}

pub struct Adding {
    pub name: database::queries::admin_user_passkeys::Name,
    pub challenge: webauthn::Challenge,
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum AddOutcome {
    Added,
    Refused(crate::admin_step_up::Refused),
    Registration(webauthn::Refused),
    NoChallenge,
    Expired,
    TooMany,
    NameTaken,
    CredentialTaken,
}

pub async fn finish_add(
    database: &database::Pool,
    keys: &crate::admin_step_up::Keys<'_, impl seal::Open>,
    token: &crate::admin_sessions::Token,
    proof: crate::admin_step_up::Proof,
    adding: Adding,
) -> Result<AddOutcome, crate::admin_sessions::Error> {
    let Adding { name, challenge, client_data_json, attestation_object } = adding;
    let registration = webauthn::Registration {
        client_data_json: &client_data_json,
        attestation_object: &attestation_object,
    };
    let credential = match keys.relying_party.verify_registration(&challenge, &registration) {
        Ok(credential) => credential,
        Err(refused) => return Ok(AddOutcome::Registration(refused)),
    };
    let fresh = match crate::admin_step_up::prove(database, keys, token, proof).await? {
        std::ops::ControlFlow::Continue(fresh) => fresh,
        std::ops::ControlFlow::Break(refused) => return Ok(AddOutcome::Refused(refused)),
    };
    let digest = token.digest();
    let added = database.write(async move |connection| {
        let registered = Registered { challenge: &challenge, name: &name, credential: &credential };
        record_add(connection, &digest, &fresh, registered).await
    });
    Ok(added.await?)
}

struct Registered<'registered> {
    challenge: &'registered webauthn::Challenge,
    name: &'registered database::queries::admin_user_passkeys::Name,
    credential: &'registered webauthn::Credential,
}

async fn record_add(
    connection: &mut database::WriteConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
    fresh: &crate::admin_step_up::Fresh,
    registered: Registered<'_>,
) -> Result<AddOutcome, database::Error> {
    let Registered { challenge, name, credential } = registered;
    let rechecked = match crate::admin_step_up::fresh_admin(connection, digest, fresh).await? {
        std::ops::ControlFlow::Continue(rechecked) => rechecked,
        std::ops::ControlFlow::Break(refused) => return Ok(AddOutcome::Refused(refused)),
    };
    let admin_id = rechecked.admin().id();
    let challenge_taken = database::queries::admin_passkey_challenges::take(
        connection, admin_id, CEREMONY, challenge,
    );
    match challenge_taken.await? {
        database::queries::admin_passkey_challenges::Taken::Live => {},
        database::queries::admin_passkey_challenges::Taken::Expired => {
            return Ok(AddOutcome::Expired);
        },
        database::queries::admin_passkey_challenges::Taken::Missing => {
            return Ok(AddOutcome::NoChallenge);
        },
    }
    let step_up = database::queries::admin_user_auth_attempts::StepUp::AddPasskey;
    let judged = crate::admin_step_up::judge(connection, &rechecked, step_up);
    let passed = match judged.await? {
        std::ops::ControlFlow::Continue(passed) => passed,
        std::ops::ControlFlow::Break(refused) => return Ok(AddOutcome::Refused(refused)),
    };
    let live = database::queries::admin_user_passkeys::list_live(connection, admin_id).await?;
    if live.len() >= usize::from(LIVE_MAX) {
        return Ok(AddOutcome::TooMany);
    }
    if live.iter().any(|passkey| passkey.name == *name) {
        return Ok(AddOutcome::NameTaken);
    }
    let credential_taken =
        database::queries::admin_user_passkeys::credential_taken(connection, &credential.id);
    if credential_taken.await? {
        return Ok(AddOutcome::CredentialTaken);
    }
    let attempt = crate::admin_step_up::record_passed(connection, passed).await?;
    let added = database::queries::admin_user_passkeys::add(
        connection, admin_id, name, credential, attempt,
    );
    let added = added.await?;
    let found = database::queries::admin_user_passkeys::find_live(connection, admin_id, name);
    assert_eq!(found.await?, Some(added), "the passkey added is the one live of its name");
    Ok(AddOutcome::Added)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: database::queries::admin_user_passkeys::Name,
    pub credential_id: webauthn::CredentialId,
    pub added_at: time::OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum ListOutcome {
    Listed(Vec<Listed>),
    NoSession,
    MustChangePassword,
}

pub async fn list(
    database: &database::Pool,
    token: &crate::admin_sessions::Token,
) -> Result<ListOutcome, crate::admin_sessions::Error> {
    let digest = token.digest();
    let listed = database.write(async move |connection| {
        let admin = match crate::admin_sessions::fresh_session(connection, &digest).await? {
            std::ops::ControlFlow::Continue(admin) => admin,
            std::ops::ControlFlow::Break(crate::admin_sessions::FreshRefused::NoSession) => {
                return Ok(ListOutcome::NoSession);
            },
            std::ops::ControlFlow::Break(
                crate::admin_sessions::FreshRefused::MustChangePassword,
            ) => {
                return Ok(ListOutcome::MustChangePassword);
            },
        };
        let live =
            database::queries::admin_user_passkeys::list_live(connection, admin.id()).await?;
        let listed = live
            .into_iter()
            .map(|passkey| {
                let database::queries::admin_user_passkeys::Passkey {
                    id: _,
                    name,
                    credential_id,
                    added_at,
                } = passkey;
                Listed { name, credential_id, added_at }
            })
            .collect();
        Ok(ListOutcome::Listed(listed))
    });
    Ok(listed.await?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum RemoveOutcome {
    Removed,
    Refused(crate::admin_step_up::Refused),
    NoPasskey,
}

pub async fn remove(
    database: &database::Pool,
    keys: &crate::admin_step_up::Keys<'_, impl seal::Open>,
    token: &crate::admin_sessions::Token,
    proof: crate::admin_step_up::Proof,
    credential_id: webauthn::CredentialId,
) -> Result<RemoveOutcome, crate::admin_sessions::Error> {
    let fresh = match crate::admin_step_up::prove(database, keys, token, proof).await? {
        std::ops::ControlFlow::Continue(fresh) => fresh,
        std::ops::ControlFlow::Break(refused) => return Ok(RemoveOutcome::Refused(refused)),
    };
    let digest = token.digest();
    let removed = database.write(async move |connection| {
        record_remove(connection, &digest, &fresh, &credential_id).await
    });
    Ok(removed.await?)
}

async fn record_remove(
    connection: &mut database::WriteConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
    fresh: &crate::admin_step_up::Fresh,
    credential_id: &webauthn::CredentialId,
) -> Result<RemoveOutcome, database::Error> {
    let rechecked = match crate::admin_step_up::fresh_admin(connection, digest, fresh).await? {
        std::ops::ControlFlow::Continue(rechecked) => rechecked,
        std::ops::ControlFlow::Break(refused) => return Ok(RemoveOutcome::Refused(refused)),
    };
    let step_up = database::queries::admin_user_auth_attempts::StepUp::RemovePasskey;
    let judged = crate::admin_step_up::judge(connection, &rechecked, step_up);
    let passed = match judged.await? {
        std::ops::ControlFlow::Continue(passed) => passed,
        std::ops::ControlFlow::Break(refused) => return Ok(RemoveOutcome::Refused(refused)),
    };
    let admin_id = rechecked.admin().id();
    let found = database::queries::admin_user_passkeys::find_live_by_credential(
        connection,
        admin_id,
        credential_id,
    );
    let Some(removed) = found.await? else {
        return Ok(RemoveOutcome::NoPasskey);
    };
    let attempt = crate::admin_step_up::record_passed(connection, passed).await?;
    database::queries::admin_user_passkeys::remove(connection, removed, attempt).await?;
    Ok(RemoveOutcome::Removed)
}

pub struct StepUpBegun {
    pub challenge: webauthn::Challenge,
    pub allowed: Vec<webauthn::CredentialId>,
}

#[must_use]
pub enum BeginStepUpOutcome {
    Begun(StepUpBegun),
    NoSession,
    MustChangePassword,
    NoPasskey,
}

enum StepUpBeginning {
    Made(Vec<webauthn::CredentialId>),
    Refused(crate::admin_sessions::FreshRefused),
    NoPasskey,
}

pub async fn begin_step_up(
    database: &database::Pool,
    token: &crate::admin_sessions::Token,
) -> Result<BeginStepUpOutcome, crate::admin_sessions::Error> {
    let challenge = webauthn::Challenge::generate()
        .map_err(|error| crate::admin_sessions::Error::NoRandomness(error.0))?;
    let digest = token.digest();
    let begun = challenge.clone();
    let made = database.write(async move |connection| {
        let admin = match crate::admin_sessions::fresh_session(connection, &digest).await? {
            std::ops::ControlFlow::Continue(admin) => admin,
            std::ops::ControlFlow::Break(refused) => return Ok(StepUpBeginning::Refused(refused)),
        };
        let live =
            database::queries::admin_user_passkeys::list_live(connection, admin.id()).await?;
        if live.is_empty() {
            return Ok(StepUpBeginning::NoPasskey);
        }
        let stepping_up = database::queries::admin_passkey_challenges::Ceremony::StepUp;
        let pending = database::queries::admin_passkey_challenges::begin(
            connection,
            admin.id(),
            stepping_up,
            &begun,
        );
        pending.await?;
        Ok(StepUpBeginning::Made(live.into_iter().map(|passkey| passkey.credential_id).collect()))
    });
    Ok(match made.await? {
        StepUpBeginning::Made(allowed) => {
            assert!(!allowed.is_empty(), "a step-up is begun with a live passkey");
            BeginStepUpOutcome::Begun(StepUpBegun { challenge, allowed })
        },
        StepUpBeginning::Refused(crate::admin_sessions::FreshRefused::NoSession) => {
            BeginStepUpOutcome::NoSession
        },
        StepUpBeginning::Refused(crate::admin_sessions::FreshRefused::MustChangePassword) => {
            BeginStepUpOutcome::MustChangePassword
        },
        StepUpBeginning::NoPasskey => BeginStepUpOutcome::NoPasskey,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum RemoveAllOutcome {
    Removed(usize),
    NotFound,
    Deactivated,
    NoPasskey,
}

pub async fn remove_all(
    database: &database::Pool,
    indexes: &blind_index::Indexes,
    email: &crate::admins::Email,
    host: &database::queries::admin_users::Host,
) -> Result<RemoveAllOutcome, crate::admin_sessions::Error> {
    let tag = email.blind_index(indexes);
    let host = host.clone();
    let removed = database.write(async move |connection| {
        let found = database::queries::admin_users::find_by_email_blind_index(connection, &tag);
        let Some(admin) = found.await? else {
            return Ok(RemoveAllOutcome::NotFound);
        };
        let Some(admin) = admin.active() else {
            return Ok(RemoveAllOutcome::Deactivated);
        };
        let live =
            database::queries::admin_user_passkeys::list_live(connection, admin.id()).await?;
        if live.is_empty() {
            return Ok(RemoveAllOutcome::NoPasskey);
        }
        let removed =
            database::queries::admin_user_passkeys::remove_on_host(connection, admin.id(), &host);
        let removed = removed.await?;
        assert_eq!(removed, live.len(), "every live passkey of the admin is removed");
        let end = database::queries::admin_sessions::End::PasskeysRemoved;
        database::queries::admin_sessions::end_of(connection, admin.id(), end).await?;
        Ok(RemoveAllOutcome::Removed(removed))
    });
    Ok(removed.await?)
}

pub const EXPIRE_ROWS_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(100).unwrap();

pub async fn expire_challenges(database: &database::Pool) -> Result<usize, database::Error> {
    database
        .write(async |connection| {
            database::queries::admin_passkey_challenges::expire(connection, EXPIRE_ROWS_MAX).await
        })
        .await
}

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) fn relying_party() -> webauthn::RelyingParty {
        webauthn::RelyingParty::new("example.com", "https://admin.example.com").unwrap()
    }

    pub(crate) fn authenticator() -> webauthn::testing::Authenticator {
        webauthn::testing::Authenticator::new(webauthn::Algorithm::Es256)
    }

    fn name(text: &str) -> database::queries::admin_user_passkeys::Name {
        database::queries::admin_user_passkeys::Name::try_from(text.to_owned()).unwrap()
    }

    pub(crate) fn credentials(
        password: &str,
        offered: crate::admin_totp::Offered,
    ) -> crate::admin_step_up::Credentials {
        crate::admin_step_up::Credentials {
            password: password::Password::try_from(password.to_owned()).unwrap(),
            offered,
            client_address: crate::admin_sessions::tests::client_address(),
        }
    }

    pub(crate) fn by_password() -> crate::admin_step_up::Credentials {
        let nothing = crate::admin_totp::Offered::Nothing;
        credentials(crate::admin_sessions::tests::NEW, nothing)
    }

    async fn begin(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
    ) -> crate::admin_passkeys::BeginOutcome {
        let cipher = std::sync::Arc::new(seal::testing::cipher());
        let indexes = std::sync::Arc::new(blind_index::testing::indexes());
        let begun = crate::admin_passkeys::begin_add(&setup.database, cipher, indexes, token);
        begun.await.unwrap()
    }

    pub(crate) async fn begun(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
    ) -> crate::admin_passkeys::Begun {
        match begin(setup, token).await {
            crate::admin_passkeys::BeginOutcome::Begun(begun) => begun,
            crate::admin_passkeys::BeginOutcome::NoSession => panic!("no session"),
            crate::admin_passkeys::BeginOutcome::MustChangePassword => {
                panic!("must change the password")
            },
            crate::admin_passkeys::BeginOutcome::TooMany => panic!("too many"),
        }
    }

    pub(crate) fn adding(
        text: &str,
        challenge: &webauthn::Challenge,
        authenticator: &webauthn::testing::Authenticator,
    ) -> crate::admin_passkeys::Adding {
        let response = authenticator.register(&relying_party(), challenge);
        crate::admin_passkeys::Adding {
            name: name(text),
            challenge: challenge.clone(),
            client_data_json: response.client_data_json,
            attestation_object: response.attestation_object,
        }
    }

    pub(crate) async fn finish(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
        credentials: crate::admin_step_up::Credentials,
        adding: crate::admin_passkeys::Adding,
    ) -> crate::admin_passkeys::AddOutcome {
        let proof = crate::admin_step_up::Proof::Password(credentials);
        finish_by(setup, token, proof, adding).await
    }

    pub(crate) async fn finish_by(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
        proof: crate::admin_step_up::Proof,
        adding: crate::admin_passkeys::Adding,
    ) -> crate::admin_passkeys::AddOutcome {
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let relying_party = crate::admin_step_up::tests::relying_party();
        let keys = crate::admin_step_up::Keys {
            hasher: &setup.hasher,
            cipher: &cipher,
            indexes: &indexes,
            relying_party: &relying_party,
        };
        let finished =
            crate::admin_passkeys::finish_add(&setup.database, &keys, token, proof, adding);
        finished.await.unwrap()
    }

    pub(crate) async fn first_passkey(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
        text: &str,
    ) -> webauthn::testing::Authenticator {
        let begun = begun(setup, token).await;
        let authenticator = authenticator().naming(begun.user_handle.as_bytes());
        let adding = adding(text, &begun.challenge, &authenticator);
        let added = finish(setup, token, by_password(), adding).await;
        assert_eq!(added, crate::admin_passkeys::AddOutcome::Added);
        authenticator
    }

    pub(crate) fn asserted(
        authenticator: &mut webauthn::testing::Authenticator,
        challenge: &webauthn::Challenge,
    ) -> crate::admin_passkeys::Asserted {
        let response = authenticator.assert(&relying_party(), challenge);
        crate::admin_passkeys::Asserted {
            challenge: challenge.clone(),
            credential_id: webauthn::CredentialId::from_bytes(&response.credential_id).unwrap(),
            client_data_json: response.client_data_json,
            authenticator_data: response.authenticator_data,
            signature: response.signature,
            user_handle: response.user_handle,
        }
    }

    pub(crate) async fn begin_step_up(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
    ) -> crate::admin_passkeys::BeginStepUpOutcome {
        let begun = crate::admin_passkeys::begin_step_up(&setup.database, token);
        begun.await.unwrap()
    }

    pub(crate) async fn by_passkey(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
        authenticator: &mut webauthn::testing::Authenticator,
    ) -> crate::admin_step_up::Proof {
        let crate::admin_passkeys::BeginStepUpOutcome::Begun(begun) =
            begin_step_up(setup, token).await
        else {
            panic!("no step-up begun");
        };
        crate::admin_step_up::Proof::Passkey(crate::admin_step_up::PasskeyProof {
            asserted: asserted(authenticator, &begun.challenge),
            client_address: crate::admin_sessions::tests::client_address(),
        })
    }

    pub(crate) async fn totp_on(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
    ) -> totp::Secret {
        crate::admin_totp::tests::turned_on(setup, token).await.0
    }

    pub(crate) fn by_code(
        setup: &crate::admin_sessions::tests::Setup,
        secret: &totp::Secret,
    ) -> crate::admin_step_up::Credentials {
        setup.pass(std::time::Duration::from_secs(30));
        let step = crate::admin_totp::tests::now_step(setup);
        let code = crate::admin_totp::Offered::Totp(totp::testing::code(secret, step));
        credentials(crate::admin_sessions::tests::NEW, code)
    }

    async fn add(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
        secret: &totp::Secret,
        text: &str,
        authenticator: &webauthn::testing::Authenticator,
    ) -> crate::admin_passkeys::AddOutcome {
        let begun = begun(setup, token).await;
        let stepped_up = by_code(setup, secret);
        finish(setup, token, stepped_up, adding(text, &begun.challenge, authenticator)).await
    }

    async fn listed(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
    ) -> Vec<String> {
        let listed = crate::admin_passkeys::list(&setup.database, token);
        let crate::admin_passkeys::ListOutcome::Listed(listed) = listed.await.unwrap() else {
            panic!("not listed");
        };
        listed.iter().map(|passkey| passkey.name.to_string()).collect()
    }

    async fn credential_of(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
        text: &str,
    ) -> webauthn::CredentialId {
        let listed = crate::admin_passkeys::list(&setup.database, token);
        let crate::admin_passkeys::ListOutcome::Listed(listed) = listed.await.unwrap() else {
            panic!("not listed");
        };
        let named = listed.into_iter().find(|passkey| *passkey.name == *text);
        named.unwrap_or_else(|| panic!("{text}: no live passkey")).credential_id
    }

    async fn remove(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
        credentials: crate::admin_step_up::Credentials,
        credential_id: &webauthn::CredentialId,
    ) -> crate::admin_passkeys::RemoveOutcome {
        let proof = crate::admin_step_up::Proof::Password(credentials);
        removed_by(setup, token, proof, credential_id).await
    }

    pub(crate) async fn removed_by(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
        proof: crate::admin_step_up::Proof,
        credential_id: &webauthn::CredentialId,
    ) -> crate::admin_passkeys::RemoveOutcome {
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let relying_party = crate::admin_step_up::tests::relying_party();
        let keys = crate::admin_step_up::Keys {
            hasher: &setup.hasher,
            cipher: &cipher,
            indexes: &indexes,
            relying_party: &relying_party,
        };
        let removed = crate::admin_passkeys::remove(
            &setup.database,
            &keys,
            token,
            proof,
            credential_id.clone(),
        );
        removed.await.unwrap()
    }

    pub(crate) async fn rows(setup: &crate::admin_sessions::tests::Setup) -> Vec<String> {
        let select = "SELECT concat_ws(' ', name,
                        CASE WHEN credential_id IS NULL THEN 'cleared' ELSE 'held' END,
                        CASE WHEN removed_at IS NULL THEN 'live' ELSE 'removed' END)
                      FROM admin_user_passkeys ORDER BY id";
        let rows = setup.client.query(select, &[]).await.unwrap();
        rows.iter().map(|row| row.get(0)).collect()
    }

    pub(crate) async fn challenges(setup: &crate::admin_sessions::tests::Setup) -> i64 {
        let select = "SELECT count(*) FROM admin_passkey_challenges";
        setup.client.query_one(select, &[]).await.unwrap().get(0)
    }

    pub(crate) async fn last_attempt(setup: &crate::admin_sessions::tests::Setup) -> String {
        crate::admin_totp::tests::attempts(setup).await.pop().unwrap()
    }

    #[tokio::test]
    async fn an_admin_adds_a_named_passkey_after_a_fresh_sign_in_and_lists_it() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let (laptop, phone) = (authenticator(), authenticator());

        let begun = begun(&setup, &token).await;
        let outcome =
            finish(&setup, &token, by_password(), adding("Laptop", &begun.challenge, &laptop))
                .await;

        assert_eq!(outcome, crate::admin_passkeys::AddOutcome::Added);
        let crate::admin_sessions::AuthenticateOutcome::Full(session) =
            setup.authenticated(&token).await
        else {
            panic!("no full session");
        };
        assert_eq!(begun.user_handle, session.public_id());
        assert_eq!(begun.user_name.as_str(), crate::admin_sessions::tests::EMAIL);
        assert_eq!(begun.excluded, []);
        assert_eq!(last_attempt(&setup).await, "add_passkey password succeeded");
        assert_eq!(challenges(&setup).await, 0);
        let secret = totp_on(&setup, &token).await;
        let next = self::begun(&setup, &token).await;
        assert_eq!(
            next.excluded,
            [webauthn::CredentialId::from_bytes(laptop.credential_id()).unwrap()]
        );
        let stepped_up = by_code(&setup, &secret);
        let outcome =
            finish(&setup, &token, stepped_up, adding("Phone", &next.challenge, &phone)).await;
        assert_eq!(outcome, crate::admin_passkeys::AddOutcome::Added);
        assert_eq!(last_attempt(&setup).await, "add_passkey password_and_totp succeeded");
        assert_eq!(listed(&setup, &token).await, ["Laptop", "Phone"]);
    }

    #[tokio::test]
    async fn a_second_live_passkey_of_a_name_is_refused_and_a_removed_one_keeps_its_row() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let secret = totp_on(&setup, &token).await;
        let added = crate::admin_passkeys::AddOutcome::Added;
        assert_eq!(add(&setup, &token, &secret, "Laptop", &authenticator()).await, added);

        let again = add(&setup, &token, &secret, "Laptop", &authenticator()).await;

        assert_eq!(again, crate::admin_passkeys::AddOutcome::NameTaken);
        let laptop = credential_of(&setup, &token, "Laptop").await;
        let removed = remove(&setup, &token, by_code(&setup, &secret), &laptop).await;
        assert_eq!(removed, crate::admin_passkeys::RemoveOutcome::Removed);
        assert_eq!(last_attempt(&setup).await, "remove_passkey password_and_totp succeeded");
        assert_eq!(listed(&setup, &token).await, Vec::<String>::new());
        assert_eq!(rows(&setup).await, ["Laptop cleared removed"]);
        assert_eq!(add(&setup, &token, &secret, "Laptop", &authenticator()).await, added);
        assert_eq!(rows(&setup).await, ["Laptop cleared removed", "Laptop held live"]);
    }

    #[tokio::test]
    async fn a_removal_of_a_removed_credential_spares_the_passkey_that_took_its_name() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let secret = totp_on(&setup, &token).await;
        let added = crate::admin_passkeys::AddOutcome::Added;
        assert_eq!(add(&setup, &token, &secret, "Laptop", &authenticator()).await, added);
        let first = credential_of(&setup, &token, "Laptop").await;
        let removed = remove(&setup, &token, by_code(&setup, &secret), &first).await;
        assert_eq!(removed, crate::admin_passkeys::RemoveOutcome::Removed);
        assert_eq!(add(&setup, &token, &secret, "Laptop", &authenticator()).await, added);

        let stale = remove(&setup, &token, by_code(&setup, &secret), &first).await;

        assert_eq!(stale, crate::admin_passkeys::RemoveOutcome::NoPasskey);
        assert_eq!(last_attempt(&setup).await, "add_passkey password_and_totp succeeded");
        assert_eq!(rows(&setup).await, ["Laptop cleared removed", "Laptop held live"]);
        assert_ne!(credential_of(&setup, &token, "Laptop").await, first);
    }

    #[tokio::test]
    async fn a_credential_that_is_a_live_passkey_already_is_refused() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let secret = totp_on(&setup, &token).await;
        let laptop = authenticator();
        let added = crate::admin_passkeys::AddOutcome::Added;
        assert_eq!(add(&setup, &token, &secret, "Laptop", &laptop).await, added);

        let again = add(&setup, &token, &secret, "Laptop again", &laptop).await;

        assert_eq!(again, crate::admin_passkeys::AddOutcome::CredentialTaken);
        assert_eq!(listed(&setup, &token).await, ["Laptop"]);
    }

    #[tokio::test]
    async fn a_wrong_password_is_a_failed_attempt_and_spends_the_challenge() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let laptop = authenticator();
        let begun = begun(&setup, &token).await;
        let nothing = crate::admin_totp::Offered::Nothing;

        let wrong = finish(
            &setup,
            &token,
            credentials("not the password", nothing),
            adding("Laptop", &begun.challenge, &laptop),
        )
        .await;

        let refused = crate::admin_step_up::Refused::WrongCredentials;
        assert_eq!(wrong, crate::admin_passkeys::AddOutcome::Refused(refused));
        assert_eq!(last_attempt(&setup).await, "add_passkey password wrong_password");
        let replayed =
            finish(&setup, &token, by_password(), adding("Laptop", &begun.challenge, &laptop))
                .await;
        assert_eq!(replayed, crate::admin_passkeys::AddOutcome::NoChallenge);
        assert_eq!(rows(&setup).await, Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_challenge_is_used_once_and_refused_once_expired() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let laptop = authenticator();
        let begun = begun(&setup, &token).await;
        let added =
            finish(&setup, &token, by_password(), adding("Laptop", &begun.challenge, &laptop))
                .await;
        assert_eq!(added, crate::admin_passkeys::AddOutcome::Added);

        let replayed = finish(
            &setup,
            &token,
            by_password(),
            adding("Phone", &begun.challenge, &authenticator()),
        )
        .await;
        let late = self::begun(&setup, &token).await;
        setup.pass(crate::admin_passkeys::CHALLENGE_LIFE);
        let expired = finish(
            &setup,
            &token,
            by_password(),
            adding("Phone", &late.challenge, &authenticator()),
        )
        .await;

        assert_eq!(replayed, crate::admin_passkeys::AddOutcome::NoChallenge);
        assert_eq!(expired, crate::admin_passkeys::AddOutcome::Expired);
        assert_eq!(challenges(&setup).await, 0);
        assert_eq!(listed(&setup, &token).await, ["Laptop"]);
        assert_eq!(crate::admin_passkeys::CHALLENGE_LIFE, std::time::Duration::from_mins(5));
    }

    #[tokio::test]
    async fn a_registration_that_fails_its_checks_is_refused_before_the_password_is_asked() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let laptop = authenticator();
        let begun = begun(&setup, &token).await;
        let elsewhere = webauthn::RelyingParty::new("example.org", "https://example.org").unwrap();
        let response = laptop.register(&elsewhere, &begun.challenge);
        let foreign = crate::admin_passkeys::Adding {
            name: name("Laptop"),
            challenge: begun.challenge.clone(),
            client_data_json: response.client_data_json,
            attestation_object: response.attestation_object,
        };
        let nothing = crate::admin_totp::Offered::Nothing;

        let refused =
            finish(&setup, &token, credentials("not the password", nothing), foreign).await;

        assert!(
            matches!(refused, crate::admin_passkeys::AddOutcome::Registration(_)),
            "{refused:?}"
        );
        assert_eq!(last_attempt(&setup).await, "change_password password succeeded");
        let added =
            finish(&setup, &token, by_password(), adding("Laptop", &begun.challenge, &laptop))
                .await;
        assert_eq!(added, crate::admin_passkeys::AddOutcome::Added);
    }

    #[tokio::test]
    async fn an_admin_with_totp_on_adds_and_removes_with_its_code() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let (secret, _) = crate::admin_totp::tests::turned_on(&setup, &token).await;
        let laptop = authenticator();
        let begun = begun(&setup, &token).await;

        let alone =
            finish(&setup, &token, by_password(), adding("Laptop", &begun.challenge, &laptop))
                .await;

        let refused = crate::admin_step_up::Refused::WrongCredentials;
        assert_eq!(alone, crate::admin_passkeys::AddOutcome::Refused(refused));
        assert_eq!(last_attempt(&setup).await, "add_passkey password missing_second_factor");
        let code = || {
            let step = crate::admin_totp::tests::now_step(&setup);
            crate::admin_totp::Offered::Totp(totp::testing::code(&secret, step))
        };
        let begun = self::begun(&setup, &token).await;
        let with_code = credentials(crate::admin_sessions::tests::NEW, code());
        let added = finish(&setup, &token, with_code, adding("Laptop", &begun.challenge, &laptop));
        assert_eq!(added.await, crate::admin_passkeys::AddOutcome::Added);
        assert_eq!(last_attempt(&setup).await, "add_passkey password_and_totp succeeded");
        setup.pass(std::time::Duration::from_secs(30));
        let laptop = credential_of(&setup, &token, "Laptop").await;
        let alone = remove(&setup, &token, by_password(), &laptop).await;
        assert_eq!(alone, crate::admin_passkeys::RemoveOutcome::Refused(refused));
        let with_code = credentials(crate::admin_sessions::tests::NEW, code());
        let removed = remove(&setup, &token, with_code, &laptop).await;
        assert_eq!(removed, crate::admin_passkeys::RemoveOutcome::Removed);
        assert_eq!(last_attempt(&setup).await, "remove_passkey password_and_totp succeeded");
    }

    #[tokio::test]
    async fn a_wrong_password_removes_nothing_and_is_a_failed_attempt() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let begun = begun(&setup, &token).await;
        let added = finish(
            &setup,
            &token,
            by_password(),
            adding("Laptop", &begun.challenge, &authenticator()),
        )
        .await;
        assert_eq!(added, crate::admin_passkeys::AddOutcome::Added);
        let nothing = crate::admin_totp::Offered::Nothing;
        let laptop = credential_of(&setup, &token, "Laptop").await;

        let wrong = remove(&setup, &token, credentials("not the password", nothing), &laptop).await;

        let refused = crate::admin_step_up::Refused::WrongCredentials;
        assert_eq!(wrong, crate::admin_passkeys::RemoveOutcome::Refused(refused));
        assert_eq!(last_attempt(&setup).await, "remove_passkey password wrong_password");
        assert_eq!(rows(&setup).await, ["Laptop held live"]);
    }

    #[tokio::test]
    async fn the_eleventh_live_passkey_is_refused_at_begin_and_at_finish() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let secret = totp_on(&setup, &token).await;
        let added = crate::admin_passkeys::AddOutcome::Added;
        for index in 1..crate::admin_passkeys::LIVE_MAX {
            let outcome =
                add(&setup, &token, &secret, &format!("Key {index}"), &authenticator()).await;
            assert_eq!(outcome, added, "{index}");
        }
        let eleventh = begun(&setup, &token).await;
        let micros = setup.clock.lock().unwrap().unix_timestamp_nanos() / 1000;
        let at = format!("(TIMESTAMPTZ 'epoch' + {micros} * INTERVAL '1 microsecond')");
        let inserted = format!(
            "INSERT INTO admin_user_auth_attempts (
               admin_user_id, kind, method, outcome, client_address, at, passkey_challenge,
               passkey_id
             ) SELECT id, 'add_passkey', 'passkey', 'succeeded', '203.0.113.7', {at},
                 decode(md5(random()::text) || md5(random()::text), 'hex'),
                 (SELECT min(passkey.id) FROM admin_user_passkeys AS passkey
                  WHERE passkey.admin_user_id = admin_users.id AND passkey.removed_at IS NULL)
               FROM admin_users;
             INSERT INTO admin_user_passkeys (
               admin_user_id, name, credential_id, public_key, counter, added_at,
               added_by_attempt_id
             ) SELECT id, 'Key 10', decode(repeat('0a', 16), 'hex'), decode('a501020326', 'hex'),
                 0, {at}, (SELECT max(id) FROM admin_user_auth_attempts)
               FROM admin_users"
        );
        setup.client.batch_execute(&inserted).await.unwrap();
        setup.pass(std::time::Duration::from_secs(1));

        let at_finish = finish(
            &setup,
            &token,
            by_code(&setup, &secret),
            adding("Key 11", &eleventh.challenge, &authenticator()),
        )
        .await;
        let at_begin = begin(&setup, &token).await;

        assert_eq!(at_finish, crate::admin_passkeys::AddOutcome::TooMany);
        assert!(
            matches!(at_begin, crate::admin_passkeys::BeginOutcome::TooMany),
            "a begin past the max"
        );
        assert_eq!(listed(&setup, &token).await.len(), 10);
        let third = credential_of(&setup, &token, "Key 3").await;
        let removed = remove(&setup, &token, by_code(&setup, &secret), &third).await;
        assert_eq!(removed, crate::admin_passkeys::RemoveOutcome::Removed);
        assert_eq!(add(&setup, &token, &secret, "Key 11", &authenticator()).await, added);
    }

    #[tokio::test]
    async fn a_session_that_must_change_its_password_neither_begins_nor_lists() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = setup.signed_in(setup.password.expose()).await.token;

        let begun = begin(&setup, &token).await;
        let listed = crate::admin_passkeys::list(&setup.database, &token);

        assert!(matches!(begun, crate::admin_passkeys::BeginOutcome::MustChangePassword));
        assert_eq!(listed.await.unwrap(), crate::admin_passkeys::ListOutcome::MustChangePassword);
        assert_eq!(challenges(&setup).await, 0);
    }

    #[tokio::test]
    async fn a_second_begin_replaces_the_pending_challenge() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let first = begun(&setup, &token).await;

        let second = self::begun(&setup, &token).await;

        assert_eq!(challenges(&setup).await, 1);
        let replaced = finish(
            &setup,
            &token,
            by_password(),
            adding("Laptop", &first.challenge, &authenticator()),
        )
        .await;
        assert_eq!(replaced, crate::admin_passkeys::AddOutcome::NoChallenge);
        let added = finish(
            &setup,
            &token,
            by_password(),
            adding("Laptop", &second.challenge, &authenticator()),
        )
        .await;
        assert_eq!(added, crate::admin_passkeys::AddOutcome::Added);
        assert_eq!(listed(&setup, &token).await, ["Laptop"]);
    }

    #[tokio::test]
    async fn the_cron_deletes_the_challenges_past_their_life() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let life = crate::admin_passkeys::CHALLENGE_LIFE;
        let micro = std::time::Duration::from_micros(1);
        begun(&setup, &token).await;
        setup.pass(life);
        let expired = crate::admin_passkeys::expire_challenges(&setup.database).await;
        let fresh = begun(&setup, &token).await;
        setup.pass(life.checked_sub(micro).unwrap());

        let kept = crate::admin_passkeys::expire_challenges(&setup.database).await;

        assert_eq!(expired.unwrap(), 1);
        assert_eq!(kept.unwrap(), 0);
        assert_eq!(challenges(&setup).await, 1);
        let added = finish(
            &setup,
            &token,
            by_password(),
            adding("Laptop", &fresh.challenge, &authenticator()),
        )
        .await;
        assert_eq!(added, crate::admin_passkeys::AddOutcome::Added);
    }

    fn pod(setup: &crate::admin_sessions::tests::Setup) -> database::Pool {
        let clock = std::sync::Arc::clone(&setup.clock);
        database::testing::pool_with_clock(
            setup.test_database.url(),
            std::num::NonZeroU16::MIN,
            database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap(),
            std::sync::Arc::new(move || *clock.lock().unwrap()),
        )
        .unwrap()
    }

    fn registered(
        challenge: &webauthn::Challenge,
        authenticator: &webauthn::testing::Authenticator,
    ) -> webauthn::Credential {
        let relying_party = relying_party();
        let response = authenticator.register(&relying_party, challenge);
        relying_party.verify_registration(challenge, &response.registration()).unwrap()
    }

    fn recovery_code(text: &str) -> crate::admin_totp::Offered {
        crate::admin_totp::Offered::RecoveryCode(totp::RecoveryCode::from_text(text).unwrap())
    }

    #[tokio::test]
    async fn two_finishes_of_one_challenge_at_once_on_two_pods_past_the_ninth_make_one_tenth() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let (secret, codes) = crate::admin_totp::tests::turned_on(&setup, &token).await;
        let added = crate::admin_passkeys::AddOutcome::Added;
        for index in 1..crate::admin_passkeys::LIVE_MAX {
            let outcome =
                add(&setup, &token, &secret, &format!("Key {index}"), &authenticator()).await;
            assert_eq!(outcome, added, "{index}");
        }
        let pods = [pod(&setup), pod(&setup)];
        let digest = token.digest();
        let fresh = crate::admin_step_up::tests::fresh_with(
            &setup.database,
            &token,
            recovery_code(&codes[0]),
        )
        .await;
        let challenge = begun(&setup, &token).await.challenge;
        let credentials =
            [registered(&challenge, &authenticator()), registered(&challenge, &authenticator())];
        let names = ["Key 10", "Key 11"].map(name);
        let on = async |index: usize| {
            pods[index]
                .write(async |connection| {
                    let registered = crate::admin_passkeys::Registered {
                        challenge: &challenge,
                        name: &names[index],
                        credential: &credentials[index],
                    };
                    crate::admin_passkeys::record_add(connection, &digest, &fresh, registered).await
                })
                .await
                .unwrap()
        };

        let (one, two) = tokio::join!(on(0), on(1));
        let mut outcomes = [one, two];
        outcomes.sort_by_key(|outcome| *outcome != crate::admin_passkeys::AddOutcome::Added);

        assert_eq!(outcomes, [added, crate::admin_passkeys::AddOutcome::NoChallenge]);
        assert_eq!(listed(&setup, &token).await.len(), 10);
        assert_eq!(challenges(&setup).await, 0);
    }

    #[tokio::test]
    async fn two_removals_of_one_passkey_at_once_on_two_pods_remove_it_once() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let (secret, codes) = crate::admin_totp::tests::turned_on(&setup, &token).await;
        let added = add(&setup, &token, &secret, "Laptop", &authenticator()).await;
        assert_eq!(added, crate::admin_passkeys::AddOutcome::Added);
        let pods = [pod(&setup), pod(&setup)];
        let digest = token.digest();
        let mut fresh = Vec::new();
        for code in &codes[..2] {
            let database = &setup.database;
            let with =
                crate::admin_step_up::tests::fresh_with(database, &token, recovery_code(code));
            fresh.push(with.await);
        }
        let laptop = credential_of(&setup, &token, "Laptop").await;
        let on = async |index: usize| {
            pods[index]
                .write(async |connection| {
                    let fresh = &fresh[index];
                    crate::admin_passkeys::record_remove(connection, &digest, fresh, &laptop).await
                })
                .await
                .unwrap()
        };

        let (one, two) = tokio::join!(on(0), on(1));

        let mut outcomes = [one, two];
        outcomes.sort_by_key(|outcome| *outcome != crate::admin_passkeys::RemoveOutcome::Removed);
        assert_eq!(
            outcomes,
            [
                crate::admin_passkeys::RemoveOutcome::Removed,
                crate::admin_passkeys::RemoveOutcome::NoPasskey
            ]
        );
        assert_eq!(rows(&setup).await, ["Laptop cleared removed"]);
    }

    async fn counters(setup: &crate::admin_sessions::tests::Setup) -> Vec<String> {
        let select = "SELECT concat_ws(' ', name, counter) FROM admin_user_passkeys ORDER BY id";
        let rows = setup.client.query(select, &[]).await.unwrap();
        rows.iter().map(|row| row.get(0)).collect()
    }

    #[tokio::test]
    async fn a_passkey_steps_up_to_add_and_remove_a_passkey_and_the_password_alone_then_doesn_t() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let mut laptop = first_passkey(&setup, &token, "Laptop").await;
        let phone = authenticator();
        let alone = begun(&setup, &token).await;

        let alone =
            finish(&setup, &token, by_password(), adding("Phone", &alone.challenge, &phone));
        let alone = alone.await;
        let next = begun(&setup, &token).await;
        let proof = by_passkey(&setup, &token, &mut laptop).await;
        let added =
            finish_by(&setup, &token, proof, adding("Phone", &next.challenge, &phone)).await;

        let refused = crate::admin_step_up::Refused::WrongCredentials;
        assert_eq!(alone, crate::admin_passkeys::AddOutcome::Refused(refused));
        assert_eq!(added, crate::admin_passkeys::AddOutcome::Added);
        let attempts = crate::admin_totp::tests::attempts(&setup).await;
        assert_eq!(
            attempts[attempts.len() - 2..],
            ["add_passkey password missing_second_factor", "add_passkey passkey succeeded"]
        );
        assert_eq!(counters(&setup).await, ["Laptop 1", "Phone 0"]);
        let phone = credential_of(&setup, &token, "Phone").await;
        let alone = remove(&setup, &token, by_password(), &phone).await;
        assert_eq!(alone, crate::admin_passkeys::RemoveOutcome::Refused(refused));
        let proof = by_passkey(&setup, &token, &mut laptop).await;
        let removed = removed_by(&setup, &token, proof, &phone).await;
        assert_eq!(removed, crate::admin_passkeys::RemoveOutcome::Removed);
        assert_eq!(last_attempt(&setup).await, "remove_passkey passkey succeeded");
        assert_eq!(counters(&setup).await, ["Laptop 2", "Phone 0"]);
    }

    fn proof_of(asserted: crate::admin_passkeys::Asserted) -> crate::admin_step_up::Proof {
        crate::admin_step_up::Proof::Passkey(crate::admin_step_up::PasskeyProof {
            asserted,
            client_address: crate::admin_sessions::tests::client_address(),
        })
    }

    async fn step_up_challenge(
        setup: &crate::admin_sessions::tests::Setup,
        token: &crate::admin_sessions::Token,
    ) -> webauthn::Challenge {
        match begin_step_up(setup, token).await {
            crate::admin_passkeys::BeginStepUpOutcome::Begun(begun) => begun.challenge,
            crate::admin_passkeys::BeginStepUpOutcome::NoSession
            | crate::admin_passkeys::BeginStepUpOutcome::MustChangePassword
            | crate::admin_passkeys::BeginStepUpOutcome::NoPasskey => {
                panic!("no step-up begun")
            },
        }
    }

    #[tokio::test]
    async fn a_passkey_step_up_takes_its_own_live_challenge_once_and_a_wrong_one_is_never_counted()
    {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let mut laptop = first_passkey(&setup, &token, "Laptop").await;
        let none = webauthn::CredentialId::from_bytes(&[9; 16]).unwrap();
        let refused = |refused| crate::admin_passkeys::RemoveOutcome::Refused(refused);
        let challenge = step_up_challenge(&setup, &token).await;
        let (used, replayed) =
            (asserted(&mut laptop, &challenge), asserted(&mut laptop, &challenge));
        let stepped_up = removed_by(&setup, &token, proof_of(used), &none).await;
        let before = crate::admin_totp::tests::attempts(&setup).await;

        let replayed = removed_by(&setup, &token, proof_of(replayed), &none).await;
        let late = step_up_challenge(&setup, &token).await;
        setup.pass(crate::admin_passkeys::CHALLENGE_LIFE);
        let late = removed_by(&setup, &token, proof_of(asserted(&mut laptop, &late)), &none).await;
        let adding = begun(&setup, &token).await.challenge;
        let adding = removed_by(&setup, &token, proof_of(asserted(&mut laptop, &adding)), &none);
        let adding = adding.await;
        let indexes = blind_index::testing::indexes();
        let signing_in = crate::admin_passkey_sign_in::begin(&setup.database, &indexes);
        let signing_in = signing_in.unwrap();
        let signing_in =
            removed_by(&setup, &token, proof_of(asserted(&mut laptop, &signing_in)), &none).await;
        let unrecorded = crate::admin_totp::tests::attempts(&setup).await;
        let mut wrongs = Vec::new();
        for _ in 0..6 {
            let challenge = step_up_challenge(&setup, &token).await;
            let other = asserted(&mut authenticator(), &challenge);
            wrongs.push(removed_by(&setup, &token, proof_of(other), &none).await);
        }

        assert_eq!(stepped_up, crate::admin_passkeys::RemoveOutcome::NoPasskey);
        let no_challenge = refused(crate::admin_step_up::Refused::NoChallenge);
        assert_eq!(replayed, no_challenge);
        assert_eq!(late, refused(crate::admin_step_up::Refused::ChallengeExpired));
        assert_eq!([adding, signing_in], [no_challenge; 2]);
        assert_eq!(unrecorded, before);
        assert_eq!(wrongs, [refused(crate::admin_step_up::Refused::WrongPasskey); 6]);
        assert_eq!(last_attempt(&setup).await, "remove_passkey passkey wrong_passkey");
        let (_, locked_until, _) = setup.row().await;
        assert_eq!(locked_until, None);
        let proof = by_passkey(&setup, &token, &mut laptop).await;
        let laptop_id = webauthn::CredentialId::from_bytes(laptop.credential_id()).unwrap();
        let removed = removed_by(&setup, &token, proof, &laptop_id).await;
        assert_eq!(removed, crate::admin_passkeys::RemoveOutcome::Removed);
    }

    #[tokio::test]
    async fn a_step_up_begins_on_a_full_session_with_a_live_passkey_and_offers_the_live_ones() {
        let setup = crate::admin_sessions::tests::setup().await;
        let issued = setup.signed_in(setup.password.expose()).await.token;
        let must_change = begin_step_up(&setup, &issued).await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let none = begin_step_up(&setup, &token).await;
        let laptop = first_passkey(&setup, &token, "Laptop").await;
        let stranger = crate::admin_sessions::Token::generate().unwrap();

        let begun = begin_step_up(&setup, &token).await;
        let no_session = begin_step_up(&setup, &stranger).await;

        assert!(matches!(
            must_change,
            crate::admin_passkeys::BeginStepUpOutcome::MustChangePassword
        ));
        assert!(matches!(none, crate::admin_passkeys::BeginStepUpOutcome::NoPasskey));
        assert!(matches!(no_session, crate::admin_passkeys::BeginStepUpOutcome::NoSession));
        let crate::admin_passkeys::BeginStepUpOutcome::Begun(begun) = begun else {
            panic!("no step-up begun");
        };
        assert_eq!(
            begun.allowed,
            [webauthn::CredentialId::from_bytes(laptop.credential_id()).unwrap()]
        );
        assert_eq!(challenges(&setup).await, 1);
    }

    #[tokio::test]
    async fn a_passkey_steps_up_while_the_password_is_locked_out() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let mut laptop = first_passkey(&setup, &token, "Laptop").await;
        let laptop_id = webauthn::CredentialId::from_bytes(laptop.credential_id()).unwrap();
        let nothing = || crate::admin_totp::Offered::Nothing;
        for _ in 0..5 {
            let wrong =
                remove(&setup, &token, credentials("not the password", nothing()), &laptop_id);
            let refused = crate::admin_step_up::Refused::WrongCredentials;
            assert_eq!(wrong.await, crate::admin_passkeys::RemoveOutcome::Refused(refused));
        }
        let locked = remove(&setup, &token, by_password(), &laptop_id).await;
        let refused = crate::admin_step_up::Refused::LockedOut;
        assert_eq!(locked, crate::admin_passkeys::RemoveOutcome::Refused(refused));

        let proof = by_passkey(&setup, &token, &mut laptop).await;
        let removed = removed_by(&setup, &token, proof, &laptop_id).await;

        assert_eq!(removed, crate::admin_passkeys::RemoveOutcome::Removed);
    }

    async fn removed_all(
        setup: &crate::admin_sessions::tests::Setup,
        email: &str,
    ) -> crate::admin_passkeys::RemoveAllOutcome {
        let indexes = blind_index::testing::indexes();
        let email = crate::admins::Email::try_from(email.to_owned()).unwrap();
        let host =
            database::queries::admin_users::Host::try_from("scaffold-7d9f8b6c4-x2k8q".to_owned())
                .unwrap();
        let removed = crate::admin_passkeys::remove_all(&setup.database, &indexes, &email, &host);
        removed.await.unwrap()
    }

    #[tokio::test]
    async fn the_operator_removes_each_live_passkey_on_its_host_and_ends_the_admin_s_session() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let email = crate::admin_sessions::tests::EMAIL;
        let mut laptop = first_passkey(&setup, &token, "Laptop").await;
        let next = begun(&setup, &token).await;
        let proof = by_passkey(&setup, &token, &mut laptop).await;
        let added =
            finish_by(&setup, &token, proof, adding("Phone", &next.challenge, &authenticator()));
        assert_eq!(added.await, crate::admin_passkeys::AddOutcome::Added);

        let unknown = removed_all(&setup, "nobody@example.com").await;
        let removed = removed_all(&setup, email).await;

        assert_eq!(unknown, crate::admin_passkeys::RemoveAllOutcome::NotFound);
        assert_eq!(removed, crate::admin_passkeys::RemoveAllOutcome::Removed(2));
        assert_eq!(rows(&setup).await, ["Laptop cleared removed", "Phone cleared removed"]);
        let select = "SELECT count(*) FROM admin_user_passkeys WHERE removed_on_host IS NOT NULL";
        assert_eq!(setup.client.query_one(select, &[]).await.unwrap().get::<_, i64>(0), 2);
        assert!(!setup.has_session(&token).await, "the session ended");
        assert_eq!(setup.sessions().await.last().unwrap(), "passkeys_removed");
        let again = removed_all(&setup, email).await;
        assert_eq!(again, crate::admin_passkeys::RemoveAllOutcome::NoPasskey);
        assert!(!setup.refused(crate::admin_sessions::tests::NEW).await, "the password");
        let indexes = blind_index::testing::indexes();
        let address = crate::admins::Email::try_from(email.to_owned()).unwrap();
        let deactivated = crate::admin_sessions::deactivate(&setup.database, &indexes, &address);
        assert!(matches!(
            deactivated.await.unwrap(),
            crate::admin_sessions::DeactivateOutcome::Deactivated
        ));
        let gone = removed_all(&setup, email).await;
        assert_eq!(gone, crate::admin_passkeys::RemoveAllOutcome::Deactivated);
    }

    #[tokio::test]
    async fn beginning_a_passkey_with_a_mismatched_stored_email_writes_nothing() {
        use seal::Seal as _;

        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let first = begun(&setup, &token).await;
        assert_eq!(first.user_name.as_str(), crate::admin_sessions::tests::EMAIL);
        let other: seal::Ciphertext<database::queries::admin_users::EmailClass> =
            seal::testing::cipher().seal("other@example.com").unwrap();
        setup
            .client
            .execute("UPDATE admin_users SET email = $1::bytea", &[&other.as_bytes()])
            .await
            .unwrap();

        let cipher = std::sync::Arc::new(seal::testing::cipher());
        let indexes = std::sync::Arc::new(blind_index::testing::indexes());
        let outcome =
            crate::admin_passkeys::begin_add(&setup.database, cipher, indexes, &token).await;

        assert!(matches!(outcome, Err(crate::admin_sessions::Error::TagNotEmail)));
        let stored: Vec<u8> = setup
            .client
            .query_one("SELECT challenge::bytea FROM admin_passkey_challenges", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(stored, first.challenge.expose());
    }
}
