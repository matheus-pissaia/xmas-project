pub struct Credentials {
    pub password: password::Password,
    pub offered: crate::admin_totp::Offered,
    pub client_address: database::queries::admin_user_auth_attempts::ClientAddress,
}

pub struct PasskeyProof {
    pub asserted: crate::admin_passkeys::Asserted,
    pub client_address: database::queries::admin_user_auth_attempts::ClientAddress,
}

pub enum Proof {
    Password(Credentials),
    Passkey(PasskeyProof),
}

pub struct Keys<'keys, Cipher> {
    pub hasher: &'keys password::Hasher,
    pub cipher: &'keys Cipher,
    pub indexes: &'keys blind_index::Indexes,
    pub relying_party: &'keys webauthn::RelyingParty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    NoSession,
    MustChangePassword,
    LockedOut,
    WrongCredentials,
    WrongPasskey,
    NoChallenge,
    ChallengeExpired,
    ChangedMeanwhile,
}

#[derive(Clone, Copy)]
pub(crate) enum TotpStopped {
    Refused(Refused),
    TotpOff,
}

struct Found<Totp> {
    admin_id: database::types::AdminUserId,
    hash: database::queries::admin_user_passwords::StoredHash,
    totp: Totp,
}

pub(crate) struct Fresh {
    client_address: database::queries::admin_user_auth_attempts::ClientAddress,
    by: By,
}

pub(crate) struct FreshWithTotp {
    client_address: database::queries::admin_user_auth_attempts::ClientAddress,
    by: ByWithTotp,
}

enum By {
    Password {
        admin_id: database::types::AdminUserId,
        hash: database::queries::admin_user_passwords::StoredHash,
        second: crate::admin_totp::Second,
    },
    Passkey {
        asserted: crate::admin_passkeys::Asserted,
        relying_party: webauthn::RelyingParty,
    },
}

enum ByWithTotp {
    Password {
        admin_id: database::types::AdminUserId,
        hash: database::queries::admin_user_passwords::StoredHash,
        second: crate::admin_totp::OnSecond,
    },
    Passkey {
        asserted: crate::admin_passkeys::Asserted,
        relying_party: webauthn::RelyingParty,
    },
}

const fn refused_by(refused: crate::admin_sessions::FreshRefused) -> Refused {
    match refused {
        crate::admin_sessions::FreshRefused::NoSession => Refused::NoSession,
        crate::admin_sessions::FreshRefused::MustChangePassword => Refused::MustChangePassword,
    }
}

type SessionError = crate::admin_sessions::Error;

async fn find_for_password<Totp, Stopped>(
    database: &database::Pool,
    digest: database::queries::admin_sessions::TokenDigest,
    refused: fn(Refused) -> Stopped,
    select: fn(Option<database::queries::admin_user_totps::Totp>) -> Result<Totp, Stopped>,
) -> Result<std::ops::ControlFlow<Stopped, Found<Totp>>, database::Error> {
    database
        .write(async move |connection| {
            let admin = match crate::admin_sessions::fresh_session(connection, &digest).await? {
                std::ops::ControlFlow::Continue(admin) => admin,
                std::ops::ControlFlow::Break(stop) => {
                    return Ok(std::ops::ControlFlow::Break(refused(refused_by(stop))));
                },
            };
            let totp =
                database::queries::admin_user_totps::find_on(connection, Some(admin.id())).await?;
            let totp = match select(totp) {
                Ok(totp) => totp,
                Err(stop) => return Ok(std::ops::ControlFlow::Break(stop)),
            };
            let gate = crate::admin_sessions::gate(connection, &admin).await?;
            if gate == database::queries::admin_user_auth_attempts::ActiveGate::LockedOut {
                return Ok(std::ops::ControlFlow::Break(refused(Refused::LockedOut)));
            }
            Ok(std::ops::ControlFlow::Continue(Found {
                admin_id: admin.id(),
                hash: admin.into_password().hash,
                totp,
            }))
        })
        .await
}

pub(crate) async fn prove(
    database: &database::Pool,
    keys: &Keys<'_, impl seal::Open>,
    token: &crate::admin_sessions::Token,
    proof: Proof,
) -> Result<std::ops::ControlFlow<Refused, Fresh>, SessionError> {
    match proof {
        Proof::Password(Credentials { password, offered, client_address }) => {
            let slot = keys.hasher.slot().map_err(crate::admin_sessions::Error::Busy)?;
            let factor = crate::admin_totp::Factor::blind_indexed(offered, keys.indexes);
            let found =
                find_for_password(database, token.digest(), std::convert::identity, Ok).await?;
            let found = match found {
                std::ops::ControlFlow::Continue(found) => found,
                std::ops::ControlFlow::Break(refused) => {
                    return Ok(std::ops::ControlFlow::Break(refused));
                },
            };
            let (found, verified) =
                crate::admin_sessions::verify(slot, password, found, |found| &found.hash).await?;
            let password =
                database::queries::admin_user_auth_attempts::PasswordCheck::from(&verified);
            let Found { admin_id, hash, totp } = found;
            let second = crate::admin_totp::open_for(keys.cipher, totp.as_ref(), factor, password)
                .map_err(crate::admin_sessions::Error::Open)?;
            let by = By::Password { admin_id, hash, second };
            Ok(std::ops::ControlFlow::Continue(Fresh { client_address, by }))
        },
        Proof::Passkey(PasskeyProof { asserted, client_address }) => {
            let relying_party = keys.relying_party.clone();
            let by = By::Passkey { asserted, relying_party };
            Ok(std::ops::ControlFlow::Continue(Fresh { client_address, by }))
        },
    }
}

pub(crate) async fn prove_with_totp(
    database: &database::Pool,
    keys: &Keys<'_, impl seal::Open>,
    token: &crate::admin_sessions::Token,
    proof: Proof,
) -> Result<std::ops::ControlFlow<TotpStopped, FreshWithTotp>, SessionError> {
    match proof {
        Proof::Password(Credentials { password, offered, client_address }) => {
            let slot = keys.hasher.slot().map_err(crate::admin_sessions::Error::Busy)?;
            let factor = crate::admin_totp::Factor::blind_indexed(offered, keys.indexes);
            let found = find_for_password(database, token.digest(), TotpStopped::Refused, |totp| {
                totp.ok_or(TotpStopped::TotpOff)
            })
            .await?;
            let found = match found {
                std::ops::ControlFlow::Continue(found) => found,
                std::ops::ControlFlow::Break(stopped) => {
                    return Ok(std::ops::ControlFlow::Break(stopped));
                },
            };
            let (found, verified) =
                crate::admin_sessions::verify(slot, password, found, |found| &found.hash).await?;
            let password =
                database::queries::admin_user_auth_attempts::PasswordCheck::from(&verified);
            let Found { admin_id, hash, totp } = found;
            let second = crate::admin_totp::open_on(keys.cipher, &totp, factor, password)
                .map_err(crate::admin_sessions::Error::Open)?;
            let by = ByWithTotp::Password { admin_id, hash, second };
            Ok(std::ops::ControlFlow::Continue(FreshWithTotp { client_address, by }))
        },
        Proof::Passkey(PasskeyProof { asserted, client_address }) => {
            let relying_party = keys.relying_party.clone();
            let by = ByWithTotp::Passkey { asserted, relying_party };
            Ok(std::ops::ControlFlow::Continue(FreshWithTotp { client_address, by }))
        },
    }
}

pub(crate) struct Rechecked<'fresh> {
    admin: database::queries::admin_users::ActiveAdmin,
    by: RecheckedBy<'fresh>,
    client_address: database::queries::admin_user_auth_attempts::ClientAddress,
}

enum RecheckedBy<'fresh> {
    Password {
        second: crate::admin_totp::Paired<'fresh>,
    },
    Passkey {
        asserted: &'fresh crate::admin_passkeys::Asserted,
        relying_party: &'fresh webauthn::RelyingParty,
    },
}

impl Rechecked<'_> {
    pub(crate) const fn admin(&self) -> &database::queries::admin_users::ActiveAdmin {
        &self.admin
    }
}

pub(crate) async fn fresh_admin<'fresh>(
    connection: &mut database::WriteConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
    fresh: &'fresh Fresh,
) -> Result<std::ops::ControlFlow<Refused, Rechecked<'fresh>>, database::Error> {
    let admin = match crate::admin_sessions::fresh_session(connection, digest).await? {
        std::ops::ControlFlow::Continue(admin) => admin,
        std::ops::ControlFlow::Break(refused) => {
            return Ok(std::ops::ControlFlow::Break(refused_by(refused)));
        },
    };
    let by = match &fresh.by {
        By::Password { admin_id, hash, second } => {
            assert_eq!(admin.id(), *admin_id, "a session's token stays its admin's");
            let meanwhile = std::ops::ControlFlow::Break(Refused::ChangedMeanwhile);
            if admin.password().hash != *hash {
                return Ok(meanwhile);
            }
            let totp =
                database::queries::admin_user_totps::find_on(connection, Some(admin.id())).await?;
            let Ok(second) = crate::admin_totp::pair_unchanged(second, totp) else {
                return Ok(meanwhile);
            };
            RecheckedBy::Password { second }
        },
        By::Passkey { asserted, relying_party } => RecheckedBy::Passkey { asserted, relying_party },
    };
    Ok(std::ops::ControlFlow::Continue(Rechecked {
        admin,
        by,
        client_address: fresh.client_address,
    }))
}

pub(crate) async fn fresh_admin_with_totp<'fresh>(
    connection: &mut database::WriteConnection<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
    fresh: &'fresh FreshWithTotp,
) -> Result<
    std::ops::ControlFlow<TotpStopped, (Rechecked<'fresh>, database::types::AdminTotpId)>,
    database::Error,
> {
    let admin = match crate::admin_sessions::fresh_session(connection, digest).await? {
        std::ops::ControlFlow::Continue(admin) => admin,
        std::ops::ControlFlow::Break(refused) => {
            return Ok(std::ops::ControlFlow::Break(TotpStopped::Refused(refused_by(refused))));
        },
    };
    let totp = database::queries::admin_user_totps::find_on(connection, Some(admin.id())).await?;
    let (by, totp_id) = match &fresh.by {
        ByWithTotp::Password { admin_id, hash, second } => {
            assert_eq!(admin.id(), *admin_id, "a session's token stays its admin's");
            let meanwhile =
                std::ops::ControlFlow::Break(TotpStopped::Refused(Refused::ChangedMeanwhile));
            if admin.password().hash != *hash {
                return Ok(meanwhile);
            }
            let Ok(paired) = crate::admin_totp::pair_unchanged_on(second, totp) else {
                return Ok(meanwhile);
            };
            (RecheckedBy::Password { second: paired }, second.totp_id())
        },
        ByWithTotp::Passkey { asserted, relying_party } => {
            let Some(totp) = totp else {
                return Ok(std::ops::ControlFlow::Break(TotpStopped::TotpOff));
            };
            (RecheckedBy::Passkey { asserted, relying_party }, totp.id)
        },
    };
    Ok(std::ops::ControlFlow::Continue((
        Rechecked { admin, by, client_address: fresh.client_address },
        totp_id,
    )))
}

pub(crate) struct Passed {
    admin_id: database::types::AdminUserId,
    client_address: database::queries::admin_user_auth_attempts::ClientAddress,
    by: PassedBy,
}

enum PassedBy {
    Password(
        database::queries::admin_user_auth_attempts::Attempt<
            database::queries::admin_user_auth_attempts::Passed,
        >,
    ),
    Passkey {
        step_up: database::queries::admin_user_auth_attempts::StepUp,
        used: crate::admin_passkeys::Used,
        challenge: webauthn::Challenge,
    },
}

pub(crate) async fn judge(
    connection: &mut database::WriteConnection<'_>,
    rechecked: &Rechecked<'_>,
    step_up: database::queries::admin_user_auth_attempts::StepUp,
) -> Result<std::ops::ControlFlow<Refused, Passed>, database::Error> {
    let Rechecked { admin, by, client_address } = rechecked;
    let client_address = *client_address;
    match by {
        RecheckedBy::Password { second } => {
            let password = second.password();
            let second = crate::admin_totp::check_second_factor(connection, second).await?;
            let passkeys =
                crate::admin_passkeys::passkeys_of_found(connection, Some(admin.id())).await?;
            let gate = crate::admin_sessions::gate(connection, admin).await?;
            let attempt = database::queries::admin_user_auth_attempts::Attempt::step_up(
                step_up,
                gate,
                password,
                second.asked_with(passkeys),
            );
            let failed = match attempt.judged() {
                Ok(attempt) => {
                    return Ok(std::ops::ControlFlow::Continue(Passed {
                        admin_id: admin.id(),
                        client_address,
                        by: PassedBy::Password(attempt),
                    }));
                },
                Err(failed) => failed,
            };
            database::queries::admin_user_auth_attempts::record(
                connection,
                admin.id(),
                failed,
                client_address,
            )
            .await?;
            Ok(std::ops::ControlFlow::Break(match failed.outcome() {
                database::queries::admin_user_auth_attempts::FreshFailed::LockedOut => {
                    Refused::LockedOut
                },
                database::queries::admin_user_auth_attempts::FreshFailed::WrongPassword
                | database::queries::admin_user_auth_attempts::FreshFailed::WrongSecondFactor
                | database::queries::admin_user_auth_attempts::FreshFailed::MissingSecondFactor => {
                    Refused::WrongCredentials
                },
            }))
        },
        RecheckedBy::Passkey { asserted, relying_party } => {
            let stepping_up = database::queries::admin_passkey_challenges::Ceremony::StepUp;
            let taken = database::queries::admin_passkey_challenges::take(
                connection,
                admin.id(),
                stepping_up,
                &asserted.challenge,
            );
            match taken.await? {
                database::queries::admin_passkey_challenges::Taken::Live => {},
                database::queries::admin_passkey_challenges::Taken::Expired => {
                    return Ok(std::ops::ControlFlow::Break(Refused::ChallengeExpired));
                },
                database::queries::admin_passkey_challenges::Taken::Missing => {
                    return Ok(std::ops::ControlFlow::Break(Refused::NoChallenge));
                },
            }
            let owner = crate::admin_passkeys::Owner::from_admin(admin);
            let checked =
                crate::admin_passkeys::check(connection, relying_party, owner, asserted).await?;
            let admin_id = admin.id();
            let used = match checked {
                crate::admin_passkeys::Checked::Matches(used) => used,
                crate::admin_passkeys::Checked::Wrong(wrong) => {
                    let recording = crate::admin_passkeys::Recording {
                        admin_user_id: admin_id,
                        used_for: database::queries::admin_user_auth_attempts::PasskeyUse::StepUp(
                            step_up,
                        ),
                        challenge: &asserted.challenge,
                        client_address,
                    };
                    crate::admin_passkeys::record_wrong(connection, &recording, wrong).await?;
                    return Ok(std::ops::ControlFlow::Break(Refused::WrongPasskey));
                },
            };
            let challenge = asserted.challenge.clone();
            let by = PassedBy::Passkey { step_up, used, challenge };
            Ok(std::ops::ControlFlow::Continue(Passed { admin_id, client_address, by }))
        },
    }
}

pub(crate) async fn record_passed(
    connection: &mut database::WriteConnection<'_>,
    passed: Passed,
) -> Result<database::types::AdminAuthAttemptId, database::Error> {
    let Passed { admin_id, client_address, by } = passed;
    match by {
        PassedBy::Password(attempt) => {
            let attempt_id = database::queries::admin_user_auth_attempts::record(
                connection,
                admin_id,
                attempt,
                client_address,
            )
            .await?;
            crate::admin_totp::spend(connection, attempt.outcome(), attempt_id).await?;
            Ok(attempt_id)
        },
        PassedBy::Passkey { step_up, used, challenge } => {
            let recording = crate::admin_passkeys::Recording {
                admin_user_id: admin_id,
                used_for: database::queries::admin_user_auth_attempts::PasskeyUse::StepUp(step_up),
                challenge: &challenge,
                client_address,
            };
            crate::admin_passkeys::record_matched(connection, &recording, used).await
        },
    }
}

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) async fn fresh_with(
        database: &database::Pool,
        token: &crate::admin_sessions::Token,
        offered: crate::admin_totp::Offered,
    ) -> crate::admin_step_up::Fresh {
        let digest = token.digest();
        let read = database.write(async move |connection| {
            let admin = crate::admin_sessions::authenticated(connection, &digest).await?.unwrap();
            let totp =
                database::queries::admin_user_totps::find_on(connection, Some(admin.id())).await?;
            Ok((admin, totp))
        });
        let (admin, totp) = read.await.unwrap();
        let factor =
            crate::admin_totp::Factor::blind_indexed(offered, &blind_index::testing::indexes());
        let password = database::queries::admin_user_auth_attempts::PasswordCheck::Matches;
        let second =
            crate::admin_totp::open_for(&seal::testing::cipher(), totp.as_ref(), factor, password)
                .unwrap();
        crate::admin_step_up::Fresh {
            client_address: crate::admin_sessions::tests::client_address(),
            by: crate::admin_step_up::By::Password {
                admin_id: admin.id(),
                hash: admin.into_password().hash,
                second,
            },
        }
    }

    pub(crate) fn relying_party() -> webauthn::RelyingParty {
        webauthn::RelyingParty::new("example.com", "https://admin.example.com").unwrap()
    }
}
