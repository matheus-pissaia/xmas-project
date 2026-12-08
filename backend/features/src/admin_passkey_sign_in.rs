const ISSUED_BYTES: usize = 8;
const RANDOM_BYTES: usize = 8;
const STAMP_BYTES: usize = blind_index::AdminPasskeySignInChallengeTag::STAMP_BYTES;
const TAG_BYTES: usize = blind_index::AdminPasskeySignInChallengeTag::BYTES;

const _: () = assert!(ISSUED_BYTES + RANDOM_BYTES == STAMP_BYTES);
const _: () = assert!(STAMP_BYTES + TAG_BYTES == webauthn::CHALLENGE_BYTES);
const _: () = assert!(RANDOM_BYTES >= 8);

const NANOSECONDS_PER_MICROSECOND: i128 = 1_000;

pub fn begin(
    database: &database::Pool,
    indexes: &blind_index::Indexes,
) -> Result<webauthn::Challenge, crate::admin_sessions::Error> {
    let mut random = [0; RANDOM_BYTES];
    getrandom::fill(&mut random).map_err(crate::admin_sessions::Error::NoRandomness)?;
    let issued = database.now().get();
    let challenge = mint(indexes, issued, random);
    assert_eq!(issued_of(indexes, &challenge), Some(issued));
    Ok(challenge)
}

fn mint(
    indexes: &blind_index::Indexes,
    issued: time::OffsetDateTime,
    random: [u8; RANDOM_BYTES],
) -> webauthn::Challenge {
    let nanoseconds = issued.unix_timestamp_nanos();
    assert_eq!(nanoseconds % NANOSECONDS_PER_MICROSECOND, 0, "{issued}: a transaction's time");
    let microseconds = i64::try_from(nanoseconds / NANOSECONDS_PER_MICROSECOND)
        .unwrap_or_else(|_| unreachable!("{issued}: microseconds since 1970 fit 64 bits"));
    let mut stamp = [0; STAMP_BYTES];
    stamp[..ISSUED_BYTES].copy_from_slice(&microseconds.to_be_bytes());
    stamp[ISSUED_BYTES..].copy_from_slice(&random);
    let sealed = blind_index::AdminPasskeySignInChallengeTag::generate(indexes, &stamp);
    let mut bytes = [0; webauthn::CHALLENGE_BYTES];
    bytes[..STAMP_BYTES].copy_from_slice(&stamp);
    bytes[STAMP_BYTES..].copy_from_slice(sealed.as_bytes());
    webauthn::Challenge::from_bytes(&bytes)
        .unwrap_or_else(|error| unreachable!("a stamp and its tag are a challenge: {error}"))
}

fn issued_of(
    indexes: &blind_index::Indexes,
    challenge: &webauthn::Challenge,
) -> Option<time::OffsetDateTime> {
    let bytes = challenge.expose();
    let mut stamp = [0; STAMP_BYTES];
    stamp.copy_from_slice(&bytes[..STAMP_BYTES]);
    let mut sealed = [0; TAG_BYTES];
    sealed.copy_from_slice(&bytes[STAMP_BYTES..]);
    if !blind_index::AdminPasskeySignInChallengeTag::verifies(indexes, &stamp, &sealed) {
        return None;
    }
    let mut microseconds = [0; ISSUED_BYTES];
    microseconds.copy_from_slice(&stamp[..ISSUED_BYTES]);
    let nanoseconds = i128::from(i64::from_be_bytes(microseconds)) * NANOSECONDS_PER_MICROSECOND;
    let issued = time::OffsetDateTime::from_unix_timestamp_nanos(nanoseconds)
        .unwrap_or_else(|error| unreachable!("a challenge's tag is of a time minted: {error}"));
    Some(issued)
}

fn fresh(issued: time::OffsetDateTime, now: time::OffsetDateTime) -> bool {
    issued <= now && now < issued + crate::admin_passkeys::CHALLENGE_LIFE
}

pub struct SigningIn {
    pub asserted: crate::admin_passkeys::Asserted,
    pub client_address: database::queries::admin_user_auth_attempts::ClientAddress,
}

pub async fn finish(
    database: &database::Pool,
    indexes: &blind_index::Indexes,
    relying_party: &webauthn::RelyingParty,
    signing_in: SigningIn,
) -> Result<crate::admin_sessions::SignInOutcome, crate::admin_sessions::Error> {
    let SigningIn { asserted, client_address } = signing_in;
    let Some(issued) = issued_of(indexes, &asserted.challenge) else {
        return Ok(crate::admin_sessions::SignInOutcome::Refused);
    };
    let token = crate::admin_sessions::Token::generate()
        .map_err(crate::admin_sessions::Error::NoRandomness)?;
    let digest = token.digest();
    let relying_party = relying_party.clone();
    let opened = database.write(async move |connection| {
        let signed = Signed { issued, asserted: &asserted, client_address };
        record(connection, &relying_party, signed, &digest).await
    });
    match opened.await? {
        Opened::Session { password_must_change } => {
            let signed_in = crate::admin_sessions::SignedIn { token, password_must_change };
            Ok(crate::admin_sessions::SignInOutcome::SignedIn(signed_in))
        },
        Opened::Refused => Ok(crate::admin_sessions::SignInOutcome::Refused),
    }
}

struct Signed<'signed> {
    issued: time::OffsetDateTime,
    asserted: &'signed crate::admin_passkeys::Asserted,
    client_address: database::queries::admin_user_auth_attempts::ClientAddress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opened {
    Session { password_must_change: bool },
    Refused,
}

async fn record(
    connection: &mut database::WriteConnection<'_>,
    relying_party: &webauthn::RelyingParty,
    signed: Signed<'_>,
    digest: &database::queries::admin_sessions::TokenDigest,
) -> Result<Opened, database::Error> {
    let Signed { issued, asserted, client_address } = signed;
    if !fresh(issued, connection.now().get()) {
        return Ok(Opened::Refused);
    }
    let challenge = &asserted.challenge;
    if database::queries::admin_user_auth_attempts::passkey_challenge_used(connection, challenge)
        .await?
    {
        return Ok(Opened::Refused);
    }
    let found = database::queries::admin_user_passkeys::find_for_assertion(
        connection,
        &asserted.credential_id,
    );
    let Some(found) = found.await? else {
        tracing::debug!("a sign-in's assertion of no live passkey");
        database::queries::admin_user_auth_attempts::record_passkey_sign_in_of_no_admin(
            connection,
            challenge,
            client_address,
        )
        .await?;
        return Ok(Opened::Refused);
    };
    let admin_user_id = found.admin_user_id;
    let admin = database::queries::admin_users::find(connection, admin_user_id).await?;
    let Some(admin) = admin.active() else {
        let deactivated =
            database::queries::admin_user_auth_attempts::PasskeyAttempt::deactivated();
        database::queries::admin_user_auth_attempts::record_passkey(
            connection,
            admin_user_id,
            deactivated,
            challenge,
            client_address,
        )
        .await?;
        return Ok(Opened::Refused);
    };
    let recording = crate::admin_passkeys::Recording {
        admin_user_id,
        used_for: database::queries::admin_user_auth_attempts::PasskeyUse::SignIn,
        challenge,
        client_address,
    };
    let owner = crate::admin_passkeys::Owner::from_admin(&admin);
    let checked = crate::admin_passkeys::check_found(relying_party, owner, &found, asserted);
    let used = match checked {
        crate::admin_passkeys::Checked::Matches(used) => used,
        crate::admin_passkeys::Checked::Wrong(wrong) => {
            crate::admin_passkeys::record_wrong(connection, &recording, wrong).await?;
            return Ok(Opened::Refused);
        },
    };
    let sign_in = crate::admin_passkeys::record_sign_in_matched(
        connection,
        &admin,
        challenge,
        client_address,
        used,
    )
    .await?;
    crate::admin_sessions::open_session(connection, sign_in, digest).await?;
    let password_must_change = crate::admin_sessions::password_must_change(admin.password());
    Ok(Opened::Session { password_must_change })
}

#[cfg(test)]
mod tests {

    pub(super) fn begin(setup: &crate::admin_sessions::tests::Setup) -> webauthn::Challenge {
        let indexes = blind_index::testing::indexes();
        crate::admin_passkey_sign_in::begin(&setup.database, &indexes).unwrap()
    }

    pub(super) async fn finish(
        setup: &crate::admin_sessions::tests::Setup,
        asserted: crate::admin_passkeys::Asserted,
    ) -> Option<crate::admin_sessions::SignedIn> {
        let indexes = blind_index::testing::indexes();
        let signing_in = crate::admin_passkey_sign_in::SigningIn {
            asserted,
            client_address: crate::admin_sessions::tests::client_address(),
        };
        let relying_party = crate::admin_passkeys::tests::relying_party();
        let finished = crate::admin_passkey_sign_in::finish(
            &setup.database,
            &indexes,
            &relying_party,
            signing_in,
        );
        match finished.await.unwrap() {
            crate::admin_sessions::SignInOutcome::SignedIn(signed_in) => Some(signed_in),
            crate::admin_sessions::SignInOutcome::Refused => None,
        }
    }

    async fn signed_in_by(
        setup: &crate::admin_sessions::tests::Setup,
        authenticator: &mut webauthn::testing::Authenticator,
    ) -> Option<crate::admin_sessions::SignedIn> {
        let challenge = begin(setup);
        let asserted = crate::admin_passkeys::tests::asserted(authenticator, &challenge);
        finish(setup, asserted).await
    }

    async fn counter(setup: &crate::admin_sessions::tests::Setup) -> i64 {
        let select = "SELECT counter FROM admin_user_passkeys WHERE removed_at IS NULL";
        setup.client.query_one(select, &[]).await.unwrap().get(0)
    }

    async fn locked_out(setup: &crate::admin_sessions::tests::Setup) -> bool {
        let (_, locked_until, _) = setup.row().await;
        locked_until.is_some()
    }

    #[tokio::test]
    async fn an_admin_signs_in_with_a_passkey_alone_and_its_counter_grows_each_time() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let mut laptop =
            crate::admin_passkeys::tests::first_passkey(&setup, &token, "Laptop").await;

        let signed_in = signed_in_by(&setup, &mut laptop).await.unwrap();

        assert!(!signed_in.password_must_change, "the password was chosen");
        let crate::admin_sessions::AuthenticateOutcome::Full(_) =
            setup.authenticated(&signed_in.token).await
        else {
            panic!("no full session");
        };
        assert!(!setup.has_session(&token).await, "the earlier session is replaced");
        assert_eq!(
            crate::admin_passkeys::tests::last_attempt(&setup).await,
            "sign_in passkey succeeded"
        );
        assert_eq!(counter(&setup).await, 1);
        assert_eq!(crate::admin_passkeys::tests::challenges(&setup).await, 0);
        let again = signed_in_by(&setup, &mut laptop).await;
        assert!(again.is_some(), "a second sign-in");
        assert_eq!(counter(&setup).await, 2);
    }

    #[tokio::test]
    async fn a_passkey_with_no_counter_signs_in_and_its_counter_stays_at_zero() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let begun = crate::admin_passkeys::tests::begun(&setup, &token).await;
        let mut laptop =
            webauthn::testing::Authenticator::without_counter(webauthn::Algorithm::Es256)
                .naming(begun.user_handle.as_bytes());
        let adding = crate::admin_passkeys::tests::adding("Laptop", &begun.challenge, &laptop);
        let added = crate::admin_passkeys::tests::finish(
            &setup,
            &token,
            crate::admin_passkeys::tests::by_password(),
            adding,
        )
        .await;
        assert_eq!(added, crate::admin_passkeys::AddOutcome::Added);

        let first = signed_in_by(&setup, &mut laptop).await;
        let second = signed_in_by(&setup, &mut laptop).await;

        assert!(first.is_some() && second.is_some(), "both sign in");
        assert_eq!(counter(&setup).await, 0);
    }

    #[tokio::test]
    async fn a_passkey_signs_in_while_the_password_is_locked_out_and_the_lockout_stays() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let mut laptop =
            crate::admin_passkeys::tests::first_passkey(&setup, &token, "Laptop").await;
        for _ in 0..5 {
            assert!(setup.refused("not the password").await, "a wrong password");
        }
        assert!(locked_out(&setup).await, "five wrong passwords lock the password out");

        let signed_in = signed_in_by(&setup, &mut laptop).await;

        assert!(signed_in.is_some(), "the passkey signs in");
        assert!(locked_out(&setup).await, "the password is still locked out");
        let code = crate::admin_totp::Offered::Nothing;
        let password = setup
            .sign_in_with(
                crate::admin_sessions::tests::EMAIL,
                crate::admin_sessions::tests::NEW,
                code,
            )
            .await
            .unwrap();
        assert!(matches!(password, crate::admin_sessions::SignInOutcome::Refused));
        assert_eq!(
            crate::admin_passkeys::tests::last_attempt(&setup).await,
            "sign_in password locked_out"
        );
    }

    #[tokio::test]
    async fn a_begin_asks_for_nothing_writes_nothing_and_gives_a_new_challenge_each_time() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let mut laptop =
            crate::admin_passkeys::tests::first_passkey(&setup, &token, "Laptop").await;
        let attempts = crate::admin_sessions::tests::Setup::attempts;
        let recorded = attempts(&setup).await.len();
        let own = begin(&setup);

        let others = [begin(&setup), begin(&setup), begin(&setup), begin(&setup)];

        assert!(others.iter().all(|other| *other != own), "a new challenge each time");
        assert!(others[1..].iter().all(|other| *other != others[0]), "and each another's");
        let asserted = crate::admin_passkeys::tests::asserted(&mut laptop, &own);
        assert!(finish(&setup, asserted).await.is_some(), "the admin's own challenge signs in");
        assert_eq!(crate::admin_passkeys::tests::challenges(&setup).await, 0);
        assert_eq!(attempts(&setup).await.len(), recorded + 1, "only the sign-in is recorded");
    }

    #[tokio::test]
    async fn a_sign_in_challenge_lives_to_the_microsecond_and_its_stamp_can_t_be_moved() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let mut laptop =
            crate::admin_passkeys::tests::first_passkey(&setup, &token, "Laptop").await;
        let micro = std::time::Duration::from_micros(1);
        let life = crate::admin_passkeys::CHALLENGE_LIFE;
        let ok = begin(&setup);
        let mut bytes = *begin(&setup).expose();
        bytes[super::ISSUED_BYTES - 1] ^= 1;
        let moved = webauthn::Challenge::from_bytes(&bytes).unwrap();

        setup.pass(life.checked_sub(micro).unwrap());
        let moved = crate::admin_passkeys::tests::asserted(&mut laptop, &moved);
        let moved = finish(&setup, moved).await;
        let ok = crate::admin_passkeys::tests::asserted(&mut laptop, &ok);
        let ok = finish(&setup, ok).await;

        assert!(moved.is_none(), "a stamp moved by a microsecond");
        assert!(ok.is_some(), "a microsecond short of its life");
        let indexes = blind_index::testing::indexes();
        let issued = crate::admin_sessions::tests::start();
        assert!(super::fresh(issued, issued), "at once");
        assert!(super::fresh(issued, issued + life - micro), "at the end of its life");
        assert!(!super::fresh(issued, issued + life), "past its life");
        assert!(!super::fresh(issued + micro, issued), "issued later than now");
        let minted = super::mint(&indexes, issued, [9; super::RANDOM_BYTES]);
        assert_eq!(minted.expose()[super::ISSUED_BYTES..super::STAMP_BYTES], [9; 8]);
        assert_eq!(super::issued_of(&indexes, &minted), Some(issued));
    }

    #[tokio::test]
    async fn an_unknown_credential_or_a_deactivated_admin_s_passkey_is_refused_and_recorded() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let mut laptop =
            crate::admin_passkeys::tests::first_passkey(&setup, &token, "Laptop").await;
        let mut stranger = crate::admin_passkeys::tests::authenticator();

        let unknown = signed_in_by(&setup, &mut stranger).await;

        assert!(unknown.is_none(), "a credential of no passkey");
        let select = "SELECT concat_ws(' ', kind, method, outcome, email_blind_index IS NULL)
                      FROM admin_user_auth_attempts WHERE admin_user_id IS NULL";
        let row: String = setup.client.query_one(select, &[]).await.unwrap().get(0);
        assert_eq!(row, "sign_in passkey no_admin t");
        let indexes = blind_index::testing::indexes();
        let email =
            crate::admins::Email::try_from(crate::admin_sessions::tests::EMAIL.to_owned()).unwrap();
        let deactivated = crate::admin_sessions::deactivate(&setup.database, &indexes, &email);
        assert!(matches!(
            deactivated.await.unwrap(),
            crate::admin_sessions::DeactivateOutcome::Deactivated
        ));
        let gone = signed_in_by(&setup, &mut laptop).await;
        assert!(gone.is_none(), "a deactivated admin");
        assert_eq!(
            crate::admin_passkeys::tests::last_attempt(&setup).await,
            "sign_in passkey deactivated"
        );
    }

    #[tokio::test]
    async fn a_challenge_signs_in_once_not_once_expired_nor_for_another_ceremony() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let mut laptop =
            crate::admin_passkeys::tests::first_passkey(&setup, &token, "Laptop").await;
        let attempts = crate::admin_sessions::tests::Setup::attempts;
        let challenge = begin(&setup);
        let used = crate::admin_passkeys::tests::asserted(&mut laptop, &challenge);
        let replayed = crate::admin_passkeys::tests::asserted(&mut laptop, &challenge);
        assert!(finish(&setup, used).await.is_some(), "signed in");
        let recorded = attempts(&setup).await.len();

        let replayed = finish(&setup, replayed).await;
        let late = begin(&setup);
        setup.pass(crate::admin_passkeys::CHALLENGE_LIFE);
        let late = finish(&setup, crate::admin_passkeys::tests::asserted(&mut laptop, &late));
        let late = late.await;
        let token = signed_in_by(&setup, &mut laptop).await.unwrap().token;
        let adding = crate::admin_passkeys::tests::begun(&setup, &token).await;
        let adding =
            finish(&setup, crate::admin_passkeys::tests::asserted(&mut laptop, &adding.challenge));
        let adding = adding.await;

        assert!(replayed.is_none() && late.is_none(), "replayed or expired");
        assert!(adding.is_none(), "another ceremony's");
        assert_eq!(attempts(&setup).await.len(), recorded + 1, "only the sign-in in between");
    }
}

#[cfg(test)]
mod refusals {

    async fn refused(
        setup: &crate::admin_sessions::tests::Setup,
        asserted: impl FnOnce(&webauthn::Challenge) -> crate::admin_passkeys::Asserted,
    ) -> String {
        let challenge = super::tests::begin(setup);
        let signed_in = super::tests::finish(setup, asserted(&challenge)).await;
        assert!(signed_in.is_none(), "signed in");
        crate::admin_passkeys::tests::last_attempt(setup).await
    }

    async fn named(setup: &crate::admin_sessions::tests::Setup) -> Option<i32> {
        let select = "SELECT passkey_id FROM admin_user_auth_attempts ORDER BY id DESC LIMIT 1";
        setup.client.query_one(select, &[]).await.unwrap().get(0)
    }

    #[tokio::test]
    async fn a_bad_signature_user_or_clone_is_a_wrong_passkey_and_never_counted() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let mut laptop =
            crate::admin_passkeys::tests::first_passkey(&setup, &token, "Laptop").await;
        let select = "SELECT id FROM admin_user_passkeys";
        let laptop_id: i32 = setup.client.query_one(select, &[]).await.unwrap().get(0);
        let mut clone = laptop.clone();
        let mut other = laptop.clone().naming(b"another admin's handle");
        let wrong = "sign_in passkey wrong_passkey";
        let unknown = "sign_in passkey no_admin";

        let flipped = refused(&setup, |challenge| {
            let mut asserted = crate::admin_passkeys::tests::asserted(&mut laptop, challenge);
            let last = asserted.signature.len() - 1;
            asserted.signature[last] ^= 1;
            asserted
        });
        assert_eq!(flipped.await, wrong);
        assert_eq!(named(&setup).await, Some(laptop_id), "a bad signature of the laptop");
        let handled = refused(&setup, |challenge| {
            crate::admin_passkeys::tests::asserted(&mut other, challenge)
        });
        assert_eq!(handled.await, wrong);
        assert_eq!(named(&setup).await, Some(laptop_id), "the laptop naming another user");
        let stranger = refused(&setup, |challenge| {
            crate::admin_passkeys::tests::asserted(
                &mut crate::admin_passkeys::tests::authenticator(),
                challenge,
            )
        });
        assert_eq!(stranger.await, unknown);
        assert_eq!(named(&setup).await, None, "a credential of no passkey");
        let challenge = super::tests::begin(&setup);
        let signed = super::tests::finish(
            &setup,
            crate::admin_passkeys::tests::asserted(&mut laptop, &challenge),
        )
        .await;
        let token = signed.unwrap().token;
        assert_eq!(named(&setup).await, Some(laptop_id), "the laptop signed in");
        let cloned = refused(&setup, |challenge| {
            crate::admin_passkeys::tests::asserted(&mut clone, challenge)
        });
        assert_eq!(cloned.await, wrong);
        assert_eq!(named(&setup).await, Some(laptop_id), "a clone of the laptop");
        let proof = crate::admin_passkeys::tests::by_passkey(&setup, &token, &mut laptop).await;
        let credential = webauthn::CredentialId::from_bytes(laptop.credential_id()).unwrap();
        let removed =
            crate::admin_passkeys::tests::removed_by(&setup, &token, proof, &credential).await;
        assert_eq!(removed, crate::admin_passkeys::RemoveOutcome::Removed);
        let removal = crate::admin_passkeys::tests::last_attempt(&setup).await;
        assert_eq!(removal, "remove_passkey passkey succeeded");
        assert_eq!(named(&setup).await, Some(laptop_id), "the laptop stepped up its removal");
        let after = refused(&setup, |challenge| {
            crate::admin_passkeys::tests::asserted(&mut laptop, challenge)
        });
        assert_eq!(after.await, unknown, "the removed laptop is no passkey");
        assert_eq!(named(&setup).await, None, "the removed laptop");
        let (_, locked_until, _) = setup.row().await;
        assert_eq!(locked_until, None);
        let password = setup.sign_in_with(
            crate::admin_sessions::tests::EMAIL,
            crate::admin_sessions::tests::NEW,
            crate::admin_totp::Offered::Nothing,
        );
        assert!(matches!(
            password.await.unwrap(),
            crate::admin_sessions::SignInOutcome::SignedIn(_)
        ));
    }
}

#[cfg(test)]
mod with_a_passkey {

    #[tokio::test]
    async fn once_a_passkey_is_live_the_password_alone_doesn_t_sign_in_and_with_totp_it_does() {
        let setup = crate::admin_sessions::tests::setup().await;
        crate::admin_totp::tests::full(&setup).await;
        let before = setup.sign_in(crate::admin_sessions::tests::NEW).await;
        let crate::admin_sessions::SignInOutcome::SignedIn(before) = before else {
            panic!("the password alone is refused before a passkey");
        };
        let token = before.token;
        crate::admin_passkeys::tests::first_passkey(&setup, &token, "Laptop").await;

        let alone = setup.refused(crate::admin_sessions::tests::NEW).await;

        assert!(alone, "the password alone with a live passkey");
        assert_eq!(
            crate::admin_passkeys::tests::last_attempt(&setup).await,
            "sign_in password missing_second_factor"
        );
        let secret = crate::admin_passkeys::tests::totp_on(&setup, &token).await;
        setup.pass(std::time::Duration::from_secs(30));
        let step = crate::admin_totp::tests::now_step(&setup);
        let code = crate::admin_totp::Offered::Totp(totp::testing::code(&secret, step));
        let with_code = setup
            .sign_in_with(
                crate::admin_sessions::tests::EMAIL,
                crate::admin_sessions::tests::NEW,
                code,
            )
            .await
            .unwrap();
        assert!(matches!(with_code, crate::admin_sessions::SignInOutcome::SignedIn(_)));
        assert_eq!(
            crate::admin_passkeys::tests::last_attempt(&setup).await,
            "sign_in password_and_totp succeeded"
        );
    }

    #[tokio::test]
    async fn a_session_a_passkey_signs_in_stays_limited_while_the_password_is_issued() {
        let setup = crate::admin_sessions::tests::setup().await;
        let mut laptop = crate::admin_passkeys::tests::authenticator();
        let micros = crate::admin_sessions::tests::micros(*setup.clock.lock().unwrap());
        let at = format!("(TIMESTAMPTZ 'epoch' + {micros} * INTERVAL '1 microsecond')");
        let base64 = |bytes: &[u8]| {
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)
        };
        let cose = base64(&laptop.cose_key());
        let id = base64(laptop.credential_id());
        let added = format!(
            "INSERT INTO admin_user_auth_attempts (
               admin_user_id, kind, method, outcome, client_address, at
             ) SELECT id, 'add_passkey', 'password', 'succeeded', '203.0.113.7', {at}
               FROM admin_users;
             INSERT INTO admin_user_passkeys (
               admin_user_id, name, credential_id, public_key, counter, added_at,
               added_by_attempt_id
             ) SELECT id, 'Laptop', decode('{id}', 'base64'), decode('{cose}', 'base64'), 0, {at},
                 (SELECT max(id) FROM admin_user_auth_attempts)
               FROM admin_users"
        );
        setup.client.batch_execute(&added).await.unwrap();
        setup.pass(std::time::Duration::from_secs(1));

        let challenge = super::tests::begin(&setup);
        let signed_in = super::tests::finish(
            &setup,
            crate::admin_passkeys::tests::asserted(&mut laptop, &challenge),
        );
        let signed_in = signed_in.await.unwrap();

        assert!(signed_in.password_must_change, "the password is the one issued");
        assert!(matches!(
            setup.authenticated(&signed_in.token).await,
            crate::admin_sessions::AuthenticateOutcome::MustChangePassword
        ));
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

    #[tokio::test]
    async fn two_finishes_of_one_sign_in_challenge_at_once_on_two_pods_open_one_session() {
        let setup = crate::admin_sessions::tests::setup().await;
        let token = crate::admin_totp::tests::full(&setup).await;
        let mut laptop =
            crate::admin_passkeys::tests::first_passkey(&setup, &token, "Laptop").await;
        let challenge = super::tests::begin(&setup);
        let asserted = [
            crate::admin_passkeys::tests::asserted(&mut laptop, &challenge),
            crate::admin_passkeys::tests::asserted(&mut laptop, &challenge),
        ];
        let tokens = [
            crate::admin_sessions::Token::generate().unwrap(),
            crate::admin_sessions::Token::generate().unwrap(),
        ];
        let digests = tokens.each_ref().map(crate::admin_sessions::Token::digest);
        let pods = [pod(&setup), pod(&setup)];
        let indexes = blind_index::testing::indexes();
        let issued = super::issued_of(&indexes, &challenge).unwrap();
        let relying_party = crate::admin_passkeys::tests::relying_party();
        let on = async |index: usize| {
            pods[index]
                .write(async |connection| {
                    let signed = super::Signed {
                        issued,
                        asserted: &asserted[index],
                        client_address: crate::admin_sessions::tests::client_address(),
                    };
                    super::record(connection, &relying_party, signed, &digests[index]).await
                })
                .await
                .unwrap()
        };

        let (one, two) = tokio::join!(on(0), on(1));

        let outcomes = [one, two];
        assert!(outcomes.contains(&super::Opened::Refused), "{outcomes:?}");
        let opened = super::Opened::Session { password_must_change: false };
        assert!(outcomes.contains(&opened), "{outcomes:?}");
        assert_eq!(setup.sessions().await, ["replaced", "open"]);
        assert_eq!(
            crate::admin_passkeys::tests::last_attempt(&setup).await,
            "sign_in passkey succeeded"
        );
    }
}
