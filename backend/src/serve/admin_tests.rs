use opentelemetry::trace::TracerProvider as _;
use prost::Message as _;
use seal::Open as _;
use tracing_subscriber::layer::SubscriberExt as _;

const EMAIL: &str = "admin@example.com";

const NEW: &str = "correct horse battery staple";

const NO_FACTOR_TO_SIGN_IN: Option<crate::proto::admin::sign_in_request::SecondFactor> =
    Some(crate::proto::admin::sign_in_request::SecondFactor::None(()));

const NO_FACTOR_TO_CHANGE: Option<crate::proto::admin::change_password_request::SecondFactor> =
    Some(crate::proto::admin::change_password_request::SecondFactor::None(()));

const NO_FACTOR_TO_STEP_UP: Option<crate::proto::admin::password_proof::SecondFactor> =
    Some(crate::proto::admin::password_proof::SecondFactor::None(()));

async fn admin_of(served: &crate::testing::Served, email: &str) -> String {
    let (database, _close) = database_runtime::Database::build_with_budgeting(
        served.test_database.database_url(),
        crate::databases::COMMAND,
        database::Budgeting::WhenScoped,
    );
    let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
    let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
    let email = features::admins::Email::try_from(email.to_owned()).unwrap();
    let pool = database.pool();
    let prepared = features::admins::prepare(&pool, &hasher, &cipher, &indexes, &email);
    let features::admins::PrepareOutcome::Prepared(prepared) = prepared.await.unwrap() else {
        panic!("the email is taken");
    };
    let password = prepared.password().expose().to_owned();
    let host =
        database::queries::admin_users::Host::try_from("scaffold-7d9f8b6c4-x2k8q".to_owned())
            .unwrap();
    let created = features::admins::create(&pool, prepared, &host).await.unwrap();
    assert!(matches!(created, features::admins::CreateOutcome::Created(_)));
    password
}

type Client =
    crate::proto::admin::admin_service_client::AdminServiceClient<tonic::transport::Channel>;

async fn client(url: &str) -> Client {
    Client::connect(url.to_owned()).await.unwrap()
}

fn with_token<T>(message: T, token: &str) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    let value = format!("{}{token}", handlers::grpc::admin::BEARER).parse().unwrap();
    request.metadata_mut().insert("authorization", value);
    request
}

async fn sign_in(
    client: &mut Client,
    email: &str,
    password: &str,
) -> Result<crate::proto::admin::SignInResponse, tonic::Status> {
    let request = crate::proto::admin::SignInRequest {
        email: email.to_owned(),
        password: password.to_owned(),
        second_factor: NO_FACTOR_TO_SIGN_IN,
    };
    client.sign_in(request).await.map(tonic::Response::into_inner)
}

async fn who_am_i(client: &mut Client, token: &str) -> Result<String, tonic::Status> {
    let request = with_token(crate::proto::admin::WhoAmIRequest {}, token);
    let response = client.who_am_i(request).await?;
    Ok(response.into_inner().public_id)
}

fn assert_status(
    result: Result<impl Sized, tonic::Status>,
    code: tonic::Code,
    message: &str,
    secrets: &[&str],
) {
    let Err(status) = result else {
        panic!("{message}: answered");
    };
    assert_eq!((status.code(), status.message()), (code, message));
    for secret in secrets {
        assert!(!format!("{status:?}").contains(secret), "{secret}: {status:?}");
    }
}

#[tokio::test]
async fn the_admin_service_answers_on_its_own_listener_alone() {
    let served = crate::testing::Served::start().await.unwrap();
    let password = admin_of(&served, EMAIL).await;

    let mut public = client(&served.grpc_url).await;
    let refused = sign_in(&mut public, EMAIL, &password).await;

    let refused = refused.err().unwrap();
    assert_eq!(refused.code(), tonic::Code::Unimplemented);
    let mut admin = client(&served.admin_url).await;
    sign_in(&mut admin, EMAIL, &password).await.unwrap();
}

#[tokio::test]
async fn a_new_admin_changes_its_password_before_anything_else_then_signs_out() {
    let served = crate::testing::Served::start().await.unwrap();
    let password = admin_of(&served, EMAIL).await;
    let mut client = client(&served.admin_url).await;

    let signed_in = sign_in(&mut client, EMAIL, &password).await.unwrap();

    assert!(signed_in.password_must_change);
    let token = signed_in.session_token;
    assert_eq!(token.len(), features::admin_sessions::TOKEN_TEXT_BYTES);
    let refused = who_am_i(&mut client, &token).await;
    let must_change = handlers::grpc::admin::MUST_CHANGE;
    assert_status(refused, tonic::Code::PermissionDenied, must_change, &[&token]);
    let change = crate::proto::admin::ChangePasswordRequest {
        current_password: password.clone(),
        new_password: NEW.to_owned(),
        second_factor: NO_FACTOR_TO_CHANGE,
    };
    client.change_password(with_token(change, &token)).await.unwrap();
    let public_id = who_am_i(&mut client, &token).await.unwrap();
    assert_eq!(uuid::Uuid::parse_str(&public_id).unwrap().get_version_num(), 7);
    let signed_in = sign_in(&mut client, EMAIL, NEW).await.unwrap();
    assert!(!signed_in.password_must_change);
    let ended = who_am_i(&mut client, &token).await;
    assert_status(ended, tonic::Code::Unauthenticated, handlers::grpc::admin::NO_SESSION, &[]);
    let token = signed_in.session_token;
    assert_eq!(who_am_i(&mut client, &token).await.unwrap(), public_id);

    let request = with_token(crate::proto::admin::SignOutRequest {}, &token);
    client.sign_out(request).await.unwrap();

    let refused = who_am_i(&mut client, &token).await;
    assert_status(refused, tonic::Code::Unauthenticated, handlers::grpc::admin::NO_SESSION, &[]);
    let request = with_token(crate::proto::admin::SignOutRequest {}, &token);
    let refused = client.sign_out(request).await;
    assert_status(refused, tonic::Code::Unauthenticated, handlers::grpc::admin::NO_SESSION, &[]);
}

#[tokio::test]
async fn who_am_i_of_a_session_last_seen_a_step_ago_sees_it_again() {
    let served = crate::testing::Served::start().await.unwrap();
    let password = admin_of(&served, EMAIL).await;
    let mut client = client(&served.admin_url).await;
    let token = sign_in(&mut client, EMAIL, &password).await.unwrap().session_token;
    let look = served.look().await.unwrap();
    let back = "WITH earlier AS (
                  INSERT INTO admin_user_auth_attempts (
                    admin_user_id, email_blind_index, kind, method, outcome, client_address, at
                  )
                  SELECT admin_user_id, email_blind_index, kind, method, outcome,
                    client_address, at - interval '2 minutes'
                  FROM admin_user_auth_attempts
                  RETURNING id, at
                )
                UPDATE admin_sessions
                SET sign_in_attempt_id = earlier.id, created_at = earlier.at,
                  last_seen_at = earlier.at
                FROM earlier";
    assert_eq!(look.execute(back, &[]).await.unwrap(), 1);

    let refused = who_am_i(&mut client, &token).await;

    let must_change = handlers::grpc::admin::MUST_CHANGE;
    assert_status(refused, tonic::Code::PermissionDenied, must_change, &[&token]);
    let seen = "SELECT last_seen_at - created_at >= interval '2 minutes' FROM admin_sessions";
    assert!(look.query_one(seen, &[]).await.unwrap().get::<_, bool>(0));
}

#[tokio::test]
async fn a_wrong_password_and_an_unknown_email_get_one_error_that_holds_neither() {
    let served = crate::testing::Served::start().await.unwrap();
    let password = admin_of(&served, EMAIL).await;
    let mut client = client(&served.admin_url).await;

    let wrong = sign_in(&mut client, EMAIL, "not the password").await;
    let unknown = sign_in(&mut client, "other@example.com", &password).await;

    let refused = handlers::grpc::admin::REFUSED;
    let secrets = ["not the password", password.as_str(), "example.com"];
    assert_status(wrong, tonic::Code::Unauthenticated, refused, &secrets);
    assert_status(unknown, tonic::Code::Unauthenticated, refused, &secrets);
}

#[tokio::test]
async fn a_request_with_no_session_token_or_another_kind_of_one_is_refused() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let no_session = handlers::grpc::admin::NO_SESSION;

    let refused = client.who_am_i(crate::proto::admin::WhoAmIRequest {}).await;
    assert_status(refused, tonic::Code::Unauthenticated, no_session, &[]);
    let token = "A".repeat(features::admin_sessions::TOKEN_TEXT_BYTES);
    let others = [
        format!("Basic {token}"),
        format!("bearer {token}"),
        format!("Bearer  {token}"),
        format!("Bearer {}", &token[1..]),
        "Bearer".to_owned(),
    ];
    for value in others {
        let mut request = tonic::Request::new(crate::proto::admin::WhoAmIRequest {});
        request.metadata_mut().insert("authorization", value.parse().unwrap());
        let refused = client.who_am_i(request).await;
        assert_status(refused, tonic::Code::Unauthenticated, no_session, &[&token[1..]]);
    }
    let unknown = who_am_i(&mut client, &token).await;
    assert_status(unknown, tonic::Code::Unauthenticated, no_session, &[&token]);
}

#[tokio::test]
async fn a_new_password_under_the_floor_or_the_current_one_is_refused_without_either() {
    let served = crate::testing::Served::start().await.unwrap();
    let password = admin_of(&served, EMAIL).await;
    let mut client = client(&served.admin_url).await;
    let token = sign_in(&mut client, EMAIL, &password).await.unwrap().session_token;
    let mut change = async |current: &str, new: &str| {
        let request = crate::proto::admin::ChangePasswordRequest {
            current_password: current.to_owned(),
            new_password: new.to_owned(),
            second_factor: NO_FACTOR_TO_CHANGE,
        };
        client.change_password(with_token(request, &token)).await
    };

    let short = change(&password, "fourteen chars").await;
    let same = change(&password, &password).await;
    let wrong = change("not the password", NEW).await;

    let secrets = [password.as_str(), "fourteen chars", NEW, "not the password"];
    let floor = "new_password: a new password is at least 15 characters";
    assert_status(short, tonic::Code::InvalidArgument, floor, &secrets);
    let current = "new_password: the current password";
    assert_status(same, tonic::Code::InvalidArgument, current, &secrets);
    let not_it = handlers::grpc::admin::FRESH_REFUSED;
    assert_status(wrong, tonic::Code::PermissionDenied, not_it, &secrets);
}

#[tokio::test]
async fn a_locked_out_admin_s_password_change_is_refused_as_locked_out() {
    let served = crate::testing::Served::start().await.unwrap();
    let password = admin_of(&served, EMAIL).await;
    let mut client = client(&served.admin_url).await;
    let token = sign_in(&mut client, EMAIL, &password).await.unwrap().session_token;
    for _ in 1..=5 {
        let wrong = sign_in(&mut client, EMAIL, "not the password").await;
        let refused = handlers::grpc::admin::REFUSED;
        assert_status(wrong, tonic::Code::Unauthenticated, refused, &[]);
    }
    let request = crate::proto::admin::ChangePasswordRequest {
        current_password: password.clone(),
        new_password: NEW.to_owned(),
        second_factor: NO_FACTOR_TO_CHANGE,
    };

    let refused = client.change_password(with_token(request, &token)).await;

    let locked_out = handlers::grpc::admin::LOCKED_OUT;
    assert_status(refused, tonic::Code::PermissionDenied, locked_out, &[&password, NEW]);
}

async fn sign_in_from(
    client: &mut Client,
    password: &str,
    forwarded: &[&str],
) -> Result<crate::proto::admin::SignInResponse, tonic::Status> {
    let mut request = tonic::Request::new(crate::proto::admin::SignInRequest {
        email: EMAIL.to_owned(),
        password: password.to_owned(),
        second_factor: NO_FACTOR_TO_SIGN_IN,
    });
    for line in forwarded {
        request.metadata_mut().append("x-forwarded-for", line.parse().unwrap());
    }
    client.sign_in(request).await.map(tonic::Response::into_inner)
}

async fn addresses(served: &crate::testing::Served) -> Vec<String> {
    let client = served.look().await.unwrap();
    let select = "SELECT host(client_address) FROM admin_user_auth_attempts ORDER BY id";
    let rows = client.query(select, &[]).await.unwrap();
    rows.iter().map(|row| row.get(0)).collect()
}

#[tokio::test]
async fn an_attempt_s_address_is_the_peer_s_whatever_a_peer_not_trusted_forwards() {
    let served = crate::testing::Served::start().await.unwrap();
    let password = admin_of(&served, EMAIL).await;
    let mut client = client(&served.admin_url).await;

    sign_in_from(&mut client, &password, &["198.51.100.4"]).await.unwrap();
    let wrong = sign_in_from(&mut client, "not the password", &["198.51.100.4"]).await;

    assert_eq!(wrong.err().unwrap().code(), tonic::Code::Unauthenticated);
    assert_eq!(addresses(&served).await, ["127.0.0.1", "127.0.0.1"]);
}

#[tokio::test]
async fn behind_a_trusted_proxy_an_attempt_s_address_is_the_client_it_forwards() {
    let trusted = "127.0.0.1".parse().unwrap();
    let served = crate::testing::Served::start_behind(trusted).await.unwrap();
    let password = admin_of(&served, EMAIL).await;
    let mut client = client(&served.admin_url).await;

    let token = sign_in_from(&mut client, &password, &["192.0.2.1, 198.51.100.4"]).await.unwrap();
    let change = crate::proto::admin::ChangePasswordRequest {
        current_password: "not the password".to_owned(),
        new_password: NEW.to_owned(),
        second_factor: NO_FACTOR_TO_CHANGE,
    };
    let mut request = with_token(change, &token.session_token);
    request.metadata_mut().append("x-forwarded-for", "2001:db8::9, 127.0.0.1".parse().unwrap());
    let wrong = client.change_password(request).await;
    sign_in_from(&mut client, "not the password", &["192.0.2.1", "198.51.100.4:443"])
        .await
        .err()
        .unwrap();
    sign_in_from(&mut client, "not the password", &[]).await.err().unwrap();

    assert_eq!(wrong.err().unwrap().code(), tonic::Code::PermissionDenied);
    assert_eq!(addresses(&served).await, ["198.51.100.4", "2001:db8::9", "127.0.0.1", "127.0.0.1"]);
}

fn totp_code(secret: &totp::Secret, offset: i64) -> String {
    #[expect(clippy::disallowed_methods, reason = "the server's wall clock, as an app reads it")]
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    let step = totp::Step::at(i64::try_from(now.as_secs()).unwrap()).unwrap();
    let step = totp::Step::new(step.get().checked_add_signed(offset).unwrap());
    totp::testing::code_text(secret, step)
}

async fn sign_in_with(
    client: &mut Client,
    password: &str,
    second_factor: Option<crate::proto::admin::sign_in_request::SecondFactor>,
) -> Result<crate::proto::admin::SignInResponse, tonic::Status> {
    let request = crate::proto::admin::SignInRequest {
        email: EMAIL.to_owned(),
        password: password.to_owned(),
        second_factor,
    };
    client.sign_in(request).await.map(tonic::Response::into_inner)
}

async fn changed_as(served: &crate::testing::Served, client: &mut Client, email: &str) -> String {
    let password = admin_of(served, email).await;
    let token = sign_in(client, email, &password).await.unwrap().session_token;
    let change = crate::proto::admin::ChangePasswordRequest {
        current_password: password,
        new_password: NEW.to_owned(),
        second_factor: NO_FACTOR_TO_CHANGE,
    };
    client.change_password(with_token(change, &token)).await.unwrap();
    token
}

async fn enrol(client: &mut Client, token: &str) -> Result<String, tonic::Status> {
    let request = with_token(crate::proto::admin::EnrolTotpRequest {}, token);
    Ok(client.enrol_totp(request).await?.into_inner().otpauth_uri)
}

async fn confirm(
    client: &mut Client,
    token: &str,
    password: &str,
    code: &str,
) -> Result<Vec<String>, tonic::Status> {
    let request = crate::proto::admin::ConfirmTotpRequest {
        password: password.to_owned(),
        totp_code: code.to_owned(),
    };
    let confirmed = client.confirm_totp(with_token(request, token)).await?;
    Ok(confirmed.into_inner().recovery_codes)
}

fn by_password(
    second_factor: Option<crate::proto::admin::password_proof::SecondFactor>,
) -> crate::proto::admin::PasswordProof {
    crate::proto::admin::PasswordProof { password: NEW.to_owned(), second_factor }
}

async fn remove(
    client: &mut Client,
    token: &str,
    second_factor: Option<crate::proto::admin::password_proof::SecondFactor>,
) -> Result<(), tonic::Status> {
    let password = by_password(second_factor);
    let request = crate::proto::admin::RemoveTotpRequest {
        proof: Some(crate::proto::admin::StepUpProof {
            by: Some(crate::proto::admin::step_up_proof::By::Password(password)),
        }),
    };
    client.remove_totp(with_token(request, token)).await.map(drop)
}

#[tokio::test]
async fn an_admin_turns_totp_on_then_signs_in_with_a_code_once_and_turns_it_off() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let token = changed_as(&served, &mut client, EMAIL).await;

    let uri = enrol(&mut client, &token).await.unwrap();
    let secret = totp::testing::secret_of_uri(&uri);
    let codes = confirm(&mut client, &token, NEW, &totp_code(&secret, 0)).await.unwrap();

    assert!(uri.starts_with("otpauth://totp/scaffold:admin@example.com?secret="), "{uri}");
    assert_eq!(codes.len(), 10);
    let secrets: Vec<&str> = codes.iter().map(String::as_str).chain([NEW, uri.as_str()]).collect();
    let alone = sign_in_with(&mut client, NEW, NO_FACTOR_TO_SIGN_IN).await;
    assert_status(alone, tonic::Code::Unauthenticated, handlers::grpc::admin::REFUSED, &secrets);
    let ahead = totp_code(&secret, 1);
    let code = || Some(crate::proto::admin::sign_in_request::SecondFactor::TotpCode(ahead.clone()));
    sign_in_with(&mut client, NEW, code()).await.unwrap();
    let again = sign_in_with(&mut client, NEW, code()).await;
    assert_status(again, tonic::Code::Unauthenticated, handlers::grpc::admin::REFUSED, &secrets);
    let recovery =
        Some(crate::proto::admin::sign_in_request::SecondFactor::RecoveryCode(codes[0].clone()));
    let token = sign_in_with(&mut client, NEW, recovery).await.unwrap().session_token;
    let on = enrol(&mut client, &token).await;
    assert_status(on, tonic::Code::FailedPrecondition, handlers::grpc::admin::TOTP_ON, &[]);
    let recovery =
        crate::proto::admin::password_proof::SecondFactor::RecoveryCode(codes[1].clone());
    remove(&mut client, &token, Some(recovery)).await.unwrap();
    let off = remove(&mut client, &token, NO_FACTOR_TO_STEP_UP).await;
    assert_status(off, tonic::Code::FailedPrecondition, handlers::grpc::admin::TOTP_OFF, &[]);
    sign_in_with(&mut client, NEW, NO_FACTOR_TO_SIGN_IN).await.unwrap();
}

async fn begin_adding(
    client: &mut Client,
    token: &str,
) -> Result<crate::proto::admin::BeginAddPasskeyResponse, tonic::Status> {
    let request = with_token(crate::proto::admin::BeginAddPasskeyRequest {}, token);
    Ok(client.begin_add_passkey(request).await?.into_inner())
}

async fn finish_adding(
    client: &mut Client,
    token: &str,
    name: &str,
    challenge: &[u8],
    authenticator: &webauthn::testing::Authenticator,
    recovery_code: &str,
) -> Result<(), tonic::Status> {
    let registered = webauthn::Challenge::from_bytes(challenge).map_or_else(
        |_| webauthn::testing::RegistrationResponse {
            client_data_json: Vec::new(),
            attestation_object: Vec::new(),
        },
        |challenge| authenticator.register(&crate::testing::relying_party(), &challenge),
    );
    let request = crate::proto::admin::FinishAddPasskeyRequest {
        name: name.to_owned(),
        challenge: challenge.to_vec(),
        client_data_json: registered.client_data_json,
        attestation_object: registered.attestation_object,
        proof: Some(crate::proto::admin::StepUpProof {
            by: Some(crate::proto::admin::step_up_proof::By::Password(by_password(Some(
                crate::proto::admin::password_proof::SecondFactor::RecoveryCode(
                    recovery_code.to_owned(),
                ),
            )))),
        }),
    };
    client.finish_add_passkey(with_token(request, token)).await.map(drop)
}

async fn passkeys(client: &mut Client, token: &str) -> Vec<crate::proto::admin::Passkey> {
    let request = with_token(crate::proto::admin::ListPasskeysRequest {}, token);
    client.list_passkeys(request).await.unwrap().into_inner().passkeys
}

async fn remove_passkey(
    client: &mut Client,
    token: &str,
    credential_id: &[u8],
    recovery_code: &str,
) -> Result<(), tonic::Status> {
    let request = crate::proto::admin::RemovePasskeyRequest {
        credential_id: credential_id.to_vec(),
        proof: Some(crate::proto::admin::StepUpProof {
            by: Some(crate::proto::admin::step_up_proof::By::Password(by_password(Some(
                crate::proto::admin::password_proof::SecondFactor::RecoveryCode(
                    recovery_code.to_owned(),
                ),
            )))),
        }),
    };
    client.remove_passkey(with_token(request, token)).await.map(drop)
}

#[tokio::test]
async fn an_admin_adds_lists_and_removes_a_named_passkey() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let token = changed_as(&served, &mut client, EMAIL).await;
    let uri = enrol(&mut client, &token).await.unwrap();
    let secret = totp::testing::secret_of_uri(&uri);
    let codes = confirm(&mut client, &token, NEW, &totp_code(&secret, 0)).await.unwrap();
    let laptop = webauthn::testing::Authenticator::new(webauthn::Algorithm::Ed25519);

    let begun = begin_adding(&mut client, &token).await.unwrap();
    let finished =
        finish_adding(&mut client, &token, "Laptop", &begun.challenge, &laptop, &codes[0]);
    finished.await.unwrap();

    let public_id = who_am_i(&mut client, &token).await.unwrap();
    let public_id = uuid::Uuid::parse_str(&public_id).unwrap();
    assert_eq!(begun.challenge.len(), webauthn::CHALLENGE_BYTES);
    assert_eq!(begun.relying_party_id, crate::testing::RELYING_PARTY_ID);
    assert_eq!(begun.user_handle, public_id.as_bytes());
    assert!(begun.resident_key_required, "a passkey is one that signs in by itself");
    assert_eq!(begun.user_name, EMAIL);
    assert_eq!(begun.excluded_credential_ids, Vec::<Vec<u8>>::new());
    assert_eq!(begun.algorithms, [-7, -8]);
    assert_eq!(begun.timeout_milliseconds, 300_000);
    let listed = passkeys(&mut client, &token).await;
    let named: Vec<_> =
        listed.iter().map(|passkey| (passkey.name.as_str(), &*passkey.credential_id)).collect();
    assert_eq!(named, [("Laptop", laptop.credential_id())]);
    assert!(listed[0].added_at.is_some());
    let replayed =
        finish_adding(&mut client, &token, "Phone", &begun.challenge, &laptop, &codes[1]);
    let replayed = replayed.await;
    let no_challenge = handlers::grpc::admin::NO_CHALLENGE;
    assert_status(replayed, tonic::Code::FailedPrecondition, no_challenge, &[NEW]);
    let next = begin_adding(&mut client, &token).await.unwrap();
    assert_eq!(next.excluded_credential_ids, [laptop.credential_id().to_vec()]);
    let phone = webauthn::testing::Authenticator::new(webauthn::Algorithm::Es256);
    let same_name =
        finish_adding(&mut client, &token, "Laptop", &next.challenge, &phone, &codes[1]);
    let same_name = same_name.await;
    let name_taken = handlers::grpc::admin::NAME_TAKEN;
    assert_status(same_name, tonic::Code::AlreadyExists, name_taken, &[NEW]);
    let short = finish_adding(&mut client, &token, "Phone", &[7; 31], &phone, &codes[1]).await;
    assert_status(
        short,
        tonic::Code::InvalidArgument,
        &format!("challenge: {}", webauthn::NotAChallenge(31)),
        &[NEW],
    );
    let next = begin_adding(&mut client, &token).await.unwrap();
    let unnamed = finish_adding(&mut client, &token, "", &next.challenge, &phone, &codes[1]);
    let unnamed = unnamed.await;
    let empty = database::queries::admin_user_passkeys::NotAName::Empty;
    assert_status(unnamed, tonic::Code::InvalidArgument, &format!("name: {empty}"), &[NEW]);
    let empty = remove_passkey(&mut client, &token, &[], &codes[1]).await;
    assert_status(
        empty,
        tonic::Code::InvalidArgument,
        &format!("credential_id: {}", webauthn::NotACredentialId(0)),
        &[NEW],
    );
    remove_passkey(&mut client, &token, laptop.credential_id(), &codes[1]).await.unwrap();
    assert!(passkeys(&mut client, &token).await.is_empty(), "the removed passkey is gone");
    let again = remove_passkey(&mut client, &token, laptop.credential_id(), &codes[2]).await;
    assert_status(again, tonic::Code::NotFound, handlers::grpc::admin::NO_PASSKEY, &[NEW]);
    for (method, body) in bodies(&served).await {
        for secret in codes.iter().map(String::as_str).chain([NEW]) {
            let found = body.windows(secret.len()).any(|window| window == secret.as_bytes());
            assert!(!found, "{method}: the password or a recovery code");
        }
    }
}

async fn first_passkey(client: &mut Client, token: &str) -> webauthn::testing::Authenticator {
    let begun = begin_adding(client, token).await.unwrap();
    let authenticator = webauthn::testing::Authenticator::new(webauthn::Algorithm::Es256)
        .naming(&begun.user_handle);
    let challenge = webauthn::Challenge::from_bytes(&begun.challenge).unwrap();
    let registered = authenticator.register(&crate::testing::relying_party(), &challenge);
    let request = crate::proto::admin::FinishAddPasskeyRequest {
        name: "Laptop".to_owned(),
        challenge: begun.challenge,
        client_data_json: registered.client_data_json,
        attestation_object: registered.attestation_object,
        proof: Some(crate::proto::admin::StepUpProof {
            by: Some(crate::proto::admin::step_up_proof::By::Password(by_password(
                NO_FACTOR_TO_STEP_UP,
            ))),
        }),
    };
    client.finish_add_passkey(with_token(request, token)).await.unwrap();
    authenticator
}

fn assertion(
    authenticator: &mut webauthn::testing::Authenticator,
    challenge: &[u8],
) -> crate::proto::admin::PasskeyAssertion {
    let challenge = webauthn::Challenge::from_bytes(challenge).unwrap();
    let response = authenticator.assert(&crate::testing::relying_party(), &challenge);
    crate::proto::admin::PasskeyAssertion {
        challenge: challenge.expose().to_vec(),
        credential_id: response.credential_id,
        client_data_json: response.client_data_json,
        authenticator_data: response.authenticator_data,
        signature: response.signature,
        user_handle: response.user_handle,
    }
}

async fn begin_signing_in(
    client: &mut Client,
) -> Result<crate::proto::admin::BeginPasskeySignInResponse, tonic::Status> {
    let request = crate::proto::admin::BeginPasskeySignInRequest {};
    Ok(client.begin_passkey_sign_in(request).await?.into_inner())
}

async fn finish_signing_in(
    client: &mut Client,
    assertion: Option<crate::proto::admin::PasskeyAssertion>,
) -> Result<crate::proto::admin::FinishPasskeySignInResponse, tonic::Status> {
    let request = crate::proto::admin::FinishPasskeySignInRequest { assertion };
    Ok(client.finish_passkey_sign_in(request).await?.into_inner())
}

async fn begin_stepping_up(
    client: &mut Client,
    token: &str,
) -> Result<crate::proto::admin::BeginPasskeyStepUpResponse, tonic::Status> {
    let request = with_token(crate::proto::admin::BeginPasskeyStepUpRequest {}, token);
    Ok(client.begin_passkey_step_up(request).await?.into_inner())
}

#[tokio::test]
async fn an_admin_signs_in_with_a_passkey_alone_then_steps_up_with_it_to_remove_it() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let token = changed_as(&served, &mut client, EMAIL).await;
    let mut laptop = first_passkey(&mut client, &token).await;

    let begun = begin_signing_in(&mut client).await.unwrap();
    let asserted = assertion(&mut laptop, &begun.challenge);
    let signed_in = finish_signing_in(&mut client, Some(asserted)).await.unwrap();

    assert_eq!(begun.relying_party_id, crate::testing::RELYING_PARTY_ID);
    assert_eq!(begun.timeout_milliseconds, 300_000);
    assert!(!signed_in.password_must_change, "the password was chosen");
    let token = signed_in.session_token;
    who_am_i(&mut client, &token).await.unwrap();
    let alone = sign_in_with(&mut client, NEW, NO_FACTOR_TO_SIGN_IN).await;
    assert_status(alone, tonic::Code::Unauthenticated, handlers::grpc::admin::REFUSED, &[NEW]);
    let stepping_up = begin_stepping_up(&mut client, &token).await.unwrap();
    assert_eq!(stepping_up.allowed_credential_ids, [laptop.credential_id().to_vec()]);
    let request = crate::proto::admin::RemovePasskeyRequest {
        credential_id: laptop.credential_id().to_vec(),
        proof: Some(crate::proto::admin::StepUpProof {
            by: Some(crate::proto::admin::step_up_proof::By::Passkey(assertion(
                &mut laptop,
                &stepping_up.challenge,
            ))),
        }),
    };
    client.remove_passkey(with_token(request, &token)).await.unwrap();
    let none = begin_stepping_up(&mut client, &token).await;
    let no_passkey = handlers::grpc::admin::NO_LIVE_PASSKEY;
    assert_status(none, tonic::Code::FailedPrecondition, no_passkey, &[]);
    sign_in_with(&mut client, NEW, NO_FACTOR_TO_SIGN_IN).await.unwrap();
    let service = "/scaffold.admin.v1.AdminService/";
    let logged = bodies(&served).await;
    let methods: Vec<&str> = logged.iter().map(|(method, _)| method.as_str()).collect();
    for method in ["BeginPasskeySignIn", "FinishPasskeySignIn", "BeginPasskeyStepUp"] {
        assert!(methods.contains(&format!("{service}{method}").as_str()), "{method}: logged");
    }
}

#[tokio::test]
async fn a_passkey_sign_in_names_no_one_and_refuses_an_unknown_or_wrong_passkey_alike() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let token = changed_as(&served, &mut client, EMAIL).await;
    let mut laptop = first_passkey(&mut client, &token).await;

    let first = begin_signing_in(&mut client).await.unwrap();
    let second = begin_signing_in(&mut client).await.unwrap();
    let mut stranger = webauthn::testing::Authenticator::new(webauthn::Algorithm::Es256);
    let unknown = assertion(&mut stranger, &first.challenge);
    let unknown = finish_signing_in(&mut client, Some(unknown)).await;
    let mut wrong = assertion(&mut laptop, &second.challenge);
    let last = wrong.signature.len() - 1;
    wrong.signature[last] ^= 1;
    let wrong = finish_signing_in(&mut client, Some(wrong)).await;

    assert_ne!(first.challenge, second.challenge);
    let refused = handlers::grpc::admin::PASSKEY_REFUSED;
    assert_status(unknown, tonic::Code::Unauthenticated, refused, &[EMAIL]);
    assert_status(wrong, tonic::Code::Unauthenticated, refused, &[EMAIL]);
    let next = begin_signing_in(&mut client).await.unwrap();
    let mut short = assertion(&mut laptop, &next.challenge);
    short.challenge.pop();
    let short = finish_signing_in(&mut client, Some(short)).await;
    let said = format!("passkey.challenge: {}", webauthn::NotAChallenge(31));
    assert_status(short, tonic::Code::InvalidArgument, &said, &[]);
    let mut empty = assertion(&mut laptop, &next.challenge);
    empty.credential_id.clear();
    let empty = finish_signing_in(&mut client, Some(empty)).await;
    let said = format!("passkey.credential_id: {}", webauthn::NotACredentialId(0));
    assert_status(empty, tonic::Code::InvalidArgument, &said, &[]);
}

#[tokio::test]
async fn a_code_that_isnt_one_is_refused_without_its_text() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let token = changed_as(&served, &mut client, EMAIL).await;

    let short =
        Some(crate::proto::admin::sign_in_request::SecondFactor::TotpCode("12345".to_owned()));
    let short = sign_in_with(&mut client, NEW, short).await;
    let odd = Some(crate::proto::admin::sign_in_request::SecondFactor::RecoveryCode(
        "not-a-recovery-code".to_owned(),
    ));
    let odd = sign_in_with(&mut client, NEW, odd).await;
    let confirm_short = confirm(&mut client, &token, NEW, "1234567").await;

    let digits = "totp_code: a TOTP code is 6 digits";
    assert_status(short, tonic::Code::InvalidArgument, digits, &["12345", NEW]);
    let recovery = "recovery_code: a recovery code is 16 letters and digits 2 to 7, in groups \
                    of 4 split by '-'";
    assert_status(odd, tonic::Code::InvalidArgument, recovery, &["not-a-recovery-code", NEW]);
    assert_status(confirm_short, tonic::Code::InvalidArgument, digits, &["1234567", NEW]);
}

#[tokio::test]
async fn a_confirmation_with_a_wrong_code_or_none_pending_is_refused_without_a_secret() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let token = changed_as(&served, &mut client, EMAIL).await;
    let none = confirm(&mut client, &token, NEW, "123456").await;
    let uri = enrol(&mut client, &token).await.unwrap();
    let secret = totp::testing::secret_of_uri(&uri);
    let wrong = totp_code(&secret, -5);

    let refused = confirm(&mut client, &token, NEW, &wrong).await;
    let wrong_password =
        confirm(&mut client, &token, "not the password", &totp_code(&secret, 0)).await;

    let pending = handlers::grpc::admin::NO_ENROLMENT;
    assert_status(none, tonic::Code::FailedPrecondition, pending, &[NEW]);
    let fresh = handlers::grpc::admin::FRESH_REFUSED;
    let secrets = [uri.as_str(), &uri[uri.find("secret=").unwrap() + 7..][..32], &wrong, NEW];
    assert_status(refused, tonic::Code::PermissionDenied, fresh, &secrets);
    assert_status(wrong_password, tonic::Code::PermissionDenied, fresh, &secrets);
}

#[tokio::test]
async fn a_password_change_with_totp_on_takes_a_code_too() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let token = changed_as(&served, &mut client, EMAIL).await;
    let uri = enrol(&mut client, &token).await.unwrap();
    let secret = totp::testing::secret_of_uri(&uri);
    confirm(&mut client, &token, NEW, &totp_code(&secret, 0)).await.unwrap();
    let other = "another new password, long enough";
    let mut change = async |second_factor| {
        let request = crate::proto::admin::ChangePasswordRequest {
            current_password: NEW.to_owned(),
            new_password: other.to_owned(),
            second_factor,
        };
        client.change_password(with_token(request, &token)).await
    };

    let alone = change(NO_FACTOR_TO_CHANGE).await;
    let code =
        crate::proto::admin::change_password_request::SecondFactor::TotpCode(totp_code(&secret, 1));
    let changed = change(Some(code)).await;

    let fresh = handlers::grpc::admin::FRESH_REFUSED;
    assert_status(alone, tonic::Code::PermissionDenied, fresh, &[NEW, other]);
    changed.unwrap();
}

async fn logs(served: &crate::testing::Served) -> Vec<(Option<i64>, String, Option<i16>)> {
    let look = served.look().await.unwrap();
    let select = "SELECT admin_session_id, method, code
                  FROM admin_logs LEFT JOIN admin_log_answers ON admin_log_id = id
                  ORDER BY id";
    let rows = look.query(select, &[]).await.unwrap();
    rows.iter().map(|row| (row.get(0), row.get(1), row.get(2))).collect()
}

async fn bodies(served: &crate::testing::Served) -> Vec<(String, Vec<u8>)> {
    let look = served.look().await.unwrap();
    let rows = look.query("SELECT method, body FROM admin_logs ORDER BY id", &[]).await;
    let cipher = seal::testing::cipher();
    let open = |row: &tokio_postgres::Row| {
        let sealed: Option<Vec<u8>> = row.get(1);
        let body = sealed.map_or_else(Vec::new, |sealed| {
            cipher.open::<seal::AdminLog, Vec<u8>, _>(sealed.as_slice()).unwrap()
        });
        (row.get(0), body)
    };
    rows.unwrap().iter().map(open).collect()
}

async fn open_session_id(served: &crate::testing::Served) -> i64 {
    let look = served.look().await.unwrap();
    let select = "SELECT id FROM admin_sessions WHERE ended_at IS NULL";
    look.query_one(select, &[]).await.unwrap().get(0)
}

fn code_of<T>(result: &Result<T, tonic::Status>) -> i16 {
    let code = result.as_ref().map_or_else(tonic::Status::code, |_| tonic::Code::Ok);
    i16::try_from(i32::from(code)).unwrap()
}

#[tokio::test]
async fn each_method_of_the_service_writes_one_log_answered_with_its_code() {
    let served = crate::testing::Served::start().await.unwrap();
    let channel = tonic::transport::Channel::from_shared(served.admin_url.clone()).unwrap();
    let mut grpc = tonic::client::Grpc::new(channel.connect().await.unwrap());
    let descriptors = handlers::proto::admin::FILE_DESCRIPTOR_SET;
    let methods: Vec<String> = crate::serve::methods(&[descriptors])
        .into_iter()
        .filter(|method| method.starts_with(database::queries::admin_logs::SERVICE))
        .collect();

    let mut answered = Vec::new();
    for method in &methods {
        let path = format!("/{method}");
        let path = tonic::codegen::http::uri::PathAndQuery::try_from(path.as_str()).unwrap();
        grpc.ready().await.unwrap();
        let codec = tonic_prost::ProstCodec::<(), ()>::default();
        let result = grpc.unary(tonic::Request::new(()), path, codec).await;
        answered.push((None, format!("/{method}"), Some(code_of(&result))));
    }

    assert_eq!(methods.len(), 19, "{methods:?}");
    assert_eq!(logs(&served).await, answered);
    assert!(answered.iter().any(|(_, _, code)| *code != Some(0)), "{answered:?}");
}

#[tokio::test]
async fn each_method_that_takes_a_session_logs_the_session_of_its_token() {
    let served = crate::testing::Served::start().await.unwrap();
    let password = admin_of(&served, EMAIL).await;
    let mut client = client(&served.admin_url).await;
    let channel = tonic::transport::Channel::from_shared(served.admin_url.clone()).unwrap();
    let mut grpc = tonic::client::Grpc::new(channel.connect().await.unwrap());
    let descriptors = handlers::proto::admin::FILE_DESCRIPTOR_SET;
    let methods: Vec<String> = crate::serve::methods(&[descriptors])
        .into_iter()
        .filter(|method| method.starts_with(database::queries::admin_logs::SERVICE))
        .collect();
    let sign_in_path = format!("/{}/SignIn", database::queries::admin_logs::SERVICE);

    let mut logged = Vec::new();
    for method in &methods {
        let token = sign_in(&mut client, EMAIL, &password).await.unwrap().session_token;
        logged.push((None, sign_in_path.clone(), Some(0)));
        let session = open_session_id(&served).await;
        let path = format!("/{method}");
        let called = tonic::codegen::http::uri::PathAndQuery::try_from(path.as_str()).unwrap();
        grpc.ready().await.unwrap();
        let codec = tonic_prost::ProstCodec::<(), ()>::default();
        let result = grpc.unary(with_token((), &token), called, codec).await;
        let without_session = ["SignIn", "BeginPasskeySignIn", "FinishPasskeySignIn"];
        let without_session = without_session
            .map(|name| format!("/{}/{name}", database::queries::admin_logs::SERVICE));
        let named = (!without_session.contains(&path)).then_some(session);
        logged.push((named, path, Some(code_of(&result))));
    }

    assert_eq!(methods.len(), 19, "{methods:?}");
    assert_eq!(logs(&served).await, logged);
}

#[tokio::test]
async fn a_log_holds_the_trace_id_of_its_request() {
    const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
    let layer = tracing_opentelemetry::layer().with_tracer(provider.tracer("test"));
    let subscriber = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;

    let mut request = tonic::Request::new(crate::proto::admin::WhoAmIRequest {});
    let traceparent = format!("00-{TRACE}-00f067aa0ba902b7-01").parse().unwrap();
    request.metadata_mut().insert("traceparent", traceparent);
    let Err(refused) = client.who_am_i(request).await else {
        panic!("answered with no token");
    };

    assert_eq!(refused.code(), tonic::Code::Unauthenticated);
    let look = served.look().await.unwrap();
    let rows = look.query("SELECT encode(trace_id, 'hex') FROM admin_logs", &[]).await;
    let trace_ids: Vec<Option<String>> = rows.unwrap().iter().map(|row| row.get(0)).collect();
    assert_eq!(trace_ids, [Some(TRACE.to_owned())]);
    drop(subscriber);
}

#[tokio::test]
async fn a_request_whose_client_gives_up_is_still_answered_in_its_log() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let look = served.look().await.unwrap();
    look.batch_execute("BEGIN; LOCK TABLE admin_log_answers IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();

    let mut request = tonic::Request::new(crate::proto::admin::WhoAmIRequest {});
    request.set_timeout(std::time::Duration::from_millis(200));
    let gave_up = client.who_am_i(request).await;
    look.batch_execute("COMMIT").await.unwrap();

    let Err(gave_up) = gave_up else {
        panic!("answered before the client gave up");
    };
    assert_eq!(gave_up.code(), tonic::Code::Cancelled);
    let path = "/scaffold.admin.v1.AdminService/WhoAmI".to_owned();
    let answered =
        (None, path, Some(i16::try_from(i32::from(tonic::Code::Unauthenticated)).unwrap()));
    let mut logs_now = logs(&served).await;
    for _ in 0..100 {
        if logs_now.iter().all(|(_, _, code)| code.is_some()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        logs_now = logs(&served).await;
    }
    assert_eq!(logs_now, [answered]);
}

#[tokio::test]
async fn a_session_s_log_names_it_and_sign_in_s_and_a_bad_token_s_none() {
    let served = crate::testing::Served::start().await.unwrap();
    let password = admin_of(&served, EMAIL).await;
    let mut client = client(&served.admin_url).await;

    let token = sign_in(&mut client, EMAIL, &password).await.unwrap().session_token;
    let session = Some(open_session_id(&served).await);
    let must_change = who_am_i(&mut client, &token).await;
    let other = who_am_i(&mut client, &"A".repeat(43)).await;
    let not_a_token = who_am_i(&mut client, "not a token").await;
    let signed_out =
        client.sign_out(with_token(crate::proto::admin::SignOutRequest {}, &token)).await;
    let after = who_am_i(&mut client, &token).await;

    let path = |name: &str| format!("/scaffold.admin.v1.AdminService/{name}");
    assert_eq!(
        logs(&served).await,
        [
            (None, path("SignIn"), Some(0)),
            (session, path("WhoAmI"), Some(code_of(&must_change))),
            (None, path("WhoAmI"), Some(code_of(&other))),
            (None, path("WhoAmI"), Some(code_of(&not_a_token))),
            (session, path("SignOut"), Some(code_of(&signed_out))),
            (None, path("WhoAmI"), Some(code_of(&after))),
        ]
    );
    assert_eq!(code_of(&must_change), 7);
    assert_eq!(code_of(&signed_out), 0);
}

#[tokio::test]
async fn a_logged_body_keeps_what_was_asked_and_no_password_code_or_token() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let first = admin_of(&served, EMAIL).await;
    let typo = sign_in(&mut client, EMAIL, "hunter2! hunter2!").await;
    let token = sign_in(&mut client, EMAIL, &first).await.unwrap().session_token;
    let change = crate::proto::admin::ChangePasswordRequest {
        current_password: first.clone(),
        new_password: NEW.to_owned(),
        second_factor: NO_FACTOR_TO_CHANGE,
    };
    client.change_password(with_token(change, &token)).await.unwrap();
    let uri = enrol(&mut client, &token).await.unwrap();
    let secret = totp::testing::secret_of_uri(&uri);
    let confirmed_with = totp_code(&secret, 0);
    let codes = confirm(&mut client, &token, NEW, &confirmed_with).await.unwrap();
    let signed_in_with = totp_code(&secret, 1);
    let code = crate::proto::admin::sign_in_request::SecondFactor::TotpCode(signed_in_with.clone());
    let second = sign_in_with(&mut client, NEW, Some(code)).await.unwrap().session_token;
    let recovery =
        crate::proto::admin::password_proof::SecondFactor::RecoveryCode(codes[0].clone());
    remove(&mut client, &second, Some(recovery)).await.unwrap();

    assert!(typo.is_err());
    let bodies = bodies(&served).await;
    let mut secrets = vec![
        first.as_str(),
        "hunter2! hunter2!",
        NEW,
        &token,
        &second,
        &confirmed_with,
        &signed_in_with,
        &uri[uri.find("secret=").unwrap() + 7..][..32],
    ];
    secrets.extend(codes.iter().map(String::as_str));
    for (method, body) in &bodies {
        for secret in &secrets {
            let found = body.windows(secret.len()).any(|window| window == secret.as_bytes());
            assert!(!found, "{method}: {secret}");
        }
    }
    let service = "/scaffold.admin.v1.AdminService/";
    let methods: Vec<&str> =
        bodies.iter().map(|(method, _)| method.strip_prefix(service).unwrap()).collect();
    assert_eq!(
        methods,
        ["SignIn", "SignIn", "ChangePassword", "EnrolTotp", "ConfirmTotp", "SignIn", "RemoveTotp"]
    );
    let asked = crate::proto::admin::SignInRequest::decode(bodies[5].1.as_slice()).unwrap();
    let totp = crate::proto::admin::sign_in_request::SecondFactor::TotpCode(String::new());
    assert!(
        asked
            == crate::proto::admin::SignInRequest {
                email: EMAIL.to_owned(),
                password: String::new(),
                second_factor: Some(totp),
            },
        "a sign-in keeps its email and that a code was given"
    );
    let removed = crate::proto::admin::RemoveTotpRequest::decode(bodies[6].1.as_slice());
    let recovery = crate::proto::admin::password_proof::SecondFactor::RecoveryCode(String::new());
    let kept = crate::proto::admin::PasswordProof {
        password: String::new(),
        second_factor: Some(recovery),
    };
    let proof = Some(crate::proto::admin::StepUpProof {
        by: Some(crate::proto::admin::step_up_proof::By::Password(kept)),
    });
    assert!(removed.unwrap().proof == proof, "a recovery code was given");
    assert!(bodies[3].1.is_empty(), "an enrolment asks nothing");
}

#[tokio::test]
async fn a_request_whose_log_cant_be_written_is_refused_and_its_handler_never_runs() {
    let served = crate::testing::Served::start().await.unwrap();
    let password = admin_of(&served, EMAIL).await;
    let mut client = client(&served.admin_url).await;
    let look = served.look().await.unwrap();
    let refuse = "ALTER TABLE admin_logs ADD CONSTRAINT admin_logs_refused CHECK (FALSE) NOT VALID";
    look.batch_execute(refuse).await.unwrap();

    let refused = sign_in(&mut client, EMAIL, &password).await;

    assert_status(refused, tonic::Code::Internal, "internal error", &[&password]);
    let attempts = "SELECT (SELECT count(*) FROM admin_user_auth_attempts)
                      + (SELECT count(*) FROM admin_sessions)
                      + (SELECT count(*) FROM admin_logs)";
    let written: i64 = look.query_one(attempts, &[]).await.unwrap().get(0);
    assert_eq!(written, 0);
}

#[tokio::test]
async fn a_code_that_cant_be_written_leaves_the_handler_s_answer_as_it_was() {
    let served = crate::testing::Served::start().await.unwrap();
    let password = admin_of(&served, EMAIL).await;
    let mut client = client(&served.admin_url).await;
    let look = served.look().await.unwrap();
    let refuse = "ALTER TABLE admin_log_answers
                    ADD CONSTRAINT admin_log_answers_refused CHECK (FALSE) NOT VALID";
    look.batch_execute(refuse).await.unwrap();

    let signed_in = sign_in(&mut client, EMAIL, &password).await.unwrap();
    let wrong = sign_in(&mut client, EMAIL, "not the password").await;

    assert!(signed_in.password_must_change);
    assert_status(wrong, tonic::Code::Unauthenticated, handlers::grpc::admin::REFUSED, &[]);
    let path = "/scaffold.admin.v1.AdminService/SignIn".to_owned();
    assert_eq!(logs(&served).await, [(None, path.clone(), None), (None, path, None)]);
}

#[tokio::test]
async fn a_request_over_the_bound_is_refused_before_decoding_and_writes_no_log() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let bound = 64 * 1024;
    let ask = async |client: &mut Client, bytes: usize| {
        let request = crate::proto::admin::SignInRequest {
            email: "a".repeat(bytes),
            password: String::new(),
            second_factor: NO_FACTOR_TO_SIGN_IN,
        };
        client.sign_in(request).await.map(drop)
    };

    let over = ask(&mut client, bound).await;
    let under = ask(&mut client, bound - 8).await;

    assert_eq!(over.unwrap_err().code(), tonic::Code::OutOfRange);
    assert_eq!(under.unwrap_err().code(), tonic::Code::InvalidArgument);
    let path = "/scaffold.admin.v1.AdminService/SignIn".to_owned();
    assert_eq!(logs(&served).await, [(None, path, Some(3))]);
}

const OTHER: &str = "other@example.com";

fn path(name: &str) -> String {
    format!("/{}/{name}", database::queries::admin_logs::SERVICE)
}

const NEVER: Option<crate::proto::admin::grant_permission_request::Expiry> =
    Some(crate::proto::admin::grant_permission_request::Expiry::Never(()));

const fn at(
    expires_at: prost_types::Timestamp,
) -> crate::proto::admin::grant_permission_request::Expiry {
    crate::proto::admin::grant_permission_request::Expiry::ExpiresAt(expires_at)
}

fn grant_request(
    public_id: &str,
    method: &str,
    expiry: Option<crate::proto::admin::grant_permission_request::Expiry>,
) -> crate::proto::admin::GrantPermissionRequest {
    crate::proto::admin::GrantPermissionRequest {
        public_id: public_id.to_owned(),
        method: method.to_owned(),
        expiry,
        proof: Some(crate::proto::admin::StepUpProof {
            by: Some(crate::proto::admin::step_up_proof::By::Password(by_password(
                NO_FACTOR_TO_STEP_UP,
            ))),
        }),
    }
}

async fn grant(
    client: &mut Client,
    token: &str,
    public_id: &str,
    name: &str,
) -> Result<tonic::Response<crate::proto::admin::GrantPermissionResponse>, tonic::Status> {
    let request = grant_request(public_id, &path(name), NEVER);
    client.grant_permission(with_token(request, token)).await
}

async fn list(
    client: &mut Client,
    token: &str,
    public_id: &str,
) -> Result<Vec<crate::proto::admin::Permission>, tonic::Status> {
    let request = crate::proto::admin::ListPermissionsRequest {
        public_id: public_id.to_owned(),
        after: None,
    };
    let listed = client.list_permissions(with_token(request, token)).await?.into_inner();
    assert_eq!(listed.next_after, None);
    Ok(listed.permissions)
}

fn in_an_hour() -> prost_types::Timestamp {
    #[expect(clippy::disallowed_methods, reason = "the server's wall clock, as an app reads it")]
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    prost_types::Timestamp { seconds: i64::try_from(now.as_secs()).unwrap() + 3600, nanos: 0 }
}

async fn count(served: &crate::testing::Served, table: &str) -> i64 {
    let look = served.look().await.unwrap();
    let select = format!("SELECT count(*) FROM {table}");
    look.query_one(&select, &[]).await.unwrap().get(0)
}

#[tokio::test]
async fn a_permissioned_rpc_without_a_live_grant_is_logged_forbidden_and_never_handled() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let first = changed_as(&served, &mut client, EMAIL).await;
    let other = changed_as(&served, &mut client, OTHER).await;
    let first_id = who_am_i(&mut client, &first).await.unwrap();
    let attempts = count(&served, "admin_user_auth_attempts").await;
    let logged = logs(&served).await.len();

    let unparsed = grant_request("not a public id", "not a method", NEVER);
    let granted = client.grant_permission(with_token(unparsed, &other)).await;
    let request = crate::proto::admin::RevokePermissionRequest {
        public_id: "not a public id".to_owned(),
        method: String::new(),
        proof: Some(crate::proto::admin::StepUpProof {
            by: Some(crate::proto::admin::step_up_proof::By::Password(by_password(
                NO_FACTOR_TO_STEP_UP,
            ))),
        }),
    };
    let revoked = client.revoke_permission(with_token(request, &other)).await;
    let listed = list(&mut client, &other, "not a public id").await;
    let by_the_granter = list(&mut client, &first, &first_id).await;

    let forbidden = handlers::grpc::admin::FORBIDDEN;
    assert_status(granted, tonic::Code::PermissionDenied, forbidden, &[NEW]);
    assert_status(revoked, tonic::Code::PermissionDenied, forbidden, &[NEW]);
    assert_status(listed, tonic::Code::PermissionDenied, forbidden, &[]);
    assert_status(by_the_granter, tonic::Code::PermissionDenied, forbidden, &[]);
    assert_eq!(count(&served, "admin_user_auth_attempts").await, attempts);
    assert_eq!(count(&served, "admin_user_permissions").await, 1);
    let look = served.look().await.unwrap();
    let select = "SELECT id FROM admin_sessions WHERE ended_at IS NULL AND admin_user_id = 2";
    let session = Some(look.query_one(select, &[]).await.unwrap().get(0));
    let logs = logs(&served).await;
    let refused: Vec<_> =
        logs[logged..].iter().map(|(_, method, code)| (method.clone(), *code)).collect();
    assert_eq!(
        refused,
        [
            (path("GrantPermission"), Some(7)),
            (path("RevokePermission"), Some(7)),
            (path("ListPermissions"), Some(7)),
            (path("ListPermissions"), Some(7)),
        ]
    );
    assert!(logs[logged..logged + 3].iter().all(|(id, _, _)| *id == session), "{logs:?}");
}

#[tokio::test]
async fn an_admin_grants_lists_and_revokes_over_the_api_each_from_the_next_request() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let first = changed_as(&served, &mut client, EMAIL).await;
    let other = changed_as(&served, &mut client, OTHER).await;
    let first_id = who_am_i(&mut client, &first).await.unwrap();
    let other_id = who_am_i(&mut client, &other).await.unwrap();

    let expiry = prost_types::Timestamp { nanos: 123_456_789, ..in_an_hour() };
    let expires = grant_request(&other_id, &path("GrantPermission"), Some(at(expiry)));
    client.grant_permission(with_token(expires, &first)).await.unwrap();
    grant(&mut client, &other, &first_id, "RevokePermission").await.unwrap();
    grant(&mut client, &other, &first_id, "ListPermissions").await.unwrap();
    let of_other = list(&mut client, &first, &other_id).await.unwrap();
    let of_first = list(&mut client, &first, &first_id).await.unwrap();
    let request = crate::proto::admin::RevokePermissionRequest {
        public_id: other_id.clone(),
        method: path("GrantPermission"),
        proof: Some(crate::proto::admin::StepUpProof {
            by: Some(crate::proto::admin::step_up_proof::By::Password(by_password(
                NO_FACTOR_TO_STEP_UP,
            ))),
        }),
    };
    client.revoke_permission(with_token(request.clone(), &first)).await.unwrap();
    let after_revoke = grant(&mut client, &other, &first_id, "GrantPermission").await;
    let twice = client.revoke_permission(with_token(request, &first)).await;
    let revoked = list(&mut client, &first, &other_id).await.unwrap();
    grant(&mut client, &first, &other_id, "ListPermissions").await.unwrap();
    let again = grant(&mut client, &first, &other_id, "ListPermissions").await;
    let oneself = grant(&mut client, &first, &first_id, "ListPermissions").await;

    let [granted] = of_other.as_slice() else {
        panic!("{} grants", of_other.len());
    };
    assert_eq!(granted.method, path("GrantPermission"));
    let granted_by = |public_id: &str, expiry| {
        let by = public_id.to_owned();
        let granted_by = crate::proto::admin::GrantedBy { by, expiry: Some(expiry) };
        Some(crate::proto::admin::permission::Granter::GrantedBy(granted_by))
    };
    let floored = prost_types::Timestamp { nanos: 123_456_000, ..expiry };
    let floored = crate::proto::admin::granted_by::Expiry::ExpiresAt(floored);
    assert!(
        granted.granter == granted_by(&first_id, floored),
        "the grant is by the first admin, and expires at the microsecond asked"
    );
    assert!(granted.granted_at.is_some() && granted.revocation.is_none());
    let methods: Vec<_> = of_first.iter().map(|grant| grant.method.clone()).collect();
    assert_eq!(methods, ["GrantPermission", "RevokePermission", "ListPermissions"].map(path));
    let by: Vec<_> = of_first.iter().map(|grant| grant.granter.clone()).collect();
    let at_creation = Some(crate::proto::admin::permission::Granter::AtCreation(()));
    let never = || crate::proto::admin::granted_by::Expiry::Never(());
    let expected = [at_creation, granted_by(&other_id, never()), granted_by(&other_id, never())];
    assert!(by == expected, "the first admin's grants are at creation, then by the other");
    assert_status(
        after_revoke,
        tonic::Code::PermissionDenied,
        handlers::grpc::admin::FORBIDDEN,
        &[],
    );
    let no_live = handlers::grpc::admin::NO_LIVE_GRANT;
    assert_status(twice, tonic::Code::NotFound, no_live, &[NEW]);
    let Some(revocation) = &revoked[0].revocation else {
        panic!("the grant is revoked");
    };
    assert_eq!(revocation.by, first_id);
    assert!(revocation.at.is_some());
    let already = handlers::grpc::admin::ALREADY_GRANTED;
    assert_status(again, tonic::Code::AlreadyExists, already, &[NEW]);
    let to_oneself = handlers::grpc::admin::TO_ONESELF;
    assert_status(oneself, tonic::Code::InvalidArgument, to_oneself, &[NEW]);
}

#[tokio::test]
async fn a_grant_of_no_permission_no_admin_or_an_expiry_out_of_bounds_is_refused_as_such() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let first = changed_as(&served, &mut client, EMAIL).await;
    let other = changed_as(&served, &mut client, OTHER).await;
    let other_id = who_am_i(&mut client, &other).await.unwrap();
    let attempts = count(&served, "admin_user_auth_attempts").await;
    let list = path("ListPermissions");
    let at = |seconds: i64, nanos: i32| Some(at(prost_types::Timestamp { seconds, nanos }));
    let a_year_on = in_an_hour().seconds + 8760 * 3600;

    let mut answered = Vec::new();
    for request in [
        grant_request(&other_id, &path("SignIn"), NEVER),
        grant_request(&other_id, "ListPermissions", NEVER),
        grant_request("not a public id", &list, NEVER),
        grant_request("01900000-0000-7000-8000-000000000000", &list, NEVER),
        grant_request(&other_id, &list, at(1_700_000_000, 0)),
        grant_request(&other_id, &list, at(a_year_on, 0)),
        grant_request(&other_id, &list, at(a_year_on, -1)),
        grant_request(&other_id, &list, at(a_year_on, 1_000_000_000)),
        grant_request(&other_id, &list, at(a_year_on, i32::MIN)),
        grant_request(&other_id, &list, at(a_year_on, i32::MAX)),
    ] {
        let granted = client.grant_permission(with_token(request, &first)).await;
        let Err(status) = granted else {
            panic!("granted");
        };
        answered.push((status.code(), status.message().to_owned()));
    }

    let invalid = tonic::Code::InvalidArgument;
    let nanos = "expires_at: nanos is from 0 to 999999999";
    let no_rpc = "method: a permission is the path of an RPC, /scaffold.admin.v1.AdminService/Name";
    assert_eq!(
        answered,
        [
            (invalid, "method: every signed-in admin may call that RPC, so it is no grant"),
            (invalid, no_rpc),
            (invalid, "public_id is not a uuid"),
            (tonic::Code::NotFound, handlers::grpc::admin::NO_ACTIVE_ADMIN),
            (invalid, "expires_at: a grant expires after it is made"),
            (invalid, "expires_at: a grant expires at most 8760 hours after it is made"),
            (invalid, nanos),
            (invalid, nanos),
            (invalid, nanos),
            (invalid, nanos),
        ]
        .map(|(code, message)| (code, message.to_owned()))
    );
    assert_eq!(count(&served, "admin_user_auth_attempts").await, attempts);
    assert_eq!(count(&served, "admin_user_permissions").await, 1);
}

const MESSAGE_DEPTH_MAX: usize = 8;

type Described = std::collections::BTreeMap<String, prost_types::DescriptorProto>;

fn oneofs_in<'set>(described: &'set Described, request: &'set str) -> Vec<String> {
    let mut oneofs = Vec::new();
    let mut held = vec![(String::new(), request, 0_usize)];
    while let Some((prefix, name, depth)) = held.pop() {
        assert!(depth < MESSAGE_DEPTH_MAX, "{request}: more than {MESSAGE_DEPTH_MAX} deep");
        let message = &described[name];
        for (index, oneof) in message.oneof_decl.iter().enumerate() {
            let index = Some(i32::try_from(index).unwrap());
            let mut arms = message.field.iter().filter(|field| field.oneof_index == index);
            if arms.any(|field| !field.proto3_optional()) {
                oneofs.push(format!("{prefix}{}", oneof.name()));
            }
        }
        for field in &message.field {
            if field.r#type() == prost_types::field_descriptor_proto::Type::Message {
                let inner = format!("{prefix}{}.", field.name());
                held.push((inner, field.type_name(), depth + 1));
            }
        }
    }
    oneofs
}

type Oneofs = Vec<(String, String)>;

fn oneofs_of_each_method(descriptors: &[u8]) -> (Oneofs, Oneofs) {
    let set = prost_types::FileDescriptorSet::decode(descriptors).unwrap();
    let mut described = Described::new();
    for file in &set.file {
        let scoped = |scope: &str, message: &prost_types::DescriptorProto| {
            (format!("{scope}.{}", message.name()), message.clone())
        };
        let package = format!(".{}", file.package());
        let mut unscoped: Vec<_> =
            file.message_type.iter().map(|message| scoped(&package, message)).collect();
        while let Some((name, message)) = unscoped.pop() {
            unscoped.extend(message.nested_type.iter().map(|nested| scoped(&name, nested)));
            assert!(described.insert(name.clone(), message).is_none(), "{name}: twice");
        }
    }
    let (mut asked, mut answered) = (Vec::new(), Vec::new());
    for file in &set.file {
        for service in &file.service {
            for method in &service.method {
                let name = format!("/{}.{}/{}", file.package(), service.name(), method.name());
                let named = |oneof| (name.clone(), oneof);
                let input = oneofs_in(&described, method.input_type());
                asked.extend(input.into_iter().map(named));
                let output = oneofs_in(&described, method.output_type());
                answered.extend(output.into_iter().map(named));
            }
        }
    }
    (asked, answered)
}

#[test]
fn the_oneofs_of_a_response_are_a_permission_s_a_cron_s_and_a_sample_s_archival() {
    let (_, answered) = oneofs_of_each_method(handlers::proto::admin::FILE_DESCRIPTOR_SET);
    let (_, public) = oneofs_of_each_method(handlers::proto::FILE_DESCRIPTOR_SET);
    let sample = |method: &str| format!("/scaffold.v1.SamplesService/{method}");

    assert_eq!(
        answered,
        [
            (path("ListPermissions"), "permissions.granter".to_owned()),
            (path("ListPermissions"), "permissions.granted_by.expiry".to_owned()),
            (path("ListCrons"), "crons.switch".to_owned()),
        ]
    );
    assert_eq!(
        public,
        [
            (sample("CreateSample"), "sample.archival".to_owned()),
            (sample("GetSample"), "sample.archival".to_owned()),
            (sample("ListSamples"), "samples.archival".to_owned()),
            (sample("ArchiveSample"), "sample.archival".to_owned()),
            (sample("WatchSample"), "archival".to_owned()),
        ]
    );
}

#[tokio::test]
async fn an_unset_oneof_or_message_is_refused_by_its_path_and_logged_before_any_handler() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let first = changed_as(&served, &mut client, EMAIL).await;
    let other = changed_as(&served, &mut client, OTHER).await;
    let other_id = who_am_i(&mut client, &other).await.unwrap();
    let attempts = count(&served, "admin_user_auth_attempts").await;
    let logged = logs(&served).await.len();

    let mut answered = Vec::new();
    let request = crate::proto::admin::SignInRequest {
        email: EMAIL.to_owned(),
        password: NEW.to_owned(),
        second_factor: None,
    };
    answered.push(client.sign_in(request).await.map(drop));
    answered.push(finish_signing_in(&mut client, None).await.map(drop));
    let request = crate::proto::admin::RemoveTotpRequest { proof: None };
    answered.push(client.remove_totp(with_token(request, &first)).await.map(drop));
    let empty = Some(crate::proto::admin::StepUpProof { by: None });
    let request = crate::proto::admin::RemoveTotpRequest { proof: empty };
    answered.push(client.remove_totp(with_token(request, &first)).await.map(drop));
    let unset =
        crate::proto::admin::PasswordProof { password: NEW.to_owned(), second_factor: None };
    let request = crate::proto::admin::RemoveTotpRequest {
        proof: Some(crate::proto::admin::StepUpProof {
            by: Some(crate::proto::admin::step_up_proof::By::Password(unset)),
        }),
    };
    answered.push(client.remove_totp(with_token(request, &first)).await.map(drop));
    let request = crate::proto::admin::GrantPermissionRequest {
        expiry: None,
        ..grant_request(&other_id, &path("ListPermissions"), NEVER)
    };
    answered.push(client.grant_permission(with_token(request, &first)).await.map(drop));

    let refusals: Vec<_> = answered
        .into_iter()
        .map(|answer| {
            let status = answer.err().unwrap();
            (status.code(), status.message().to_owned())
        })
        .collect();
    let factors = "a request sets one of totp_code, recovery_code or none";
    assert_eq!(
        refusals,
        [
            format!("second_factor: {factors}"),
            "assertion: a request sets it".to_owned(),
            "proof: a request sets it".to_owned(),
            "proof.by: a request sets one of password or passkey".to_owned(),
            format!("proof.password.second_factor: {factors}"),
            "expiry: a request sets one of expires_at or never".to_owned(),
        ]
        .map(|said| (tonic::Code::InvalidArgument, said))
    );
    let methods = [
        "SignIn",
        "FinishPasskeySignIn",
        "RemoveTotp",
        "RemoveTotp",
        "RemoveTotp",
        "GrantPermission",
    ];
    let answers: Vec<_> = logs(&served).await[logged..]
        .iter()
        .map(|(_, method, code)| (method.clone(), *code))
        .collect();
    assert_eq!(answers, methods.map(|method| (path(method), Some(3))));
    assert_eq!(count(&served, "admin_user_auth_attempts").await, attempts);
}

fn cron_switch(enabled: bool) -> crate::proto::admin::set_cron_enabled_request::Switch {
    if enabled {
        crate::proto::admin::set_cron_enabled_request::Switch::On(())
    } else {
        crate::proto::admin::set_cron_enabled_request::Switch::Off(())
    }
}

async fn set_cron(
    client: &mut Client,
    token: &str,
    key: &str,
    enabled: Option<bool>,
) -> Result<(), tonic::Status> {
    let switch = enabled.map(cron_switch);
    let request = crate::proto::admin::SetCronEnabledRequest { key: key.to_owned(), switch };
    client.set_cron_enabled(with_token(request, token)).await.map(drop)
}

async fn crons(
    client: &mut Client,
    token: &str,
) -> Result<Vec<crate::proto::admin::Cron>, tonic::Status> {
    let request = with_token(crate::proto::admin::ListCronsRequest {}, token);
    Ok(client.list_crons(request).await?.into_inner().crons)
}

#[tokio::test]
async fn an_admin_with_the_grants_switches_a_cron_and_lists_each_cron_with_its_switch() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let first = changed_as(&served, &mut client, EMAIL).await;
    let other = changed_as(&served, &mut client, OTHER).await;
    let other_id = who_am_i(&mut client, &other).await.unwrap();
    grant(&mut client, &first, &other_id, "SetCronEnabled").await.unwrap();
    grant(&mut client, &first, &other_id, "ListCrons").await.unwrap();
    let schedule = scaffold::cron::Schedule::new(scaffold::crons::CRONS).unwrap();
    let [prune, purge, ..] = schedule.crons() else {
        panic!("the scheduler's own cron and the first of CRONS");
    };
    let (prune, purge) = (prune.key().get(), purge.key().get());

    let never = crons(&mut client, &other).await.unwrap();
    set_cron(&mut client, &other, purge, Some(true)).await.unwrap();
    let look = served.look().await.unwrap();
    let select = "SELECT EXTRACT(EPOCH FROM date_trunc('second', changed_at))::bigint,
                         EXTRACT(MICROSECONDS FROM changed_at)::bigint % 1000000
                  FROM crons WHERE key = $1::text";
    let row = look.query_one(select, &[&purge]).await.unwrap();
    let (seconds, microseconds): (i64, i64) = (row.get(0), row.get(1));
    let nanos = i32::try_from(microseconds * 1000).unwrap();
    let on_at = prost_types::Timestamp { seconds, nanos };
    set_cron(&mut client, &other, purge, Some(true)).await.unwrap();
    set_cron(&mut client, &other, prune, Some(false)).await.unwrap();
    let switched = crons(&mut client, &other).await.unwrap();

    let listed = |switch_of: &dyn Fn(&str) -> crate::proto::admin::cron::Switch| {
        let crons = schedule.crons().iter().map(|cron| crate::proto::admin::Cron {
            key: cron.key().get().to_owned(),
            interval: Some(prost_types::Duration::try_from(cron.interval().get()).unwrap()),
            timeout: Some(prost_types::Duration::try_from(cron.timeout().get()).unwrap()),
            switch: Some(switch_of(cron.key().get())),
        });
        crons.collect::<Vec<_>>()
    };
    let never_changed = |_: &str| crate::proto::admin::cron::Switch::NeverChanged(());
    assert!(never == listed(&never_changed), "each cron is listed never changed");
    assert_eq!(never[0].key, "prune-cron-runs");
    let on = crate::proto::admin::cron::Switch::Changed(crate::proto::admin::CronChange {
        enabled: true,
        at: Some(on_at),
        by: other_id.clone(),
    });
    let after = |key: &str| if key == purge { on.clone() } else { never_changed(key) };
    assert!(switched == listed(&after), "the cron switched on is listed with its change");
    assert_eq!(count(&served, "crons").await, 1);
    let bodies = bodies(&served).await;
    let asked: Vec<_> = bodies
        .iter()
        .filter(|(method, _)| *method == path("SetCronEnabled"))
        .map(|(_, body)| crate::proto::admin::SetCronEnabledRequest::decode(&body[..]).unwrap())
        .collect();
    let set = |key: &str, enabled| crate::proto::admin::SetCronEnabledRequest {
        key: key.to_owned(),
        switch: Some(cron_switch(enabled)),
    };
    let kept = [set(purge, true), set(purge, true), set(prune, false)];
    assert!(asked == kept, "each switch is logged whole");
}

#[tokio::test]
async fn a_cron_rpc_without_its_grant_a_key_that_isn_t_one_or_no_switch_is_refused_unwritten() {
    let served = crate::testing::Served::start().await.unwrap();
    let mut client = client(&served.admin_url).await;
    let first = changed_as(&served, &mut client, EMAIL).await;
    let other = changed_as(&served, &mut client, OTHER).await;
    let other_id = who_am_i(&mut client, &other).await.unwrap();
    grant(&mut client, &first, &other_id, "SetCronEnabled").await.unwrap();
    let logged = logs(&served).await.len();

    let listed = crons(&mut client, &other).await;
    let ungranted = set_cron(&mut client, &first, "prune-cron-runs", Some(true)).await;
    let not_a_key = set_cron(&mut client, &other, "Not A Key", Some(true)).await;
    let empty = set_cron(&mut client, &other, "", Some(true)).await;
    let too_long = set_cron(&mut client, &other, &"a".repeat(65), Some(true)).await;
    let no_switch = set_cron(&mut client, &other, "prune-cron-runs", None).await;
    let removed = set_cron(&mut client, &other, "a-removed-cron", Some(true)).await;

    let forbidden = handlers::grpc::admin::FORBIDDEN;
    assert_status(listed, tonic::Code::PermissionDenied, forbidden, &[]);
    assert_status(ungranted, tonic::Code::PermissionDenied, forbidden, &[]);
    let not_a_cron_key = handlers::grpc::admin::NOT_A_CRON_KEY;
    assert_status(not_a_key, tonic::Code::InvalidArgument, not_a_cron_key, &[]);
    assert_status(empty, tonic::Code::InvalidArgument, not_a_cron_key, &[]);
    assert_status(too_long, tonic::Code::InvalidArgument, not_a_cron_key, &[]);
    let unset = "switch: a request sets one of on or off";
    assert_status(no_switch, tonic::Code::InvalidArgument, unset, &[]);
    assert_status(removed, tonic::Code::NotFound, handlers::grpc::admin::NO_CRON, &[]);
    assert_eq!(count(&served, "crons").await, 0);
    let answers: Vec<_> = logs(&served).await[logged..]
        .iter()
        .map(|(_, method, code)| (method.clone(), *code))
        .collect();
    let set = path("SetCronEnabled");
    assert_eq!(
        answers,
        [
            (path("ListCrons"), Some(7)),
            (set.clone(), Some(7)),
            (set.clone(), Some(3)),
            (set.clone(), Some(3)),
            (set.clone(), Some(3)),
            (set.clone(), Some(3)),
            (set, Some(5)),
        ]
    );
}

const BEGIN_PASSKEY_SIGN_IN: &str = "BeginPasskeySignIn";

const SIGN_OUT: &str = "SignOut";

async fn floor_channel(served: &crate::testing::Served) -> tonic::transport::Channel {
    let endpoint = tonic::transport::Channel::from_shared(served.admin_url.clone()).unwrap();
    endpoint.connect().await.unwrap()
}

fn admin_service() -> (String, Vec<String>) {
    let services = crate::serve::services(handlers::proto::admin::FILE_DESCRIPTOR_SET);
    let [(name, service)] = services.as_slice() else {
        panic!("{}: one service in the admin's descriptors", services.len());
    };
    (name.clone(), service.method.iter().map(|method| method.name().to_owned()).collect())
}

async fn raw_call(
    channel: tonic::transport::Channel,
    service: String,
    method: String,
) -> (String, tonic::Code, std::time::Duration) {
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready().await.unwrap();
    let path = format!("/{service}/{method}").parse().unwrap();
    let codec = tonic_prost::ProstCodec::<(), ()>::default();
    let came_in_at = std::time::Instant::now();
    let answer = grpc.unary(tonic::Request::new(()), path, codec).await;
    let took = came_in_at.elapsed();
    (method, answer.err().map_or(tonic::Code::Ok, |status| status.code()), took)
}

#[tokio::test]
async fn every_admin_rpc_s_error_answers_no_sooner_than_the_floor_and_a_success_at_once() {
    let floor: handlers::grpc::admin::floor::ErrorFloor = "1000".parse().unwrap();
    let served = crate::testing::Served::start_held(floor).await.unwrap();
    let channel = floor_channel(&served).await;
    let (service, methods) = admin_service();
    let streams = handlers::grpc::admin::STREAMS_PER_CONNECTION_MAX.get();
    assert!(methods.len() < usize::try_from(streams).unwrap(), "{}", methods.len());
    let mut calls = tokio::task::JoinSet::new();
    for method in &methods {
        calls.spawn(raw_call(channel.clone(), service.clone(), method.clone()));
    }

    let answers = calls.join_all().await;
    let alone = raw_call(channel, service, BEGIN_PASSKEY_SIGN_IN.to_owned()).await;

    let (answered, refused): (Vec<_>, Vec<_>) =
        answers.into_iter().partition(|(_, code, _)| *code == tonic::Code::Ok);
    let answered: Vec<&str> = answered.iter().map(|(method, ..)| method.as_str()).collect();
    assert_eq!(answered, [BEGIN_PASSKEY_SIGN_IN]);
    for (method, code, took) in &refused {
        assert!(*took >= floor.get(), "{method}: {code:?} in {took:?}");
        assert!(*took < 2 * floor.get(), "{method}: {code:?} in {took:?}");
    }
    let (_, code, took) = alone;
    assert_eq!(code, tonic::Code::Ok);
    assert!(took < floor.get(), "{took:?}");
}

#[tokio::test]
async fn a_connection_holds_no_more_errors_at_once_than_its_streams_allow() {
    let floor: handlers::grpc::admin::floor::ErrorFloor = "1000".parse().unwrap();
    let served = crate::testing::Served::start_held(floor).await.unwrap();
    let channel = floor_channel(&served).await;
    let (service, _) = admin_service();
    let streams = handlers::grpc::admin::STREAMS_PER_CONNECTION_MAX.get();
    let settled =
        raw_call(channel.clone(), service.clone(), BEGIN_PASSKEY_SIGN_IN.to_owned()).await;
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..=streams {
        calls.spawn(raw_call(channel.clone(), service.clone(), SIGN_OUT.to_owned()));
    }

    let answers = calls.join_all().await;

    assert_eq!(settled.1, tonic::Code::Ok);
    let mut took: Vec<std::time::Duration> = answers
        .into_iter()
        .map(|(_, code, took)| {
            assert_eq!(code, tonic::Code::Unauthenticated, "{took:?}");
            took
        })
        .collect();
    took.sort_unstable();
    let queued = took.pop().unwrap();
    assert_eq!(took.len(), usize::try_from(streams).unwrap());
    for took in &took {
        assert!(*took < 2 * floor.get(), "{took:?}");
    }
    assert!(queued >= 2 * floor.get(), "{queued:?}");
}
