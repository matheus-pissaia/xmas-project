const ADMINS: &str = "
    INSERT INTO admin_users (
      public_id, created_at, email, email_blind_index, created_on_host
    )
    SELECT ('01a1bb07-9a00-7e5f-8a6b-00000000000' || n)::uuid, '2026-11-08 12:00:00+00',
      decode(rpad('0001', 66, '0'), 'hex'), decode('0003' || repeat('0' || n, 32), 'hex'),
      'scaffold-7d9f8b6c4-x2k8q'
    FROM generate_series(1, 2) AS n ORDER BY n;
    INSERT INTO admin_user_passwords (admin_user_id, source, password_hash, set_at)
    SELECT id, 'issued',
      '$argon2id$v=19$m=65536,t=3,p=4$BwcHBwcHBwcHBwcHBwcHBw$'
        || 'IxQ8XQNLJVfIQnKB3y93POS66vFs3QMdfISZvazHzuo',
      created_at
    FROM admin_users";

fn at(offset: &str) -> String {
    format!("(TIMESTAMPTZ '2026-11-08 12:00:00+00' + INTERVAL '{offset}')")
}

fn attempt(by: i32, kind: &str, offset: &str) -> String {
    format!(
        "WITH live AS (
           SELECT min(id) AS passkey_id FROM admin_user_passkeys
           WHERE removed_at IS NULL AND admin_user_id = {by}
         )
         INSERT INTO admin_user_auth_attempts (
           admin_user_id, kind, method, outcome, client_address, at, passkey_challenge, passkey_id
         )
         SELECT {by}, '{kind}',
           (CASE WHEN passkey_id IS NULL THEN 'password' ELSE 'passkey' END)::admin_auth_method,
           'succeeded', '203.0.113.7', {}, CASE WHEN passkey_id IS NOT NULL THEN {A_CHALLENGE} END,
           passkey_id
         FROM live",
        at(offset)
    )
}

fn live_passkey_of(admin: i32) -> String {
    format!(
        "(SELECT min(id) FROM admin_user_passkeys
          WHERE removed_at IS NULL AND admin_user_id = {admin})"
    )
}

const LAST_ATTEMPT: &str = "(SELECT max(id) FROM admin_user_auth_attempts)";

fn credential(byte: u8) -> String {
    format!("decode(repeat('{byte:02x}', 16), 'hex')")
}

fn insert(to: i32, name: &str, credential: &str, offset: &str) -> String {
    format!(
        "INSERT INTO admin_user_passkeys (
           admin_user_id, name, credential_id, public_key, counter, added_at, added_by_attempt_id
         ) VALUES (
           {to}, '{name}', {credential}, decode('a501020326', 'hex'), 0, {}, {LAST_ATTEMPT}
         )",
        at(offset)
    )
}

fn add(to: i32, name: &str, byte: u8, offset: &str) -> String {
    format!(
        "{};
         {}",
        attempt(to, "add_passkey", offset),
        insert(to, name, &credential(byte), offset)
    )
}

fn update(of: i32, name: &str, offset: &str) -> String {
    format!(
        "UPDATE admin_user_passkeys SET credential_id = NULL, public_key = NULL, removed_at = {},
           removed_by_attempt_id = {LAST_ATTEMPT}
         WHERE admin_user_id = {of} AND name = '{name}' AND removed_at IS NULL",
        at(offset)
    )
}

fn remove(of: i32, name: &str, offset: &str) -> String {
    format!(
        "{};
         {}",
        attempt(of, "remove_passkey", offset),
        update(of, name, offset)
    )
}

fn deactivate(id: i32, offset: &str) -> String {
    format!("UPDATE admin_users SET deactivated_at = {} WHERE id = {id}", at(offset))
}

fn begin(of: i32, byte: u8, ceremony: &str, offset: &str) -> String {
    format!(
        "INSERT INTO admin_passkey_challenges (challenge, admin_user_id, ceremony, created_at)
         VALUES (decode(repeat('{byte:02x}', {}), 'hex'), {of}, '{ceremony}', {})",
        webauthn::CHALLENGE_BYTES,
        at(offset)
    )
}

async fn setup(
    states: &[&str],
) -> Result<(database::testing::TestDatabase, tokio_postgres::Client), tokio_postgres::Error> {
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await?;
    tokio::spawn(connection);
    client.batch_execute(ADMINS).await?;
    for state in states {
        client.batch_execute(state).await?;
    }
    Ok((test_database, client))
}

type Refusal = (&'static str, String, tokio_postgres::error::SqlState, &'static str);

fn check(label: &'static str, statement: String, constraint: &'static str) -> Refusal {
    (label, statement, tokio_postgres::error::SqlState::CHECK_VIOLATION, constraint)
}

fn unique(label: &'static str, statement: String, constraint: &'static str) -> Refusal {
    (label, statement, tokio_postgres::error::SqlState::UNIQUE_VIOLATION, constraint)
}

async fn wrong_of(client: &tokio_postgres::Client, refusals: Vec<Refusal>) -> Vec<String> {
    let mut wrong = Vec::new();
    for (label, statement, code, constraint) in refusals {
        let ran = client.batch_execute(&statement).await;
        let refused_by = ran.as_ref().err().and_then(|error| error.as_db_error());
        let refused_by = refused_by.map(|error| (error.code().clone(), error.constraint()));
        if refused_by != Some((code, Some(constraint))) {
            wrong.push(format!("{label}: {ran:?}"));
        }
    }
    wrong
}

async fn passkeys(client: &tokio_postgres::Client) -> Result<Vec<String>, tokio_postgres::Error> {
    let select = "SELECT concat_ws(' ', admin_user_id, name,
                    CASE WHEN credential_id IS NULL THEN 'cleared' ELSE 'held' END,
                    CASE WHEN removed_at IS NULL THEN 'live' ELSE 'removed' END)
                  FROM admin_user_passkeys ORDER BY id";
    let rows = client.query(select, &[]).await?;
    Ok(rows.iter().map(|row| row.get(0)).collect())
}

#[tokio::test]
async fn a_passkey_is_added_by_one_attempt_with_a_name_and_a_credential_of_its_own() {
    let (_test_database, client) = setup(&[]).await.unwrap();

    let refusals = vec![
        (
            "with an attempt that is not one",
            insert(1, "Laptop", &credential(1), "1 minute").replace(LAST_ATTEMPT, "0"),
            tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION,
            "admin_user_passkeys_added_by_attempt_id_fkey",
        ),
        check(
            "live with no credential",
            format!(
                "{};
                 INSERT INTO admin_user_passkeys (
                   admin_user_id, name, public_key, counter, added_at, added_by_attempt_id
                 ) VALUES (1, 'Laptop', decode('a5', 'hex'), 0, {}, {LAST_ATTEMPT})",
                attempt(1, "add_passkey", "1 minute"),
                at("1 minute")
            ),
            "admin_user_passkeys_removed_without_its_credential_id",
        ),
        check(
            "live with no public key",
            format!(
                "{};
                 INSERT INTO admin_user_passkeys (
                   admin_user_id, name, credential_id, counter, added_at, added_by_attempt_id
                 ) VALUES (1, 'Laptop', {}, 0, {}, {LAST_ATTEMPT})",
                attempt(1, "add_passkey", "1 minute"),
                credential(1),
                at("1 minute")
            ),
            "admin_user_passkeys_removed_without_its_public_key",
        ),
    ];
    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    client.batch_execute(&add(1, "Laptop", 1, "1 minute")).await.unwrap();
    client.batch_execute(&deactivate(2, "2 minutes")).await.unwrap();
    let later = vec![
        unique(
            "a second live one of the same name",
            add(1, "Laptop", 2, "3 minutes"),
            "admin_user_passkeys_name_unique_among_live",
        ),
        unique(
            "a credential another passkey holds",
            add(1, "Phone", 1, "3 minutes"),
            "admin_user_passkeys_credential_id_unique",
        ),
        unique(
            "two by one attempt",
            format!(
                "{};
                 {}",
                add(1, "Phone", 2, "3 minutes"),
                insert(1, "Tablet", &credential(3), "3 minutes")
            ),
            "admin_user_passkeys_added_by_attempt_id_unique",
        ),
    ];
    let wrong = wrong_of(&client, later).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    client.batch_execute(&add(1, "Phone", 2, "3 minutes")).await.unwrap();
    assert_eq!(passkeys(&client).await.unwrap(), ["1 Laptop held live", "1 Phone held live"]);
}

#[tokio::test]
async fn a_passkey_is_removed_by_one_attempt_or_on_a_host_without_its_credential() {
    let laptop = add(1, "Laptop", 1, "1 minute");
    let phone = add(1, "Phone", 2, "90 seconds");
    let (_test_database, client) = setup(&[&laptop, &phone]).await.unwrap();
    let changed = "UPDATE admin_user_passkeys SET";
    let of_it = "WHERE name = 'Laptop'";

    let refusals = vec![
        check(
            "removed with no attempt",
            update(1, "Laptop", "2 minutes").replace(LAST_ATTEMPT, "NULL"),
            "admin_user_passkeys_removed_by_an_attempt_or_on_a_host",
        ),
        unique(
            "two removed by one attempt",
            format!(
                "{};
                 {};
                 {}",
                attempt(1, "remove_passkey", "2 minutes"),
                update(1, "Laptop", "2 minutes"),
                update(1, "Phone", "2 minutes")
            ),
            "admin_user_passkeys_removed_by_attempt_id_unique",
        ),
        check(
            "removed with its credential",
            format!(
                "{};
                 {changed} public_key = NULL, removed_at = {},
                   removed_by_attempt_id = {LAST_ATTEMPT} {of_it}",
                attempt(1, "remove_passkey", "2 minutes"),
                at("2 minutes")
            ),
            "admin_user_passkeys_removed_without_its_credential_id",
        ),
        check(
            "removed with its public key",
            format!(
                "{};
                 {changed} credential_id = NULL, removed_at = {},
                   removed_by_attempt_id = {LAST_ATTEMPT} {of_it}",
                attempt(1, "remove_passkey", "2 minutes"),
                at("2 minutes")
            ),
            "admin_user_passkeys_removed_without_its_public_key",
        ),
        check(
            "removed before it was added",
            remove(1, "Laptop", "30 seconds"),
            "admin_user_passkeys_removed_after_added",
        ),
    ];
    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    client.batch_execute(&remove(1, "Laptop", "2 minutes")).await.unwrap();
    client.batch_execute(&add(1, "Laptop", 1, "4 minutes")).await.unwrap();
    assert_eq!(
        passkeys(&client).await.unwrap(),
        ["1 Laptop cleared removed", "1 Phone held live", "1 Laptop held live"]
    );
}

#[tokio::test]
async fn a_challenge_is_of_32_bytes_and_one_is_pending_per_admin_and_ceremony() {
    let (_test_database, client) = setup(&[&deactivate(2, "1 minute")]).await.unwrap();

    let refusals = vec![check(
        "a byte short",
        begin(1, 1, "add_passkey", "2 minutes").replace(
            &format!("{})", webauthn::CHALLENGE_BYTES),
            &format!("{})", webauthn::CHALLENGE_BYTES - 1),
        ),
        "webauthn_challenge_of_32_bytes",
    )];
    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    client.batch_execute(&begin(1, 1, "add_passkey", "2 minutes")).await.unwrap();
    client.batch_execute(&begin(1, 2, "step_up", "2 minutes")).await.unwrap();
    let pending = vec![unique(
        "a second pending one of the admin's ceremony",
        begin(1, 3, "add_passkey", "3 minutes"),
        "admin_passkey_challenges_one_pending_per_admin_and_ceremony",
    )];
    let wrong = wrong_of(&client, pending).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let of_it = "WHERE ceremony = 'add_passkey'";
    client.batch_execute(&format!("DELETE FROM admin_passkey_challenges {of_it}")).await.unwrap();
    let left = "SELECT ceremony::text FROM admin_passkey_challenges";
    assert_eq!(client.query_one(left, &[]).await.unwrap().get::<_, String>(0), "step_up");
    client.batch_execute("DELETE FROM admin_passkey_challenges").await.unwrap();
    client.batch_execute(&deactivate(1, "4 minutes")).await.unwrap();
}

#[tokio::test]
async fn a_passkey_s_columns_hold_what_webauthn_and_its_name_allow() {
    let (_test_database, client) = setup(&[]).await.unwrap();
    let with = |column: &str, value: &str| {
        format!(
            "{};
             {}",
            attempt(1, "add_passkey", "1 minute"),
            insert(1, "Laptop", &credential(1), "1 minute").replace(
                match column {
                    "name" => "'Laptop'",
                    "credential_id" => "decode(repeat('01', 16), 'hex')",
                    "public_key" => "decode('a501020326', 'hex')",
                    _ => ", 0,",
                },
                value
            )
        )
    };
    let name_max = database::queries::admin_user_passkeys::NAME_CHARACTERS_MAX;
    let credential_max = webauthn::CREDENTIAL_ID_BYTES_MAX;
    let public_key_max = webauthn::ATTESTATION_OBJECT_BYTES_MAX;
    let bytes = |count: usize| format!("decode(repeat('01', {count}), 'hex')");

    let refusals = vec![
        check("an empty name", with("name", "''"), "non_empty_text_not_empty"),
        check(
            "a name a character past its max",
            with("name", &format!("'{}'", "é".repeat(name_max + 1))),
            "admin_passkey_name_of_at_most_64_characters",
        ),
        check(
            "an empty credential",
            with("credential_id", "''::bytea"),
            "webauthn_credential_id_of_1_to_1023_bytes",
        ),
        check(
            "a credential a byte past its max",
            with("credential_id", &bytes(credential_max + 1)),
            "webauthn_credential_id_of_1_to_1023_bytes",
        ),
        check(
            "an empty public key",
            with("public_key", "''::bytea"),
            "webauthn_public_key_within_an_attestation_object",
        ),
        check(
            "a public key a byte past an attestation object's max",
            with("public_key", &bytes(public_key_max + 1)),
            "webauthn_public_key_within_an_attestation_object",
        ),
        check("a counter below 0", with("counter", ", -1,"), "webauthn_counter_of_32_bits"),
        check("a counter of 2^32", with("counter", ", 4294967296,"), "webauthn_counter_of_32_bits"),
    ];
    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let widest = with("name", &format!("'{}'", "é".repeat(name_max)))
        .replace("decode(repeat('01', 16), 'hex')", &bytes(credential_max))
        .replace("decode('a501020326', 'hex')", &bytes(public_key_max))
        .replace(", 0,", ", 4294967295,");
    client.batch_execute(&widest).await.unwrap();
}

const HOST: &str = "scaffold-7d9f8b6c4-x2k8q";

fn signed_in(of: i32, offset: &str) -> String {
    format!(
        "INSERT INTO admin_user_auth_attempts (
           admin_user_id, kind, method, outcome, client_address, at
         ) VALUES ({of}, 'sign_in', 'password', 'succeeded', '203.0.113.7', {at});
         INSERT INTO admin_sessions (
           admin_user_id, token_sha256, created_at, last_seen_at, sign_in_attempt_id
         ) VALUES ({of}, decode(repeat('03', 32), 'hex'), {at}, {at}, {LAST_ATTEMPT})",
        at = at(offset)
    )
}

fn removed_on_host(of: i32, host: &str, offset: &str) -> String {
    format!(
        "UPDATE admin_user_passkeys SET credential_id = NULL, public_key = NULL, removed_at = {},
           removed_on_host = '{host}'
         WHERE admin_user_id = {of} AND removed_at IS NULL",
        at(offset)
    )
}

fn session_ended(of: i32, by: &str, offset: &str) -> String {
    format!(
        "UPDATE admin_sessions SET token_sha256 = NULL, ended_at = {}, ended_by = '{by}'
         WHERE admin_user_id = {of} AND ended_at IS NULL",
        at(offset)
    )
}

const A_CHALLENGE: &str = "decode(md5(random()::text) || md5(random()::text), 'hex')";

fn tried(by: i32, kind: &str, method: &str, outcome: &str, offset: &str) -> String {
    let named = if method == "passkey" && outcome == "succeeded" {
        live_passkey_of(by)
    } else {
        "NULL".to_owned()
    };
    tried_naming(by, kind, method, outcome, &named, offset)
}

fn tried_naming(
    by: i32,
    kind: &str,
    method: &str,
    outcome: &str,
    passkey: &str,
    offset: &str,
) -> String {
    let challenge = if method == "passkey" { A_CHALLENGE } else { "NULL" };
    format!(
        "INSERT INTO admin_user_auth_attempts (
           admin_user_id, kind, method, outcome, client_address, at, passkey_challenge, passkey_id
         ) VALUES (
           {by}, '{kind}', '{method}', '{outcome}', '203.0.113.7', {}, {challenge}, {passkey}
         )",
        at(offset)
    )
}

#[tokio::test]
async fn a_passkey_removed_on_a_host_takes_no_attempt() {
    let states = [signed_in(1, "30 seconds"), add(1, "Laptop", 1, "1 minute")];
    let phone = add(1, "Phone", 2, "90 seconds");
    let (_test_database, client) = setup(&[&states[0], &states[1], &phone]).await.unwrap();
    let changed = "UPDATE admin_user_passkeys SET";

    let refusals = vec![
        check(
            "by an attempt and on a host",
            format!(
                "{};
                 {changed} credential_id = NULL, public_key = NULL, removed_at = {},
                   removed_by_attempt_id = {LAST_ATTEMPT}, removed_on_host = '{HOST}'
                 WHERE name = 'Laptop'",
                attempt(1, "remove_passkey", "2 minutes"),
                at("2 minutes")
            ),
            "admin_user_passkeys_removed_by_one",
        ),
        check(
            "by neither",
            format!(
                "{changed} credential_id = NULL, public_key = NULL, removed_at = {}
                 WHERE name = 'Laptop'",
                at("2 minutes")
            ),
            "admin_user_passkeys_removed_by_an_attempt_or_on_a_host",
        ),
        check(
            "on a host that is not one",
            removed_on_host(1, "Not A Host", "2 minutes"),
            "hostname_of_a_host",
        ),
    ];
    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let removed = format!(
        "{};
         {}",
        removed_on_host(1, HOST, "2 minutes"),
        session_ended(1, "passkeys_removed", "2 minutes")
    );
    client.batch_execute(&removed).await.unwrap();
    assert_eq!(
        passkeys(&client).await.unwrap(),
        ["1 Laptop cleared removed", "1 Phone cleared removed"]
    );
    let select = "SELECT count(*) FROM admin_user_passkeys WHERE removed_on_host IS NOT NULL
                    AND removed_by_attempt_id IS NULL";
    assert_eq!(client.query_one(select, &[]).await.unwrap().get::<_, i64>(0), 2);
    let select = "SELECT ended_by::text FROM admin_sessions";
    let ended: String = client.query_one(select, &[]).await.unwrap().get(0);
    assert_eq!(ended, "passkeys_removed");
}

fn signed_with(challenge: &str, kind: &str, method: &str, outcome: &str) -> String {
    format!(
        "INSERT INTO admin_user_auth_attempts (
           admin_user_id, kind, method, outcome, client_address, at, passkey_challenge
         ) VALUES (1, '{kind}', '{method}', '{outcome}', '203.0.113.7', {}, {challenge})",
        at("1 minute")
    )
}

#[tokio::test]
async fn a_passkey_attempt_alone_holds_its_challenge_and_holds_it_once() {
    let (_test_database, client) = setup(&[]).await.unwrap();
    let one = format!("decode(repeat('01', {}), 'hex')", webauthn::CHALLENGE_BYTES);
    let two = format!("decode(repeat('02', {}), 'hex')", webauthn::CHALLENGE_BYTES);
    let short = format!("decode(repeat('01', {}), 'hex')", webauthn::CHALLENGE_BYTES - 1);
    let with = "admin_user_auth_attempts_passkey_with_its_challenge";
    client.batch_execute(&signed_with(&one, "sign_in", "passkey", "wrong_passkey")).await.unwrap();
    let stepped_up = signed_with(&two, "grant_permission", "passkey", "wrong_passkey");
    client.batch_execute(&stepped_up).await.unwrap();

    let refusals = vec![
        check(
            "a passkey sign-in with none",
            signed_with("NULL", "sign_in", "passkey", "wrong_passkey"),
            with,
        ),
        check(
            "a password sign-in with one",
            signed_with(A_CHALLENGE, "sign_in", "password", "wrong_password"),
            with,
        ),
        check(
            "a passkey step-up with none",
            signed_with("NULL", "grant_permission", "passkey", "wrong_passkey"),
            with,
        ),
        check(
            "a password step-up with one",
            signed_with(A_CHALLENGE, "grant_permission", "password", "wrong_password"),
            with,
        ),
        unique(
            "a step-up's challenge used again by a sign-in",
            signed_with(&two, "sign_in", "passkey", "wrong_passkey"),
            "admin_user_auth_attempts_passkey_challenge_used_once",
        ),
        check(
            "a byte short",
            signed_with(&short, "sign_in", "passkey", "wrong_passkey"),
            "webauthn_challenge_of_32_bytes",
        ),
        unique(
            "used again",
            signed_with(&one, "sign_in", "passkey", "wrong_passkey"),
            "admin_user_auth_attempts_passkey_challenge_used_once",
        ),
    ];
    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let sign_in = client.batch_execute(&begin(1, 2, "sign_in", "1 minute")).await.unwrap_err();
    let code = sign_in.as_db_error().map(|error| error.code().clone());
    assert_eq!(code, Some(tokio_postgres::error::SqlState::INVALID_TEXT_REPRESENTATION));
    let select = "SELECT enum_range(NULL::admin_passkey_ceremony)::text";
    let ceremonies: String = client.query_one(select, &[]).await.unwrap().get(0);
    assert_eq!(ceremonies, "{add_passkey,step_up}");
}

#[tokio::test]
async fn a_passkey_attempt_is_never_locked_out_and_names_a_passkey_of_its_admin() {
    let (_test_database, client) = setup(&[]).await.unwrap();

    let refusals = vec![
        check(
            "a passkey sign-in with no live passkey",
            tried(1, "sign_in", "passkey", "succeeded", "1 minute"),
            "admin_user_auth_attempts_succeeded_by_its_passkey",
        ),
        check(
            "a wrong passkey of a password",
            tried(1, "sign_in", "password", "wrong_passkey", "1 minute"),
            "admin_user_auth_attempts_wrong_passkey_of_a_passkey",
        ),
        check(
            "a passkey with a wrong password",
            tried(1, "sign_in", "passkey", "wrong_password", "1 minute"),
            "admin_user_auth_attempts_passkey_outcomes",
        ),
        check(
            "a passkey locked out",
            tried(1, "sign_in", "passkey", "locked_out", "1 minute"),
            "admin_user_auth_attempts_passkey_outcomes",
        ),
        check(
            "a password changed with a passkey",
            tried(1, "change_password", "passkey", "wrong_passkey", "1 minute"),
            "admin_user_auth_attempts_passkey_changes_no_password",
        ),
        check(
            "a passkey attempt of an email",
            format!(
                "INSERT INTO admin_user_auth_attempts (
                   email_blind_index, kind, method, outcome, client_address, at, passkey_challenge
                 ) VALUES (
                   decode('0003' || repeat('09', 32), 'hex'), 'sign_in', 'passkey', 'no_admin',
                   '203.0.113.7', now(), {A_CHALLENGE}
                 )"
            ),
            "admin_user_auth_attempts_passkey_of_no_email",
        ),
        check(
            "a password attempt of no admin and no email",
            "INSERT INTO admin_user_auth_attempts (kind, method, outcome, client_address, at)
             VALUES ('sign_in', 'password', 'no_admin', '203.0.113.7', now())"
                .to_owned(),
            "admin_user_auth_attempts_of_an_admin_or_an_email",
        ),
    ];
    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    client
        .batch_execute(&tried(1, "sign_in", "passkey", "wrong_passkey", "1 minute"))
        .await
        .unwrap();
    let no_admin = format!(
        "INSERT INTO admin_user_auth_attempts (
           kind, method, outcome, client_address, at, passkey_challenge
         ) VALUES ('sign_in', 'passkey', 'no_admin', '203.0.113.7', now(), {A_CHALLENGE})"
    );
    client.batch_execute(&no_admin).await.unwrap();
    client.batch_execute(&add(1, "Laptop", 1, "2 minutes")).await.unwrap();
    let laptop = live_passkey_of(1);
    let with_a_passkey = vec![
        check(
            "a password attempt naming a passkey",
            tried_naming(1, "sign_in", "password", "wrong_password", &laptop, "3 minutes"),
            "admin_user_auth_attempts_passkey_id_of_a_checked_passkey",
        ),
        check(
            "an attempt of no admin naming a passkey",
            format!(
                "INSERT INTO admin_user_auth_attempts (
                   kind, method, outcome, client_address, at, passkey_challenge, passkey_id
                 ) VALUES (
                   'sign_in', 'passkey', 'no_admin', '203.0.113.7', now(), {A_CHALLENGE},
                   {laptop}
                 )"
            ),
            "admin_user_auth_attempts_passkey_id_of_a_checked_passkey",
        ),
        (
            "naming another admin's passkey",
            tried_naming(2, "sign_in", "passkey", "succeeded", &laptop, "3 minutes"),
            tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION,
            "admin_user_auth_attempts_passkey_of_its_admin",
        ),
    ];
    let wrong = wrong_of(&client, with_a_passkey).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let found_wrong = tried_naming(1, "sign_in", "passkey", "wrong_passkey", &laptop, "3 minutes");
    client.batch_execute(&found_wrong).await.unwrap();
}
