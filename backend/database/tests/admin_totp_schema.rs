const ADMIN: &str = "
    INSERT INTO admin_users (
      public_id, created_at, email, email_blind_index, created_on_host
    ) VALUES (
      '01a1bb07-9a00-7e5f-8a6b-000000000001', '2026-11-08 12:00:00+00',
      decode(rpad('0001', 66, '0'), 'hex'), decode('0003' || repeat('01', 32), 'hex'),
      'scaffold-7d9f8b6c4-x2k8q'
    );
    INSERT INTO admin_user_passwords (admin_user_id, source, password_hash, set_at)
    SELECT id, 'issued',
      '$argon2id$v=19$m=65536,t=3,p=4$BwcHBwcHBwcHBwcHBwcHBw$'
        || 'IxQ8XQNLJVfIQnKB3y93POS66vFs3QMdfISZvazHzuo',
      created_at
    FROM admin_users;
    INSERT INTO admin_user_auth_attempts (
      admin_user_id, kind, method, outcome, client_address, at
    )
    SELECT id, 'sign_in', 'password', 'succeeded', '203.0.113.7', created_at FROM admin_users;
    INSERT INTO admin_sessions (
      admin_user_id, token_sha256, created_at, last_seen_at, sign_in_attempt_id
    )
    SELECT id, decode(repeat('03', 32), 'hex'), created_at, created_at,
      (SELECT max(id) FROM admin_user_auth_attempts)
    FROM admin_users";

const SECRET: &str = "decode(rpad('0003', 100, '07'), 'hex')";

const OTHER_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$CAgICAgICAgICAgICAgICA$\
                          IxQ8XQNLJVfIQnKB3y93POS66vFs3QMdfISZvazHzuo";

const LAST_ATTEMPT: &str = "(SELECT max(id) FROM admin_user_auth_attempts)";

fn at(offset: &str) -> String {
    format!("(TIMESTAMPTZ '2026-11-08 12:00:00+00' + INTERVAL '{offset}')")
}

fn step_of(offset: &str) -> String {
    format!("floor(extract(epoch FROM {}) / 30)::int8", at(offset))
}

fn attempt(kind: &str, method: &str, outcome: &str, offset: &str) -> String {
    format!(
        "INSERT INTO admin_user_auth_attempts (
           admin_user_id, kind, method, outcome, client_address, at
         )
         SELECT id, '{kind}', '{method}', '{outcome}', '203.0.113.7', {} FROM admin_users",
        at(offset)
    )
}

fn enrol(offset: &str) -> String {
    format!(
        "INSERT INTO admin_user_totp_enrolments (admin_user_id, secret, created_at)
         SELECT id, {SECRET}, {} FROM admin_users",
        at(offset)
    )
}

fn confirm(offset: &str, tags_from: u8) -> String {
    let at = at(offset);
    format!(
        "{};
         INSERT INTO admin_user_totps (
           admin_user_id, enrolment_id, secret, confirmed_at, last_step_at, last_step
         )
         SELECT admin_user_id, id, secret, {at}, {at}, {}
         FROM admin_user_totp_enrolments WHERE ended_at IS NULL;
         INSERT INTO admin_user_recovery_codes (admin_user_totp_id, slot, code_blind_index)
         SELECT (SELECT max(id) FROM admin_user_totps), slot,
           decode('0004' || lpad(to_hex(slot + {tags_from}), 64, '0'), 'hex')
         FROM generate_series(1, 10) AS slot;
         UPDATE admin_user_totp_enrolments SET secret = NULL, ended_at = {at},
           ended_by = 'confirmed'
         WHERE ended_at IS NULL",
        attempt("confirm_totp", "password_and_totp", "succeeded", offset),
        step_of(offset),
    )
}

fn remove(offset: &str) -> String {
    let at = at(offset);
    format!(
        "{};
         UPDATE admin_user_totps SET last_step = {}, last_step_at = {at}
         WHERE removed_at IS NULL;
         UPDATE admin_user_totps SET secret = NULL, removed_at = {at} WHERE removed_at IS NULL;
         UPDATE admin_user_recovery_codes SET code_blind_index = NULL
         WHERE code_blind_index IS NOT NULL",
        attempt("remove_totp", "password_and_totp", "succeeded", offset),
        step_of(offset),
    )
}

fn change_password_with_a_code(offset: &str, slot: i16) -> String {
    let at = at(offset);
    format!(
        "{};
         UPDATE admin_user_recovery_codes SET code_blind_index = NULL,
           used_by_attempt_id = {LAST_ATTEMPT}
         WHERE slot = {slot} AND code_blind_index IS NOT NULL;
         UPDATE admin_user_passwords SET set_at = {at}, password_hash = '{OTHER_HASH}',
           source = 'chosen'",
        attempt("change_password", "password_and_recovery_code", "succeeded", offset),
    )
}

async fn setup(
    states: &[&str],
) -> Result<(database::testing::TestDatabase, tokio_postgres::Client), tokio_postgres::Error> {
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await?;
    tokio::spawn(connection);
    client.batch_execute(ADMIN).await?;
    for state in states {
        client.batch_execute(state).await?;
    }
    Ok((test_database, client))
}

type Refusal = (&'static str, String, tokio_postgres::error::SqlState, &'static str);

fn check(label: &'static str, statement: String, constraint: &'static str) -> Refusal {
    (label, statement, tokio_postgres::error::SqlState::CHECK_VIOLATION, constraint)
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

async fn texts(
    client: &tokio_postgres::Client,
    select: &str,
) -> Result<Vec<String>, tokio_postgres::Error> {
    let rows = client.query(select, &[]).await?;
    Ok(rows.iter().map(|row| row.get(0)).collect())
}

const ENROLMENTS: &str = "SELECT concat_ws(' ', coalesce(ended_by::text, 'pending'),
                            secret IS NOT NULL)
                          FROM admin_user_totp_enrolments ORDER BY id";

const CODES: &str = "SELECT concat_ws(' ', slot, code_blind_index IS NOT NULL,
                       used_by_attempt_id IS NOT NULL)
                     FROM admin_user_recovery_codes ORDER BY slot";

#[tokio::test]
async fn an_enrolment_ends_for_its_reason_without_its_secret_and_one_is_pending_per_admin() {
    let (_test_database, client) = setup(&[&enrol("0 seconds")]).await.unwrap();
    let pending = "UPDATE admin_user_totp_enrolments SET";
    let refusals = vec![
        check(
            "a secret of 19 bytes",
            format!(
                "{pending} ended_at = {}, ended_by = 'replaced', secret = NULL;
                 {}",
                at("1 minute"),
                enrol("1 minute").replace(SECRET, "decode(rpad('0003', 98, '07'), 'hex')")
            ),
            "admin_user_totp_enrolments_secret_of_20_bytes",
        ),
        check(
            "a secret of another class",
            format!("{pending} secret = decode(rpad('0001', 100, '07'), 'hex')"),
            "sealed_totp_class",
        ),
        check(
            "an end that keeps the secret",
            format!("{pending} ended_at = {}, ended_by = 'replaced'", at("1 minute")),
            "admin_user_totp_enrolments_ended_without_its_secret",
        ),
        check(
            "an end with no reason",
            format!("{pending} ended_at = {}, secret = NULL", at("1 minute")),
            "admin_user_totp_enrolments_ended_without_its_secret",
        ),
        check(
            "expired before 10 minutes",
            format!(
                "{pending} ended_at = {}, ended_by = 'expired', secret = NULL",
                at("10 minutes - 1 microsecond")
            ),
            "admin_user_totp_enrolments_ended_for_its_reason",
        ),
        check(
            "replaced at 10 minutes",
            format!(
                "{pending} ended_at = {}, ended_by = 'replaced', secret = NULL",
                at("10 minutes")
            ),
            "admin_user_totp_enrolments_ended_for_its_reason",
        ),
        check(
            "replaced before it was made",
            format!(
                "{pending} ended_at = {}, ended_by = 'replaced', secret = NULL",
                at("-1 microsecond")
            ),
            "admin_user_totp_enrolments_ended_for_its_reason",
        ),
        (
            "a second pending enrolment",
            enrol("1 minute"),
            tokio_postgres::error::SqlState::UNIQUE_VIOLATION,
            "admin_user_totp_enrolments_one_pending_per_admin",
        ),
    ];

    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let replace = format!(
        "{pending} ended_at = {}, ended_by = 'replaced', secret = NULL;
         {}",
        at("10 minutes - 1 microsecond"),
        enrol("10 minutes - 1 microsecond")
    );
    client.batch_execute(&replace).await.unwrap();
    let expire = format!(
        "{pending} ended_at = {}, ended_by = 'expired', secret = NULL WHERE ended_at IS NULL",
        at("20 minutes - 1 microsecond")
    );
    client.batch_execute(&expire).await.unwrap();
    assert_eq!(texts(&client, ENROLMENTS).await.unwrap(), ["replaced f", "expired f"]);
}

fn totp_of_the_pending(columns: &str, values: &str) -> String {
    format!(
        "{};
         INSERT INTO admin_user_totps (
           admin_user_id, enrolment_id, secret, confirmed_at, last_step_at, {columns}
         )
         SELECT admin_user_id, id, secret, {at}, {at}, {values}
         FROM admin_user_totp_enrolments WHERE ended_at IS NULL",
        attempt("confirm_totp", "password_and_totp", "succeeded", "1 minute"),
        at = at("1 minute"),
    )
}

#[tokio::test]
async fn a_totp_holds_a_secret_of_20_bytes_a_step_of_its_time_and_ten_distinct_codes() {
    let (_test_database, client) = setup(&[&enrol("0 seconds")]).await.unwrap();
    let step = step_of("1 minute");
    let codes = "INSERT INTO admin_user_recovery_codes (admin_user_totp_id, slot, code_blind_index)
                 SELECT (SELECT max(id) FROM admin_user_totps), slot,
                   decode('0004' || lpad(to_hex(slot), 64, '0'), 'hex')
                 FROM generate_series(1, 10) AS slot";
    let end = format!(
        "UPDATE admin_user_totp_enrolments SET secret = NULL, ended_at = {},
           ended_by = 'confirmed'
         WHERE ended_at IS NULL",
        at("1 minute")
    );
    let whole = |totp: &str, codes: &str, end: &str| format!("{totp}; {codes}; {end}");
    let plain = totp_of_the_pending("last_step", &step);
    let refusals = vec![
        check(
            "a TOTP's secret of 19 bytes",
            totp_of_the_pending("last_step", &step).replace(
                "SELECT admin_user_id, id, secret,",
                "SELECT admin_user_id, id, decode(rpad('0003', 98, '07'), 'hex'),",
            ),
            "admin_user_totps_secret_of_20_bytes",
        ),
        check(
            "a TOTP whose last step is before its confirmation's",
            whole(&totp_of_the_pending("last_step", &format!("{step} - 2")), codes, &end),
            "admin_user_totps_step_of_its_time",
        ),
        check(
            "a TOTP whose last step is two past its confirmation's",
            whole(&totp_of_the_pending("last_step", &format!("{step} + 2")), codes, &end),
            "admin_user_totps_step_of_its_time",
        ),
        check(
            "a code in slot 11",
            whole(&plain, &codes.replace("(1, 10)", "(2, 11)"), &end),
            "admin_user_recovery_codes_slot_of_ten",
        ),
        (
            "two codes of one tag",
            whole(&plain, &codes.replace("to_hex(slot)", "to_hex(slot / 2)"), &end),
            tokio_postgres::error::SqlState::UNIQUE_VIOLATION,
            "admin_user_recovery_codes_code_blind_index_unique",
        ),
    ];

    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    client.batch_execute(&whole(&plain, codes, &end)).await.unwrap();
    assert_eq!(texts(&client, ENROLMENTS).await.unwrap(), ["confirmed f"]);
    let codes = texts(&client, CODES).await.unwrap();
    assert_eq!(codes, (1..=10).map(|slot| format!("{slot} t f")).collect::<Vec<_>>());
}

#[tokio::test]
async fn a_totp_s_step_is_of_its_time_and_a_removed_one_holds_no_secret() {
    let (_test_database, client) =
        setup(&[&enrol("0 seconds"), &confirm("1 minute", 0)]).await.unwrap();
    let totp = "UPDATE admin_user_totps SET";
    let refusals = vec![
        check(
            "a last step's time before its confirmation",
            format!("{totp} last_step_at = {}", at("59 seconds")),
            "admin_user_totps_stepped_after_confirmed",
        ),
        check(
            "a last step two past its time",
            format!("{totp} last_step = last_step + 4, last_step_at = {}", at("2 minutes")),
            "admin_user_totps_step_of_its_time",
        ),
        check(
            "a TOTP removed with its secret",
            format!("{totp} removed_at = {}", at("2 minutes")),
            "admin_user_totps_removed_without_its_secret",
        ),
        check(
            "a TOTP removed before it was confirmed",
            format!("{totp} removed_at = {}, secret = NULL", at("59 seconds")),
            "admin_user_totps_removed_after_confirmed",
        ),
    ];

    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    client.batch_execute(&remove("2 minutes")).await.unwrap();
    let row = "SELECT concat_ws(' ', secret IS NULL, removed_at IS NOT NULL) FROM admin_user_totps";
    assert_eq!(texts(&client, row).await.unwrap(), ["t t"]);
    let codes = texts(&client, CODES).await.unwrap();
    assert_eq!(codes, (1..=10).map(|slot| format!("{slot} f f")).collect::<Vec<_>>());
}

#[tokio::test]
async fn a_recovery_code_is_used_without_its_tag_by_one_attempt() {
    let (_test_database, client) =
        setup(&[&enrol("0 seconds"), &confirm("1 minute", 0)]).await.unwrap();
    let code = "UPDATE admin_user_recovery_codes SET";
    let refusals = vec![
        check(
            "a code used with its tag",
            format!("{code} used_by_attempt_id = {LAST_ATTEMPT} WHERE slot = 1"),
            "admin_user_recovery_codes_used_without_its_tag",
        ),
        (
            "two codes used by one attempt",
            change_password_with_a_code("2 minutes", 1).replacen(
                "slot = 1 AND",
                "slot IN (1, 2) AND",
                1,
            ),
            tokio_postgres::error::SqlState::UNIQUE_VIOLATION,
            "admin_user_recovery_codes_used_by_attempt_id_unique",
        ),
    ];

    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    client.batch_execute(&change_password_with_a_code("2 minutes", 1)).await.unwrap();
    client.batch_execute(&remove("3 minutes")).await.unwrap();
    let codes = texts(&client, CODES).await.unwrap();
    let mut expected = vec!["1 f t".to_owned()];
    expected.extend((2..=10).map(|slot| format!("{slot} f f")));
    assert_eq!(codes, expected);
}

#[tokio::test]
async fn an_attempt_s_second_factor_is_of_its_method() {
    let (_test_database, client) = setup(&[]).await.unwrap();
    let off = vec![
        check(
            "a wrong second factor of a password alone",
            attempt("sign_in", "password", "wrong_second_factor", "1 minute"),
            "admin_user_auth_attempts_second_factor_of_its_method",
        ),
        check(
            "a TOTP confirmed with a password alone",
            attempt("confirm_totp", "password", "wrong_password", "1 minute"),
            "admin_user_auth_attempts_confirm_totp_with_its_code",
        ),
        check(
            "a TOTP confirmed with a recovery code",
            attempt("confirm_totp", "password_and_recovery_code", "wrong_password", "1 minute"),
            "admin_user_auth_attempts_confirm_totp_with_its_code",
        ),
        check(
            "a fresh sign-in of no admin",
            "INSERT INTO admin_user_auth_attempts (
               email_blind_index, kind, method, outcome, client_address, at
             ) VALUES (
               decode('0003' || repeat('02', 32), 'hex'), 'change_password', 'password', 'no_admin',
               '203.0.113.7', '2026-11-08 12:01:00+00'
             )"
            .to_owned(),
            "admin_user_auth_attempts_fresh_sign_in_on_a_session",
        ),
    ];

    let wrong = wrong_of(&client, off).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    for allowed in [
        attempt("sign_in", "password_and_totp", "wrong_second_factor", "1 minute"),
        attempt("sign_in", "password_and_recovery_code", "wrong_second_factor", "1 minute"),
        attempt("change_password", "password_and_totp", "wrong_password", "1 minute"),
        attempt("confirm_totp", "password_and_totp", "wrong_second_factor", "1 minute"),
    ] {
        client.batch_execute(&allowed).await.unwrap();
    }
    client.batch_execute(&enrol("2 minutes")).await.unwrap();
    client.batch_execute(&confirm("3 minutes", 0)).await.unwrap();
    let on = vec![check(
        "a missing second factor of a code",
        attempt("sign_in", "password_and_totp", "missing_second_factor", "4 minutes"),
        "admin_user_auth_attempts_second_factor_of_its_method",
    )];
    let wrong = wrong_of(&client, on).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    for allowed in [
        attempt("sign_in", "password", "missing_second_factor", "4 minutes"),
        attempt("remove_totp", "password_and_totp", "wrong_second_factor", "4 minutes"),
    ] {
        client.batch_execute(&allowed).await.unwrap();
    }
}
