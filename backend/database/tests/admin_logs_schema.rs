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

const METHOD: &str = "'/scaffold.admin.v1.AdminService/WhoAmI'";

const BODY: &str = "decode(rpad('0004', 62, '0'), 'hex')";

const COMMIT: &str = "'0123456789abcdef0123456789abcdef01234567'";

const TRACE_ID: &str = "decode(repeat('ab', 16), 'hex')";

const AT: &str = "'2026-11-08 12:00:01+00'";

const LAST_LOG: &str = "(SELECT max(id) FROM admin_logs)";

fn log_with(column: &str, value: &str) -> String {
    let mut values = [
        ("admin_session_id", "(SELECT id FROM admin_sessions)".to_owned()),
        ("method", METHOD.to_owned()),
        ("body", BODY.to_owned()),
        ("commit", COMMIT.to_owned()),
        ("trace_id", TRACE_ID.to_owned()),
        ("at", AT.to_owned()),
    ];
    let mut found = false;
    for (name, held) in &mut values {
        if *name == column {
            value.clone_into(held);
            found = true;
        }
    }
    assert!(found, "{column} is a column of admin_logs");
    let columns = values.each_ref().map(|(name, _)| *name).join(", ");
    let values = values.map(|(_, value)| value).join(", ");
    format!("INSERT INTO admin_logs ({columns}) VALUES ({values})")
}

fn log() -> String {
    log_with("at", AT)
}

fn answer(code: &str) -> String {
    format!("INSERT INTO admin_log_answers (admin_log_id, code) VALUES ({LAST_LOG}, {code})")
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

async fn wrong_of_lets(
    client: &tokio_postgres::Client,
    statements: &[(&str, String)],
) -> Vec<String> {
    let mut wrong = Vec::new();
    for (label, statement) in statements {
        if let Err(error) = client.batch_execute(statement).await {
            wrong.push(format!("{label}: {error:?}"));
        }
    }
    wrong
}

fn name_of(bytes: usize) -> String {
    format!("'/scaffold.admin.v1.AdminService/A{}'", "b".repeat(bytes - 1))
}

#[tokio::test]
async fn a_log_holds_a_method_of_the_admin_service_a_sealed_body_a_commit_and_a_trace() {
    let (_test_database, client) = setup(&[]).await.unwrap();
    let method = "admin_method_of_the_admin_service";
    let commit = "git_commit_of_40_hex_digits";
    let trace_bytes = "trace_id_of_16_bytes";
    let trace_zero = "trace_id_not_all_zero";
    let refusals = vec![
        check(
            "a method of another service",
            log_with("method", "'/scaffold.v1.ScaffoldService/Ping'"),
            method,
        ),
        check("a method of no service", log_with("method", "'/WhoAmI'"), method),
        check(
            "a method whose name starts lowercase",
            log_with("method", "'/scaffold.admin.v1.AdminService/whoAmI'"),
            method,
        ),
        check(
            "a method of no name",
            log_with("method", "'/scaffold.admin.v1.AdminService/'"),
            method,
        ),
        check(
            "a method whose name holds a dot",
            log_with("method", "'/scaffold.admin.v1.AdminService/Who.Am'"),
            method,
        ),
        check(
            "a method followed by a line",
            log_with("method", "E'/scaffold.admin.v1.AdminService/WhoAmI\\n'"),
            method,
        ),
        check("a method of a name of 65 bytes", log_with("method", &name_of(65)), method),
        check(
            "a body of another class",
            log_with("body", "decode(rpad('0003', 62, '0'), 'hex')"),
            "sealed_admin_log_class",
        ),
        check(
            "a body in the clear",
            log_with("body", "convert_to('{\"email\": \"a@b\"}', 'UTF8')"),
            "sealed_bytea_sealed",
        ),
        check(
            "a commit of 39 digits",
            log_with("commit", "'0123456789abcdef0123456789abcdef0123456'"),
            commit,
        ),
        check(
            "a commit of 41 digits",
            log_with("commit", "'0123456789abcdef0123456789abcdef012345678'"),
            commit,
        ),
        check(
            "a commit in capitals",
            log_with("commit", "'0123456789ABCDEF0123456789ABCDEF01234567'"),
            commit,
        ),
        check("a commit that isn't one", log_with("commit", "'dirty'"), commit),
        check(
            "a trace id of 15 bytes",
            log_with("trace_id", "decode(repeat('ab', 15), 'hex')"),
            trace_bytes,
        ),
        check(
            "a trace id of 17 bytes",
            log_with("trace_id", "decode(repeat('ab', 17), 'hex')"),
            trace_bytes,
        ),
        check(
            "a trace id of only zeros",
            log_with("trace_id", "decode(repeat('00', 16), 'hex')"),
            trace_zero,
        ),
        (
            "a log of no session row",
            log_with("admin_session_id", "-1"),
            tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION,
            "admin_logs_admin_session_id_fkey",
        ),
    ];
    let wrong = wrong_of(&client, refusals).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    let lets = [
        ("a log of no session", log_with("admin_session_id", "NULL")),
        ("a log of no commit", log_with("commit", "NULL")),
        ("a log of no trace", log_with("trace_id", "NULL")),
        ("a log of no body", log_with("body", "NULL")),
        (
            "a method of a name of one capital",
            log_with("method", "'/scaffold.admin.v1.AdminService/A'"),
        ),
        ("a method of a name of 64 bytes", log_with("method", &name_of(64))),
        (
            "a method whose name holds digits",
            log_with("method", "'/scaffold.admin.v1.AdminService/V2Of3'"),
        ),
        (
            "a trace id with one byte not zero",
            log_with("trace_id", "decode(rpad('01', 32, '0'), 'hex')"),
        ),
    ];
    let wrong = wrong_of_lets(&client, &lets).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn a_log_is_answered_once_with_a_known_code() {
    let (_test_database, client) = setup(&[&log()]).await.unwrap();
    let known = "grpc_code_known";
    let refusals = vec![
        check("a code under 0", answer("-1"), known),
        check("a code over 16", answer("17"), known),
        (
            "an answer of no log",
            "INSERT INTO admin_log_answers (admin_log_id, code) VALUES (-1, 0)".to_owned(),
            tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION,
            "admin_log_answers_admin_log_id_fkey",
        ),
    ];
    let wrong = wrong_of(&client, refusals).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    client.batch_execute(&answer("0")).await.unwrap();
    let again = vec![
        (
            "a second answer",
            answer("13"),
            tokio_postgres::error::SqlState::UNIQUE_VIOLATION,
            "admin_log_answers_pkey",
        ),
        (
            "a second answer of the same code",
            answer("0"),
            tokio_postgres::error::SqlState::UNIQUE_VIOLATION,
            "admin_log_answers_pkey",
        ),
    ];
    let wrong = wrong_of(&client, again).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    let lets = [
        ("a log answered with 16", format!("{}; {}", log(), answer("16"))),
        ("a log answered with 0", format!("{}; {}", log(), answer("0"))),
    ];
    let wrong = wrong_of_lets(&client, &lets).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn a_log_and_its_answer_are_never_changed_or_deleted() {
    let answered = format!("{}; {}", log(), answer("0"));
    let (_test_database, client) = setup(&[&answered]).await.unwrap();
    let kept = "admin_logs_kept";
    let refusals = vec![
        check("a log's time changed", "UPDATE admin_logs SET at = at".to_owned(), kept),
        check(
            "a log's session taken away",
            "UPDATE admin_logs SET admin_session_id = NULL".to_owned(),
            kept,
        ),
        check(
            "a log's body changed",
            "UPDATE admin_logs SET body = decode(rpad('0004', 64, '0'), 'hex')".to_owned(),
            kept,
        ),
        check("a log deleted", "DELETE FROM admin_logs".to_owned(), kept),
        check("the logs truncated", "TRUNCATE admin_logs CASCADE".to_owned(), kept),
        check(
            "an answer's code changed",
            "UPDATE admin_log_answers SET code = 13".to_owned(),
            kept,
        ),
        check("an answer unchanged", "UPDATE admin_log_answers SET code = code".to_owned(), kept),
        check("an answer deleted", "DELETE FROM admin_log_answers".to_owned(), kept),
        check("the answers truncated", "TRUNCATE admin_log_answers".to_owned(), kept),
    ];
    let wrong = wrong_of(&client, refusals).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    let rows = client
        .query_one(
            "SELECT (SELECT count(*) FROM admin_logs), (SELECT count(*) FROM admin_log_answers),
                    (SELECT code FROM admin_log_answers)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!((rows.get::<_, i64>(0), rows.get::<_, i64>(1), rows.get::<_, i16>(2)), (1, 1, 0));
}

#[tokio::test]
async fn the_logs_are_truncated_only_while_they_hold_none() {
    let (_test_database, client) = setup(&[]).await.unwrap();

    client.batch_execute("TRUNCATE admin_logs, admin_log_answers").await.unwrap();
    client.batch_execute("TRUNCATE admin_log_answers").await.unwrap();
    client.batch_execute(&log()).await.unwrap();
    let ran = client.batch_execute("TRUNCATE admin_log_answers").await;

    let refused = ran.as_ref().err().and_then(|error| error.as_db_error());
    let refused = refused.map(|error| (error.code().clone(), error.constraint()));
    assert_eq!(
        refused,
        Some((tokio_postgres::error::SqlState::CHECK_VIOLATION, Some("admin_logs_kept"))),
        "{ran:?}"
    );
}

#[tokio::test]
async fn a_session_with_a_log_is_never_deleted() {
    let (_test_database, client) = setup(&[&log()]).await.unwrap();

    let ran = client.batch_execute("DELETE FROM admin_sessions").await;

    let refused = ran.as_ref().err().and_then(|error| error.as_db_error());
    let refused = refused.map(|error| (error.code().clone(), error.constraint()));
    assert_eq!(
        refused,
        Some((
            tokio_postgres::error::SqlState::RESTRICT_VIOLATION,
            Some("admin_logs_admin_session_id_fkey")
        )),
        "{ran:?}"
    );
}

#[tokio::test]
async fn a_session_with_no_log_is_deleted() {
    let (_test_database, client) = setup(&[&log_with("admin_session_id", "NULL")]).await.unwrap();

    client.batch_execute("DELETE FROM admin_sessions").await.unwrap();

    let sessions = client.query_one("SELECT count(*) FROM admin_sessions", &[]).await.unwrap();
    assert_eq!(sessions.get::<_, i64>(0), 0);
}

#[tokio::test]
async fn a_log_has_its_method_and_time_and_an_answer_its_code() {
    let answered = format!("{}; {}", log(), answer("0"));
    let (_test_database, client) = setup(&[&answered]).await.unwrap();
    client
        .batch_execute(
            "ALTER TABLE admin_logs DISABLE TRIGGER admin_logs_kept;
             ALTER TABLE admin_log_answers DISABLE TRIGGER admin_log_answers_kept",
        )
        .await
        .unwrap();

    let mut wrong = Vec::new();
    for (table, column) in
        [("admin_logs", "method"), ("admin_logs", "at"), ("admin_log_answers", "code")]
    {
        let ran = client.batch_execute(&format!("UPDATE {table} SET {column} = NULL")).await;
        let code = ran.as_ref().err().and_then(|error| error.code().cloned());
        if code != Some(tokio_postgres::error::SqlState::NOT_NULL_VIOLATION) {
            wrong.push(format!("{table}.{column}: {ran:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
