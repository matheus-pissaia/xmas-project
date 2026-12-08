const ADMINS: &str = "
    INSERT INTO admin_users (
      public_id, created_at, email, email_blind_index, created_on_host
    )
    SELECT ('01a1bb07-9a00-7e5f-8a6b-00000000000' || n)::uuid, '2026-11-08 12:00:00+00',
      decode(rpad('0001', 66, '0'), 'hex'), decode('0003' || repeat('0' || n, 32), 'hex'),
      'scaffold-7d9f8b6c4-x2k8q'
    FROM generate_series(1, 3) AS n ORDER BY n;
    INSERT INTO admin_user_passwords (admin_user_id, source, password_hash, set_at)
    SELECT id, 'issued',
      '$argon2id$v=19$m=65536,t=3,p=4$BwcHBwcHBwcHBwcHBwcHBw$'
        || 'IxQ8XQNLJVfIQnKB3y93POS66vFs3QMdfISZvazHzuo',
      created_at
    FROM admin_users;
    INSERT INTO admin_user_permissions (admin_user_id, method, granted_at)
    SELECT id, '/scaffold.admin.v1.AdminService/GrantPermission', created_at
    FROM admin_users WHERE id = 1";

const CONSTRAINTS_DOWN: &str =
    include_str!("../../migrations/2026-12-03-120000-0000_cron_runs_constraints/down.sql");

const RULES_DOWN: &str =
    include_str!("../../migrations/2026-11-27-120000-0000_rules_in_rust/down.sql");

const DOWN: &str = include_str!("../../migrations/2026-11-17-130000-0000_crons/down.sql");

const UP: &str = include_str!("../../migrations/2026-11-17-130000-0000_crons/up.sql");

fn at(offset: &str) -> String {
    format!("(TIMESTAMPTZ '2026-11-08 12:00:00+00' + INTERVAL '{offset}')")
}

fn attempt(by: i32, kind: &str, offset: &str) -> String {
    format!(
        "INSERT INTO admin_user_auth_attempts (
           admin_user_id, kind, method, outcome, client_address, at
         ) VALUES ({by}, '{kind}', 'password', 'succeeded', '203.0.113.7', {})",
        at(offset)
    )
}

fn grant(to: i32, name: &str, by: i32, expires: Option<&str>, offset: &str) -> String {
    let expires_at = expires.map_or_else(|| "NULL".to_owned(), at);
    format!(
        "{};
         INSERT INTO admin_user_permissions (
           admin_user_id, method, granted_at, granted_by_admin_user_id, expires_at
         ) VALUES ({to}, '/scaffold.admin.v1.AdminService/{name}', {}, {by}, {expires_at})",
        attempt(by, "grant_permission", offset),
        at(offset)
    )
}

fn revoke(of: i32, name: &str, by: i32, offset: &str) -> String {
    format!(
        "{};
         UPDATE admin_user_permissions SET revoked_at = {}, revoked_by_admin_user_id = {by}
         WHERE admin_user_id = {of} AND method = '/scaffold.admin.v1.AdminService/{name}'",
        attempt(by, "revoke_permission", offset),
        at(offset)
    )
}

fn switched(key: &str, by: i32, offset: &str) -> String {
    format!(
        "INSERT INTO crons (key, enabled, changed_at, changed_by_admin_user_id)
         VALUES ('{key}', TRUE, {}, {by})",
        at(offset)
    )
}

fn update(key: &str, enabled: bool, by: i32, offset: &str) -> String {
    format!(
        "UPDATE crons SET enabled = {enabled}, changed_at = {}, changed_by_admin_user_id = {by}
         WHERE key = '{key}'",
        at(offset)
    )
}

async fn setup()
-> Result<(database::testing::TestDatabase, tokio_postgres::Client), tokio_postgres::Error> {
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await?;
    tokio::spawn(connection);
    client.batch_execute(ADMINS).await?;
    for state in [
        grant(3, "RevokePermission", 1, None, "1 minute"),
        grant(2, "SetCronEnabled", 1, None, "1 minute"),
        grant(3, "SetCronEnabled", 1, Some("10 minutes"), "2 minutes"),
        revoke(2, "SetCronEnabled", 3, "5 minutes"),
        switched("switched", 3, "6 minutes"),
    ] {
        client.batch_execute(&state).await?;
    }
    Ok((test_database, client))
}

type Refusal = (&'static str, String, &'static str);

fn check(label: &'static str, statement: String, constraint: &'static str) -> Refusal {
    (label, statement, constraint)
}

async fn wrong_of(client: &tokio_postgres::Client, refusals: Vec<Refusal>) -> Vec<String> {
    let mut wrong = Vec::new();
    for (label, statement, constraint) in refusals {
        let ran = client.batch_execute(&statement).await;
        let refused_by = ran.as_ref().err().and_then(|error| error.as_db_error());
        let refused_by = refused_by.map(|error| (error.code().clone(), error.constraint()));
        if refused_by != Some((tokio_postgres::error::SqlState::CHECK_VIOLATION, Some(constraint)))
        {
            wrong.push(format!("{label}: {ran:?}"));
        }
    }
    wrong
}

async fn rows(client: &tokio_postgres::Client) -> Result<Vec<String>, tokio_postgres::Error> {
    let select = "SELECT concat_ws(' ', key, CASE WHEN enabled THEN 'on' ELSE 'off' END,
                    changed_by_admin_user_id)
                  FROM crons ORDER BY key";
    let rows = client.query(select, &[]).await?;
    Ok(rows.iter().map(|row| row.get(0)).collect())
}

#[tokio::test]
async fn a_cron_keeps_its_row() {
    let (_test_database, client) = setup().await.unwrap();
    let of_it = "WHERE key = 'switched'";

    let refusals = vec![
        check("deleted", format!("DELETE FROM crons {of_it}"), "crons_kept"),
        check("truncated", "TRUNCATE crons, cron_runs".to_owned(), "crons_kept"),
    ];
    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    client.batch_execute(&update("switched", false, 3, "5 minutes 59 seconds")).await.unwrap();
    client.batch_execute(&update("switched", true, 3, "7 minutes")).await.unwrap();
    assert_eq!(rows(&client).await.unwrap(), ["switched on 3"]);
}

#[tokio::test]
async fn an_empty_table_is_truncated() {
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);

    client.batch_execute("TRUNCATE crons, cron_runs").await.unwrap();
}

#[tokio::test]
async fn the_migration_is_refused_its_undoing_once_an_admin_switched_a_cron() {
    let (_test_database, client) = setup().await.unwrap();

    let refused = client.batch_execute(DOWN).await.err();

    let refused = refused.as_ref().and_then(tokio_postgres::Error::code);
    assert_eq!(refused, Some(&tokio_postgres::error::SqlState::OBJECT_IN_USE));
    assert_eq!(rows(&client).await.unwrap(), ["switched on 3"]);
}

#[tokio::test]
async fn the_migration_is_undone_and_done_again_while_no_admin_switched_a_cron() {
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);

    client.batch_execute(CONSTRAINTS_DOWN).await.unwrap();
    client.batch_execute(RULES_DOWN).await.unwrap();
    client.batch_execute(DOWN).await.unwrap();

    let table = client.query_one("SELECT to_regclass('crons')::text", &[]).await.unwrap();
    assert_eq!(table.get::<_, Option<String>>(0), None);
    client.batch_execute(UP).await.unwrap();
    assert_eq!(rows(&client).await.unwrap(), Vec::<String>::new());
}
