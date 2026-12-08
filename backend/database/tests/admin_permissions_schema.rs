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
    FROM admin_users";

const ROOT: &str = "
    INSERT INTO admin_user_permissions (admin_user_id, method, granted_at)
    SELECT id, '/scaffold.admin.v1.AdminService/GrantPermission', created_at
    FROM admin_users WHERE id = 1";

fn at(offset: &str) -> String {
    format!("(TIMESTAMPTZ '2026-11-08 12:00:00+00' + INTERVAL '{offset}')")
}

fn path(name: &str) -> String {
    format!("/scaffold.admin.v1.AdminService/{name}")
}

fn attempt(by: i32, kind: &str, offset: &str) -> String {
    format!(
        "INSERT INTO admin_user_auth_attempts (
           admin_user_id, kind, method, outcome, client_address, at
         ) VALUES ({by}, '{kind}', 'password', 'succeeded', '203.0.113.7', {})",
        at(offset)
    )
}

fn insert(to: i32, name: &str, by: i32, expires: Option<&str>, offset: &str) -> String {
    let expires_at = expires.map_or_else(|| "NULL".to_owned(), at);
    format!(
        "INSERT INTO admin_user_permissions (
           admin_user_id, method, granted_at, granted_by_admin_user_id, expires_at
         ) VALUES ({to}, '{}', {}, {by}, {expires_at})",
        path(name),
        at(offset)
    )
}

fn grant(to: i32, name: &str, by: i32, expires: Option<&str>, offset: &str) -> String {
    format!(
        "{};
         {}",
        attempt(by, "grant_permission", offset),
        insert(to, name, by, expires, offset)
    )
}

fn update(of: i32, name: &str, by: i32, offset: &str) -> String {
    let at = at(offset);
    format!(
        "UPDATE admin_user_permissions SET revoked_at = {at}, revoked_by_admin_user_id = {by}
         WHERE admin_user_id = {of} AND method = '{}' AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > {at})",
        path(name)
    )
}

fn revoke(of: i32, name: &str, by: i32, offset: &str) -> String {
    format!(
        "{};
         {}",
        attempt(by, "revoke_permission", offset),
        update(of, name, by, offset)
    )
}

fn deactivate(id: i32, offset: &str) -> String {
    format!("UPDATE admin_users SET deactivated_at = {} WHERE id = {id}", at(offset))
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

async fn grants(client: &tokio_postgres::Client) -> Result<Vec<String>, tokio_postgres::Error> {
    let select = "SELECT concat_ws(' ', admin_user_id, split_part(method, '/', 3),
                    coalesce(granted_by_admin_user_id::text, 'creation'),
                    coalesce(revoked_by_admin_user_id::text, 'unrevoked'))
                  FROM admin_user_permissions ORDER BY id";
    let rows = client.query(select, &[]).await?;
    Ok(rows.iter().map(|row| row.get(0)).collect())
}

fn granting() -> [String; 3] {
    [
        ROOT.to_owned(),
        grant(2, "GrantPermission", 1, None, "1 minute"),
        grant(1, "RevokePermission", 2, None, "2 minutes"),
    ]
}

#[tokio::test]
async fn a_grant_is_revoked_before_it_expires_and_keeps_its_row() {
    let [root, for_granting, for_revoking] = granting();
    let listing = grant(3, "ListPermissions", 1, Some("1 hour"), "3 minutes");
    let states = [root.as_str(), &for_granting, &for_revoking, &listing];
    let (_test_database, client) = setup(&states).await.unwrap();
    let listed = "UPDATE admin_user_permissions SET";
    let of_it = "WHERE admin_user_id = 3";

    let refusals = vec![
        check(
            "revoked once it expired",
            format!(
                "{};
                 {listed} revoked_at = {}, revoked_by_admin_user_id = 1 {of_it}",
                attempt(1, "revoke_permission", "1 hour"),
                at("1 hour")
            ),
            "admin_user_permissions_revoked_before_expired",
        ),
        check(
            "deleted",
            format!("DELETE FROM admin_user_permissions {of_it}"),
            "admin_user_permissions_kept",
        ),
        check(
            "truncated",
            "TRUNCATE admin_user_permissions".to_owned(),
            "admin_user_permissions_kept",
        ),
    ];
    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    client.batch_execute(&revoke(3, "ListPermissions", 1, "4 minutes")).await.unwrap();
    let revoked = vec![check(
        "a revoked grant deleted",
        format!("DELETE FROM admin_user_permissions {of_it}"),
        "admin_user_permissions_kept",
    )];
    let wrong = wrong_of(&client, revoked).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(
        grants(&client).await.unwrap(),
        [
            "1 GrantPermission creation unrevoked",
            "2 GrantPermission 1 unrevoked",
            "1 RevokePermission 2 unrevoked",
            "3 ListPermissions 1 1",
        ]
    );
}

#[tokio::test]
async fn a_grant_with_no_granter_never_expires() {
    let (_test_database, client) = setup(&[]).await.unwrap();
    let no_granter = |to: i32, at: &str| {
        format!(
            "INSERT INTO admin_user_permissions (admin_user_id, method, granted_at)
             VALUES ({to}, '{}', {at})",
            path("GrantPermission")
        )
    };

    let refusals = vec![check(
        "with an expiry",
        format!(
            "INSERT INTO admin_user_permissions (admin_user_id, method, granted_at, expires_at)
                 VALUES (1, '{}', {}, {})",
            path("GrantPermission"),
            at("0 seconds"),
            at("1 hour")
        ),
        "admin_user_permissions_at_creation_never_expires",
    )];
    let wrong = wrong_of(&client, refusals).await;

    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    client.batch_execute(ROOT).await.unwrap();
    client.batch_execute(&deactivate(1, "1 minute")).await.unwrap();
    client
        .batch_execute(&no_granter(2, "(SELECT created_at FROM admin_users WHERE id = 2)"))
        .await
        .unwrap();
    assert_eq!(
        grants(&client).await.unwrap(),
        ["1 GrantPermission creation unrevoked", "2 GrantPermission creation unrevoked"]
    );
}
