use tokio::io::AsyncWriteExt as _;

pub(crate) async fn run(
    name: &str,
    database_url: &str,
    keys: [(&str, &str); 5],
    stdin: &str,
) -> std::process::Output {
    run_command(name, "create", database_url, keys, stdin).await
}

async fn run_command(
    name: &str,
    command_name: &str,
    database_url: &str,
    keys: [(&str, &str); 5],
    stdin: &str,
) -> std::process::Output {
    let directory = crate::directory(name);
    let [sensitive, regular, totp, admin_log, blind_index] = keys;
    let mut command = crate::binary(
        &directory,
        &[
            ("GRPC_SOCKET", "127.0.0.1:0"),
            ("REST_SOCKET", "127.0.0.1:0"),
            crate::ADMIN_SOCKET,
            crate::ADMIN_SLOTS,
            crate::ERROR_FLOOR,
            crate::TRUSTED,
            crate::RELYING_PARTY_ID,
            crate::ORIGIN,
            ("DATABASE_URL", database_url),
            sensitive,
            regular,
            totp,
            admin_log,
            blind_index,
            crate::LOG,
            crate::VERSION,
            crate::DRAIN,
            crate::MIGRATE_WAIT,
        ],
    );
    command.args(["admin", command_name]);
    command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(stdin.as_bytes()).await.unwrap();
    drop(input);
    child.wait_with_output().await.unwrap()
}

pub(crate) const KEYS: [(&str, &str); 5] =
    [crate::SENSITIVE, crate::REGULAR, crate::TOTP, crate::ADMIN_LOG, crate::BLIND_INDEX];

async fn client(database_url: &str) -> tokio_postgres::Client {
    let (client, connection) =
        tokio_postgres::connect(database_url, tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    client
}

async fn admins(client: &tokio_postgres::Client) -> Vec<(String, String, String)> {
    let select = "SELECT public_id::text, password_hash::text, created_on_host::text \
                  FROM admin_users JOIN admin_user_passwords ON admin_user_id = id ORDER BY id";
    let rows = client.query(select, &[]).await.unwrap();
    rows.iter().map(|row| (row.get(0), row.get(1), row.get(2))).collect()
}

pub(crate) type AdminClient =
    crate::admin_proto::admin_service_client::AdminServiceClient<tonic::transport::Channel>;

pub(crate) fn with_token<T>(message: T, token: &str) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    request.metadata_mut().insert("authorization", format!("Bearer {token}").parse().unwrap());
    request
}

pub(crate) async fn sign_in(
    client: &mut AdminClient,
    email: &str,
    password: &str,
) -> Result<crate::admin_proto::SignInResponse, tonic::Status> {
    let request = crate::admin_proto::SignInRequest {
        email: email.to_owned(),
        password: password.to_owned(),
        second_factor: Some(crate::admin_proto::sign_in_request::SecondFactor::None(())),
    };
    client.sign_in(request).await.map(tonic::Response::into_inner)
}

fn shown<'text>(stdout: &'text str, label: &str) -> &'text str {
    let prefix = format!("{label}: ");
    let mut lines = stdout.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = lines.next().unwrap_or_else(|| panic!("no {label} in {stdout:?}"));
    assert_eq!(lines.next(), None, "{label} twice in {stdout:?}");
    value
}

#[tokio::test]
async fn admin_create_makes_an_admin_and_shows_its_password_once() {
    let test_database = database::testing::test_database().await;
    let name = "admin_create_makes_an_admin";

    let made = run(name, test_database.url(), KEYS, "admin@example.com\n").await;

    let stdout = String::from_utf8(made.stdout).unwrap();
    assert_eq!(String::from_utf8(made.stderr).unwrap(), "");
    assert!(made.status.success(), "{:?}", made.status);
    assert_eq!(stdout.lines().count(), 5, "{stdout}");
    let (public_id, password) = (shown(&stdout, "public id"), shown(&stdout, "password"));
    let _: &str = shown(&stdout, "created at");
    let host = shown(&stdout, "created on");
    assert_eq!(shown(&stdout, "granted"), "/scaffold.admin.v1.AdminService/GrantPermission");
    let client = client(test_database.url()).await;
    let [(stored_id, hash, stored_host)] = <[_; 1]>::try_from(admins(&client).await).unwrap();
    assert_eq!(stored_id, public_id);
    assert_eq!(stored_host, host);
    let kernel = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    assert_eq!(format!("{host}\n"), kernel);
    assert_eq!(password.len(), password::GENERATED_CHARACTERS);
    assert!(!hash.contains(password));

    let refused = run(name, test_database.url(), KEYS, "Admin@Example.com\n").await;

    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(String::from_utf8(refused.stdout).unwrap(), "");
    let stderr = String::from_utf8(refused.stderr).unwrap();
    assert!(stderr.contains("an admin has that email already"), "{stderr}");
    assert!(!stderr.to_lowercase().contains("admin@example.com"), "{stderr}");
    assert_eq!(admins(&client).await.len(), 1);
    let shown = password::Password::try_from(password.to_owned()).unwrap();
    let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
    let verified = hasher.slot().unwrap().verify(shown, &hash);
    assert!(matches!(verified, Ok(password::Verified::Current)), "{verified:?}");
}

#[tokio::test]
async fn admin_create_grants_grant_permission_to_the_first_admin_alone() {
    let test_database = database::testing::test_database().await;
    let name = "admin_create_grants_the_first_admin";

    let first = run(name, test_database.url(), KEYS, "first@example.com\n").await;
    let second = run(name, test_database.url(), KEYS, "second@example.com\n").await;

    assert!(first.status.success() && second.status.success(), "{first:?} {second:?}");
    let first = String::from_utf8(first.stdout).unwrap();
    let second = String::from_utf8(second.stdout).unwrap();
    assert_eq!(shown(&first, "granted"), "/scaffold.admin.v1.AdminService/GrantPermission");
    assert_eq!(shown(&second, "granted"), "nothing");
    let client = client(test_database.url()).await;
    let select = "SELECT public_id::text, method::text, granted_by_admin_user_id IS NULL,
                    expires_at IS NULL, revoked_at IS NULL
                  FROM admin_user_permissions JOIN admin_users ON admin_users.id = admin_user_id";
    let rows = client.query(select, &[]).await.unwrap();
    let grants: Vec<(String, String, bool, bool, bool)> = rows
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4)))
        .collect();
    let path = "/scaffold.admin.v1.AdminService/GrantPermission".to_owned();
    assert_eq!(grants, [(shown(&first, "public id").to_owned(), path, true, true, true)]);
}

#[tokio::test]
async fn admin_create_refuses_a_database_with_migrations_to_run() {
    let test_database = database::testing::test_database().await;
    let client = client(test_database.url()).await;
    let latest = "DELETE FROM __diesel_schema_migrations
                  WHERE version = (SELECT max(version) FROM __diesel_schema_migrations)
                  RETURNING version";
    let version: String = client.query_one(latest, &[]).await.unwrap().get(0);

    let name = "admin_create_refuses_migrations_to_run";
    let refused = run(name, test_database.url(), KEYS, "a@b\n").await;

    assert_eq!(refused.status.code(), Some(1));
    let stderr = String::from_utf8(refused.stderr).unwrap();
    assert!(stderr.contains("the database has migrations to run"), "{stderr}");
    assert!(stderr.contains(&version), "{stderr}");
    let checks: i64 =
        client.query_one("SELECT count(*) FROM key_checks", &[]).await.unwrap().get(0);
    assert_eq!(checks, 0);
    assert_eq!(admins(&client).await.len(), 0);
}

#[tokio::test]
async fn admin_create_refuses_keys_other_than_the_databases() {
    let test_database = database::testing::test_database().await;
    let name = "admin_create_refuses_other_keys";
    let first = run(name, test_database.url(), KEYS, "a@b\n").await;
    assert!(first.status.success(), "{first:?}");

    let other = ("CIPHER_KEY_SENSITIVE", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    let keys = [other, crate::REGULAR, crate::TOTP, crate::ADMIN_LOG, crate::BLIND_INDEX];
    let refused = run(name, test_database.url(), keys, "c@d\n").await;

    assert_eq!(refused.status.code(), Some(1));
    let stderr = String::from_utf8(refused.stderr).unwrap();
    let said = "CIPHER_KEY_SENSITIVE: not the key that the database's values are sealed under";
    assert!(stderr.contains(said), "{stderr}");
    assert!(!stderr.contains(other.1), "{stderr}");
    assert_eq!(admins(&client(test_database.url()).await).await.len(), 1);
}

#[tokio::test]
async fn arguments_that_name_no_command_are_refused_with_the_usage() {
    let directory = crate::directory("arguments_that_name_no_command");
    let arguments = [&["admin"][..], &["admin", "create", "admin@example.com"], &["serve"]];
    for arguments in arguments {
        let refused = crate::binary(&directory, &[]).args(arguments).output().await.unwrap();

        assert_eq!(refused.status.code(), Some(1), "{arguments:?}");
        let stderr = String::from_utf8(refused.stderr).unwrap();
        assert!(stderr.contains("usage: scaffold"), "{arguments:?}: {stderr}");
    }
}

#[tokio::test]
async fn admin_create_refuses_an_invalid_database_url_before_reading_stdin() {
    let name = "admin_create_refuses_invalid_database_url";
    let bad_url = "postgres://postgres:hunter2@127.0.0.1:not-a-port/scaffold";
    let refused = run(name, bad_url, KEYS, "").await;

    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(String::from_utf8(refused.stdout).unwrap(), "");
    let stderr = String::from_utf8(refused.stderr).unwrap();
    assert!(stderr.contains("DATABASE_URL: "), "{stderr}");
    assert!(!stderr.contains("stdin"), "{stderr}");
    assert!(!stderr.contains("hunter2"), "{stderr}");
}

#[tokio::test]
async fn admin_create_with_nothing_on_stdin_makes_no_admin() {
    let test_database = database::testing::test_database().await;
    let name = "admin_create_with_nothing_on_stdin";

    let refused = run(name, test_database.url(), KEYS, "").await;

    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(String::from_utf8(refused.stdout).unwrap(), "");
    let stderr = String::from_utf8(refused.stderr).unwrap();
    assert!(stderr.contains("admin create: read no email from stdin"), "{stderr}");
    assert_eq!(admins(&client(test_database.url()).await).await.len(), 0);
}

#[tokio::test]
async fn admin_deactivate_deactivates_the_admin_of_the_email_on_stdin() {
    let test_database = database::testing::test_database().await;
    let name = "admin_deactivate_deactivates";
    let made = run(name, test_database.url(), KEYS, "admin@example.com\n").await;
    assert!(made.status.success(), "{made:?}");

    let deactivated =
        run_command(name, "deactivate", test_database.url(), KEYS, "Admin@Example.com\n").await;

    assert_eq!(String::from_utf8(deactivated.stderr).unwrap(), "");
    assert!(deactivated.status.success(), "{:?}", deactivated.status);
    let stdout = String::from_utf8(deactivated.stdout).unwrap();
    assert_eq!(stdout, "deactivated, and every session of the admin ended\n");
    let client = client(test_database.url()).await;
    let select = "SELECT deactivated_at IS NOT NULL FROM admin_users";
    assert!(client.query_one(select, &[]).await.unwrap().get::<_, bool>(0));

    for (stdin, said) in [
        ("admin@example.com\n", "the admin of that email is deactivated already"),
        ("other@example.com\n", "no admin has that email"),
        ("", "admin deactivate: read no email from stdin"),
    ] {
        let refused = run_command(name, "deactivate", test_database.url(), KEYS, stdin).await;

        assert_eq!(refused.status.code(), Some(1), "{stdin:?}");
        assert_eq!(String::from_utf8(refused.stdout).unwrap(), "", "{stdin:?}");
        let stderr = String::from_utf8(refused.stderr).unwrap();
        assert!(stderr.contains(said), "{stdin:?}: {stderr}");
        assert!(!stderr.contains("example.com"), "{stdin:?}: {stderr}");
    }
}

#[tokio::test]
async fn admin_remove_passkeys_clears_the_admin_s_live_passkeys_on_this_host() {
    let test_database = database::testing::test_database().await;
    let name = "admin_remove_passkeys_clears";
    let made = run(name, test_database.url(), KEYS, "admin@example.com\n").await;
    assert!(made.status.success(), "{made:?}");
    let client = client(test_database.url()).await;
    let added = "INSERT INTO admin_user_auth_attempts (
                   admin_user_id, kind, method, outcome, client_address, at
                 ) SELECT id, 'add_passkey', 'password', 'succeeded', '203.0.113.7', now()
                   FROM admin_users;
                 INSERT INTO admin_user_passkeys (
                   admin_user_id, name, credential_id, public_key, counter, added_at,
                   added_by_attempt_id
                 ) SELECT id, 'Laptop', decode('0a0a', 'hex'), decode('a5', 'hex'), 0, now(),
                     (SELECT max(id) FROM admin_user_auth_attempts)
                   FROM admin_users";
    client.batch_execute(added).await.unwrap();

    let removed =
        run_command(name, "remove-passkeys", test_database.url(), KEYS, "Admin@Example.com\n")
            .await;

    assert_eq!(String::from_utf8(removed.stderr).unwrap(), "");
    assert!(removed.status.success(), "{:?}", removed.status);
    let stdout = String::from_utf8(removed.stdout).unwrap();
    assert_eq!(stdout, "removed 1 passkeys, and the admin's session ended\n");
    let select = "SELECT removed_on_host IS NOT NULL AND credential_id IS NULL
                  FROM admin_user_passkeys";
    assert!(client.query_one(select, &[]).await.unwrap().get::<_, bool>(0));
    for (stdin, said) in [
        ("admin@example.com\n", "the admin of that email has no live passkey"),
        ("other@example.com\n", "no admin has that email"),
        ("", "admin remove-passkeys: read no email from stdin"),
    ] {
        let refused = run_command(name, "remove-passkeys", test_database.url(), KEYS, stdin).await;

        assert_eq!(refused.status.code(), Some(1), "{stdin:?}");
        assert_eq!(String::from_utf8(refused.stdout).unwrap(), "", "{stdin:?}");
        let stderr = String::from_utf8(refused.stderr).unwrap();
        assert!(stderr.contains(said), "{stdin:?}: {stderr}");
        assert!(!stderr.contains("example.com"), "{stdin:?}: {stderr}");
    }
}

const CHANGED_PASSWORD: &str = "the-changed-password-of-an-admin";

const SET_CRON_ENABLED: &str = "/scaffold.admin.v1.AdminService/SetCronEnabled";

const ENROLMENTS: &str = "expire-totp-enrolments";

const ENROLMENTS_INTERVAL: std::time::Duration = std::time::Duration::from_mins(1);

const SWITCHES_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(
    2 * ENROLMENTS_INTERVAL.as_secs() + crate::WAIT_MAX.as_secs() / 2,
);

const NEXTEST_KILLED_AFTER: std::time::Duration = std::time::Duration::from_mins(3);

const _: () = assert!(
    SWITCHES_WAIT_MAX.as_secs() + crate::WAIT_MAX.as_secs() < NEXTEST_KILLED_AFTER.as_secs()
);

async fn token_after_password_change(client: &mut AdminClient, email: &str, made: &str) -> String {
    let token = sign_in(client, email, shown(made, "password")).await.unwrap().session_token;
    let change = crate::admin_proto::ChangePasswordRequest {
        current_password: shown(made, "password").to_owned(),
        new_password: CHANGED_PASSWORD.to_owned(),
        second_factor: Some(crate::admin_proto::change_password_request::SecondFactor::None(())),
    };
    client.change_password(with_token(change, &token)).await.unwrap();
    token
}

async fn switch(client: &mut AdminClient, token: &str, key: &str, on: bool) {
    let switch = if on {
        crate::admin_proto::set_cron_enabled_request::Switch::On(())
    } else {
        crate::admin_proto::set_cron_enabled_request::Switch::Off(())
    };
    let request =
        crate::admin_proto::SetCronEnabledRequest { key: key.to_owned(), switch: Some(switch) };
    client.set_cron_enabled(with_token(request, token)).await.unwrap();
}

async fn changed_at_us(look: &tokio_postgres::Client, key: &str) -> i64 {
    let select = "SELECT (EXTRACT(EPOCH FROM changed_at) * 1000000)::bigint
                  FROM crons WHERE key = $1::text";
    look.query_one(select, &[&key]).await.unwrap().get(0)
}

async fn finished_runs(look: &tokio_postgres::Client, key: &str) -> Vec<(i64, String)> {
    let select = "SELECT (EXTRACT(EPOCH FROM started_at) * 1000000)::bigint, outcome::text
                  FROM cron_runs WHERE key = $1::text AND finished_at IS NOT NULL ORDER BY slot";
    let rows = look.query(select, &[&key]).await.unwrap();
    rows.iter().map(|row| (row.get(0), row.get(1))).collect()
}

fn switched_off_slots_us(collector: &crate::collector::Collector, key: &str) -> Vec<i64> {
    let spans = collector.spans();
    let slots = spans.iter().filter(|(_, span)| span.name == "cron slot");
    let of_key = slots.filter(|(_, span)| {
        crate::collector::attribute(&span.attributes, "cron.key").as_deref() == Some(key)
    });
    let off = of_key.filter(|(_, span)| {
        crate::collector::attribute(&span.attributes, "cron.run").as_deref() == Some("switched-off")
    });
    off.map(|(_, span)| i64::try_from(span.start_time_unix_nano / 1000).unwrap()).collect()
}

async fn until<T>(
    deadline: tokio::time::Instant,
    what: &str,
    found: impl AsyncFn() -> Option<T>,
) -> T {
    let waited = tokio::time::timeout_at(deadline, async {
        loop {
            if let Some(found) = found().await {
                return found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    });
    waited.await.unwrap_or_else(|_| panic!("{what} by the deadline"))
}

#[tokio::test]
async fn an_admin_the_cli_made_switches_a_cron_over_the_socket_and_the_leader_runs_it_while_on() {
    let collector = crate::collector::Collector::start().await;
    let endpoint = collector.endpoint();
    let test_database = database::testing::test_database().await;
    let name = "an_admin_switches_a_cron";
    let granter = run(name, test_database.url(), KEYS, "granter@example.com\n").await;
    let switcher = run(name, test_database.url(), KEYS, "switcher@example.com\n").await;
    assert!(granter.status.success(), "{granter:?}");
    assert!(switcher.status.success(), "{switcher:?}");
    let granter = String::from_utf8(granter.stdout).unwrap();
    let switcher = String::from_utf8(switcher.stdout).unwrap();
    let environment = [("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str())];
    let booted = crate::booted::Booted::start(name, test_database.url(), &environment).await;
    let mut admin = AdminClient::connect(format!("http://{}", booted.admin_address)).await.unwrap();
    let granter_token =
        token_after_password_change(&mut admin, "granter@example.com", &granter).await;
    let switcher_token =
        token_after_password_change(&mut admin, "switcher@example.com", &switcher).await;
    let proof = crate::admin_proto::PasswordProof {
        password: CHANGED_PASSWORD.to_owned(),
        second_factor: Some(crate::admin_proto::password_proof::SecondFactor::None(())),
    };
    let grant = crate::admin_proto::GrantPermissionRequest {
        public_id: shown(&switcher, "public id").to_owned(),
        method: SET_CRON_ENABLED.to_owned(),
        expiry: Some(crate::admin_proto::grant_permission_request::Expiry::Never(())),
        proof: Some(crate::admin_proto::StepUpProof {
            by: Some(crate::admin_proto::step_up_proof::By::Password(proof)),
        }),
    };
    admin.grant_permission(with_token(grant, &granter_token)).await.unwrap();
    let look = client(test_database.url()).await;
    let deadline = tokio::time::Instant::now() + SWITCHES_WAIT_MAX;

    switch(&mut admin, &switcher_token, ENROLMENTS, true).await;
    let on_at_us = changed_at_us(&look, ENROLMENTS).await;
    let ran = async || finished_runs(&look, ENROLMENTS).await.into_iter().next();
    let (started_at_us, outcome) = until(deadline, "no run finished", ran).await;
    switch(&mut admin, &switcher_token, ENROLMENTS, false).await;
    let off_at_us = changed_at_us(&look, ENROLMENTS).await;
    let skipped = async || {
        let slots = switched_off_slots_us(&collector, ENROLMENTS);
        slots.into_iter().find(|slot_us| *slot_us > off_at_us)
    };
    let skipped_at_us = until(deadline, "no slot was skipped as switched off", skipped).await;
    booted.terminate().await.well();

    assert_eq!(outcome, "success");
    assert!(on_at_us < started_at_us, "{on_at_us} {started_at_us}");
    assert!(started_at_us < off_at_us, "{started_at_us} {off_at_us}");
    assert!(off_at_us < skipped_at_us, "{off_at_us} {skipped_at_us}");
    assert_eq!(finished_runs(&look, ENROLMENTS).await, [(started_at_us, outcome)]);
    let runs = "SELECT key::text FROM cron_runs ORDER BY key";
    let keys = look.query(runs, &[]).await.unwrap();
    let keys: Vec<String> = keys.iter().map(|row| row.get(0)).collect();
    assert_eq!(keys, [ENROLMENTS]);
}
