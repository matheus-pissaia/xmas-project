use std::io::BufRead as _;

const USAGE: &str = "usage: scaffold, to serve, or scaffold admin create, scaffold admin \
                     deactivate or scaffold admin remove-passkeys, with the email on stdin";

#[derive(Debug, PartialEq)]
pub(crate) enum Command {
    Serve,
    AdminCreate,
    AdminDeactivate,
    AdminRemovePasskeys,
}

impl Command {
    pub(crate) fn parse(
        arguments: impl IntoIterator<Item = std::ffi::OsString>,
    ) -> Result<Self, String> {
        let arguments: Vec<std::ffi::OsString> = arguments.into_iter().collect();
        let mut words = Vec::with_capacity(arguments.len());
        for argument in arguments {
            let word = argument.into_string().map_err(|_| format!("not UTF-8: {USAGE}"))?;
            words.push(word);
        }
        match words.as_slice() {
            [] => Ok(Self::Serve),
            [admin, create] if admin == "admin" && create == "create" => Ok(Self::AdminCreate),
            [admin, deactivate] if admin == "admin" && deactivate == "deactivate" => {
                Ok(Self::AdminDeactivate)
            },
            [admin, remove] if admin == "admin" && remove == "remove-passkeys" => {
                Ok(Self::AdminRemovePasskeys)
            },
            _ => Err(USAGE.to_owned()),
        }
    }
}

pub(crate) async fn admin_create(settings: crate::environment::Settings) -> Result<(), String> {
    let email =
        read_email(std::io::stdin().lock()).map_err(|error| format!("admin create: {error}"))?;
    let crate::environment::Settings { database_url, cipher, indexes, .. } = settings;
    let host = kernel_host()?;
    let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
    let (database, close_pool) =
        database_runtime::Database::build(database_url.expose(), crate::databases::COMMAND);
    let (sessions, close_sessions) = database_runtime::Sessions::new(database_url.expose());
    drop(database_url);
    let mut out = std::io::stdout().lock();
    let made =
        create(&database, &sessions, &hasher, &cipher, &indexes, &email, &host, &mut out).await;
    close_pool.close();
    close_sessions.close();
    made
}

pub(crate) async fn admin_deactivate(settings: crate::environment::Settings) -> Result<(), String> {
    let email = read_email(std::io::stdin().lock())
        .map_err(|error| format!("admin deactivate: {error}"))?;
    let crate::environment::Settings { database_url, indexes, .. } = settings;
    let (database, close_pool) =
        database_runtime::Database::build(database_url.expose(), crate::databases::COMMAND);
    let (sessions, close_sessions) = database_runtime::Sessions::new(database_url.expose());
    drop(database_url);
    let mut out = std::io::stdout().lock();
    let deactivated = deactivate(&database, &sessions, &indexes, &email, &mut out).await;
    close_pool.close();
    close_sessions.close();
    deactivated
}

async fn deactivate(
    database: &database_runtime::Database,
    sessions: &database_runtime::Sessions,
    indexes: &blind_index::Indexes,
    email: &features::admins::Email,
    out: &mut impl std::io::Write,
) -> Result<(), String> {
    let pending = sessions.pending_migrations().await.map_err(|error| error.to_string())?;
    if !pending.is_empty() {
        return Err(format!(
            "the database has migrations to run, which the service's boot runs: {}",
            pending.join(", ")
        ));
    }
    let pool = database.pool();
    let outcome = database::within(
        database::Budget::of(1),
        features::admin_sessions::deactivate(&pool, indexes, email),
    )
    .await;
    match outcome.map_err(|error| format!("admin deactivate: {error}"))? {
        features::admin_sessions::DeactivateOutcome::Deactivated => {
            writeln!(out, "deactivated, and every session of the admin ended")
                .and_then(|()| out.flush())
                .map_err(|error| format!("the admin was deactivated, and it wasn't shown: {error}"))
        },
        features::admin_sessions::DeactivateOutcome::NotFound => {
            Err("admin deactivate: no admin has that email".to_owned())
        },
        features::admin_sessions::DeactivateOutcome::AlreadyDeactivated => {
            Err("admin deactivate: the admin of that email is deactivated already".to_owned())
        },
    }
}

pub(crate) async fn admin_remove_passkeys(
    settings: crate::environment::Settings,
) -> Result<(), String> {
    let email = read_email(std::io::stdin().lock())
        .map_err(|error| format!("admin remove-passkeys: {error}"))?;
    let crate::environment::Settings { database_url, indexes, .. } = settings;
    let host = kernel_host()?;
    let (database, close_pool) =
        database_runtime::Database::build(database_url.expose(), crate::databases::COMMAND);
    let (sessions, close_sessions) = database_runtime::Sessions::new(database_url.expose());
    drop(database_url);
    let mut out = std::io::stdout().lock();
    let removed = remove_passkeys(&database, &sessions, &indexes, &email, &host, &mut out).await;
    close_pool.close();
    close_sessions.close();
    removed
}

async fn remove_passkeys(
    database: &database_runtime::Database,
    sessions: &database_runtime::Sessions,
    indexes: &blind_index::Indexes,
    email: &features::admins::Email,
    host: &database::queries::admin_users::Host,
    out: &mut impl std::io::Write,
) -> Result<(), String> {
    let pending = sessions.pending_migrations().await.map_err(|error| error.to_string())?;
    if !pending.is_empty() {
        return Err(format!(
            "the database has migrations to run, which the service's boot runs: {}",
            pending.join(", ")
        ));
    }
    let pool = database.pool();
    let outcome = database::within(
        database::Budget::of(1),
        features::admin_passkeys::remove_all(&pool, indexes, email, host),
    );
    match outcome.await.map_err(|error| format!("admin remove-passkeys: {error}"))? {
        features::admin_passkeys::RemoveAllOutcome::Removed(removed) => {
            writeln!(out, "removed {removed} passkeys, and the admin's session ended")
                .and_then(|()| out.flush())
                .map_err(|error| format!("the passkeys were removed, and it wasn't shown: {error}"))
        },
        features::admin_passkeys::RemoveAllOutcome::NotFound => {
            Err("admin remove-passkeys: no admin has that email".to_owned())
        },
        features::admin_passkeys::RemoveAllOutcome::Deactivated => {
            Err("admin remove-passkeys: the admin of that email is deactivated".to_owned())
        },
        features::admin_passkeys::RemoveAllOutcome::NoPasskey => {
            Err("admin remove-passkeys: the admin of that email has no live passkey".to_owned())
        },
    }
}

const NO_EMAIL: &str = "read no email from stdin";

fn read_email(input: impl std::io::BufRead) -> Result<features::admins::Email, String> {
    let line_bytes_max = features::admins::EMAIL_BYTES_MAX + 1;
    let limit = u64::try_from(line_bytes_max)
        .unwrap_or_else(|error| unreachable!("an email's line is a few bytes: {error}"));
    let mut line = Vec::with_capacity(line_bytes_max);
    input.take(limit).read_until(b'\n', &mut line).map_err(|error| format!("stdin: {error}"))?;
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.is_empty() {
        return Err(NO_EMAIL.to_owned());
    }
    let refused = |error: features::admins::EmailError| format!("the email on stdin: {error}");
    let text = String::from_utf8(line)
        .map_err(|_| refused(features::admins::EmailError::NotPrintableAscii))?;
    features::admins::Email::try_from(text).map_err(refused)
}

const KERNEL_HOSTNAME: &str = "/proc/sys/kernel/hostname";

fn kernel_host() -> Result<database::queries::admin_users::Host, String> {
    let refused =
        |error: &dyn std::fmt::Display| format!("admin create: {KERNEL_HOSTNAME}: {error}");
    let read = std::fs::read_to_string(KERNEL_HOSTNAME).map_err(|error| refused(&error))?;
    let name = read.strip_suffix('\n').unwrap_or(&read);
    database::queries::admin_users::Host::try_from(name.to_owned()).map_err(|error| refused(&error))
}

async fn create(
    database: &database_runtime::Database,
    sessions: &database_runtime::Sessions,
    hasher: &password::Hasher,
    cipher: &seal::Cipher,
    indexes: &blind_index::Indexes,
    email: &features::admins::Email,
    host: &database::queries::admin_users::Host,
    out: &mut impl std::io::Write,
) -> Result<(), String> {
    let pending = sessions.pending_migrations().await.map_err(|error| error.to_string())?;
    if !pending.is_empty() {
        return Err(format!(
            "the database has migrations to run, which the service's boot runs: {}",
            pending.join(", ")
        ));
    }
    crate::keys::check(database, cipher, indexes).await.map_err(|error| error.to_string())?;
    let pool = database.pool();
    let outcome = database::within(
        database::Budget::of(1),
        features::admins::prepare(&pool, hasher, cipher, indexes, email),
    )
    .await;
    let prepared = match outcome.map_err(|error| format!("admin create: {error}"))? {
        features::admins::PrepareOutcome::Prepared(prepared) => prepared,
        features::admins::PrepareOutcome::EmailTaken => {
            return Err(EMAIL_TAKEN.to_owned());
        },
    };
    let password = prepared.password().expose();
    let length = PASSWORD_LABEL.len() + password.len() + 1;
    let mut line = zeroize::Zeroizing::new(String::with_capacity(length));
    line.push_str(PASSWORD_LABEL);
    line.push_str(password);
    line.push('\n');
    assert_eq!(line.len(), length);
    assert_eq!(line.capacity(), length);
    let shown =
        out.flush().and_then(|()| out.write_all(line.as_bytes())).and_then(|()| out.flush());
    drop(line);
    shown.map_err(|error| {
        format!("admin create: no admin was made, as its password wasn't shown: {error}")
    })?;
    let outcome =
        database::within(database::Budget::of(1), features::admins::create(&pool, prepared, host))
            .await;
    let shown = "and the password shown is of no admin, unless a run again says the email is taken";
    match outcome.map_err(|error| format!("admin create: {error}, {shown}"))? {
        features::admins::CreateOutcome::Created(created) => {
            let features::admins::Created { public_id, created_at, may_grant } = created;
            let granted = if may_grant {
                features::admin_permissions::Permission::GRANT.method().to_string()
            } else {
                "nothing".to_owned()
            };
            writeln!(out, "public id: {}", *public_id)
                .and_then(|()| writeln!(out, "created at: {created_at}"))
                .and_then(|()| writeln!(out, "created on: {host}"))
                .and_then(|()| writeln!(out, "granted: {granted}"))
                .and_then(|()| out.flush())
                .map_err(|error| {
                    format!("the admin was made, and its public id not shown: {error}")
                })
        },
        features::admins::CreateOutcome::EmailTaken => {
            Err(format!("{EMAIL_TAKEN}, and the password shown is of no admin"))
        },
    }
}

const EMAIL_TAKEN: &str = "admin create: an admin has that email already";

const PASSWORD_LABEL: &str = "password: ";

#[cfg(test)]
mod tests {

    struct Closed;

    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Writes(Vec<Vec<u8>>);

    impl std::io::Write for Writes {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.push(bytes.to_vec());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    type Setup = (
        database::testing::TestDatabase,
        database_runtime::Database,
        database_runtime::Sessions,
        tokio_postgres::Client,
    );

    async fn setup() -> Setup {
        let test_database = database::testing::test_database().await;
        let (database, _close_pool) = database_runtime::Database::build(
            test_database.database_url(),
            crate::databases::COMMAND,
        );
        let (sessions, _close_sessions) =
            database_runtime::Sessions::new(test_database.database_url());
        let (client, connection) =
            tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(connection);
        (test_database, database, sessions, client)
    }

    async fn create(
        database: &database_runtime::Database,
        sessions: &database_runtime::Sessions,
        out: &mut impl std::io::Write,
    ) -> Result<(), String> {
        let (cipher, indexes) = (seal::testing::cipher(), blind_index::testing::indexes());
        let email = features::admins::Email::try_from("admin@example.com".to_owned()).unwrap();
        let hasher = password::Hasher::new(std::num::NonZeroU8::MIN);
        let host =
            database::queries::admin_users::Host::try_from("scaffold-7d9f8b6c4-x2k8q".to_owned())
                .unwrap();
        crate::commands::create(database, sessions, &hasher, &cipher, &indexes, &email, &host, out)
            .await
    }

    async fn admins(client: &tokio_postgres::Client) -> i64 {
        client.query_one("SELECT count(*) FROM admin_users", &[]).await.unwrap().get(0)
    }

    #[tokio::test]
    async fn admin_create_makes_no_admin_where_its_password_isnt_shown() {
        let (_test_database, database, sessions, client) = setup().await;

        let refused = create(&database, &sessions, &mut Closed).await.unwrap_err();

        assert!(refused.contains("no admin was made, as its password wasn't shown"), "{refused}");
        assert_eq!(admins(&client).await, 0);
        let mut out = Writes(Vec::new());
        create(&database, &sessions, &mut out).await.unwrap();
        let first = String::from_utf8(out.0[0].clone()).unwrap();
        assert!(first.starts_with("password: ") && first.ends_with('\n'), "{first:?}");
        assert_eq!(first.lines().count(), 1, "{first:?}");
        let out = String::from_utf8(out.0.concat()).unwrap();
        let labels: Vec<_> = out.lines().filter_map(|line| line.split_once(": ")).collect();
        let labels: Vec<_> = labels.iter().map(|(label, _)| *label).collect();
        assert_eq!(
            labels,
            ["password", "public id", "created at", "created on", "granted"],
            "{out}"
        );
        assert!(out.contains("\ncreated on: scaffold-7d9f8b6c4-x2k8q\n"), "{out}");
        assert!(
            out.ends_with("\ngranted: /scaffold.admin.v1.AdminService/GrantPermission\n"),
            "{out}"
        );
        assert_eq!(admins(&client).await, 1);
    }

    async fn deactivated(client: &tokio_postgres::Client) -> bool {
        let select = "SELECT deactivated_at IS NOT NULL FROM admin_users";
        client.query_one(select, &[]).await.unwrap().get(0)
    }

    #[tokio::test]
    async fn admin_deactivate_refuses_migrations_to_run_and_says_where_it_wasnt_shown() {
        let (_test_database, database, sessions, client) = setup().await;
        create(&database, &sessions, &mut Writes(Vec::new())).await.unwrap();
        let indexes = blind_index::testing::indexes();
        let email = features::admins::Email::try_from("admin@example.com".to_owned()).unwrap();
        let latest = "DELETE FROM __diesel_schema_migrations
                      WHERE version = (SELECT max(version) FROM __diesel_schema_migrations)
                      RETURNING version";
        let version: String = client.query_one(latest, &[]).await.unwrap().get(0);

        let refused =
            crate::commands::deactivate(&database, &sessions, &indexes, &email, &mut Closed).await;

        let refused = refused.unwrap_err();
        assert!(refused.contains("the database has migrations to run"), "{refused}");
        assert!(refused.contains(&version), "{refused}");
        assert!(!deactivated(&client).await);
        let restore = "INSERT INTO __diesel_schema_migrations (version) VALUES ($1)";
        client.execute(restore, &[&version]).await.unwrap();
        let unshown =
            crate::commands::deactivate(&database, &sessions, &indexes, &email, &mut Closed).await;
        let unshown = unshown.unwrap_err();
        assert!(unshown.starts_with("the admin was deactivated, and it wasn't shown"), "{unshown}");
        assert!(deactivated(&client).await);
    }

    #[tokio::test]
    async fn admin_remove_passkeys_refuses_migrations_to_run_and_says_where_it_wasnt_shown() {
        let (_test_database, database, sessions, client) = setup().await;
        create(&database, &sessions, &mut Writes(Vec::new())).await.unwrap();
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
        let indexes = blind_index::testing::indexes();
        let email = features::admins::Email::try_from("admin@example.com".to_owned()).unwrap();
        let host =
            database::queries::admin_users::Host::try_from("scaffold-7d9f8b6c4-x2k8q".to_owned())
                .unwrap();
        let live = "SELECT count(*) FROM admin_user_passkeys WHERE removed_at IS NULL";
        let latest = "DELETE FROM __diesel_schema_migrations
                      WHERE version = (SELECT max(version) FROM __diesel_schema_migrations)
                      RETURNING version";
        let version: String = client.query_one(latest, &[]).await.unwrap().get(0);

        let mut closed = Closed;
        let refused = crate::commands::remove_passkeys(
            &database,
            &sessions,
            &indexes,
            &email,
            &host,
            &mut closed,
        );

        let refused = refused.await.unwrap_err();
        assert!(refused.contains("the database has migrations to run"), "{refused}");
        assert!(refused.contains(&version), "{refused}");
        assert_eq!(client.query_one(live, &[]).await.unwrap().get::<_, i64>(0), 1);
        let restore = "INSERT INTO __diesel_schema_migrations (version) VALUES ($1)";
        client.execute(restore, &[&version]).await.unwrap();
        let unshown = crate::commands::remove_passkeys(
            &database,
            &sessions,
            &indexes,
            &email,
            &host,
            &mut closed,
        );
        let unshown = unshown.await.unwrap_err();
        assert!(unshown.starts_with("the passkeys were removed, and it wasn't shown"), "{unshown}");
        assert_eq!(client.query_one(live, &[]).await.unwrap().get::<_, i64>(0), 0);
        let select = "SELECT removed_on_host::text FROM admin_user_passkeys";
        let on: String = client.query_one(select, &[]).await.unwrap().get(0);
        assert_eq!(on, "scaffold-7d9f8b6c4-x2k8q");
    }

    #[test]
    fn the_kernel_s_hostname_is_read_without_its_line_ending() {
        let read = std::fs::read_to_string(crate::commands::KERNEL_HOSTNAME).unwrap();

        let host = crate::commands::kernel_host().unwrap();

        assert_eq!(format!("{host}\n"), read);
    }

    fn parse(arguments: &[&str]) -> Result<crate::commands::Command, String> {
        crate::commands::Command::parse(arguments.iter().map(std::ffi::OsString::from))
    }

    #[test]
    fn no_arguments_serve_and_each_admin_command_takes_none() {
        assert_eq!(parse(&[]), Ok(crate::commands::Command::Serve));
        assert_eq!(parse(&["admin", "create"]), Ok(crate::commands::Command::AdminCreate));
        assert_eq!(parse(&["admin", "deactivate"]), Ok(crate::commands::Command::AdminDeactivate));
        assert_eq!(
            parse(&["admin", "remove-passkeys"]),
            Ok(crate::commands::Command::AdminRemovePasskeys)
        );
    }

    #[test]
    fn any_other_arguments_are_refused_with_the_usage() {
        let refused = [
            &["serve"][..],
            &["admin"],
            &["admin", "create", "admin@example.com"],
            &["admin", "create", "a@b", "c@d"],
            &["admin", "delete"],
            &["admin", "deactivate", "admin@example.com"],
            &["admin", "remove-passkeys", "admin@example.com"],
            &["admin", "remove_passkeys"],
            &["Admin", "create"],
            &["admin", "Deactivate"],
            &["--help"],
        ];
        for arguments in refused {
            assert_eq!(parse(arguments), Err(crate::commands::USAGE.to_owned()), "{arguments:?}");
        }
    }

    fn read_email(input: &[u8]) -> Result<String, String> {
        crate::commands::read_email(input).map(|email| email.as_str().to_owned())
    }

    #[test]
    fn the_email_is_the_first_line_of_stdin_without_its_line_ending() {
        let longest = format!("{}@b", "a".repeat(features::admins::EMAIL_BYTES_MAX - "@b".len()));
        for input in ["admin@example.com\n", "admin@example.com", "admin@example.com\nc@d\n"] {
            assert_eq!(read_email(input.as_bytes()), Ok("admin@example.com".to_owned()));
        }
        assert_eq!(read_email(format!("{longest}\n").as_bytes()), Ok(longest));
    }

    #[test]
    fn stdin_with_no_email_or_one_that_isnt_one_is_refused_without_it() {
        let longer =
            format!("{}@b", "a".repeat(features::admins::EMAIL_BYTES_MAX + 1 - "@b".len()));
        let refused = [
            (&b""[..], crate::commands::NO_EMAIL.to_owned()),
            (b"\n", crate::commands::NO_EMAIL.to_owned()),
            (
                b"someone at example.com\n",
                "an email is of printable ASCII, with no space".to_owned(),
            ),
            (b"admin@example.com\r\n", "an email is of printable ASCII, with no space".to_owned()),
            (
                b"admin\xff@example.com\n",
                "an email is of printable ASCII, with no space".to_owned(),
            ),
            (
                longer.as_bytes(),
                format!("an email is at most {} bytes", features::admins::EMAIL_BYTES_MAX),
            ),
        ];
        for (input, said) in refused {
            let refused = read_email(input).unwrap_err();
            assert!(refused.ends_with(&said), "{input:?}: {refused}");
            assert!(!refused.contains("example.com"), "{input:?}: {refused}");
        }
        let endless = "a".repeat(10 * features::admins::EMAIL_BYTES_MAX);
        let refused = read_email(endless.as_bytes()).unwrap_err();
        assert!(refused.ends_with("bytes"), "{refused}");
    }

    #[cfg(unix)]
    #[test]
    fn an_argument_that_isnt_utf_8_is_refused() {
        use std::os::unix::ffi::OsStringExt as _;

        let arguments =
            [std::ffi::OsString::from("admin"), std::ffi::OsString::from_vec(vec![0xff])];
        assert_eq!(
            crate::commands::Command::parse(arguments),
            Err(format!("not UTF-8: {}", crate::commands::USAGE))
        );
    }
}
