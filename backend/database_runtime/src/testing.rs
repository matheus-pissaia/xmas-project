use std::error::Error as _;

const TEMPLATE_PREFIX: &str = "test_template_";
const TEMPLATE_HASH_LENGTH: usize = 32;

const CLONE_PREFIX: &str = "test_clone_";

const SERVER_DATABASE: &str = "postgres";

const EMPTY_TEMPLATE: &str = "template0";

pub struct TestDatabase {
    url: String,
    parsed: crate::Url,

    _owner: (
        tokio_postgres::Client,
        tokio_postgres::Connection<tokio_postgres::Socket, tokio_postgres::tls::NoTlsStream>,
    ),
}

impl TestDatabase {
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    #[must_use]
    pub fn database_url(&self) -> &crate::Url {
        &self.parsed
    }
}

pub async fn test_database() -> TestDatabase {
    clone(Source::Migrated).await
}

pub async fn empty_test_database() -> TestDatabase {
    clone(Source::Empty).await
}

pub fn pool(
    url: &str,
    connections_max: std::num::NonZeroU16,
    wait_timeout: crate::WaitTimeout,
) -> Result<crate::Pool, crate::BuildError> {
    let url: crate::Url = url.parse()?;
    let (database, _close) = crate::Database::build_with_budgeting(
        &url,
        crate::PoolOptions::new("test", connections_max, wait_timeout),
        crate::Budgeting::WhenScoped,
    );
    Ok(database.pool())
}

pub fn pool_with_clock(
    url: &str,
    connections_max: std::num::NonZeroU16,
    wait_timeout: crate::WaitTimeout,
    clock: std::sync::Arc<crate::Clock>,
) -> Result<crate::Pool, crate::BuildError> {
    let url: crate::Url = url.parse()?;
    let (database, _close) = crate::Database::build_with_clock(
        &url,
        crate::PoolOptions::new("test", connections_max, wait_timeout),
        clock,
        crate::Budgeting::WhenScoped,
    );
    Ok(database.pool())
}

#[must_use]
pub fn transaction_at(at: time::OffsetDateTime) -> crate::TransactionAt {
    crate::TransactionAt::new(at)
}

const SWITCHER_ADMINS: &str = "
    INSERT INTO admin_users (public_id, created_at, email, email_blind_index, created_on_host)
    SELECT ('01a1bb07-9a00-7e5f-8a6b-00000000c00' || n)::uuid, '2026-11-08 12:00:00+00',
      decode(rpad('0001', 66, '0'), 'hex'), decode('0003' || repeat('c' || n, 32), 'hex'),
      'scaffold-7d9f8b6c4-x2k8q'
    FROM generate_series(1, 2) AS n ORDER BY n;
    INSERT INTO admin_user_passwords (admin_user_id, source, password_hash, set_at)
    SELECT id, 'issued',
      '$argon2id$v=19$m=65536,t=3,p=4$BwcHBwcHBwcHBwcHBwcHBw$'
        || 'IxQ8XQNLJVfIQnKB3y93POS66vFs3QMdfISZvazHzuo',
      created_at
    FROM admin_users WHERE public_id::text LIKE '01a1bb07-9a00-7e5f-8a6b-00000000c00_';
    INSERT INTO admin_user_permissions (admin_user_id, method, granted_at)
    SELECT id, '/scaffold.admin.v1.AdminService/GrantPermission', created_at
    FROM admin_users WHERE public_id = '01a1bb07-9a00-7e5f-8a6b-00000000c001';
    BEGIN;
    INSERT INTO admin_user_auth_attempts (admin_user_id, kind, method, outcome, client_address, at)
    SELECT id, 'grant_permission', 'password', 'succeeded', '203.0.113.7',
      '2026-11-08 12:01:00+00'
    FROM admin_users WHERE public_id = '01a1bb07-9a00-7e5f-8a6b-00000000c001';
    INSERT INTO admin_user_permissions (
      admin_user_id, method, granted_at, granted_by_admin_user_id
    )
    SELECT switcher.id, '/scaffold.admin.v1.AdminService/SetCronEnabled',
      '2026-11-08 12:01:00+00', root.id
    FROM admin_users AS switcher, admin_users AS root
    WHERE switcher.public_id = '01a1bb07-9a00-7e5f-8a6b-00000000c002'
      AND root.public_id = '01a1bb07-9a00-7e5f-8a6b-00000000c001';
    COMMIT";

const SWITCH_ON: &str = "
    INSERT INTO crons (key, enabled, changed_at, changed_by_admin_user_id)
    SELECT $1::text, TRUE, now(), id
    FROM admin_users WHERE public_id = '01a1bb07-9a00-7e5f-8a6b-00000000c002'
    ON CONFLICT (key) DO UPDATE
      SET enabled = TRUE, changed_at = EXCLUDED.changed_at,
        changed_by_admin_user_id = EXCLUDED.changed_by_admin_user_id
      WHERE NOT crons.enabled";

const SWITCH_OFF: &str = "
    UPDATE crons SET enabled = FALSE, changed_at = now(), changed_by_admin_user_id = (
      SELECT id FROM admin_users WHERE public_id = '01a1bb07-9a00-7e5f-8a6b-00000000c002'
    )
    WHERE key = $1::text AND enabled";

pub struct Switcher {
    client: tokio_postgres::Client,
}

impl Switcher {
    pub async fn new(url: &str) -> Result<Self, tokio_postgres::Error> {
        let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls).await?;
        tokio::spawn(connection);
        client.batch_execute("SET default_transaction_isolation = 'read committed'").await?;
        client.batch_execute(SWITCHER_ADMINS).await?;
        Ok(Self { client })
    }

    pub async fn switch(&self, key: &str, enabled: bool) -> Result<(), tokio_postgres::Error> {
        let switch = if enabled { SWITCH_ON } else { SWITCH_OFF };
        let switched = self.client.execute(switch, &[&key]).await?;
        assert_eq!(switched, 1, "{key} switched to {enabled}");
        Ok(())
    }

    pub async fn on(&self, keys: &[&str]) -> Result<(), tokio_postgres::Error> {
        for key in keys {
            self.switch(key, true).await?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Source {
    Migrated,
    Empty,
}

#[expect(clippy::panic, reason = "a panic is how a test reports a failure")]
async fn clone(source: Source) -> TestDatabase {
    #[expect(
        clippy::disallowed_methods,
        reason = "the tests' template, which `dev test` sets, and not a setting of the process"
    )]
    let url = std::env::var("DATABASE_URL");
    let result = match url {
        Ok(url) => clone_template(&url, source).await,
        Err(_) => Err(Error::Unset),
    };
    result.unwrap_or_else(|error| panic!("{error}"))
}

#[derive(Debug)]
enum Error {
    Unset,
    NotATestDatabase { name: Option<String> },
    NoCloneUrl { name: String },
    NotASocket,
    OwnerEnded,
    Postgres(tokio_postgres::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unset => {
                write!(formatter, "DATABASE_URL isn't set to a URL: run the tests with dev test")
            },
            Self::NotATestDatabase { name } => {
                let name = name.as_deref().unwrap_or("no database");
                write!(
                    formatter,
                    "tests commit, so they run only on a template built for them, and \
                     DATABASE_URL names {name}: run the tests with dev test, which sets it"
                )
            },
            Self::NoCloneUrl { name } => write!(
                formatter,
                "DATABASE_URL names {name}, but in a way that a clone's name can't take the place \
                 of, so a clone's URL would still reach the template: run the tests with dev \
                 test, which sets it"
            ),
            Self::NotASocket => write!(
                formatter,
                "tests commit, so they run only on the cluster that dev test starts, which \
                 listens only on a socket, and DATABASE_URL reaches its server some other way: \
                 run the tests with dev test, which sets it"
            ),
            Self::OwnerEnded => write!(
                formatter,
                "the session that would own a test's database ended before the database was made"
            ),
            Self::Postgres(error) => match error.source() {
                Some(source) => write!(formatter, "{error}: {source}"),
                None => write!(formatter, "{error}"),
            },
        }
    }
}

impl From<tokio_postgres::Error> for Error {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Postgres(error)
    }
}

async fn clone_template(url: &str, source: Source) -> Result<TestDatabase, Error> {
    let template = Template::parse(url)?;

    let (owner, mut connection) = template.server.connect(tokio_postgres::NoTls).await?;
    let made = async {
        let id: i32 = owner.query_one("SELECT pg_backend_pid()", &[]).await?.try_get(0)?;
        owner.execute("SELECT pg_advisory_lock($1)", &[&i64::from(id)]).await?;

        sweep(&owner).await?;

        let clone = clone_name(id);
        assert_eq!(clone_id(&clone), Some(id), "{clone}");
        let template_name = match source {
            Source::Migrated => {
                assert!(is_template_name(&template.name), "{}", template.name);
                &template.name
            },
            Source::Empty => EMPTY_TEMPLATE,
        };
        owner
            .batch_execute(&format!(
                "CREATE DATABASE {clone} TEMPLATE {template_name} STRATEGY FILE_COPY"
            ))
            .await?;

        let url = template.url_of(&clone);
        let reached = url.parse::<tokio_postgres::Config>().ok();
        assert_eq!(
            reached.as_ref().and_then(tokio_postgres::Config::get_dbname),
            Some(clone.as_str()),
            "{clone}"
        );

        Ok::<_, Error>(url)
    };
    let url = tokio::select! {
        made = made => made?,
        ended = &mut connection => {
            return Err(ended.map_or_else(Error::Postgres, |()| Error::OwnerEnded));
        },
    };

    let parsed = url.parse().unwrap_or_else(|error| unreachable!("a test clone's URL: {error}"));
    Ok(TestDatabase { url, parsed, _owner: (owner, connection) })
}

async fn sweep(owner: &tokio_postgres::Client) -> Result<(), Error> {
    let clones = owner
        .query(
            "SELECT datname::text FROM pg_database WHERE starts_with(datname::text, $1)
             LIMIT 2 * current_setting('max_connections')::int",
            &[&CLONE_PREFIX],
        )
        .await?;

    for row in clones {
        let name: &str = row.try_get(0)?;
        let Some(id) = clone_id(name) else {
            continue;
        };
        let key = i64::from(id);

        let free: bool =
            owner.query_one("SELECT pg_try_advisory_lock($1)", &[&key]).await?.try_get(0)?;
        if free {
            let clone = clone_name(id);
            owner.batch_execute(&format!("DROP DATABASE IF EXISTS {clone} WITH (FORCE)")).await?;

            let unlocked: bool =
                owner.query_one("SELECT pg_advisory_unlock($1)", &[&key]).await?.try_get(0)?;
            assert!(unlocked, "{clone}");
        }
    }

    Ok(())
}

fn clone_name(id: i32) -> String {
    format!("{CLONE_PREFIX}{id}")
}

fn clone_id(name: &str) -> Option<i32> {
    name.strip_prefix(CLONE_PREFIX)?
        .parse()
        .ok()
        .filter(|id| *id > 0)
        .filter(|id| clone_name(*id) == name)
}

struct Template<'url> {
    name: String,
    url_before_name: &'url str,
    url_after_name: &'url str,
    server: tokio_postgres::Config,
}

impl<'url> Template<'url> {
    fn parse(url: &'url str) -> Result<Self, Error> {
        let mut server: tokio_postgres::Config =
            url.parse().map_err(|_| Error::NotATestDatabase { name: None })?;
        let Some(name) = server.get_dbname().map(str::to_owned) else {
            return Err(Error::NotATestDatabase { name: None });
        };

        if !is_template_name(&name) {
            return Err(Error::NotATestDatabase { name: Some(name) });
        }
        let split = url.split_once(&format!("/{name}")).filter(|(before, after)| {
            let probe = clone_name(0);
            let config = format!("{before}/{probe}{after}").parse::<tokio_postgres::Config>();
            config.is_ok_and(|config| config.get_dbname() == Some(probe.as_str()))
        });
        let Some((url_before_name, url_after_name)) = split else {
            return Err(Error::NoCloneUrl { name });
        };

        let reaches_only_a_socket = if server.get_hostaddrs().is_empty() {
            let hosts = server.get_hosts();
            !hosts.is_empty()
                && hosts.iter().all(|host| matches!(host, tokio_postgres::config::Host::Unix(_)))
        } else {
            false
        };
        if !reaches_only_a_socket {
            return Err(Error::NotASocket);
        }

        server.dbname(SERVER_DATABASE);
        Ok(Self { name, url_before_name, url_after_name, server })
    }

    fn url_of(&self, database: &str) -> String {
        format!("{}/{database}{}", self.url_before_name, self.url_after_name)
    }
}

fn is_template_name(name: &str) -> bool {
    name.strip_prefix(TEMPLATE_PREFIX).is_some_and(|hash| {
        hash.len() == TEMPLATE_HASH_LENGTH
            && hash.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

#[cfg(test)]
mod tests {
    const HASH: &str = "0123456789abcdef0123456789abcdef";

    fn template_name() -> String {
        format!("test_template_{HASH}")
    }

    fn refusal(url: &str) -> crate::testing::Error {
        match crate::testing::Template::parse(url) {
            Err(error) => error,
            Ok(_) => panic!("{url} wasn't refused"),
        }
    }

    fn name_refused(url: &str) -> Option<String> {
        match refusal(url) {
            crate::testing::Error::NotATestDatabase { name } => name,
            other => panic!("{url} was refused some other way: {other}"),
        }
    }

    fn clone_url_refused(url: &str) -> String {
        match refusal(url) {
            crate::testing::Error::NoCloneUrl { name } => name,
            other => panic!("{url} was refused some other way: {other}"),
        }
    }

    #[test]
    fn takes_what_up_prints() {
        let name = template_name();
        let url = format!("postgres://postgres@%2Fdev%2Fshm%2Fx:5432/{name}?connect_timeout=10");

        let template = crate::testing::Template::parse(&url).unwrap();

        assert_eq!(template.name, name);
        assert_eq!(template.server.get_dbname(), Some(crate::testing::SERVER_DATABASE));
        assert_eq!(
            template.url_of("test_clone_7"),
            "postgres://postgres@%2Fdev%2Fshm%2Fx:5432/test_clone_7?connect_timeout=10",
        );
    }

    #[test]
    fn refuses_what_names_another_database() {
        let dev = "postgres://postgres:secret@127.0.0.1:17527/scaffold?connect_timeout=10";
        assert_eq!(name_refused(dev).as_deref(), Some("scaffold"));
        assert_eq!(name_refused("postgres://u@h/postgres").as_deref(), Some("postgres"));

        assert_eq!(name_refused("postgres://u@h/test_clone_7").as_deref(), Some("test_clone_7"));
        let building = format!("test_building_{HASH}");
        assert_eq!(name_refused(&format!("postgres://u@h/{building}")), Some(building));
    }

    #[test]
    fn refuses_what_only_looks_like_a_template() {
        for name in [
            "test_template_".to_owned(),
            format!("test_template_{}", &HASH[1..]),
            format!("test_template_{HASH}0"),
            format!("test_template_{}", HASH.to_uppercase()),
            format!("test_template_{}g", &HASH[1..]),
            format!("test_template_{}/", &HASH[1..]),
            format!("test_template_{}:", &HASH[1..]),
            format!("test_template_{}`", &HASH[1..]),
            format!("xtest_template_{HASH}"),
            HASH.to_owned(),
            format!("test_template_{}\"; DROP DATABASE scaffold; --", &HASH[1..]),
        ] {
            assert_eq!(name_refused(&format!("postgres://u@h/{name}?")).as_deref(), Some(&*name));
        }
    }

    #[test]
    fn refuses_a_url_that_says_the_name_some_other_way() {
        let name = template_name();

        let url = format!("postgres://u@h/scaffold?dbname={name}");
        assert_eq!(clone_url_refused(&url), name);
        let url = format!("postgres://u@h/{name}?dbname=scaffold");
        assert_eq!(name_refused(&url).as_deref(), Some("scaffold"));

        let url = format!("postgres://u@h/{name}?dbname={name}");
        assert_eq!(clone_url_refused(&url), name);
        let url = format!("postgres://u@h/{name}?db%6Eame={name}");
        assert_eq!(clone_url_refused(&url), name);

        let url = format!("host=h user=u dbname={name}");
        assert_eq!(clone_url_refused(&url), name);
        let url = format!("host=h user=u options=/{name} dbname={name}");
        assert_eq!(clone_url_refused(&url), name);

        let url = format!("postgres://u:/{name}@h/{name}");
        assert_eq!(clone_url_refused(&url), name);
    }

    #[test]
    fn refuses_a_url_that_reaches_its_server_other_than_through_a_socket() {
        let name = template_name();
        for url in [
            format!("postgres://postgres@127.0.0.1:5432/{name}"),
            format!("postgres://postgres@%2Ftmp/{name}?hostaddr=127.0.0.1"),
            format!("postgres://postgres@%2Ftmp,127.0.0.1/{name}"),
            format!("postgres://postgres@%2Ftmp/{name}?host=127.0.0.1"),
            format!("postgres:///{name}"),
        ] {
            assert!(matches!(refusal(&url), crate::testing::Error::NotASocket), "{url}");
        }

        let url = format!("postgres://postgres@/{name}?host=%2Ftmp");
        assert_eq!(crate::testing::Template::parse(&url).unwrap().name, name);
    }

    #[test]
    fn a_clone_id_is_read_only_from_what_clone_name_writes() {
        assert_eq!(crate::testing::clone_id(&crate::testing::clone_name(7)), Some(7));
        assert_eq!(crate::testing::clone_id(&crate::testing::clone_name(i32::MAX)), Some(i32::MAX));
        for name in [
            "test_clone_007",
            "test_clone_+7",
            "test_clone_-7",
            "test_clone_0",
            "test_clone_",
            "test_clone_7x",
            "test_clone_2147483648",
            "xtest_clone_7",
        ] {
            assert_eq!(crate::testing::clone_id(name), None, "{name}");
        }
    }

    #[test]
    fn refuses_a_url_with_no_name_or_that_it_cannot_read() {
        assert_eq!(name_refused("postgres://u@h"), None);
        assert_eq!(name_refused("postgres://u@h/?connect_timeout=10"), None);
        assert_eq!(name_refused("not a url"), None);
        assert_eq!(name_refused("postgres://secret@h:not-a-port/scaffold"), None);
    }

    #[test]
    fn a_refusal_prints_no_password() {
        let name = template_name();
        let urls = [
            "postgres://postgres:secret@127.0.0.1:17527/scaffold?connect_timeout=10".to_owned(),
            "postgres://postgres:secret@127.0.0.1:not-a-port/scaffold".to_owned(),
            format!("postgres://postgres:secret@h/scaffold?dbname={name}"),
            format!("postgres://postgres:secret@127.0.0.1:17527/{name}"),
        ];
        for url in urls {
            let Err(error) = crate::testing::Template::parse(&url) else {
                panic!("{url} wasn't refused");
            };

            assert!(!error.to_string().contains("secret"), "{error}");
            assert!(!format!("{error:?}").contains("secret"), "{error:?}");
        }
    }

    #[tokio::test]
    async fn refuses_before_connecting() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = format!("postgres://postgres@127.0.0.1:{port}");

        let dev = format!("{server}/scaffold?connect_timeout=1");
        let dev = crate::testing::clone_template(&dev, crate::testing::Source::Migrated).await;
        let tcp = format!("{server}/{}?connect_timeout=1", template_name());
        let tcp = crate::testing::clone_template(&tcp, crate::testing::Source::Empty).await;

        assert!(matches!(dev, Err(crate::testing::Error::NotATestDatabase { .. })));
        assert!(matches!(tcp, Err(crate::testing::Error::NotASocket)));
        let accepted = listener.accept().map(|_| ()).map_err(|error| error.kind());
        assert_eq!(accepted, Err(std::io::ErrorKind::WouldBlock));
    }

    #[tokio::test]
    async fn a_sweep_removes_a_clone_that_it_can_lock() {
        let crate::testing::TestDatabase { url, parsed: _, _owner: (owner, connection) } =
            crate::testing::test_database().await;
        tokio::spawn(connection);

        crate::testing::sweep(&owner).await.unwrap();

        let error = tokio_postgres::connect(&url, tokio_postgres::NoTls).await.err().unwrap();
        assert_eq!(error.code(), Some(&tokio_postgres::error::SqlState::INVALID_CATALOG_NAME));
    }

    const LOCK_WAIT: &str = "1s";

    #[test]
    fn a_database_outlives_the_runtime_that_made_it() {
        let test_database = runtime().block_on(crate::testing::test_database());

        runtime().block_on(async {
            #[expect(clippy::disallowed_methods, reason = "the template that `database` clones")]
            let url = std::env::var("DATABASE_URL").unwrap();
            let (waiter, connection) = crate::testing::Template::parse(&url)
                .unwrap()
                .server
                .connect(tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(connection);

            let clone: tokio_postgres::Config = test_database.url().parse().unwrap();
            let id = crate::testing::clone_id(clone.get_dbname().unwrap()).unwrap();
            waiter.batch_execute(&format!("SET lock_timeout = '{LOCK_WAIT}'")).await.unwrap();
            let locked = waiter.execute("SELECT pg_advisory_lock($1)", &[&i64::from(id)]).await;

            assert_eq!(
                locked.unwrap_err().code(),
                Some(&tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE)
            );
        });
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }
}
