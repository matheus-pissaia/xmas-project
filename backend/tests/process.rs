use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;
#[path = "process/admin.rs"]
mod admin;
#[path = "process/booted.rs"]
mod booted;
#[path = "process/collector.rs"]
mod collector;
#[path = "process/leader.rs"]
mod leader;
#[path = "process/shutdown.rs"]
mod shutdown;
#[path = "process/telemetry.rs"]
mod telemetry;
#[path = "process/watch.rs"]
mod watch;

#[expect(
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    dead_code,
    reason = "it is generated, and this calls the one method of it that a test needs"
)]
mod proto {
    tonic::include_proto!("scaffold.v1");
}

#[expect(
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    dead_code,
    reason = "it is generated, and this calls the methods of it that a test needs"
)]
mod admin_proto {
    tonic::include_proto!("scaffold.admin.v1");
}

const WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(30);

const NO_DATABASE: &str = "postgres://scaffold@127.0.0.1:1/scaffold";

const BYTES_MAX: usize = 65535;

const LOG: (&str, &str) = ("RUST_LOG", "info");
const VERSION: (&str, &str) = ("SERVICE_VERSION", "test");
const SENSITIVE: (&str, &str) =
    ("CIPHER_KEY_SENSITIVE", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
const REGULAR: (&str, &str) =
    ("CIPHER_KEY_REGULAR", "HxwdHB0bGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgE=");
const TOTP: (&str, &str) = ("CIPHER_KEY_TOTP", "VFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFQ=");
const ADMIN_LOG: (&str, &str) =
    ("CIPHER_KEY_ADMIN_LOG", "TExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEw=");
const BLIND_INDEX: (&str, &str) = (
    "BLIND_INDEX_KEY",
    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==",
);
const ADMIN_SOCKET: (&str, &str) = ("ADMIN_GRPC_SOCKET", "127.0.0.1:0");
const ADMIN_SLOTS: (&str, &str) = ("ADMIN_HASHER_SLOTS", "1");
const ERROR_FLOOR: (&str, &str) = ("ADMIN_ERROR_FLOOR_MILLIS", "1");
const TRUSTED: (&str, &str) = ("TRUSTED_PROXIES", "none");
const RELYING_PARTY_ID: (&str, &str) = ("WEBAUTHN_RELYING_PARTY_ID", "localhost");
const ORIGIN: (&str, &str) = ("WEBAUTHN_ORIGIN", "http://localhost");
const DRAIN: (&str, &str) = ("DRAIN_SECONDS", "0");
const MIGRATE_WAIT: (&str, &str) = ("MIGRATE_WAIT_SECONDS", "60");

async fn hold(
    database_url: &str,
    lock: database_runtime::lock::Lock,
) -> database_runtime::lock::Held {
    let url: database_runtime::Url = database_url.parse().unwrap();
    let (sessions, _close) = database_runtime::Sessions::new(&url);
    sessions.acquire(lock).await.unwrap()
}

#[tokio::test]
async fn serves_on_each_socket_until_sigterm() {
    let (grpc_address, rest_address) = free_addresses();
    let (admin_address, _) = free_addresses();
    let test_database = database::testing::test_database().await;

    let directory = directory("serves_on_each_socket_until_sigterm");
    let mut server = binary(
        &directory,
        &[
            ("GRPC_SOCKET", &grpc_address.to_string()),
            ("REST_SOCKET", &rest_address.to_string()),
            ("ADMIN_GRPC_SOCKET", &admin_address.to_string()),
            ADMIN_SLOTS,
            ERROR_FLOOR,
            TRUSTED,
            RELYING_PARTY_ID,
            ORIGIN,
            ("DATABASE_URL", test_database.url()),
            SENSITIVE,
            REGULAR,
            TOTP,
            ADMIN_LOG,
            BLIND_INDEX,
            LOG,
            VERSION,
            DRAIN,
            MIGRATE_WAIT,
        ],
    )
    .spawn()
    .unwrap();

    let channel = connect(&mut server, grpc_address).await;
    let mut services = list_services(channel.clone()).await;
    services.sort_unstable();
    assert_eq!(
        services,
        [
            "grpc.health.v1.Health",
            "grpc.reflection.v1.ServerReflection",
            "scaffold.v1.SamplesService",
            "scaffold.v1.ScaffoldService",
        ],
    );

    let health = tonic_health::pb::health_client::HealthClient::new(channel)
        .check(tonic_health::pb::HealthCheckRequest {
            service: "scaffold.v1.ScaffoldService".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(health.status(), tonic_health::pb::health_check_response::ServingStatus::Serving);

    let response = get_healthz(rest_address).await;
    assert!(response.starts_with("HTTP/1.1 204 No Content\r\n"), "{response}");

    let admin = connect(&mut server, admin_address).await;
    let mut services = list_services(admin.clone()).await;
    services.sort_unstable();
    assert_eq!(
        services,
        [
            "grpc.health.v1.Health",
            "grpc.reflection.v1.ServerReflection",
            "scaffold.admin.v1.AdminService",
        ],
    );
    let health = tonic_health::pb::health_client::HealthClient::new(admin)
        .check(tonic_health::pb::HealthCheckRequest {
            service: "scaffold.admin.v1.AdminService".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(health.status(), tonic_health::pb::health_check_response::ServingStatus::Serving);

    terminate(&mut server).await;
}

#[tokio::test]
async fn reads_the_settings_files_in_its_working_directory() {
    let (grpc_address, rest_address) = free_addresses();
    let directory = directory("reads_the_settings_files_in_its_working_directory");
    let base = format!(
        "GRPC_SOCKET={grpc_address}\nREST_SOCKET=127.0.0.1:1\nADMIN_GRPC_SOCKET=127.0.0.1:0\n\
         ADMIN_HASHER_SLOTS=1\nADMIN_ERROR_FLOOR_MILLIS=1\nTRUSTED_PROXIES=none\n\
         WEBAUTHN_RELYING_PARTY_ID=localhost\n\
         WEBAUTHN_ORIGIN=http://localhost\n{}",
        others()
    );
    std::fs::write(directory.join(".env"), base).unwrap();
    std::fs::write(directory.join(".env.override"), format!("REST_SOCKET={rest_address}\n"))
        .unwrap();

    let test_database = database::testing::test_database().await;
    let mut server = binary(&directory, &[("DATABASE_URL", test_database.url())]).spawn().unwrap();

    connect(&mut server, grpc_address).await;
    let response = get_healthz(rest_address).await;
    assert!(response.starts_with("HTTP/1.1 204 No Content\r\n"), "{response}");

    terminate(&mut server).await;
}

struct Refused {
    name: &'static str,
    base: Option<String>,
    over: Option<&'static str>,
    environment: &'static [(&'static str, &'static str)],
    error: &'static str,
}

const DATABASE: &[(&str, &str)] = &[("DATABASE_URL", NO_DATABASE)];

#[tokio::test]
async fn a_wrong_setting_stops_the_boot_and_is_named() {
    let refusals: [Refused; 26] = [
        Refused {
            name: "missing",
            base: Some(settings()),
            over: None,
            environment: &[],
            error: "DATABASE_URL: not set",
        },
        Refused {
            name: "empty",
            base: Some(settings()),
            over: None,
            environment: &[("DATABASE_URL", "")],
            error: "DATABASE_URL: empty",
        },
        Refused {
            name: "no_host",
            base: Some(settings()),
            over: None,
            environment: &[("DATABASE_URL", "dbname=scaffold")],
            error: "DATABASE_URL: the database URL names no host, so every connection would fail",
        },
        Refused {
            name: "key_not_base64",
            base: Some(settings().replace(SENSITIVE.1, "hunter2")),
            over: None,
            environment: DATABASE,
            error: "CIPHER_KEY_SENSITIVE: not base64 of the standard alphabet, padded",
        },
        Refused {
            name: "key_length",
            base: Some(settings().replace(REGULAR.1, &format!("{}hunter2AA==", "A".repeat(33)))),
            over: None,
            environment: DATABASE,
            error: "CIPHER_KEY_REGULAR: 31 bytes, where a key is 32",
        },
        Refused {
            name: "same_keys",
            base: Some(settings().replace(REGULAR.1, SENSITIVE.1)),
            over: None,
            environment: DATABASE,
            error: "CIPHER_KEY_SENSITIVE, CIPHER_KEY_REGULAR: one key for Sensitive and Regular, \
                        where each class has its own",
        },
        Refused {
            name: "blind_index_key_not_base64",
            base: Some(settings().replace(&format!("{}={}\n", BLIND_INDEX.0, BLIND_INDEX.1), "")),
            over: None,
            environment: &[("DATABASE_URL", NO_DATABASE), ("BLIND_INDEX_KEY", "hunter2")],
            error: "BLIND_INDEX_KEY: not base64 of the standard alphabet, padded",
        },
        Refused {
            name: "blind_index_key_length",
            base: Some(settings().replace(BLIND_INDEX.1, &format!("{}hunter2", "A".repeat(77)))),
            over: None,
            environment: DATABASE,
            error: "BLIND_INDEX_KEY: 63 bytes, where a key is 64",
        },
        Refused {
            name: "tracked_key",
            base: Some(settings().replace(&format!("{}={}\n", SENSITIVE.0, SENSITIVE.1), "")),
            over: None,
            environment: &[
                ("DATABASE_URL", NO_DATABASE),
                ("CIPHER_KEY_SENSITIVE", "XnmfzTlR+QK/vA9cgEemHIUmRaWLYeb8P7EJqUqv0Ps="),
            ],
            error: "CIPHER_KEY_SENSITIVE: the public key that .env tracks, where a deployment sets \
                        its own",
        },
        Refused {
            name: "bad",
            base: Some("GRPC_SOCKET=localhost\n".to_owned()),
            over: None,
            environment: DATABASE,
            error: "GRPC_SOCKET=localhost: invalid socket address syntax",
        },
        Refused {
            name: "not_in_base",
            base: Some(settings()),
            over: Some("GRPC_SOKCET=127.0.0.1:3\n"),
            environment: DATABASE,
            error: ".env.override: GRPC_SOKCET: not in .env",
        },
        Refused {
            name: "read_by_nothing",
            base: Some(format!("{}DB_POOL=10\n", settings())),
            over: None,
            environment: DATABASE,
            error: ".env: DB_POOL: read by nothing",
        },
        Refused {
            name: "set_twice",
            base: Some(settings()),
            over: None,
            environment: &[("REST_SOCKET", "127.0.0.1:3"), ("DATABASE_URL", NO_DATABASE)],
            error: "REST_SOCKET: set in .env and in the process environment",
        },
        Refused {
            name: "unparsed",
            base: Some("GRPC_SOCKET = 127.0.0.1:1\n".to_owned()),
            over: None,
            environment: DATABASE,
            error: ".env:1: a key is A-Z, 0-9 and _, and doesn't start with a digit",
        },
        Refused {
            name: "drain_past_max",
            base: Some(settings().replace("DRAIN_SECONDS=0", "DRAIN_SECONDS=5")),
            over: None,
            environment: DATABASE,
            error: "DRAIN_SECONDS=5: at most 4, so that what is in flight has 16s to finish within \
                        the shutdown's 25s",
        },
        Refused {
            name: "error_floor_past_max",
            base: Some(
                settings()
                    .replace("ADMIN_ERROR_FLOOR_MILLIS=1\n", "ADMIN_ERROR_FLOOR_MILLIS=5001\n"),
            ),
            over: None,
            environment: DATABASE,
            error: "ADMIN_ERROR_FLOOR_MILLIS=5001: at most 5000, so that a held error \
                    finishes within a shutdown",
        },
        Refused {
            name: "drain_not_seconds",
            base: Some(settings().replace("DRAIN_SECONDS=0", "DRAIN_SECONDS=2s")),
            over: None,
            environment: DATABASE,
            error: "DRAIN_SECONDS=2s: a whole number of seconds",
        },
        Refused {
            name: "migrate_wait_zero",
            base: Some(settings().replace("MIGRATE_WAIT_SECONDS=60", "MIGRATE_WAIT_SECONDS=0")),
            over: None,
            environment: DATABASE,
            error: "MIGRATE_WAIT_SECONDS=0: at least 1, so that the lock can be waited for",
        },
        Refused {
            name: "trusted_proxies_host_bits",
            base: Some(settings().replace("TRUSTED_PROXIES=none", "TRUSTED_PROXIES=10.0.0.1/8")),
            over: None,
            environment: DATABASE,
            error: "TRUSTED_PROXIES=10.0.0.1/8: 10.0.0.1/8 sets bits past its prefix: name its \
                        first address",
        },
        Refused {
            name: "protocol",
            base: Some(format!("{}OTEL_EXPORTER_OTLP_PROTOCOL=grpc\n", settings())),
            over: None,
            environment: DATABASE,
            error: "OTEL_EXPORTER_OTLP_PROTOCOL=grpc: the exporter speaks only http/protobuf",
        },
        Refused {
            name: "endpoint_credential",
            base: Some(format!(
                "{}OTEL_EXPORTER_OTLP_ENDPOINT=http://user:hunter2@alloy:4318\n",
                settings()
            )),
            over: None,
            environment: DATABASE,
            error: "OTEL_EXPORTER_OTLP_ENDPOINT: a credential goes in OTEL_EXPORTER_OTLP_HEADERS",
        },
        Refused {
            name: "signal_headers",
            base: Some(settings()),
            over: None,
            environment: &[
                ("DATABASE_URL", NO_DATABASE),
                ("OTEL_EXPORTER_OTLP_METRICS_HEADERS", "authorization=Basic%20hunter2"),
            ],
            error: "OTEL_EXPORTER_OTLP_METRICS_HEADERS: every signal's headers are \
                        OTEL_EXPORTER_OTLP_HEADERS",
        },
        Refused {
            name: "logs_endpoint_unused",
            base: Some(format!(
                "{}OTEL_LOGS_EXPORTER=none\nOTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://loki/otlp\n",
                settings()
            )),
            over: None,
            environment: DATABASE,
            error: "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT: set, and OTEL_LOGS_EXPORTER=none sends no \
                        logs",
        },
        Refused {
            name: "log_filter",
            base: Some(settings().replace("RUST_LOG=info", "RUST_LOG=info,scaffold=loud")),
            over: None,
            environment: DATABASE,
            error: "RUST_LOG=info,scaffold=loud: error parsing level filter: expected one of \
                        \\\"off\\\", \\\"error\\\", \\\"warn\\\", \\\"info\\\", \\\"debug\\\", \
                        \\\"trace\\\", or a number 0-5",
        },
        Refused {
            name: "at_the_most",
            base: Some(padded(BYTES_MAX)),
            over: None,
            environment: &[],
            error: "DATABASE_URL: not set",
        },
        Refused {
            name: "too_long",
            base: Some(padded(BYTES_MAX + 1)),
            over: None,
            environment: DATABASE,
            error: ".env: over 65535 bytes",
        },
    ];
    for Refused { name, base, over, environment, error } in refusals {
        let directory = directory(&format!("a_wrong_setting_stops_the_boot_and_is_named_{name}"));
        if let Some(base) = base {
            std::fs::write(directory.join(".env"), base).unwrap();
        }
        if let Some(over) = over {
            std::fs::write(directory.join(".env.override"), over).unwrap();
        }

        let stderr = refused(&directory, environment).await;
        assert_eq!(stderr, format!("Error: \"{error}\"\n"), "{name}");
    }
}

fn sockets() -> String {
    "GRPC_SOCKET=127.0.0.1:1\nREST_SOCKET=127.0.0.1:2\nADMIN_GRPC_SOCKET=127.0.0.1:3\n\
     ADMIN_HASHER_SLOTS=1\nADMIN_ERROR_FLOOR_MILLIS=1\nTRUSTED_PROXIES=none\n\
     WEBAUTHN_RELYING_PARTY_ID=localhost\nWEBAUTHN_ORIGIN=http://localhost\n"
        .to_owned()
}

fn others() -> String {
    [SENSITIVE, REGULAR, TOTP, ADMIN_LOG, BLIND_INDEX, LOG, VERSION, DRAIN, MIGRATE_WAIT]
        .map(|(key, value)| format!("{key}={value}\n"))
        .concat()
}

fn settings() -> String {
    format!("{}{}", sockets(), others())
}

fn padded(bytes: usize) -> String {
    let sockets = sockets();
    let comment = "x".repeat(bytes - sockets.len() - "#\n".len());
    let text = format!("{sockets}#{comment}\n");
    assert_eq!(text.len(), bytes);
    text
}

#[tokio::test]
async fn a_settings_file_that_cant_be_opened_stops_the_boot() {
    let directory = directory("a_settings_file_that_cant_be_opened_stops_the_boot");
    std::fs::write(directory.join(".env"), sockets()).unwrap();
    let link = directory.join(".env.override");
    std::os::unix::fs::symlink(".env.override", &link).unwrap();
    let opened = std::fs::File::open(&link).unwrap_err();

    let stderr = refused(&directory, &[("DATABASE_URL", NO_DATABASE)]).await;
    assert_eq!(stderr, format!("Error: \".env.override: {opened}\"\n"));
}

async fn refused(directory: &std::path::Path, environment: &[(&str, &str)]) -> String {
    let output = binary(directory, environment).output();
    let output = tokio::time::timeout(WAIT_MAX, output).await.unwrap().unwrap();
    assert!(!output.status.success(), "{}", output.status);
    String::from_utf8(output.stderr).unwrap()
}

fn free_addresses() -> (std::net::SocketAddr, std::net::SocketAddr) {
    let free = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (grpc, rest) = (free(), free());
    (grpc.local_addr().unwrap(), rest.local_addr().unwrap())
}

fn directory(name: &str) -> std::path::PathBuf {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    match std::fs::remove_dir_all(&path) {
        Ok(()) => {},
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
        Err(error) => panic!("{}: {error}", path.display()),
    }
    std::fs::create_dir(&path).unwrap();
    path
}

fn binary(directory: &std::path::Path, environment: &[(&str, &str)]) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_scaffold"));
    command.current_dir(directory).env_clear().envs(environment.iter().copied()).kill_on_drop(true);
    command
}

#[tokio::test]
async fn a_key_other_than_the_databases_stops_the_boot() {
    let test_database = database::testing::test_database().await;
    let first =
        booted::Booted::start("a_key_other_than_the_databases_first", test_database.url(), &[]);
    first.await.terminate().await.well();

    let other = [("CIPHER_KEY_SENSITIVE", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")];
    let name = "a_key_other_than_the_databases";
    let ended = booted::Booted::refused(name, test_database.url(), &other).await;

    assert_eq!(ended.stderr, "");
    let said = "CIPHER_KEY_SENSITIVE: not the key that the database's values are sealed under";
    assert!(ended.stdout.contains(said), "{}", ended.stdout);
    assert!(!ended.stdout.contains(other[0].1), "{}", ended.stdout);
}

#[tokio::test]
async fn an_undersized_database_stops_the_boot_before_migrating() {
    let test_database = database::testing::empty_test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    client
        .batch_execute(
            "DO $$ BEGIN
               EXECUTE format('ALTER DATABASE %I CONNECTION LIMIT 10', current_database());
             END $$",
        )
        .await
        .unwrap();

    let name = "an_undersized_database_stops_the_boot_before_migrating";
    let ended = booted::Booted::refused(name, test_database.url(), &[]).await;

    assert_eq!(ended.stderr, "");
    assert!(ended.stdout.contains("the database allows 10 connections"), "{}", ended.stdout);
    assert!(!ended.stdout.contains(" migrated "), "{}", ended.stdout);
    let migrations: Option<String> = client
        .query_one("SELECT to_regclass('__diesel_schema_migrations')::text", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(migrations, None);
}

#[tokio::test]
async fn a_socket_that_cant_be_bound_stops_the_boot_and_is_logged() {
    for variable in ["GRPC_SOCKET", "REST_SOCKET", "ADMIN_GRPC_SOCKET"] {
        let collector = collector::Collector::start().await;
        let endpoint = collector.endpoint();
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let held_address = held.local_addr().unwrap().to_string();
        let free = || free_addresses().0.to_string();
        let address = |of: &str| if of == variable { held_address.clone() } else { free() };
        let directory = directory(&format!("a_socket_that_cant_be_bound_{variable}"));
        let test_database = database::testing::test_database().await;
        let (grpc, rest, admin) =
            (address("GRPC_SOCKET"), address("REST_SOCKET"), address("ADMIN_GRPC_SOCKET"));
        let environment = [
            ("GRPC_SOCKET", grpc.as_str()),
            ("REST_SOCKET", rest.as_str()),
            ("ADMIN_GRPC_SOCKET", admin.as_str()),
            ADMIN_SLOTS,
            ERROR_FLOOR,
            TRUSTED,
            RELYING_PARTY_ID,
            ORIGIN,
            ("DATABASE_URL", test_database.url()),
            SENSITIVE,
            REGULAR,
            TOTP,
            ADMIN_LOG,
            BLIND_INDEX,
            LOG,
            VERSION,
            DRAIN,
            MIGRATE_WAIT,
            ("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str()),
        ];

        let output = binary(&directory, &environment).output();
        let output = tokio::time::timeout(WAIT_MAX, output).await.unwrap().unwrap();
        assert_eq!(output.status.code(), Some(1), "{variable}: {}", output.status);
        assert_eq!(String::from_utf8(output.stderr).unwrap(), "", "{variable}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let error = line_of(&stdout, &format!("stopped error={variable}={held_address}: "));
        assert!(error.contains(" ERROR "), "{error}");
        assert!(!stdout.contains("no time left to flush the telemetry"), "{variable}: {stdout}");
        let logs = collector.logs();
        let stopped = logs.iter().filter(|(_, record)| collector::body(record) == "stopped");
        assert_eq!(stopped.count(), 1, "{variable}: {logs:?}");
        drop(held);
    }
}

fn line_of<'text>(text: &'text str, part: &str) -> &'text str {
    let lines: Vec<_> = text.lines().filter(|line| line.contains(part)).collect();
    assert_eq!(lines.len(), 1, "{part}: {text}");
    lines[0]
}

async fn terminate(server: &mut tokio::process::Child) {
    let pid = server.id().unwrap().to_string();
    let kill_status =
        tokio::process::Command::new("kill").args(["-TERM", &pid]).status().await.unwrap();
    assert!(kill_status.success());

    let exit_status = tokio::time::timeout(WAIT_MAX, server.wait()).await.unwrap().unwrap();
    assert!(exit_status.success(), "{exit_status}");
}

async fn connect(
    server: &mut tokio::process::Child,
    grpc_address: std::net::SocketAddr,
) -> tonic::transport::Channel {
    let endpoint =
        tonic::transport::Endpoint::from_shared(format!("http://{grpc_address}")).unwrap();
    let connected = tokio::time::timeout(WAIT_MAX, async {
        loop {
            if let Ok(channel) = endpoint.connect().await {
                return channel;
            }
            if let Some(status) = server.try_wait().unwrap() {
                panic!("the server exited before it served, {status}");
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    connected.await.unwrap()
}

async fn list_services(channel: tonic::transport::Channel) -> Vec<String> {
    let request = tonic_reflection::pb::v1::ServerReflectionRequest {
        host: String::new(),
        message_request: Some(
            tonic_reflection::pb::v1::server_reflection_request::MessageRequest::ListServices(
                String::new(),
            ),
        ),
    };
    let response =
        tonic_reflection::pb::v1::server_reflection_client::ServerReflectionClient::new(channel)
            .server_reflection_info(tokio_stream::once(request))
            .await
            .unwrap()
            .into_inner()
            .message()
            .await
            .unwrap()
            .unwrap();
    let Some(
        tonic_reflection::pb::v1::server_reflection_response::MessageResponse::ListServicesResponse(
            list,
        ),
    ) = response.message_response
    else {
        panic!("{:?}", response.message_response);
    };
    list.service.into_iter().map(|service| service.name).collect()
}

async fn get_healthz(rest_address: std::net::SocketAddr) -> String {
    let mut stream = tokio::net::TcpStream::connect(rest_address).await.unwrap();
    let request = b"GET /healthz HTTP/1.1\r\nHost: scaffold\r\nConnection: close\r\n\r\n";
    stream.write_all(request).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(WAIT_MAX, stream.read_to_string(&mut response)).await.unwrap().unwrap();
    response
}
