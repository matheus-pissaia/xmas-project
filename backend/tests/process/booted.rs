use tokio::io::AsyncBufReadExt as _;
use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;

pub const SHUTDOWN_MAX: std::time::Duration = std::time::Duration::from_secs(25);

pub const FINISHED_BY: std::time::Duration = std::time::Duration::from_secs(20);

pub const VERSION: &str = "1.2.3-test";

pub const SAMPLE_SECRET: &str = "the-secret-of-a-sample";

pub const SAMPLE_NOTE: &str = "the-note-of-a-sample";

pub struct Booted {
    child: tokio::process::Child,
    _test_database: Option<database::testing::TestDatabase>,
    pub grpc_address: std::net::SocketAddr,
    pub rest_address: std::net::SocketAddr,
    pub admin_address: std::net::SocketAddr,
    lines: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    stdout: tokio::task::JoinHandle<String>,
    stderr: tokio::task::JoinHandle<String>,
}

pub struct Ended {
    pub status: std::process::ExitStatus,
    pub took: std::time::Duration,
    pub stdout: String,
    pub stderr: String,
}

impl Booted {
    pub async fn start(name: &str, database_url: &str, environment: &[(&str, &str)]) -> Self {
        let mut command = command(name, database_url, environment);
        let mut child = command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let (bound, addresses) = tokio::sync::oneshot::channel();
        let lines: std::sync::Arc<std::sync::Mutex<Vec<String>>> = std::sync::Arc::default();
        let (pipe, lines_so_far) = (child.stdout.take().unwrap(), std::sync::Arc::clone(&lines));
        let stdout = tokio::spawn(async move {
            let mut lines = tokio::io::BufReader::new(pipe).lines();
            let (mut grpc, mut rest, mut admin, mut bound) = (None, None, None, Some(bound));
            let mut text = String::new();
            while let Some(line) = lines.next_line().await.unwrap() {
                let address = |server: &str| {
                    let (before, after) = line.split_once(" listening address=")?;
                    let named = before.strip_suffix(server)?;
                    (named.ends_with(' ') && !named.ends_with(" admin ")).then_some(())?;
                    after.split_whitespace().next()?.parse::<std::net::SocketAddr>().ok()
                };
                grpc = grpc.or_else(|| address("gRPC"));
                rest = rest.or_else(|| address("REST"));
                admin = admin.or_else(|| address("admin gRPC"));
                if let (Some(grpc), Some(rest), Some(admin)) = (grpc, rest, admin)
                    && let Some(bound) = bound.take()
                {
                    let _gone = bound.send(Addresses { grpc, rest, admin });
                }
                text.push_str(&line);
                text.push('\n');
                lines_so_far.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(line);
            }
            text
        });
        let mut pipe = child.stderr.take().unwrap();
        let stderr = tokio::spawn(async move {
            let mut text = String::new();
            pipe.read_to_string(&mut text).await.unwrap();
            text
        });
        let Ok(Addresses { grpc: grpc_address, rest: rest_address, admin: admin_address }) =
            tokio::time::timeout(crate::WAIT_MAX, addresses).await.unwrap()
        else {
            let status = child.wait().await.unwrap();
            let (stdout, stderr) = (stdout.await.unwrap(), stderr.await.unwrap());
            panic!("exited before every server listened, {status}: {stdout}{stderr}");
        };
        crate::connect(&mut child, grpc_address).await;
        Self {
            child,
            _test_database: None,
            grpc_address,
            rest_address,
            admin_address,
            lines,
            stdout,
            stderr,
        }
    }

    pub async fn refused(name: &str, database_url: &str, environment: &[(&str, &str)]) -> Ended {
        let started = tokio::time::Instant::now();
        let output = tokio::time::timeout(
            crate::WAIT_MAX,
            command(name, database_url, environment).output(),
        )
        .await;
        let output = output.unwrap().unwrap();
        let took = started.elapsed();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{}: {stdout}{stderr}", output.status);
        assert!(!stdout.contains(" listening "), "{stdout}");
        Ended { status: output.status, took, stdout, stderr }
    }

    pub async fn start_on_its_own(name: &str, environment: &[(&str, &str)]) -> Self {
        let test_database = database::testing::test_database().await;
        let booted = Self::start(name, test_database.url(), environment).await;
        Self { _test_database: Some(test_database), ..booted }
    }

    pub async fn line(&self, text: &str) -> String {
        let waited = tokio::time::timeout(crate::WAIT_MAX, async {
            loop {
                if let Some(line) = self.lines().into_iter().find(|line| line.contains(text)) {
                    return line;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        });
        let lines = self.lines().join("\n");
        waited.await.unwrap_or_else(|_| panic!("no line with {text:?} in:\n{lines}"))
    }

    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    pub async fn channel(&mut self) -> tonic::transport::Channel {
        crate::connect(&mut self.child, self.grpc_address).await
    }

    pub fn runs(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    pub async fn signal(&self, signal: &str) -> tokio::time::Instant {
        let pid = self.child.id().unwrap().to_string();
        let sent = tokio::time::Instant::now();
        let kill_status =
            tokio::process::Command::new("kill").args([&format!("-{signal}"), &pid]).status().await;
        assert!(kill_status.unwrap().success());
        sent
    }

    pub async fn terminate(self) -> Ended {
        let signalled = self.signal("TERM").await;
        self.ended(signalled).await
    }

    pub async fn ended(mut self, since: tokio::time::Instant) -> Ended {
        let status =
            tokio::time::timeout(crate::WAIT_MAX, self.child.wait()).await.unwrap().unwrap();
        let took = since.elapsed();
        let stdout = self.stdout.await.unwrap();
        let stderr = self.stderr.await.unwrap();
        Ended { status, took, stdout, stderr }
    }
}

impl Ended {
    pub fn well(&self) {
        assert!(self.status.success(), "{}: {}{}", self.status, self.stdout, self.stderr);
        assert!(self.took < SHUTDOWN_MAX, "{:?}", self.took);
        assert_eq!(self.stderr, "");
    }
}

fn command(
    name: &str,
    database_url: &str,
    environment: &[(&str, &str)],
) -> tokio::process::Command {
    let mut all = vec![
        ("GRPC_SOCKET", "127.0.0.1:0"),
        ("REST_SOCKET", "127.0.0.1:0"),
        crate::ADMIN_SOCKET,
        crate::ADMIN_SLOTS,
        crate::ERROR_FLOOR,
        crate::TRUSTED,
        crate::RELYING_PARTY_ID,
        crate::ORIGIN,
        ("DATABASE_URL", database_url),
        crate::SENSITIVE,
        crate::REGULAR,
        crate::TOTP,
        crate::ADMIN_LOG,
        crate::BLIND_INDEX,
        ("SERVICE_VERSION", VERSION),
    ];
    for default in [crate::LOG, crate::DRAIN, crate::MIGRATE_WAIT] {
        if !environment.iter().any(|(key, _)| *key == default.0) {
            all.push(default);
        }
    }
    all.extend_from_slice(environment);
    crate::binary(&crate::directory(name), &all)
}

pub struct Addresses {
    grpc: std::net::SocketAddr,
    rest: std::net::SocketAddr,
    admin: std::net::SocketAddr,
}

pub async fn rest(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> String {
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: scaffold\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.extend([name, ": ", value, "\r\n"]);
    }
    if !body.is_empty() {
        request.push_str("Content-Type: application/json\r\n");
    }
    let length = body.len().to_string();
    request.extend(["Content-Length: ", &length, "\r\n\r\n", body]);

    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(crate::WAIT_MAX, stream.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

pub fn sample_json(text: &str) -> String {
    let values = [
        r#""non_empty_bytea":"AA==""#,
        r#""positive_smallint":1,"positive_integer":1,"positive_bigint":"1""#,
        r#""non_negative_smallint":0,"non_negative_integer":0,"non_negative_bigint":"0""#,
        r#""tautology":true,"uuidv7":"0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2b""#,
        &format!(r#""secret":"{SAMPLE_SECRET} of {text}""#),
        &format!(r#""note":"{SAMPLE_NOTE}""#),
    ];
    format!(r#"{{"non_empty_text":"{text}",{}}}"#, values.join(","))
}
