use tokio::io::AsyncWriteExt as _;

const DRAIN: std::time::Duration = std::time::Duration::from_secs(3);

const MARGIN: std::time::Duration = std::time::Duration::from_secs(2);

const UNREPORTED: [&str; 2] = ["grpc.health.v1.Health", "grpc.reflection.v1.ServerReflection"];

async fn until(what: &str, mut condition: impl AsyncFnMut() -> bool) {
    let held = tokio::time::timeout(crate::WAIT_MAX, async {
        while !condition().await {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    held.await.unwrap_or_else(|_| panic!("{what}, still not after {:?}", crate::WAIT_MAX));
}

async fn readyz(rest_address: std::net::SocketAddr) -> String {
    let response = crate::booted::rest(rest_address, "GET", "/readyz", &[], "").await;
    response.lines().next().unwrap().to_owned()
}

async fn health(
    channel: tonic::transport::Channel,
) -> Vec<tonic_health::pb::health_check_response::ServingStatus> {
    let mut services = crate::list_services(channel.clone()).await;
    services.retain(|service| !UNREPORTED.contains(&service.as_str()));
    let mut statuses = Vec::new();
    for service in [String::new()].into_iter().chain(services) {
        let request = tonic_health::pb::HealthCheckRequest { service };
        let response = tonic_health::pb::health_client::HealthClient::new(channel.clone())
            .check(request)
            .await
            .unwrap();
        statuses.push(response.into_inner().status());
    }
    statuses
}

const HELD_MAX: usize = 64;

async fn hung_collector() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut held = Vec::with_capacity(HELD_MAX);
        for _ in 0..HELD_MAX {
            let (stream, _) = listener.accept().await.unwrap();
            held.push(stream);
        }
        std::future::pending::<()>().await;
    });
    endpoint
}

async fn refuses(address: std::net::SocketAddr) -> bool {
    tokio::net::TcpStream::connect(address).await.is_err()
}

#[tokio::test]
async fn sigterm_on_an_idle_server_exits_0_within_the_drain_window() {
    let environment = [("DRAIN_SECONDS", "1")];
    let booted =
        crate::booted::Booted::start_on_its_own("sigterm_on_an_idle_server", &environment).await;

    let ended = booted.terminate().await;
    ended.well();
    let window = std::time::Duration::from_secs(1);
    assert!(ended.took >= window, "{:?}", ended.took);
    assert!(ended.took < window + MARGIN, "{:?}", ended.took);
    let draining = crate::line_of(&ended.stdout, " draining ");
    assert!(draining.contains("signal=\"SIGTERM\" drain_seconds=1"), "{draining}");
}

#[tokio::test]
async fn after_the_signal_health_and_readyz_say_not_ready_before_the_listeners_close() {
    let drain = DRAIN.as_secs().to_string();
    let environment = [("DRAIN_SECONDS", drain.as_str())];
    let mut booted =
        crate::booted::Booted::start_on_its_own("after_the_signal_not_ready", &environment).await;
    let (grpc_address, rest_address) = (booted.grpc_address, booted.rest_address);
    let channel = booted.channel().await;
    assert_eq!(
        health(channel.clone()).await,
        [tonic_health::pb::health_check_response::ServingStatus::Serving; 3]
    );
    assert_eq!(readyz(rest_address).await, "HTTP/1.1 200 OK");

    let signalled = booted.signal("TERM").await;
    let not_serving = async || {
        health(channel.clone()).await
            == [tonic_health::pb::health_check_response::ServingStatus::NotServing; 3]
    };
    until("gRPC's health not serving", not_serving).await;
    let not_ready = async || readyz(rest_address).await == "HTTP/1.1 503 Service Unavailable";
    until("/readyz not ready", not_ready).await;
    assert!(signalled.elapsed() + MARGIN < DRAIN, "{:?}", signalled.elapsed());
    assert!(!refuses(grpc_address).await);
    assert!(!refuses(rest_address).await);

    let ended = booted.ended(signalled).await;
    ended.well();
    assert!(ended.took >= DRAIN, "{:?}", ended.took);
}

#[tokio::test]
async fn each_watch_of_the_health_ends_at_the_stop_and_the_exit_is_0() {
    let window = std::time::Duration::from_secs(1);
    let environment = [("DRAIN_SECONDS", "1")];
    let mut booted =
        crate::booted::Booted::start_on_its_own("each_watch_of_the_health", &environment).await;
    let channel = booted.channel().await;
    let mut services = crate::list_services(channel.clone()).await;
    services.retain(|service| !UNREPORTED.contains(&service.as_str()));
    let mut watches = Vec::new();
    for service in [String::new()].into_iter().chain(services) {
        let request = tonic_health::pb::HealthCheckRequest { service: service.clone() };
        let watch = tonic_health::pb::health_client::HealthClient::new(channel.clone())
            .watch(request)
            .await
            .unwrap();
        let mut watch = watch.into_inner();
        let first = watch.message().await.unwrap().unwrap();
        assert_eq!(
            first.status(),
            tonic_health::pb::health_check_response::ServingStatus::Serving,
            "{service:?}"
        );
        watches.push((service, watch));
    }
    assert_eq!(watches.len(), 3);

    let signalled = booted.signal("TERM").await;
    for (service, watch) in &mut watches {
        let next = tokio::time::timeout(crate::WAIT_MAX, watch.message()).await.unwrap().unwrap();
        assert_eq!(
            next.unwrap().status(),
            tonic_health::pb::health_check_response::ServingStatus::NotServing,
            "{service:?}"
        );
    }
    for (service, watch) in &mut watches {
        let last = tokio::time::timeout(crate::WAIT_MAX, watch.message()).await.unwrap();
        assert!(matches!(last, Ok(None)), "{service:?}: {last:?}");
    }
    assert!(signalled.elapsed() >= window, "{:?}", signalled.elapsed());

    let ended = booted.ended(signalled).await;
    ended.well();
    assert!(ended.took < window + MARGIN, "{:?}", ended.took);
}

#[tokio::test]
async fn a_second_signal_during_the_drain_exits_non_zero_at_once() {
    let drain = DRAIN.as_secs().to_string();
    let endpoint = hung_collector().await;
    let environment =
        [("DRAIN_SECONDS", drain.as_str()), ("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str())];
    let booted =
        crate::booted::Booted::start_on_its_own("a_second_signal_during_the_drain", &environment)
            .await;
    let rest_address = booted.rest_address;

    let signalled = booted.signal("TERM").await;
    let draining = async || readyz(rest_address).await == "HTTP/1.1 503 Service Unavailable";
    until("draining", draining).await;
    let interrupted = booted.signal("INT").await;

    let ended = booted.ended(interrupted).await;
    assert_eq!(ended.status.code(), Some(1), "{}: {}", ended.status, ended.stdout);
    assert!(ended.took < MARGIN, "{:?}", ended.took);
    assert!(signalled.elapsed() < DRAIN, "{:?}", signalled.elapsed());
    let line = crate::line_of(&ended.stdout, "a second signal, so the process exits now");
    assert!(line.contains(" ERROR "), "{line}");
    assert!(line.contains("signal=\"SIGINT\""), "{line}");
}

#[tokio::test]
async fn a_second_signal_during_the_wait_exits_non_zero_at_once() {
    let booted =
        crate::booted::Booted::start_on_its_own("a_second_signal_during_the_wait", &[]).await;
    let (grpc_address, rest_address) = (booted.grpc_address, booted.rest_address);
    let mut silent = tokio::net::TcpStream::connect(grpc_address).await.unwrap();

    let signalled = booted.signal("TERM").await;
    until("gRPC's listener closed", async || refuses(grpc_address).await).await;
    until("REST's listener closed", async || refuses(rest_address).await).await;
    let interrupted = booted.signal("INT").await;

    let ended = booted.ended(interrupted).await;
    assert_eq!(ended.status.code(), Some(1), "{}: {}", ended.status, ended.stdout);
    assert!(ended.took < MARGIN, "{:?}", ended.took);
    assert!(signalled.elapsed() < crate::booted::FINISHED_BY, "{:?}", signalled.elapsed());
    let line = crate::line_of(&ended.stdout, "a second signal, so the process exits now");
    assert!(line.contains("signal=\"SIGINT\""), "{line}");
    silent.shutdown().await.unwrap();
}

async fn look(database_url: &str) -> tokio_postgres::Client {
    let (client, connection) =
        tokio_postgres::connect(database_url, tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    client
}

async fn waiting(client: &tokio_postgres::Client) -> i64 {
    let waiting = "SELECT count(*) FROM pg_stat_activity \
                   WHERE wait_event_type = 'Lock' AND datname = current_database()";
    client.query_one(waiting, &[]).await.unwrap().get(0)
}

async fn create(rest_address: std::net::SocketAddr, text: &str) -> String {
    let created = crate::booted::rest(
        rest_address,
        "POST",
        "/samples",
        &[],
        &crate::booted::sample_json(text),
    )
    .await;
    assert!(created.starts_with("HTTP/1.1 201 Created\r\n"), "{created}");
    let location = created.lines().find_map(|line| line.strip_prefix("location: ")).unwrap();
    location.strip_prefix("/samples/").unwrap().to_owned()
}

#[tokio::test]
async fn requests_in_flight_at_sigterm_finish_and_the_exit_is_0() {
    let test_database = database::testing::test_database().await;
    let mut booted =
        crate::booted::Booted::start("requests_in_flight_at_sigterm", test_database.url(), &[])
            .await;
    let (grpc_address, rest_address) = (booted.grpc_address, booted.rest_address);
    let by_rest = create(rest_address, "by-rest").await;
    let by_grpc = create(rest_address, "by-grpc").await;
    let (held, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    held.batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED").await.unwrap();
    for public_id in [&by_rest, &by_grpc] {
        let select =
            format!("SELECT FROM samples WHERE public_id = '{public_id}'::uuid FOR UPDATE");
        assert_eq!(held.execute(select.as_str(), &[]).await.unwrap(), 1);
    }
    let look = look(test_database.url()).await;

    let path = format!("/samples/{by_rest}/archive");
    let archived_by_rest =
        tokio::spawn(
            async move { crate::booted::rest(rest_address, "POST", &path, &[], "").await },
        );
    let mut samples =
        crate::proto::samples_service_client::SamplesServiceClient::new(booted.channel().await);
    let request = crate::proto::ArchiveSampleRequest { public_id: by_grpc.clone() };
    let archived_by_grpc = tokio::spawn(async move { samples.archive_sample(request).await });
    until("both in flight", async || waiting(&look).await == 2).await;

    let signalled = booted.signal("TERM").await;
    until("gRPC's listener closed", async || refuses(grpc_address).await).await;
    until("REST's listener closed", async || refuses(rest_address).await).await;
    assert_eq!(waiting(&look).await, 2, "both are still in flight at the stop");
    held.batch_execute("ROLLBACK").await.unwrap();

    let archived = archived_by_rest.await.unwrap();
    assert!(archived.starts_with("HTTP/1.1 200 OK\r\n"), "{archived}");
    assert!(archived.contains(&format!("\"public_id\":\"{by_rest}\"")), "{archived}");
    let archived = archived_by_grpc.await.unwrap().unwrap().into_inner().sample.unwrap();
    assert_eq!(archived.public_id, by_grpc);
    assert!(matches!(archived.archival, Some(crate::proto::sample::Archival::Archived(_))));
    booted.ended(signalled).await.well();
}

#[tokio::test]
async fn a_task_stuck_past_the_deadline_is_named_and_the_exit_is_non_zero() {
    let collector = crate::collector::Collector::start().await;
    let endpoint = collector.endpoint();
    let environment = [("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str())];
    let mut booted =
        crate::booted::Booted::start_on_its_own("a_task_stuck_past_the_deadline", &environment)
            .await;
    let mut silent = tokio::net::TcpStream::connect(booted.grpc_address).await.unwrap();
    let statuses = health(booted.channel().await).await;
    assert!(
        statuses.iter().all(
            |status| *status == tonic_health::pb::health_check_response::ServingStatus::Serving
        ),
        "{statuses:?}"
    );

    let ended = booted.terminate().await;
    assert_eq!(ended.status.code(), Some(1), "{}: {}", ended.status, ended.stdout);
    assert!(ended.took >= crate::booted::FINISHED_BY, "{:?}", ended.took);
    assert!(ended.took < crate::booted::SHUTDOWN_MAX, "{:?}", ended.took);
    let line = crate::line_of(&ended.stdout, "stopped error=still running at the deadline: gRPC");
    assert!(line.contains(" ERROR "), "{line}");
    assert!(line.ends_with(": gRPC"), "{line}");
    assert_eq!(ended.stderr, "");
    let logs = collector.logs();
    let stopped = logs.iter().filter(|(_, record)| crate::collector::body(record) == "stopped");
    assert_eq!(stopped.count(), 1, "{logs:?}");
    silent.shutdown().await.unwrap();
}

async fn sessions(client: &tokio_postgres::Client) -> i64 {
    let others = "SELECT count(*) FROM pg_stat_activity \
                  WHERE datname = current_database() AND pid <> pg_backend_pid() \
                  AND pid NOT IN (SELECT pid FROM pg_locks WHERE locktype = 'advisory')";
    client.query_one(others, &[]).await.unwrap().get(0)
}

#[tokio::test]
async fn the_pool_closes_before_the_telemetry_is_flushed() {
    let endpoint = hung_collector().await;
    let test_database = database::testing::test_database().await;
    let environment = [("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str())];
    let mut booted =
        crate::booted::Booted::start("the_pool_closes_before", test_database.url(), &environment)
            .await;
    create(booted.rest_address, "a").await;
    let client = look(test_database.url()).await;
    assert_ne!(sessions(&client).await, 0);

    let signalled = booted.signal("TERM").await;
    until("the pool's sessions ended", async || sessions(&client).await == 0).await;
    assert!(booted.runs(), "exited after {:?}", signalled.elapsed());

    booted.ended(signalled).await.well();
}
