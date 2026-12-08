mod commands;
mod databases;
mod environment;
mod keys;
mod leader;
mod migrate;
#[cfg(test)]
#[expect(
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    dead_code,
    reason = "it is generated, and the tests call the clients"
)]
mod proto {
    tonic::include_proto!("scaffold.v1");

    pub(crate) mod admin {
        tonic::include_proto!("scaffold.admin.v1");
    }
}
mod serve;
mod shutdown;
#[cfg(test)]
mod testing;

const _: () =
    assert!(scaffold::cron::FINISHED_WITHIN.as_secs() < crate::shutdown::WAIT_MIN.as_secs());

const _: () =
    assert!(scaffold::outbox::FINISHED_WITHIN.as_nanos() < crate::shutdown::WAIT_MIN.as_nanos());

const _: () = assert!(telemetry::EXPORT_TIMEOUT.as_nanos() < crate::shutdown::FLUSH_MAX.as_nanos());

#[tokio::main]
async fn main() -> Result<std::process::ExitCode, Box<dyn std::error::Error>> {
    let command = crate::commands::Command::parse(std::env::args_os().skip(1))?;
    let settings = crate::environment::Settings::read()?;
    match command {
        crate::commands::Command::Serve => serve(settings).await,
        crate::commands::Command::AdminCreate => {
            crate::commands::admin_create(settings).await?;
            Ok(std::process::ExitCode::SUCCESS)
        },
        crate::commands::Command::AdminDeactivate => {
            crate::commands::admin_deactivate(settings).await?;
            Ok(std::process::ExitCode::SUCCESS)
        },
        crate::commands::Command::AdminRemovePasskeys => {
            crate::commands::admin_remove_passkeys(settings).await?;
            Ok(std::process::ExitCode::SUCCESS)
        },
    }
}

async fn serve(
    settings: crate::environment::Settings,
) -> Result<std::process::ExitCode, Box<dyn std::error::Error>> {
    let crate::environment::Settings {
        grpc_socket,
        rest_socket,
        admin_grpc_socket,
        admin_hasher_slots,
        admin_error_floor,
        trusted_proxies,
        relying_party,
        database_url,
        cipher,
        indexes,
        drain_window,
        migrate_wait,
        telemetry,
    } = settings;
    let (cipher, indexes) = (std::sync::Arc::new(cipher), std::sync::Arc::new(indexes));
    let schedule = scaffold::cron::Schedule::new(scaffold::crons::CRONS)
        .map_err(|error| format!("crons: {error}"))?;
    let schedule = std::sync::Arc::new(schedule);
    let outbox = scaffold::outbox::Outbox::new(scaffold::messages::HANDLERS)
        .map_err(|error| format!("outbox: {error}"))?;

    let databases = crate::databases::Databases::build(database_url.expose());
    drop(database_url);

    let telemetry = telemetry::init(telemetry)?;
    let mut watches = scaffold::watch::Builder::new();
    let sample_watch = watches.hub::<features::samples::Archival>();
    let watches = watches.build();
    let admin = handlers::grpc::admin::AdminState {
        database: databases.admin.pool(),
        cipher: std::sync::Arc::clone(&cipher),
        indexes: std::sync::Arc::clone(&indexes),
        hasher: std::sync::Arc::new(password::Hasher::new(admin_hasher_slots)),
        error_floor: admin_error_floor,
        trusted_proxies: std::sync::Arc::new(trusted_proxies),
        relying_party: std::sync::Arc::new(relying_party),
        schedule: std::sync::Arc::clone(&schedule),
    };
    let state = handlers::state::AppState {
        database: databases.public.pool(),
        cipher,
        indexes,
        sample_watch,
    };
    let ran = 'ran: {
        let failed = |error: &dyn std::fmt::Display| {
            stopped(error);
            Ran::Failed { flush_by: tokio::time::Instant::now() + crate::shutdown::FLUSH_MAX }
        };

        let mut signals = match crate::shutdown::Signals::new() {
            Ok(signals) => signals,
            Err(error) => break 'ran failed(&format!("signals: {error}")),
        };
        let acquired = tokio::select! {
            biased;
            signal = signals.next() => {
                break 'ran failed(&format!("{} during the boot", signal.name()))
            },
            () = tokio::time::sleep(migrate_wait.get()) => {
                break 'ran failed(&format!(
                    "MIGRATE_WAIT_SECONDS={}: the migrations' lock was held for all of it",
                    migrate_wait.get().as_secs(),
                ))
            },
            acquired = databases.sessions.acquire(database_runtime::lock::Lock::Migrations) => {
                acquired
            },
        };
        let held = match acquired {
            Ok(held) => held,
            Err(error) => break 'ran failed(&format!("the migrations' lock: {error}")),
        };
        let capacity = tokio::select! {
            biased;
            signal = signals.next() => {
                break 'ran failed(&format!("{} during the boot", signal.name()))
            },
            capacity = crate::databases::check_capacity(&databases.sessions) => capacity,
        };
        if let Err(error) = capacity {
            break 'ran failed(&error);
        }
        let ran = match held.migrate().await {
            Ok(ran) => ran,
            Err(error) => break 'ran failed(&error),
        };
        for version in &ran {
            tracing::info!(%version, "migration run");
        }
        tracing::info!(count = ran.len(), "migrated");
        let checked = tokio::select! {
            biased;
            signal = signals.next() => {
                break 'ran failed(&format!("{} during the boot", signal.name()))
            },
            checked = keys::check(&databases.public, &*state.cipher, &state.indexes) => checked,
        };
        match checked {
            Ok(checked) => tracing::info!(?checked, "the keys are the database's"),
            Err(error) => break 'ran failed(&error),
        }
        let bind_all = async {
            let grpc = bind("gRPC", "GRPC_SOCKET", grpc_socket).await?;
            let rest = bind("REST", "REST_SOCKET", rest_socket).await?;
            let admin_grpc = bind("admin gRPC", "ADMIN_GRPC_SOCKET", admin_grpc_socket).await?;
            Ok::<_, Box<dyn std::error::Error>>((grpc, rest, admin_grpc))
        };
        let bound = tokio::select! {
            biased;
            signal = signals.next() => {
                break 'ran failed(&format!("{} during the boot", signal.name()))
            },
            bound = bind_all => bound,
        };
        let (grpc, rest, admin_grpc) = match bound {
            Ok(listeners) => listeners,
            Err(error) => break 'ran failed(&error),
        };

        let mut tasks = stop::Tasks::new();
        let (draining, drain) = stop::Draining::within(&tasks);
        let (grpc_state, grpc_draining) = (state.clone(), draining.clone());
        tasks.spawn("gRPC", |stop| serve::grpc(grpc, grpc_state, grpc_draining, stop.closed()));
        let admin_draining = draining.clone();
        tasks.spawn("admin gRPC", |stop| {
            serve::admin_grpc(admin_grpc, admin, admin_draining, stop.closed())
        });
        let (leader_samples, leader_outbox, leader_sessions, leader_draining) = (
            databases.public.clone(),
            databases.outbox.clone(),
            databases.sessions.clone(),
            draining.clone(),
        );
        let (cron_context, crons_draining) =
            (scaffold::cron::Context { database: databases.crons.clone() }, draining.clone());
        tasks.spawn("crons", |stop| {
            scaffold::cron::run(schedule, cron_context, crons_draining, stop)
        });
        let outbox_context = scaffold::outbox::Context { database: databases.outbox.clone() };
        let outbox_sessions = databases.sessions.clone();
        let outbox_addresses = outbox.addresses();
        tasks.spawn("outbox", |stop| {
            scaffold::outbox::run(outbox, outbox_context, outbox_sessions, stop)
        });
        let (watch_database, watch_sessions) =
            (databases.public.clone(), databases.sessions.clone());
        tasks.spawn("watch", |stop| {
            scaffold::watch::run(watches, watch_database, watch_sessions, stop)
        });
        tasks.spawn("REST", |stop| serve::rest(rest, state, draining, stop.closed()));
        tasks.spawn("leader", |stop| {
            leader::lead(
                leader_samples,
                leader_outbox,
                leader_sessions,
                outbox_addresses,
                leader_draining,
                stop,
            )
        });

        let signal = tokio::select! {
            signal = signals.next() => signal,
            failure = tasks.failure() => break 'ran failed(&failure),
        };
        let signalled = tokio::time::Instant::now();
        let flush_by = signalled + crate::shutdown::SHUTDOWN_MAX;
        let drain_seconds = drain_window.get().as_secs();
        tracing::info!(signal = signal.name(), drain_seconds, "draining");
        drop(drain);
        assert!(drain_window.get() <= crate::shutdown::DRAIN_MAX, "{:?}", drain_window.get());
        let window = tokio::select! {
            () = tokio::time::sleep(drain_window.get()) => Window::RanItsCourse,
            signal = signals.next() => break 'ran Ran::Interrupted(signal),
            failure = tasks.failure() => {
                stopped(&failure);
                Window::CutShort
            },
        };

        let stopping = tasks.stop();

        let waited = tokio::select! {
            waited = stopping.wait(signalled + crate::shutdown::FINISHED_BY) => waited,
            signal = signals.next() => break 'ran Ran::Interrupted(signal),
        };
        ended(window, waited, flush_by)
    };
    let (code, flush_by) = match ran {
        Ran::Stopped { flush_by } => (std::process::ExitCode::SUCCESS, flush_by),
        Ran::Failed { flush_by } => (std::process::ExitCode::FAILURE, flush_by),
        Ran::Interrupted(signal) => {
            tracing::error!(signal = signal.name(), "a second signal, so the process exits now");
            std::process::exit(1);
        },
    };

    databases.close();
    let within = flush_by.saturating_duration_since(tokio::time::Instant::now());
    if within.is_zero() {
        tracing::warn!("no time left to flush the telemetry");
    }
    let flushed = tokio::task::spawn_blocking(move || telemetry.shutdown(within)).await;
    match flushed {
        Ok(Ok(())) => {},
        Ok(Err(error)) => {
            tracing::warn!(target: telemetry::STDOUT_ALONE, %error, "telemetry left unexported");
        },
        Err(error) => {
            tracing::warn!(target: telemetry::STDOUT_ALONE, %error, "telemetry's shutdown failed");
        },
    }
    Ok(code)
}

enum Ran {
    Stopped { flush_by: tokio::time::Instant },
    Failed { flush_by: tokio::time::Instant },
    Interrupted(crate::shutdown::Signal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Window {
    RanItsCourse,
    CutShort,
}

fn ended(
    window: Window,
    waited: Result<(), stop::Failures>,
    flush_by: tokio::time::Instant,
) -> Ran {
    match waited {
        Ok(()) => match window {
            Window::RanItsCourse => Ran::Stopped { flush_by },
            Window::CutShort => Ran::Failed { flush_by },
        },
        Err(failures) => {
            for failure in failures.iter() {
                stopped(failure);
            }
            Ran::Failed { flush_by }
        },
    }
}

fn stopped(error: &dyn std::fmt::Display) {
    tracing::error!(%error, "stopped");
}

async fn bind(
    server: &str,
    variable: &str,
    address: std::net::SocketAddr,
) -> Result<tokio::net::TcpListener, Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|error| format!("{variable}={address}: {error}"))?;
    let bound = listener.local_addr().map_err(|error| format!("{variable}={address}: {error}"))?;
    tracing::info!(address = %bound, "{server} listening");
    Ok(listener)
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn the_run_stops_well_only_if_the_window_ran_its_course_and_every_task_finished() {
        let flush_by = tokio::time::Instant::now();

        let ran = crate::ended(crate::Window::RanItsCourse, Ok(()), flush_by);
        assert!(matches!(ran, crate::Ran::Stopped { flush_by: by } if by == flush_by));
        let ran = crate::ended(crate::Window::CutShort, Ok(()), flush_by);
        assert!(matches!(ran, crate::Ran::Failed { flush_by: by } if by == flush_by));
        for window in [crate::Window::RanItsCourse, crate::Window::CutShort] {
            let mut tasks = stop::Tasks::new();
            tasks.spawn("REST", |_| async { Err("refused".into()) });
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            let failures = tasks.stop().wait(deadline).await.unwrap_err();
            let ran = crate::ended(window, Err(failures), flush_by);
            assert!(
                matches!(ran, crate::Ran::Failed { flush_by: by } if by == flush_by),
                "{window:?}"
            );
        }
    }
}
