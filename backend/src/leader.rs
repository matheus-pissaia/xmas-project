const RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(5);

pub(crate) async fn lead(
    samples_database: database_runtime::Database,
    outbox_database: database_runtime::Database,
    sessions: database_runtime::Sessions,
    outbox_addresses: Vec<scaffold::outbox::Address>,
    draining: stop::Draining,
    stop: stop::Stop,
) -> Result<(), stop::Error> {
    let acquired = 'acquire: loop {
        let acquired = tokio::select! {
            biased;
            () = draining.begun() => break 'acquire std::ops::ControlFlow::Break(()),
            acquired = sessions.acquire(database_runtime::lock::Lock::Leader) => acquired,
        };
        match acquired {
            Ok(held) => break 'acquire std::ops::ControlFlow::Continue(held),
            Err(error) => {
                let retry_seconds = RETRY_AFTER.as_secs();
                tracing::warn!(%error, retry_seconds, "no wait for the leader's lock");
            },
        }
        tokio::select! {
            biased;
            () = draining.begun() => break 'acquire std::ops::ControlFlow::Break(()),
            () = tokio::time::sleep(RETRY_AFTER) => {},
        }
    };
    let std::ops::ControlFlow::Continue(mut held) = acquired else {
        assert!(draining.has_begun(), "the wait for the leader's lock ends at the drain alone");
        stop.closed().await;
        return Ok(());
    };
    tracing::info!("leading");

    let mut tasks = stop::Tasks::new();
    tasks.spawn("samples gauge", |stop| async move {
        samples_gauge(samples_database, stop).await;
        Ok(())
    });
    tasks.spawn("outbox gauge", |stop| async move {
        scaffold::outbox::gauge(outbox_database, outbox_addresses, stop).await;
        Ok(())
    });
    let cut_short = tokio::select! {
        () = stop.closed() => None,
        failure = tasks.failure() => Some(failure.to_string()),
        lost = held.lost() => Some(lost.to_string()),
    };
    let waited =
        tasks.stop().wait(tokio::time::Instant::now() + crate::shutdown::LEADER_WAIT).await;
    let failures: Vec<String> = match waited {
        Ok(()) => {
            tracing::info!("the leader's tasks stopped, so its lock goes");
            Vec::new()
        },
        Err(failures) => {
            tracing::warn!("not every task of the leader's stopped well, and its lock goes");
            failures.iter().map(ToString::to_string).collect()
        },
    };
    drop(held);

    let errors: Vec<String> = cut_short.into_iter().chain(failures).collect();
    if errors.is_empty() { Ok(()) } else { Err(errors.join("; ").into()) }
}

async fn samples_gauge(database: database_runtime::Database, stop: stop::Stop) {
    let gauge = opentelemetry::global::meter(env!("CARGO_PKG_NAME"))
        .u64_gauge("scaffold.samples")
        .with_unit("{sample}")
        .with_description("The samples that the database holds, by state, from the leader alone")
        .build();
    loop {
        let read = database::within(
            database::Budget::of(1),
            database.read(async |connection| {
                database::queries::samples::count_by_state(connection).await
            }),
        );
        let counted = tokio::select! {
            () = stop.closed() => return,
            counted = read => counted,
        };
        match counted {
            Ok(database::queries::samples::Counts { active, archived }) => {
                gauge.record(active, &[opentelemetry::KeyValue::new("sample.state", "active")]);
                gauge.record(archived, &[opentelemetry::KeyValue::new("sample.state", "archived")]);
            },
            Err(error) => tracing::warn!(%error, "the samples weren't counted"),
        }
        tokio::select! {
            () = stop.closed() => return,
            () = tokio::time::sleep(telemetry::METRICS_INTERVAL) => {},
        }
    }
}
