const WAIT_BUCKETS: [f64; 14] =
    [0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0];

const OPERATION_BUCKETS: [f64; 9] = [0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 10.0];

#[derive(Clone)]
pub(crate) struct Recorder {
    made: std::sync::Arc<std::sync::OnceLock<Metrics>>,
    pool: diesel_async::pooled_connection::deadpool::Pool<diesel_async::AsyncPgConnection>,
    pool_name: opentelemetry::KeyValue,
}

impl Recorder {
    pub(crate) fn new(
        pool: diesel_async::pooled_connection::deadpool::Pool<diesel_async::AsyncPgConnection>,
        pool_name: crate::PoolName,
    ) -> Self {
        let pool_name =
            opentelemetry::KeyValue::new("db.client.connection.pool.name", pool_name.get());
        Self { made: std::sync::Arc::new(std::sync::OnceLock::new()), pool, pool_name }
    }

    pub(crate) fn get(&self) -> &Metrics {
        self.made.get_or_init(|| {
            let meter = opentelemetry::global::meter("database");
            let serialization_failures = meter
                .u64_counter("db.transaction.serialization_failures")
                .with_description("Attempts at a transaction that the server couldn't serialize")
                .with_unit("{attempt}")
                .build();
            let exhausted = meter
                .u64_counter("db.transaction.exhausted")
                .with_description(
                    "Transactions that gave up after their last attempt failed to serialize",
                )
                .with_unit("{transaction}")
                .build();
            let wait_time = meter
                .f64_histogram("db.client.connection.wait_time")
                .with_description("How long taking a connection from the pool took")
                .with_unit("s")
                .with_boundaries(WAIT_BUCKETS.to_vec())
                .build();
            let operation_duration = meter
                .f64_histogram("db.client.operation.duration")
                .with_description("How long each statement took, from its sending to its answer")
                .with_unit("s")
                .with_boundaries(OPERATION_BUCKETS.to_vec())
                .build();
            let observed = self.pool.clone();
            let named = self.pool_name.clone();
            let connections = meter
                .i64_observable_up_down_counter("db.client.connection.count")
                .with_description("The connections that the pool holds, by whether each is in use")
                .with_unit("{connection}")
                .with_callback(move |observer| {
                    let status = observed.status();
                    assert!(status.size <= status.max_size, "{status:?}");
                    assert!(status.available <= status.size, "{status:?}");
                    let idle = status.available;
                    let used = status.size - idle;
                    for (state, count) in [("used", used), ("idle", idle)] {
                        #[expect(
                            clippy::expect_used,
                            reason = "at most the pool's size, a few dozen"
                        )]
                        let count = i64::try_from(count).expect("a pool's connections fit an i64");
                        let state =
                            opentelemetry::KeyValue::new("db.client.connection.state", state);
                        observer.observe(count, &[state, named.clone()]);
                    }
                })
                .build();
            Metrics {
                serialization_failures,
                exhausted,
                wait_time,
                operation_duration,
                _connections: connections,
                pool_name: self.pool_name.clone(),
            }
        })
    }
}

pub struct Metrics {
    serialization_failures: opentelemetry::metrics::Counter<u64>,
    exhausted: opentelemetry::metrics::Counter<u64>,
    wait_time: opentelemetry::metrics::Histogram<f64>,
    operation_duration: opentelemetry::metrics::Histogram<f64>,
    _connections: opentelemetry::metrics::ObservableUpDownCounter<i64>,
    pool_name: opentelemetry::KeyValue,
}

impl Metrics {
    pub(crate) fn serialization_failure<M: crate::transaction::Mode>(&self) {
        self.serialization_failures.add(1, &[mode_attribute::<M>()]);
    }

    pub(crate) fn exhausted<M: crate::transaction::Mode>(&self) {
        self.exhausted.add(1, &[mode_attribute::<M>()]);
    }

    pub(crate) fn waited(&self, seconds: f64) {
        self.wait_time.record(seconds, std::slice::from_ref(&self.pool_name));
    }

    pub(crate) fn operation(
        &self,
        call: crate::call::Call,
        seconds: f64,
        failure: Option<crate::call::ErrorType>,
    ) {
        let mut labels = vec![
            opentelemetry::KeyValue::new("db.system.name", "postgresql"),
            opentelemetry::KeyValue::new("db.operation.name", call.operation().name()),
        ];
        labels.extend(call.attributes(failure));
        self.operation_duration.record(seconds, &labels);
    }
}

fn mode_attribute<M: crate::transaction::Mode>() -> opentelemetry::KeyValue {
    opentelemetry::KeyValue::new("db.transaction.mode", M::NAME)
}
