#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

use opentelemetry::trace::TracerProvider as _;
use tracing_subscriber::layer::SubscriberExt as _;

use database::Run as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

diesel::table! {
    items (id) {
        id -> Int4,
    }
}

#[diesel::expression::functions::declare_sql_function]
extern "SQL" {
    fn fail_with(sqlstate: diesel::sql_types::Text) -> diesel::sql_types::Integer;

    fn slow_one(seconds: diesel::sql_types::Double) -> diesel::sql_types::Integer;
}

const THIS_FILE: &str = file!();

const EVENT_KEYS: [&str; 4] =
    ["code.file.path", "code.line.number", "code.column.number", "db.client.operation.duration"];

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

async fn setup()
-> Result<(database::testing::TestDatabase, database_runtime::Database), Box<dyn std::error::Error>>
{
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await?;
    tokio::spawn(connection);
    client
        .batch_execute(
            "CREATE TABLE items (id INT PRIMARY KEY);

             CREATE FUNCTION fail_with(sqlstate TEXT) RETURNS INT LANGUAGE plpgsql AS $body$
             BEGIN
               RAISE EXCEPTION 'failed on purpose' USING ERRCODE = sqlstate;
             END $body$;

             CREATE FUNCTION slow_one(seconds DOUBLE PRECISION) RETURNS INT LANGUAGE sql
               AS 'SELECT 1 FROM pg_sleep(seconds)';",
        )
        .await?;
    let (database, _close) = database_runtime::Database::build_with_budgeting(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
        database::Budgeting::WhenScoped,
    );
    Ok((test_database, database))
}

struct Recorded {
    spans: opentelemetry_sdk::trace::InMemorySpanExporter,
    metrics: opentelemetry_sdk::metrics::InMemoryMetricExporter,
    meters: opentelemetry_sdk::metrics::SdkMeterProvider,
    _subscriber: tracing::subscriber::DefaultGuard,
}

impl Recorded {
    fn start() -> Self {
        let metrics = opentelemetry_sdk::metrics::InMemoryMetricExporter::default();
        let meters = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
            .with_reader(
                opentelemetry_sdk::metrics::PeriodicReader::builder(metrics.clone()).build(),
            )
            .build();
        opentelemetry::global::set_meter_provider(meters.clone());
        let spans = opentelemetry_sdk::trace::InMemorySpanExporter::default();
        let traces = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_simple_exporter(spans.clone())
            .build();
        let layer = tracing_opentelemetry::layer().with_tracer(traces.tracer("test"));
        let subscriber = tracing_subscriber::registry().with(layer);
        Self { spans, metrics, meters, _subscriber: tracing::subscriber::set_default(subscriber) }
    }

    fn attempts(
        &self,
    ) -> Result<Vec<(String, Vec<Event>)>, opentelemetry_sdk::error::OTelSdkError> {
        let spans = self.spans.get_finished_spans()?;
        Ok(spans
            .iter()
            .map(|span: &opentelemetry_sdk::trace::SpanData| {
                let events = span.events.iter().map(|event| Event {
                    name: event.name.clone().into_owned(),
                    attributes: event.attributes.clone(),
                });
                (span.name.to_string(), events.collect())
            })
            .collect())
    }

    fn durations(
        &self,
    ) -> Result<
        Vec<opentelemetry_sdk::metrics::data::HistogramDataPoint<f64>>,
        Box<dyn std::error::Error>,
    > {
        self.meters.force_flush()?;
        let exported = self.metrics.get_finished_metrics()?;
        let last = exported.last().ok_or("no export")?;
        let mut metrics =
            last.scope_metrics().flat_map(opentelemetry_sdk::metrics::data::ScopeMetrics::metrics);
        let metric = metrics.find(|metric| metric.name() == "db.client.operation.duration");
        let metric = metric.ok_or("no db.client.operation.duration")?;
        if metric.unit() != "s" {
            return Err(format!("in {}", metric.unit()).into());
        }
        let opentelemetry_sdk::metrics::data::AggregatedMetrics::F64(
            opentelemetry_sdk::metrics::data::MetricData::Histogram(histogram),
        ) = metric.data()
        else {
            return Err(format!("{:?}", metric.data()).into());
        };
        Ok(histogram.data_points().cloned().collect())
    }
}

#[derive(Debug)]
struct Event {
    name: String,
    attributes: Vec<opentelemetry::KeyValue>,
}

impl Event {
    fn get(&self, key: &str) -> Option<&opentelemetry::Value> {
        let found = self.attributes.iter().find(|key_value| key_value.key.as_str() == key);
        found.map(|key_value| &key_value.value)
    }

    fn text(&self, key: &str) -> Option<String> {
        self.get(key).map(opentelemetry::Value::to_string)
    }

    fn integer(&self, key: &str) -> Option<i64> {
        match self.get(key)? {
            opentelemetry::Value::I64(integer) => Some(*integer),
            _ => None,
        }
    }

    fn seconds(&self) -> Option<f64> {
        match self.get("db.client.operation.duration")? {
            opentelemetry::Value::F64(seconds) => Some(*seconds),
            _ => None,
        }
    }
}

fn point_attribute(
    point: &opentelemetry_sdk::metrics::data::HistogramDataPoint<f64>,
    key: &str,
) -> Option<String> {
    point
        .attributes()
        .find(|key_value| key_value.key.as_str() == key)
        .map(|key_value| key_value.value.to_string())
}

#[tokio::test]
async fn each_statement_is_an_event_on_its_attempt_by_its_kind_and_the_line_that_called_it() {
    let recorded = Recorded::start();
    let (_test_database, database) = setup().await.unwrap();

    let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let written = std::sync::Arc::clone(&lines);
    database
        .write(async move |connection| {
            let insert = diesel::insert_into(items::table).values(items::id.eq(1));
            let (inserted, insert_line) = (insert.execute_one(connection), line!());
            inserted.await?;
            let select = items::table.select(items::id).for_update();
            let (selected, select_line) = (select.load_one::<i32>(connection), line!());
            selected.await?;
            let boxed = items::table.select(items::id).into_boxed();
            let (found, boxed_line) = (boxed.load_at_most_one::<i32>(connection), line!());
            found.await?;
            let update = diesel::update(items::table).set(items::id.eq(2)).returning(items::id);
            let (updated, update_line) = (update.get_one::<i32>(connection), line!());
            updated.await?;
            let delete = diesel::delete(items::table);
            let (deleted, delete_line) = (delete.execute_any(connection), line!());
            deleted.await?;
            let sites = [("INSERT", insert_line), ("SELECT", select_line), ("SELECT", boxed_line)];
            let sites = sites.into_iter().chain([("UPDATE", update_line), ("DELETE", delete_line)]);
            written.lock().unwrap().extend(sites);
            Ok(())
        })
        .await
        .unwrap();
    let read = std::sync::Arc::clone(&lines);
    database
        .read(async move |connection| {
            let page = items::table.select(items::id).order(items::id).into_boxed();
            let (paged, page_line) =
                (page.load_page::<i32>(connection, std::num::NonZeroU16::MIN), line!());
            paged.await?;
            read.lock().unwrap().push(("SELECT", page_line));
            Ok(())
        })
        .await
        .unwrap();

    let expected: Vec<_> = lines
        .lock()
        .unwrap()
        .iter()
        .map(|(kind, line)| (*kind, Some(THIS_FILE.to_owned()), Some(i64::from(*line))))
        .collect();
    let attempts = recorded.attempts().unwrap();
    let names: Vec<_> = attempts.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["write transaction", "read transaction"]);
    let sites: Vec<Vec<_>> = attempts
        .iter()
        .map(|(_, events)| {
            let sites = events.iter().map(|event| {
                let file = event.text("code.file.path");
                (event.name.as_str(), file, event.integer("code.line.number"))
            });
            sites.collect()
        })
        .collect();
    assert_eq!(sites, [expected[..5].to_vec(), expected[5..].to_vec()]);
    for event in attempts.iter().flat_map(|(_, events)| events) {
        let keys: Vec<&str> =
            event.attributes.iter().map(|key_value| key_value.key.as_str()).collect();
        assert_eq!(keys, EVENT_KEYS, "{event:?}");
        assert!(event.integer("code.column.number").is_some_and(|column| column > 0), "{event:?}");
        assert!(event.seconds().is_some_and(|seconds| seconds >= 0.0), "{event:?}");
    }
}

#[tokio::test]
async fn a_statement_lasts_from_its_sending_to_its_answer() {
    const ASLEEP: f64 = 0.3;
    let recorded = Recorded::start();
    let (_test_database, database) = setup().await.unwrap();

    database
        .read(async |connection| {
            diesel::select(slow_one(ASLEEP)).load_one::<i32>(connection).await?;
            tokio::time::sleep(std::time::Duration::from_secs_f64(ASLEEP)).await;
            diesel::select(slow_one(0.0)).load_one::<i32>(connection).await
        })
        .await
        .unwrap();

    let attempts = recorded.attempts().unwrap();
    let [(_, events)] = attempts.as_slice() else { panic!("{attempts:?}") };
    let seconds: Vec<_> = events.iter().map(|event| event.seconds().unwrap()).collect();
    let [slow, fast] = seconds.as_slice() else { panic!("{events:?}") };
    assert!((ASLEEP..5.0).contains(slow), "{seconds:?}");
    assert!(*fast < ASLEEP, "{seconds:?}");

    let points = recorded.durations().unwrap();
    let mut sums: Vec<_> =
        points.iter().map(opentelemetry_sdk::metrics::data::HistogramDataPoint::sum).collect();
    sums.sort_by(f64::total_cmp);
    let mut expected = seconds.clone();
    expected.sort_by(f64::total_cmp);
    assert_eq!(sums, expected);
}

async fn insert(
    connection: &mut database::WriteConnection<'_>,
    id: i32,
) -> Result<(), database::Error> {
    diesel::insert_into(items::table).values(items::id.eq(id)).execute_one(connection).await
}

#[tokio::test]
async fn a_refused_statement_says_how_on_its_event_and_its_point() {
    let recorded = Recorded::start();
    let (_test_database, database) = setup().await.unwrap();

    database.write(async |connection| insert(connection, 1).await).await.unwrap();
    let taken = database.write(async |connection| insert(connection, 1).await).await;
    assert!(matches!(taken, Err(database::Error::Query(_))), "{taken:?}");
    let returned = database
        .write(async |connection| {
            let insert = diesel::insert_into(items::table).values(items::id.eq(1));
            insert.returning(items::id).get_one::<i32>(connection).await
        })
        .await;
    assert!(matches!(returned, Err(database::Error::Query(_))), "{returned:?}");
    let attempts = std::sync::atomic::AtomicU8::new(0);
    let read = database
        .read(async |connection| {
            attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            diesel::select(fail_with("40001")).load_one::<i32>(connection).await
        })
        .await;
    assert!(read.as_ref().is_err_and(database::Error::is_serialization_failure), "{read:?}");
    assert_eq!(attempts.into_inner(), database::ATTEMPTS_MAX);

    let failure = |(name, events): &(String, Vec<Event>)| {
        let failures = events.iter().map(|event| (event.name.clone(), event.text("error.type")));
        (name.clone(), failures.collect::<Vec<_>>())
    };
    let spans: Vec<_> = recorded.attempts().unwrap().iter().map(failure).collect();
    let insert = |failure: Option<&str>| {
        let events = vec![("INSERT".to_owned(), failure.map(str::to_owned))];
        ("write transaction".to_owned(), events)
    };
    let refused_read = (
        "read transaction".to_owned(),
        vec![("SELECT".to_owned(), Some("serialization_failure".to_owned()))],
    );
    let mut expected = vec![insert(None), insert(Some("unique_violation"))];
    expected.push(insert(Some("unique_violation")));
    expected.extend(std::iter::repeat_n(refused_read, usize::from(database::ATTEMPTS_MAX)));
    assert_eq!(spans, expected);

    let mut points: Vec<_> = recorded
        .durations()
        .unwrap()
        .iter()
        .map(|point| {
            let failure = point_attribute(point, "error.type");
            let mut keys: Vec<_> =
                point.attributes().map(|key_value| key_value.key.as_str()).collect();
            keys.sort_unstable();
            let mut expected = vec![
                "code.column.number",
                "code.file.path",
                "code.line.number",
                "db.operation.name",
                "db.system.name",
            ];
            expected.extend(failure.is_some().then_some("error.type"));
            assert_eq!(keys, expected);
            assert_eq!(point_attribute(point, "db.system.name").as_deref(), Some("postgresql"));
            assert_eq!(point_attribute(point, "code.file.path").as_deref(), Some(THIS_FILE));
            let operation = point_attribute(point, "db.operation.name").unwrap();
            let line: u32 = point_attribute(point, "code.line.number").unwrap().parse().unwrap();
            (operation, line, failure, point.count())
        })
        .collect();
    points.sort();
    let outcomes: Vec<_> = points
        .iter()
        .map(|(operation, _, failure, count)| (operation.as_str(), failure.as_deref(), *count))
        .collect();
    assert_eq!(
        outcomes,
        [
            ("INSERT", None, 1),
            ("INSERT", Some("unique_violation"), 1),
            ("INSERT", Some("unique_violation"), 1),
            ("SELECT", Some("serialization_failure"), u64::from(database::ATTEMPTS_MAX)),
        ]
    );
    let lines: Vec<_> = points.iter().map(|(_, line, ..)| *line).collect();
    assert_eq!(lines[0], lines[1], "{points:?}");
    assert!(lines[1] < lines[2], "{points:?}");
}

#[tokio::test]
async fn a_statement_after_a_refusal_says_the_transaction_was_aborted() {
    let recorded = Recorded::start();
    let (_test_database, database) = setup().await.unwrap();

    database.write(async |connection| insert(connection, 1).await).await.unwrap();
    let written = database
        .write(async |connection| {
            let taken = insert(connection, 1).await;
            assert!(matches!(taken, Err(database::Error::Query(_))), "{taken:?}");
            let read = items::table.select(items::id).load_one::<i32>(connection).await;
            let aborted = matches!(
                read,
                Err(database::Error::Aborted(diesel::result::DatabaseErrorKind::UniqueViolation))
            );
            assert!(aborted, "{read:?}");
            Ok(())
        })
        .await;
    let aborted = matches!(
        written,
        Err(database::Error::Aborted(diesel::result::DatabaseErrorKind::UniqueViolation))
    );
    assert!(aborted, "{written:?}");

    let attempts = recorded.attempts().unwrap();
    let failures: Vec<Vec<_>> = attempts
        .iter()
        .map(|(_, events)| {
            events.iter().map(|event| (event.name.as_str(), event.text("error.type"))).collect()
        })
        .collect();
    let failed = |kind: &str| Some(kind.to_owned());
    let expected = [
        vec![("INSERT", None)],
        vec![
            ("INSERT", failed("unique_violation")),
            ("SELECT", failed("in_failed_sql_transaction")),
        ],
    ];
    assert_eq!(failures, expected);

    let mut points: Vec<_> = recorded
        .durations()
        .unwrap()
        .iter()
        .map(|point| {
            let operation = point_attribute(point, "db.operation.name").unwrap();
            (operation, point_attribute(point, "error.type"), point.count())
        })
        .collect();
    points.sort();
    let expected = [
        ("INSERT".to_owned(), None, 1),
        ("INSERT".to_owned(), failed("unique_violation"), 1),
        ("SELECT".to_owned(), failed("in_failed_sql_transaction"), 1),
    ];
    assert_eq!(points, expected);
}

#[tokio::test]
async fn a_row_that_does_not_decode_fails_its_statement() {
    let recorded = Recorded::start();
    let (_test_database, database) = setup().await.unwrap();
    #[expect(clippy::disallowed_methods, reason = "a NULL typed as what can't hold one")]
    let null = || diesel::dsl::sql::<diesel::sql_types::Integer>("NULL");

    let read = database
        .read(async |connection| diesel::select(null()).load_one::<i32>(connection).await)
        .await;
    assert!(
        matches!(read, Err(database::Error::Query(diesel::result::Error::DeserializationError(_)))),
        "{read:?}"
    );
    let written = database
        .write(async |connection| {
            let insert = diesel::insert_into(items::table).values(items::id.eq(1));
            insert.returning(null()).get_one::<i32>(connection).await
        })
        .await;
    let undecoded = matches!(
        written,
        Err(database::Error::Query(diesel::result::Error::DeserializationError(_)))
    );
    assert!(undecoded, "{written:?}");

    let attempts = recorded.attempts().unwrap();
    let failures: Vec<Vec<_>> = attempts
        .iter()
        .map(|(_, events)| {
            events.iter().map(|event| (event.name.as_str(), event.text("error.type"))).collect()
        })
        .collect();
    let deserialization = Some("deserialization".to_owned());
    assert_eq!(failures, [[("SELECT", deserialization.clone())], [("INSERT", deserialization)]]);
}

#[tokio::test]
async fn a_statement_outside_its_count_says_row_count_on_its_event_and_its_point() {
    let recorded = Recorded::start();
    let (_test_database, database) = setup().await.unwrap();

    database
        .write(async |connection| {
            let insert = diesel::insert_into(items::table);
            insert.values(vec![items::id.eq(1), items::id.eq(2)]).execute_exact(connection, 2).await
        })
        .await
        .unwrap();
    let none = database
        .read(async |connection| {
            let find = items::table.select(items::id).filter(items::id.eq(3));
            find.load_one::<i32>(connection).await
        })
        .await;
    assert!(matches!(none, Err(database::Error::RowCount { .. })), "{none:?}");
    let two = database
        .read(async |connection| {
            items::table.select(items::id).load_at_most_one::<i32>(connection).await
        })
        .await;
    assert!(matches!(two, Err(database::Error::RowCount { .. })), "{two:?}");
    let deleted = database
        .write(async |connection| {
            diesel::delete(items::table.filter(items::id.eq(3))).execute_one(connection).await
        })
        .await;
    assert!(matches!(deleted, Err(database::Error::RowCount { .. })), "{deleted:?}");
    let updated = database
        .write(async |connection| {
            let update = diesel::update(items::table).set(items::id.eq(items::id + 10));
            update.returning(items::id).get_one::<i32>(connection).await
        })
        .await;
    assert!(matches!(updated, Err(database::Error::RowCount { .. })), "{updated:?}");

    let attempts = recorded.attempts().unwrap();
    let spans: Vec<_> = attempts
        .iter()
        .map(|(name, events)| {
            let failures =
                events.iter().map(|event| (event.name.as_str(), event.text("error.type")));
            (name.as_str(), failures.collect::<Vec<_>>())
        })
        .collect();
    let row_count = || Some("row_count".to_owned());
    let expected = [
        ("write transaction", vec![("INSERT", None)]),
        ("read transaction", vec![("SELECT", row_count())]),
        ("read transaction", vec![("SELECT", row_count())]),
        ("write transaction", vec![("DELETE", row_count())]),
        ("write transaction", vec![("UPDATE", row_count())]),
    ];
    assert_eq!(spans, expected);
    for event in attempts.iter().flat_map(|(_, events)| events) {
        assert!(event.seconds().is_some_and(|seconds| seconds >= 0.0), "{event:?}");
    }

    let mut points: Vec<_> = recorded
        .durations()
        .unwrap()
        .iter()
        .map(|point| {
            let operation = point_attribute(point, "db.operation.name").unwrap();
            (operation, point_attribute(point, "error.type"), point.count())
        })
        .collect();
    points.sort();
    let expected = [
        ("DELETE".to_owned(), row_count(), 1),
        ("INSERT".to_owned(), None, 1),
        ("SELECT".to_owned(), row_count(), 1),
        ("SELECT".to_owned(), row_count(), 1),
        ("UPDATE".to_owned(), row_count(), 1),
    ];
    assert_eq!(points, expected);
}

#[derive(Clone, Default)]
struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl tracing_subscriber::fmt::MakeWriter<'_> for Lines {
    type Writer = Self;

    fn make_writer(&self) -> Self {
        self.clone()
    }
}

#[tokio::test]
async fn with_no_provider_a_statement_records_nothing() {
    let lines = Lines::default();
    let writer = tracing_subscriber::fmt().with_writer(lines.clone());
    let subscriber = writer.with_max_level(tracing::Level::TRACE).finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);
    let (_test_database, database) = setup().await.unwrap();

    database.write(async |connection| insert(connection, 1).await).await.unwrap();
    let taken = database.write(async |connection| insert(connection, 1).await).await;
    assert!(matches!(taken, Err(database::Error::Query(_))), "{taken:?}");
    let found = database
        .read(async |connection| items::table.select(items::id).load_one::<i32>(connection).await);
    assert_eq!(found.await.unwrap(), 1);

    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<_> = text.lines().collect();
    let [noop] = lines.as_slice() else { panic!("{text}") };
    assert!(
        noop.contains(" DEBUG opentelemetry: name=\"NoopMeterProvider.MeterCreation\""),
        "{noop}"
    );
}
