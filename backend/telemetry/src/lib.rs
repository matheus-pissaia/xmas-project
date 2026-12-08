mod client;
mod filter;
mod requests;
mod settings;

use opentelemetry::trace::TracerProvider as _;
use tracing_subscriber::Layer as _;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

pub use crate::{
    filter::{Filter, FilterError},
    requests::{Requests, RouteOf, TRACE_ID_BYTES, Traced, TracedBody, TracedFuture, trace_id},
    settings::{
        Endpoint, Endpoints, Headers, Logs, LogsExporter, Protocol, ResourceAttributes,
        SettingError,
    },
};

pub const EXPORT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

const SPAN_DELAY: std::time::Duration = std::time::Duration::from_secs(5);
const LOG_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

pub const METRICS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

const QUEUE_MAX: usize = 2048;
const BATCH_MAX: usize = 512;

pub const STDOUT_ALONE: &str = "telemetry::stdout";

const PANIC: &str = "telemetry::panic";

const EXPORTER_TARGETS: [&str; 4] = ["opentelemetry", "hyper", "hyper_util", STDOUT_ALONE];

#[derive(Debug)]
pub struct Settings {
    pub service_name: String,
    pub service_version: String,
    pub stdout: crate::filter::Filter,
    pub protocol: crate::settings::Protocol,
    pub endpoints: crate::settings::Endpoints,
    pub headers: crate::settings::Headers,
    pub resource: crate::settings::ResourceAttributes,
}

#[must_use = "dropping it drops what has yet to be exported"]
pub struct Telemetry {
    traces: opentelemetry_sdk::trace::SdkTracerProvider,
    logs: Option<opentelemetry_sdk::logs::SdkLoggerProvider>,
    metrics: Option<opentelemetry_sdk::metrics::SdkMeterProvider>,
}

pub fn init(settings: Settings) -> Result<Telemetry, InitError> {
    let Settings { service_name, service_version, stdout, protocol, endpoints, headers, resource } =
        settings;
    let crate::settings::Protocol::HttpProtobuf = protocol;
    let runtime = tokio::runtime::Handle::try_current().map_err(|_| InitError::NoRuntime)?;
    let client: std::sync::Arc<dyn opentelemetry_http::HttpClient> =
        std::sync::Arc::new(client::OnRuntime::new(runtime, EXPORT_TIMEOUT, headers));

    let resource = opentelemetry_sdk::Resource::builder_empty()
        .with_attributes([
            opentelemetry::KeyValue::new("service.name", service_name.clone()),
            opentelemetry::KeyValue::new("service.version", service_version),
            opentelemetry::KeyValue::new("service.instance.id", uuid::Uuid::new_v4().to_string()),
        ])
        .with_attributes(
            resource
                .pairs()
                .map(|(key, value)| opentelemetry::KeyValue::new(key.to_owned(), value.to_owned())),
        )
        .build();
    let exporter = Exporter { client };

    let mut traces = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_resource(resource.clone())
        .with_sampler(opentelemetry_sdk::trace::Sampler::ParentBased(Box::new(
            opentelemetry_sdk::trace::Sampler::AlwaysOn,
        )));
    if let Some(endpoint) = &endpoints.traces {
        let builder = opentelemetry_otlp::SpanExporter::builder().with_http();
        let built = exporter.configure(builder, endpoint).build();
        let spans = built.map_err(|error| InitError::Exporter("traces", error))?;
        let config = opentelemetry_sdk::trace::BatchConfigBuilder::default()
            .with_max_queue_size(QUEUE_MAX)
            .with_max_export_batch_size(BATCH_MAX)
            .with_scheduled_delay(SPAN_DELAY)
            .build();
        let processor = opentelemetry_sdk::trace::BatchSpanProcessor::builder(spans)
            .with_batch_config(config)
            .build();
        traces = traces.with_span_processor(processor);
    }
    let traces = traces.build();

    let logs = match &endpoints.logs {
        Some(endpoint) => {
            let builder = opentelemetry_otlp::LogExporter::builder().with_http();
            let built = exporter.configure(builder, endpoint).build();
            let records = built.map_err(|error| InitError::Exporter("logs", error))?;
            let config = opentelemetry_sdk::logs::BatchConfigBuilder::default()
                .with_max_queue_size(QUEUE_MAX)
                .with_max_export_batch_size(BATCH_MAX)
                .with_scheduled_delay(LOG_DELAY)
                .build();
            let processor = opentelemetry_sdk::logs::BatchLogProcessor::builder(records)
                .with_batch_config(config)
                .build();
            let provider = opentelemetry_sdk::logs::SdkLoggerProvider::builder()
                .with_resource(resource.clone())
                .with_log_processor(processor)
                .build();
            Some(provider)
        },
        None => None,
    };

    let metrics = match &endpoints.metrics {
        Some(endpoint) => {
            let builder = opentelemetry_otlp::MetricExporter::builder()
                .with_http()
                .with_temporality(opentelemetry_sdk::metrics::Temporality::Cumulative);
            let built = exporter.configure(builder, endpoint).build();
            let measurements = built.map_err(|error| InitError::Exporter("metrics", error))?;
            let reader = opentelemetry_sdk::metrics::PeriodicReader::builder(measurements)
                .with_interval(METRICS_INTERVAL)
                .build();
            let provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
                .with_resource(resource)
                .with_reader(reader)
                .build();
            Some(provider)
        },
        None => None,
    };

    subscriber(stdout, std::io::stdout, &traces, service_name, logs.as_ref()).try_init()?;

    if let Some(provider) = &metrics {
        opentelemetry::global::set_meter_provider(provider.clone());
    }
    let unheard = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        log_panic(info, std::backtrace::Backtrace::capture, &*unheard);
    }));
    Ok(Telemetry { traces, logs, metrics })
}

#[must_use]
pub fn meter() -> opentelemetry::metrics::Meter {
    opentelemetry::global::meter("telemetry")
}

fn subscriber<W>(
    stdout: crate::filter::Filter,
    writer: W,
    traces: &opentelemetry_sdk::trace::SdkTracerProvider,
    service_name: String,
    logs: Option<&opentelemetry_sdk::logs::SdkLoggerProvider>,
) -> impl tracing::Subscriber + Send + Sync + 'static
where
    W: for<'writer> tracing_subscriber::fmt::MakeWriter<'writer> + Send + Sync + 'static,
{
    let stdout = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(writer)
        .with_filter(stdout.into_inner());
    let spans = tracing_opentelemetry::layer()
        .with_tracer(traces.tracer(service_name))
        .with_filter(exported().with_target(PANIC, tracing_subscriber::filter::LevelFilter::OFF));
    let records = logs.map(opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new);
    let kept =
        if records.is_some() { exported() } else { tracing_subscriber::filter::Targets::new() };
    tracing_subscriber::registry().with(stdout).with(spans).with(records.with_filter(kept))
}

fn exported() -> tracing_subscriber::filter::Targets {
    let off = EXPORTER_TARGETS.map(|target| (target, tracing_subscriber::filter::LevelFilter::OFF));
    tracing_subscriber::filter::Targets::new()
        .with_default(tracing_subscriber::filter::LevelFilter::INFO)
        .with_targets(off)
}

fn log_panic(
    info: &std::panic::PanicHookInfo<'_>,
    backtrace: fn() -> std::backtrace::Backtrace,
    unheard: &dyn Fn(&std::panic::PanicHookInfo<'_>),
) {
    if tracing::enabled!(target: PANIC, tracing::Level::ERROR) {
        let backtrace = backtrace();
        let captured = backtrace.status() == std::backtrace::BacktraceStatus::Captured;
        let location = info.location();
        tracing::event!(
            target: PANIC,
            tracing::Level::ERROR,
            code.file.path = location.map(std::panic::Location::file),
            code.line.number = location.map(std::panic::Location::line),
            code.column.number = location.map(std::panic::Location::column),
            exception.stacktrace = captured.then(|| tracing::field::display(&backtrace)),
            "panic: {}",
            panic_message(info),
        );
    } else {
        unheard(info);
    }
}

fn panic_message<'info>(info: &'info std::panic::PanicHookInfo<'_>) -> &'info str {
    let payload = info.payload();
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("a panic with no message")
}

struct Exporter {
    client: std::sync::Arc<dyn opentelemetry_http::HttpClient>,
}

impl Exporter {
    fn configure<B: opentelemetry_otlp::WithExportConfig + opentelemetry_otlp::WithHttpConfig>(
        &self,
        builder: B,
        endpoint: &crate::settings::Endpoint,
    ) -> B {
        builder
            .with_protocol(opentelemetry_otlp::Protocol::HttpBinary)
            .with_endpoint(endpoint.to_string())
            .with_timeout(EXPORT_TIMEOUT)
            .with_compression(opentelemetry_otlp::Compression::Gzip)
            .with_shared_http_client(std::sync::Arc::clone(&self.client))
    }
}

#[derive(Debug)]
pub enum InitError {
    NoRuntime,
    Subscriber(tracing_subscriber::util::TryInitError),
    Exporter(&'static str, opentelemetry_otlp::ExporterBuildError),
}

impl std::fmt::Display for InitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoRuntime => formatter.write_str("telemetry starts inside a tokio runtime"),
            Self::Subscriber(error) => write!(formatter, "telemetry: {error}"),
            Self::Exporter(signal, error) => write!(formatter, "the {signal} exporter: {error}"),
        }
    }
}

impl std::error::Error for InitError {}

impl From<tracing_subscriber::util::TryInitError> for InitError {
    fn from(error: tracing_subscriber::util::TryInitError) -> Self {
        Self::Subscriber(error)
    }
}

impl Telemetry {
    pub fn shutdown(self, within: std::time::Duration) -> Result<(), ShutdownError> {
        let deadline = std::time::Instant::now() + within;
        let (done, finished) = std::sync::mpsc::channel();
        let mut pending = Vec::new();
        let mut failures = Vec::new();
        let mut started = 0_usize;

        let Self { traces, logs, metrics } = self;
        let mut start =
            |signal: &'static str, shutdown: Box<dyn FnOnce() -> OTelSdkResult + Send>| {
                started += 1;
                let done = done.clone();
                let spawned = std::thread::Builder::new()
                    .name(format!("telemetry-shutdown-{signal}"))
                    .spawn(move || {
                        drop(done.send((signal, shutdown())));
                    });
                match spawned {
                    Ok(_detached) => pending.push(signal),
                    Err(error) => failures.push((signal, error.to_string())),
                }
            };
        start("traces", Box::new(move || traces.shutdown_with_timeout(within)));
        if let Some(logs) = logs {
            start("logs", Box::new(move || logs.shutdown_with_timeout(within)));
        }
        if let Some(metrics) = metrics {
            start("metrics", Box::new(move || metrics.shutdown_with_timeout(within)));
        }
        drop(done);
        assert!((1..=3).contains(&started), "{started} signals");

        while !pending.is_empty() {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match finished.recv_timeout(left) {
                Ok((signal, result)) => {
                    let count = pending.len();
                    pending.retain(|pending| *pending != signal);
                    assert_eq!(pending.len() + 1, count, "{signal} ends once");
                    if let Err(error) = result {
                        failures.push((signal, error.to_string()));
                    }
                },
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    let ended = pending.drain(..).map(|signal| (signal, "ended with no result"));
                    failures.extend(ended.map(|(signal, why)| (signal, why.to_owned())));
                },
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    failures
                        .extend(pending.drain(..).map(|signal| (signal, "timed out".to_owned())));
                },
            }
        }
        assert!(failures.len() <= started, "{failures:?}");
        if failures.is_empty() { Ok(()) } else { Err(ShutdownError(failures)) }
    }
}

type OTelSdkResult = Result<(), opentelemetry_sdk::error::OTelSdkError>;

#[derive(Debug)]
pub struct ShutdownError(Vec<(&'static str, String)>);

impl std::fmt::Display for ShutdownError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut separator = "";
        for (signal, why) in &self.0 {
            write!(formatter, "{separator}{signal}: {why}")?;
            separator = "; ";
        }
        Ok(())
    }
}

impl std::error::Error for ShutdownError {}

#[cfg(test)]
mod tests {
    use opentelemetry::trace::Tracer as _;
    use opentelemetry::trace::TracerProvider as _;
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[test]
    fn what_is_exported_is_info_and_up_and_nothing_of_the_exporters() {
        let exported = crate::exported();
        assert!(exported.would_enable("scaffold::rest", &tracing::Level::INFO));
        assert!(exported.would_enable("database", &tracing::Level::ERROR));
        assert!(!exported.would_enable("scaffold", &tracing::Level::DEBUG));
        for target in [
            "opentelemetry",
            "opentelemetry_sdk",
            "opentelemetry-otlp",
            "opentelemetry-http",
            "hyper",
            "hyper_util::client::legacy",
            crate::STDOUT_ALONE,
        ] {
            assert!(!exported.would_enable(target, &tracing::Level::ERROR), "{target}");
        }
    }

    #[derive(Clone, Default)]
    struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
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

    fn with_hook(backtrace: fn() -> std::backtrace::Backtrace, body: impl FnOnce()) -> Vec<String> {
        static HOOK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _one_at_a_time = HOOK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);

        let unheard = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let told = std::sync::Arc::clone(&unheard);
        let this = std::thread::current().id();
        std::panic::set_hook(Box::new(move |info| {
            let tell = |info: &std::panic::PanicHookInfo<'_>| {
                if std::thread::current().id() == this {
                    told.lock().unwrap().push(crate::panic_message(info).to_owned());
                }
            };
            crate::log_panic(info, backtrace, &tell);
        }));
        body();
        drop(std::panic::take_hook());

        unheard.lock().unwrap().clone()
    }

    fn writing_to(lines: &Lines) -> impl tracing::Subscriber + Send + Sync {
        tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(lines.clone())
            .finish()
    }

    #[test]
    fn a_panic_is_an_error_with_its_location() {
        let lines = Lines::default();
        let unheard = with_hook(std::backtrace::Backtrace::disabled, || {
            tracing::subscriber::with_default(writing_to(&lines), || {
                let text = "formatted";
                let caught = [
                    std::panic::catch_unwind(|| panic!("plain")),
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| panic!("{text}"))),
                    std::panic::catch_unwind(|| std::panic::panic_any(5_u8)),
                ];
                assert!(caught.iter().all(Result::is_err));
            });
        });
        assert!(unheard.is_empty(), "{unheard:?}");

        let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        for (line, message) in lines.iter().zip(["plain", "formatted", "a panic with no message"]) {
            let start = format!(
                "ERROR telemetry::panic: panic: {message} code.file.path=\"telemetry/src/lib.rs\" \
                 code.line.number="
            );
            assert!(line.trim_start().starts_with(&start), "{line}");
            assert!(line.contains(" code.column.number="), "{line}");
            assert!(!line.contains("exception.stacktrace"), "{line}");
        }

        let traced = Lines::default();
        let unheard = with_hook(std::backtrace::Backtrace::force_capture, || {
            tracing::subscriber::with_default(writing_to(&traced), || {
                assert!(std::panic::catch_unwind(|| panic!("traced")).is_err());
            });
        });
        assert!(unheard.is_empty(), "{unheard:?}");
        let text = String::from_utf8(traced.0.lock().unwrap().clone()).unwrap();
        assert!(text.contains("panic: traced "), "{text}");
        assert!(text.contains(" exception.stacktrace="), "{text}");
    }

    struct Panicking;

    impl std::io::Write for Panicking {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            panic!("in the writer");
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_panic_that_no_layer_takes_goes_to_rusts_own_hook() {
        let lines = Lines::default();
        let unheard = with_hook(std::backtrace::Backtrace::disabled, || {
            tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
                assert!(std::panic::catch_unwind(|| panic!("with no subscriber")).is_err());
            });

            let left_out = tracing_subscriber::filter::Targets::new()
                .with_default(tracing_subscriber::filter::LevelFilter::INFO)
                .with_target("telemetry", tracing_subscriber::filter::LevelFilter::OFF);
            let layer = tracing_subscriber::fmt::layer().with_writer(lines.clone());
            let subscriber = tracing_subscriber::registry().with(layer.with_filter(left_out));
            tracing::subscriber::with_default(subscriber, || {
                assert!(std::panic::catch_unwind(|| panic!("left out")).is_err());
            });

            let subscriber = tracing_subscriber::fmt().with_writer(|| Panicking).finish();
            tracing::subscriber::with_default(subscriber, || {
                let logged = std::panic::catch_unwind(|| tracing::info!("to a writer that panics"));
                assert!(logged.is_err());
            });
        });

        assert_eq!(unheard, ["with no subscriber", "left out", "in the writer"]);
        assert!(lines.0.lock().unwrap().is_empty());
    }

    #[test]
    fn a_panic_that_the_process_neither_writes_nor_exports_goes_to_rusts_own_hook() {
        let traces = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let panics = |stdout: &str, lines: &Lines| {
            let subscriber = crate::subscriber(
                stdout.parse().unwrap(),
                lines.clone(),
                &traces,
                "test".to_owned(),
                None,
            );
            with_hook(std::backtrace::Backtrace::disabled, || {
                tracing::subscriber::with_default(subscriber, || {
                    assert!(std::panic::catch_unwind(|| panic!("outside a span")).is_err());
                    let span = tracing::info_span!("request");
                    let inside = span.in_scope(|| std::panic::catch_unwind(|| panic!("in a span")));
                    assert!(inside.is_err());
                });
            })
        };

        let hidden = Lines::default();
        assert_eq!(panics("scaffold=debug", &hidden), ["outside a span", "in a span"]);
        assert!(hidden.0.lock().unwrap().is_empty());

        let written = Lines::default();
        assert_eq!(panics("info", &written), Vec::<String>::new());
        let text = String::from_utf8(written.0.lock().unwrap().clone()).unwrap();
        assert_eq!(text.matches(" ERROR ").count(), 2, "{text}");
        assert!(text.contains("panic: outside a span"), "{text}");
        assert!(text.contains("panic: in a span"), "{text}");
    }

    fn settings(endpoints: crate::Endpoints) -> crate::Settings {
        crate::Settings {
            service_name: "test".to_owned(),
            service_version: "1".to_owned(),
            stdout: "info".parse().unwrap(),
            protocol: crate::Protocol::HttpProtobuf,
            endpoints,
            headers: "a=b".parse().unwrap(),
            resource: "service.namespace=tests".parse().unwrap(),
        }
    }

    #[test]
    fn init_takes_a_runtime_and_happens_once() {
        let nowhere: crate::Endpoint = "http://127.0.0.1:1".parse().unwrap();
        let endpoints =
            || crate::Endpoints::new(Some(&nowhere), None, crate::Logs::Otlp(None), None);
        assert!(matches!(
            crate::init(settings(endpoints())).err(),
            Some(crate::InitError::NoRuntime)
        ));

        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let entered = runtime.enter();
        let telemetry = crate::init(settings(endpoints())).unwrap();
        let again = crate::init(settings(crate::Endpoints::default())).err();
        assert!(matches!(again, Some(crate::InitError::Subscriber(_))), "{again:?}");
        drop(entered);

        let started = std::time::Instant::now();
        let flushed =
            std::thread::spawn(move || telemetry.shutdown(std::time::Duration::from_secs(1)));
        drop(flushed.join().unwrap());
        assert!(started.elapsed() < std::time::Duration::from_secs(3), "{:?}", started.elapsed());
    }

    #[derive(Debug)]
    enum Exporter {
        Stuck,
        Refusing,
    }

    impl opentelemetry_sdk::trace::SpanExporter for Exporter {
        fn export(
            &self,
            _: Vec<opentelemetry_sdk::trace::SpanData>,
        ) -> impl Future<Output = opentelemetry_sdk::error::OTelSdkResult> + Send {
            let stuck = matches!(self, Self::Stuck);
            async move {
                if stuck {
                    std::thread::sleep(std::time::Duration::from_secs(30));
                    return Ok(());
                }
                Err(opentelemetry_sdk::error::OTelSdkError::InternalFailure("refused".to_owned()))
            }
        }
    }

    fn traces_with_one_span(exporter: Exporter) -> opentelemetry_sdk::trace::SdkTracerProvider {
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_span_processor(
                opentelemetry_sdk::trace::BatchSpanProcessor::builder(exporter).build(),
            )
            .build();
        provider.tracer("test").in_span("waiting", |_| {});
        provider
    }

    #[test]
    fn a_shutdown_that_goes_well_is_ok() {
        let traces = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_simple_exporter(opentelemetry_sdk::trace::InMemorySpanExporter::default())
            .build();
        crate::Telemetry { traces, logs: None, metrics: None }
            .shutdown(std::time::Duration::from_secs(10))
            .unwrap();

        let traces = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_simple_exporter(opentelemetry_sdk::trace::InMemorySpanExporter::default())
            .build();
        let logs = opentelemetry_sdk::logs::SdkLoggerProvider::builder()
            .with_simple_exporter(opentelemetry_sdk::logs::InMemoryLogExporter::default())
            .build();
        let metrics = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
            .with_reader(
                opentelemetry_sdk::metrics::PeriodicReader::builder(
                    opentelemetry_sdk::metrics::InMemoryMetricExporter::default(),
                )
                .build(),
            )
            .build();
        let telemetry = crate::Telemetry { traces, logs: Some(logs), metrics: Some(metrics) };

        let started = std::time::Instant::now();
        telemetry.shutdown(std::time::Duration::from_secs(10)).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());
    }

    #[test]
    fn a_shutdown_gives_up_at_its_deadline_and_names_what_failed() {
        let telemetry = crate::Telemetry {
            traces: traces_with_one_span(Exporter::Stuck),
            logs: None,
            metrics: None,
        };
        let started = std::time::Instant::now();
        let error = telemetry.shutdown(std::time::Duration::from_millis(200)).unwrap_err();
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());
        assert!(error.to_string().starts_with("traces: "), "{error}");

        let logs = opentelemetry_sdk::logs::SdkLoggerProvider::builder()
            .with_simple_exporter(opentelemetry_sdk::logs::InMemoryLogExporter::default())
            .build();
        logs.shutdown().unwrap();
        let telemetry = crate::Telemetry {
            traces: traces_with_one_span(Exporter::Refusing),
            logs: Some(logs),
            metrics: None,
        };
        let error = telemetry.shutdown(std::time::Duration::from_secs(10)).unwrap_err();
        assert!(error.to_string().starts_with("logs: "), "{error}");
        assert!(!error.to_string().contains("traces"), "{error}");
    }
}
