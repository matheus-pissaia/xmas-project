use std::io::Read as _;

#[derive(Clone)]
pub struct Export {
    pub path: String,
    pub headers: axum::http::HeaderMap,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Default)]
struct Taken(std::sync::Arc<std::sync::Mutex<Vec<Export>>>);

impl Taken {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Export>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub struct Collector {
    pub address: std::net::SocketAddr,
    taken: Taken,
}

impl Collector {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let taken = Taken::default();
        let router = axum::Router::new()
            .route("/v1/traces", axum::routing::post(take))
            .route("/v1/logs", axum::routing::post(take))
            .route("/v1/metrics", axum::routing::post(take))
            .with_state(taken.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self { address, taken }
    }

    pub fn endpoint(&self) -> String {
        format!("http://{}", self.address)
    }

    pub fn exports(&self) -> Vec<Export> {
        self.taken.lock().clone()
    }

    pub fn paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = Vec::new();
        for export in self.exports() {
            if !paths.contains(&export.path) {
                paths.push(export.path);
            }
        }
        paths
    }

    fn decoded<T: prost::Message + Default>(&self, path: &str) -> Vec<T> {
        let exports = self.exports().into_iter().filter(|export| export.path == path);
        exports.map(|export| T::decode(export.bytes.as_slice()).unwrap()).collect()
    }

    pub fn spans(
        &self,
    ) -> Vec<(
        opentelemetry_proto::tonic::resource::v1::Resource,
        opentelemetry_proto::tonic::trace::v1::Span,
    )> {
        let requests = self
            .decoded::<opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest>(
            "/v1/traces",
        );
        let mut spans = Vec::new();
        for resource_spans in requests.into_iter().flat_map(|request| request.resource_spans) {
            let resource = resource_spans.resource.unwrap_or_default();
            for scope_spans in resource_spans.scope_spans {
                spans.extend(scope_spans.spans.into_iter().map(|span| (resource.clone(), span)));
            }
        }
        spans
    }

    pub fn logs(
        &self,
    ) -> Vec<(
        opentelemetry_proto::tonic::resource::v1::Resource,
        opentelemetry_proto::tonic::logs::v1::LogRecord,
    )> {
        let requests = self
            .decoded::<opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest>(
            "/v1/logs",
        );
        let mut records = Vec::new();
        for resource_logs in requests.into_iter().flat_map(|request| request.resource_logs) {
            let resource = resource_logs.resource.unwrap_or_default();
            for scope_logs in resource_logs.scope_logs {
                let these = scope_logs.log_records.into_iter();
                records.extend(these.map(|record| (resource.clone(), record)));
            }
        }
        records
    }

    pub fn metrics(
        &self,
    ) -> Vec<(
        opentelemetry_proto::tonic::resource::v1::Resource,
        opentelemetry_proto::tonic::metrics::v1::Metric,
    )> {
        let requests: Vec<
            opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest,
        > = self.decoded("/v1/metrics");
        let mut metrics = Vec::new();
        for resource_metrics in requests.into_iter().flat_map(|request| request.resource_metrics) {
            let resource = resource_metrics.resource.unwrap_or_default();
            for scope_metrics in resource_metrics.scope_metrics {
                let these = scope_metrics.metrics.into_iter();
                metrics.extend(these.map(|metric| (resource.clone(), metric)));
            }
        }
        metrics
    }
}

async fn take(
    axum::extract::State(taken): axum::extract::State<Taken>,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> (axum::http::StatusCode, [(axum::http::header::HeaderName, &'static str); 1]) {
    let protobuf = [(axum::http::header::CONTENT_TYPE, "application/x-protobuf")];
    if headers
        .get(axum::http::header::CONTENT_TYPE)
        .is_none_or(|kind| kind != "application/x-protobuf")
        || headers
            .get(axum::http::header::CONTENT_ENCODING)
            .is_none_or(|encoding| encoding != "gzip")
    {
        return (axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE, protobuf);
    }
    let mut bytes = Vec::new();
    if flate2::read::GzDecoder::new(body.as_ref()).read_to_end(&mut bytes).is_err() {
        return (axum::http::StatusCode::BAD_REQUEST, protobuf);
    }
    taken.lock().push(Export { path: uri.path().to_owned(), headers, bytes });
    (axum::http::StatusCode::OK, protobuf)
}

pub fn attribute(
    attributes: &[opentelemetry_proto::tonic::common::v1::KeyValue],
    key: &str,
) -> Option<String> {
    let found = attributes.iter().find(|attribute| attribute.key == key)?;
    found.value.as_ref().map(text)
}

pub fn text(value: &opentelemetry_proto::tonic::common::v1::AnyValue) -> String {
    match &value.value {
        Some(opentelemetry_proto::tonic::common::v1::any_value::Value::StringValue(text)) => {
            text.clone()
        },
        Some(opentelemetry_proto::tonic::common::v1::any_value::Value::IntValue(integer)) => {
            integer.to_string()
        },
        Some(opentelemetry_proto::tonic::common::v1::any_value::Value::BoolValue(bool)) => {
            bool.to_string()
        },
        Some(opentelemetry_proto::tonic::common::v1::any_value::Value::DoubleValue(double)) => {
            double.to_string()
        },
        other => format!("{other:?}"),
    }
}

pub fn hex(id: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digits = id.iter().flat_map(|byte| [byte >> 4, byte & 0xf]);
    digits.map(|digit| char::from(DIGITS[usize::from(digit)])).collect()
}

pub fn body(record: &opentelemetry_proto::tonic::logs::v1::LogRecord) -> String {
    record.body.as_ref().map_or_else(String::new, text)
}
