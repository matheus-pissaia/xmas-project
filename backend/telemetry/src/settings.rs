#[derive(Debug, Default, PartialEq)]
pub enum Protocol {
    #[default]
    HttpProtobuf,
}

impl std::str::FromStr for Protocol {
    type Err = SettingError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "http/protobuf" => Ok(Self::HttpProtobuf),
            _ => Err(SettingError("the exporter speaks only http/protobuf")),
        }
    }
}

#[derive(Debug, Default, PartialEq)]
pub enum LogsExporter {
    #[default]
    Otlp,
    None,
}

impl std::str::FromStr for LogsExporter {
    type Err = SettingError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "otlp" => Ok(Self::Otlp),
            "none" => Ok(Self::None),
            _ => Err(SettingError("otlp or none")),
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct SettingError(&'static str);

impl std::fmt::Display for SettingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for SettingError {}

#[derive(PartialEq)]
pub struct Endpoint(http::Uri);

impl std::str::FromStr for Endpoint {
    type Err = SettingError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let uri = text.parse::<http::Uri>().map_err(|_| SettingError("not a URL"))?;
        if uri.scheme() == Some(&http::uri::Scheme::HTTPS) {
            return Err(SettingError("https needs TLS, which the exporter has none of"));
        }
        if uri.scheme() != Some(&http::uri::Scheme::HTTP) {
            return Err(SettingError("an endpoint is an http:// URL"));
        }
        let Some(authority) = uri.authority() else {
            return Err(SettingError("an endpoint names a host"));
        };
        if authority.as_str().contains('@') {
            return Err(SettingError("a credential goes in OTEL_EXPORTER_OTLP_HEADERS"));
        }
        if uri.query().is_some() {
            return Err(SettingError("an endpoint has no query"));
        }
        Ok(Self(uri))
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, formatter)
    }
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Endpoint({})", self.0)
    }
}

#[derive(Debug, PartialEq)]
pub enum Logs {
    Otlp(Option<Endpoint>),
    Off,
}

#[derive(Debug, Default, PartialEq)]
pub struct Endpoints {
    pub(crate) traces: Option<Endpoint>,
    pub(crate) logs: Option<Endpoint>,
    pub(crate) metrics: Option<Endpoint>,
}

impl Endpoints {
    #[must_use]
    pub fn new(
        all: Option<&Endpoint>,
        traces: Option<Endpoint>,
        logs: Logs,
        metrics: Option<Endpoint>,
    ) -> Self {
        let under_all = |signal: &str| {
            all.map(|all| {
                let base = all.0.to_string();
                let separator = if base.ends_with('/') { "" } else { "/" };
                let joined = format!("{base}{separator}{signal}");
                let joined = joined.parse::<http::Uri>();
                #[expect(
                    clippy::expect_used,
                    reason = "a path of letters after a valid URL is valid"
                )]
                let joined = joined.expect("an endpoint with a signal's path after it");
                Endpoint(joined)
            })
        };
        let logs = match logs {
            Logs::Otlp(own) => own.or_else(|| under_all("v1/logs")),
            Logs::Off => None,
        };
        Self {
            traces: traces.or_else(|| under_all("v1/traces")),
            logs,
            metrics: metrics.or_else(|| under_all("v1/metrics")),
        }
    }
}

#[derive(Default)]
pub struct Headers(http::HeaderMap);

impl Headers {
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&http::HeaderName, &http::HeaderValue)> {
        self.0.iter()
    }
}

impl std::str::FromStr for Headers {
    type Err = SettingError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut headers = http::HeaderMap::new();
        for (key, value) in entries(text)? {
            let name =
                http::HeaderName::from_str(&key).map_err(|_| SettingError("not a header name"))?;
            let value = http::HeaderValue::from_str(&value);
            let mut value = value.map_err(|_| SettingError("a header's value is visible ASCII"))?;
            value.set_sensitive(true);
            if headers.insert(name, value).is_some() {
                return Err(SettingError("a header set twice"));
            }
        }
        Ok(Self(headers))
    }
}

impl std::fmt::Debug for Headers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut names: Vec<_> = self.0.keys().map(http::HeaderName::as_str).collect();
        names.sort_unstable();
        formatter.debug_tuple("Headers").field(&names).finish()
    }
}

const OWN_ATTRIBUTES: [&str; 3] = ["service.name", "service.version", "service.instance.id"];

#[derive(Debug, Default)]
pub struct ResourceAttributes(std::collections::BTreeMap<String, String>);

impl ResourceAttributes {
    pub(crate) fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(key, value)| (key.as_str(), value.as_str()))
    }
}

impl std::str::FromStr for ResourceAttributes {
    type Err = SettingError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut attributes = std::collections::BTreeMap::new();
        let mut keys = std::collections::BTreeSet::new();
        for (key, value) in entries(text)? {
            if OWN_ATTRIBUTES.contains(&key.as_str()) {
                return Err(SettingError(
                    "service.name, service.version and service.instance.id are the process's own",
                ));
            }
            if !keys.insert(key.clone()) {
                return Err(SettingError("an attribute set twice"));
            }
            attributes.insert(key, value);
        }
        Ok(Self(attributes))
    }
}

fn entries(text: &str) -> Result<Vec<(String, String)>, SettingError> {
    let mut entries = Vec::new();
    for entry in text.split(',') {
        let Some((key, value)) = entry.split_once('=') else {
            return Err(SettingError("each entry is key=value, between commas"));
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(SettingError("an entry with no key"));
        }
        let value = percent_decode(value.trim())
            .ok_or(SettingError("a % in a value is two hex digits of UTF-8"))?;
        entries.push((key.to_owned(), value));
    }
    Ok(entries)
}

fn percent_decode(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        if byte == b'%' {
            let (&high, &low) = (after.first()?, after.get(1)?);
            let digit = |digit: u8| char::from(digit).to_digit(16);
            let value = digit(high)? * 16 + digit(low)?;
            bytes.push(u8::try_from(value).ok()?);
            rest = &after[2..];
        } else {
            bytes.push(byte);
            rest = after;
        }
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    fn endpoint(text: &str) -> crate::settings::Endpoint {
        text.parse().unwrap()
    }

    #[test]
    fn the_protocol_is_http_protobuf_alone() {
        assert_eq!(
            "http/protobuf".parse::<crate::settings::Protocol>(),
            Ok(crate::settings::Protocol::HttpProtobuf)
        );
        for refused in ["grpc", "http/json", "HTTP/PROTOBUF", ""] {
            let error = refused.parse::<crate::settings::Protocol>().unwrap_err();
            assert_eq!(error.to_string(), "the exporter speaks only http/protobuf", "{refused}");
        }
    }

    #[test]
    fn the_logs_exporter_is_otlp_or_none() {
        assert_eq!(
            "otlp".parse::<crate::settings::LogsExporter>(),
            Ok(crate::settings::LogsExporter::Otlp)
        );
        assert_eq!(
            "none".parse::<crate::settings::LogsExporter>(),
            Ok(crate::settings::LogsExporter::None)
        );
        for refused in ["console", "otlp,console", "OTLP"] {
            let error = refused.parse::<crate::settings::LogsExporter>().unwrap_err();
            assert_eq!(error, crate::settings::SettingError("otlp or none"), "{refused}");
        }
    }

    #[test]
    fn an_endpoint_is_an_http_url_with_a_host() {
        assert_eq!(endpoint("http://127.0.0.1:4318").to_string(), "http://127.0.0.1:4318/");
        assert_eq!(endpoint("http://alloy/otlp/").to_string(), "http://alloy/otlp/");
        assert_eq!(format!("{:?}", endpoint("http://alloy")), "Endpoint(http://alloy/)");

        let refused = [
            ("https://alloy", "https needs TLS, which the exporter has none of"),
            ("grpc://alloy", "an endpoint is an http:// URL"),
            ("alloy:4318", "an endpoint is an http:// URL"),
            ("/v1/traces", "an endpoint is an http:// URL"),
            ("http://user:token@alloy", "a credential goes in OTEL_EXPORTER_OTLP_HEADERS"),
            ("http://alloy/?token=1", "an endpoint has no query"),
            ("http://al loy", "not a URL"),
        ];
        for (text, error) in refused {
            assert_eq!(
                text.parse::<crate::settings::Endpoint>().unwrap_err().to_string(),
                error,
                "{text}"
            );
        }
    }

    #[test]
    fn each_signal_goes_to_its_own_endpoint_or_under_that_of_all() {
        let all = crate::settings::Endpoints::new(
            Some(&endpoint("http://alloy:4318")),
            None,
            crate::settings::Logs::Otlp(None),
            None,
        );
        assert_eq!(all.traces, Some(endpoint("http://alloy:4318/v1/traces")));
        assert_eq!(all.logs, Some(endpoint("http://alloy:4318/v1/logs")));
        assert_eq!(all.metrics, Some(endpoint("http://alloy:4318/v1/metrics")));

        let under_a_path = crate::settings::Endpoints::new(
            Some(&endpoint("http://alloy/otlp")),
            None,
            crate::settings::Logs::Otlp(None),
            None,
        );
        assert_eq!(under_a_path.traces, Some(endpoint("http://alloy/otlp/v1/traces")));
        let ends_in_slash = crate::settings::Endpoints::new(
            Some(&endpoint("http://alloy/otlp/")),
            None,
            crate::settings::Logs::Otlp(None),
            None,
        );
        assert_eq!(ends_in_slash.logs, Some(endpoint("http://alloy/otlp/v1/logs")));

        let own = crate::settings::Endpoints::new(
            Some(&endpoint("http://alloy")),
            Some(endpoint("http://tempo:4318/v1/traces")),
            crate::settings::Logs::Otlp(Some(endpoint("http://loki/otlp"))),
            None,
        );
        assert_eq!(own.traces, Some(endpoint("http://tempo:4318/v1/traces")));
        assert_eq!(own.logs, Some(endpoint("http://loki/otlp")));
        assert_eq!(own.metrics, Some(endpoint("http://alloy/v1/metrics")));

        let only_traces = crate::settings::Endpoints::new(
            None,
            Some(endpoint("http://tempo")),
            crate::settings::Logs::Otlp(None),
            None,
        );
        assert_eq!(
            only_traces,
            crate::settings::Endpoints { traces: Some(endpoint("http://tempo")), ..<_>::default() }
        );
        assert_eq!(
            crate::settings::Endpoints::new(None, None, crate::settings::Logs::Otlp(None), None),
            crate::settings::Endpoints::default()
        );

        let logs_off = crate::settings::Endpoints::new(
            Some(&endpoint("http://alloy")),
            None,
            crate::settings::Logs::Off,
            None,
        );
        assert_eq!(logs_off.logs, None);
        assert_eq!(logs_off.traces, Some(endpoint("http://alloy/v1/traces")));
        assert_eq!(logs_off.metrics, Some(endpoint("http://alloy/v1/metrics")));
    }

    #[test]
    fn headers_are_entries_whose_values_are_decoded_and_never_shown() {
        let headers: crate::settings::Headers =
            " Authorization = Basic%20aHVudGVyMg== ,x-scope-orgid=tenant".parse().unwrap();
        let mut pairs: Vec<_> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.to_str().unwrap(), value.is_sensitive()))
            .collect();
        pairs.sort_unstable();
        assert_eq!(
            pairs,
            [("authorization", "Basic aHVudGVyMg==", true), ("x-scope-orgid", "tenant", true)],
        );
        assert_eq!(format!("{headers:?}"), r#"Headers(["authorization", "x-scope-orgid"])"#);

        let refused = [
            ("authorization", "each entry is key=value, between commas"),
            ("a=1,", "each entry is key=value, between commas"),
            ("=hunter2", "an entry with no key"),
            ("bad name=hunter2", "not a header name"),
            ("a=hunter2\u{7f}", "a header's value is visible ASCII"),
            ("a=hunter2%", "a % in a value is two hex digits of UTF-8"),
            ("a=hunter2,A=hunter2", "a header set twice"),
        ];
        for (text, error) in refused {
            let refusal = text.parse::<crate::settings::Headers>().unwrap_err();
            assert_eq!(refusal.to_string(), error, "{text}");
        }
    }

    #[test]
    fn resource_attributes_are_entries_and_leave_the_processs_own_alone() {
        let attributes: crate::settings::ResourceAttributes =
            "service.namespace=homelab, deployment.environment.name=prod%2C%20eu".parse().unwrap();
        let pairs: Vec<_> = attributes.pairs().collect();
        assert_eq!(
            pairs,
            [("deployment.environment.name", "prod, eu"), ("service.namespace", "homelab")],
        );

        let own = "service.name, service.version and service.instance.id are the process's own";
        let refused = [
            ("service.name=other", own),
            ("a=1,service.version=2", own),
            ("service.instance.id=3", own),
            ("a=1,a=2", "an attribute set twice"),
            ("a", "each entry is key=value, between commas"),
            (" =1", "an entry with no key"),
        ];
        for (text, error) in refused {
            let refusal = text.parse::<crate::settings::ResourceAttributes>().unwrap_err();
            assert_eq!(refusal.to_string(), error, "{text}");
        }
    }

    #[test]
    fn a_percent_is_two_hex_digits_of_utf_8() {
        assert_eq!(crate::settings::percent_decode("a%20b%2c%2C"), Some("a b,,".to_owned()));
        assert_eq!(crate::settings::percent_decode("%C3%A9"), Some("é".to_owned()));
        assert_eq!(crate::settings::percent_decode("é"), Some("é".to_owned()));
        for refused in ["%", "%2", "%zz", "%C3", "%+1"] {
            assert_eq!(crate::settings::percent_decode(refused), None, "{refused}");
        }
    }
}
