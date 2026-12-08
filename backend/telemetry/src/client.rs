use opentelemetry::context::FutureExt as _;

#[derive(Debug)]
pub(crate) struct OnRuntime {
    runtime: tokio::runtime::Handle,
    inner: opentelemetry_http::hyper::HyperClient,
    headers: crate::Headers,
}

impl OnRuntime {
    pub(crate) fn new(
        runtime: tokio::runtime::Handle,
        timeout: std::time::Duration,
        headers: crate::Headers,
    ) -> Self {
        Self {
            runtime,
            inner: opentelemetry_http::hyper::HyperClient::with_default_connector(timeout, None),
            headers,
        }
    }
}

#[async_trait::async_trait]
impl opentelemetry_http::HttpClient for OnRuntime {
    async fn send_bytes(
        &self,
        mut request: opentelemetry_http::Request<opentelemetry_http::Bytes>,
    ) -> Result<
        opentelemetry_http::Response<opentelemetry_http::Bytes>,
        opentelemetry_http::HttpError,
    > {
        for (name, value) in self.headers.iter() {
            request.headers_mut().insert(name.clone(), value.clone());
        }
        let inner = self.inner.clone();
        let suppressed = opentelemetry::Context::current().with_telemetry_suppressed();
        let sent = async move { inner.send_bytes(request).await }.with_context(suppressed);
        self.runtime.spawn(sent).await?
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::io::Write as _;

    use opentelemetry_http::HttpClient as _;

    #[test]
    fn a_request_runs_on_the_runtime_and_gives_the_servers_response() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\nexport") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            stream.write_all(b"HTTP/1.1 202 Accepted\r\ncontent-length: 2\r\n\r\nok").unwrap();
            String::from_utf8(request).unwrap()
        });

        let process = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let headers = "authorization=Basic%20hunter2,x-scope-orgid=tenant".parse().unwrap();
        let client = crate::client::OnRuntime::new(
            process.handle().clone(),
            std::time::Duration::from_secs(10),
            headers,
        );
        assert!(!format!("{client:?}").contains("hunter2"));
        let request = opentelemetry_http::Request::post(format!("http://{address}/v1/logs"))
            .header("authorization", "Basic from-the-environment")
            .header("content-length", "6")
            .body(opentelemetry_http::Bytes::from_static(b"export"))
            .unwrap();
        let bare = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let response = std::thread::spawn(move || bare.block_on(client.send_bytes(request)))
            .join()
            .unwrap()
            .unwrap();

        assert_eq!(response.status(), 202);
        assert_eq!(response.body().as_ref(), b"ok");
        let sent = server.join().unwrap();
        assert!(sent.starts_with("POST /v1/logs HTTP/1.1\r\n"), "{sent}");
        assert!(sent.contains("\r\nauthorization: Basic hunter2\r\n"), "{sent}");
        assert!(sent.contains("\r\nx-scope-orgid: tenant\r\n"), "{sent}");
        assert!(!sent.contains("from-the-environment"), "{sent}");
    }
}
