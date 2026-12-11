mod limit;

const CLIENT_CONNECTIONS_MAX: usize = 512;

const CLIENT_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(10);

const _: () = assert!(CLIENT_WAIT_MAX.as_nanos() < crate::shutdown::WAIT_MIN.as_nanos());

pub(crate) async fn rest(
    listener: tokio::net::TcpListener,
    state: handlers::state::AppState,
    draining: stop::Draining,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), stop::Error> {
    let listener =
        crate::serve::limit::Limited::new(listener, CLIENT_CONNECTIONS_MAX, CLIENT_WAIT_MAX);
    let router = handlers::rest::router_with::<crate::serve::limit::Serving>(state, draining);
    serve_on(listener, router, shutdown).await
}

struct PerConnection {
    router: handlers::rest::Served<crate::serve::limit::Serving>,
}

impl tower::Service<axum::serve::IncomingStream<'_, crate::serve::limit::Limited>>
    for PerConnection
{
    type Response = handlers::rest::Connection<crate::serve::limit::Serving>;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(
        &mut self,
        stream: axum::serve::IncomingStream<'_, crate::serve::limit::Limited>,
    ) -> Self::Future {
        let peer = stream.remote_addr().ip();
        std::future::ready(Ok(self.router.for_connection(stream.io().serving(), peer)))
    }
}

async fn serve_on(
    listener: crate::serve::limit::Limited,
    router: handlers::rest::Served<crate::serve::limit::Serving>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), stop::Error> {
    axum::serve(listener, PerConnection { router }).with_graceful_shutdown(shutdown).await?;
    Ok(())
}

#[cfg(test)]
mod rest_login_tests;
#[cfg(test)]
mod rest_samples_tests;
#[cfg(test)]
mod rest_tests;
#[cfg(test)]
mod samples_strategies;
