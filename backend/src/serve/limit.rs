pub(super) struct Limited {
    listener: tokio::net::TcpListener,
    permits: std::sync::Arc<tokio::sync::Semaphore>,
    client_wait_max: std::time::Duration,
}

impl Limited {
    pub(super) fn new(
        listener: tokio::net::TcpListener,
        connections_max: usize,
        client_wait_max: std::time::Duration,
    ) -> Self {
        assert!(connections_max > 0);
        assert!(connections_max <= tokio::sync::Semaphore::MAX_PERMITS);
        assert!(!client_wait_max.is_zero());
        Self {
            listener,
            permits: std::sync::Arc::new(tokio::sync::Semaphore::new(connections_max)),
            client_wait_max,
        }
    }
}

impl axum::serve::Listener for Limited {
    type Io = Held;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let permit = match std::sync::Arc::clone(&self.permits).acquire_owned().await {
            Ok(permit) => permit,
            Err(_closed) => unreachable!("nothing closes the permits"),
        };
        let (stream, address) = axum::serve::Listener::accept(&mut self.listener).await;
        if let Err(error) = stream.set_nodelay(true) {
            tracing::warn!(%error, "REST: TCP_NODELAY");
        }
        let held = Held {
            stream,
            serving: Serving::default(),
            left: 0,
            client_wait_max: self.client_wait_max,
            deadline: Box::pin(tokio::time::sleep(self.client_wait_max)),
            _permit: permit,
        };
        (held, address)
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

#[derive(Clone, Default)]
pub(super) struct Serving(std::sync::Arc<Counts>);

#[derive(Default)]
struct Counts {
    in_service: std::sync::atomic::AtomicUsize,
    left: std::sync::atomic::AtomicU64,
}

impl Serving {
    pub(super) fn enter(&self) -> InService {
        self.0.in_service.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        InService(self.clone())
    }
}

impl handlers::rest::InService for Serving {
    type Guard = InService;

    fn enter(&self) -> Self::Guard {
        Self::enter(self)
    }
}

pub(super) struct InService(Serving);

impl Drop for InService {
    fn drop(&mut self) {
        let counts = &(self.0).0;
        counts.left.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let in_service = counts.in_service.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        assert!(in_service > 0);
    }
}

pub(super) struct Held {
    stream: tokio::net::TcpStream,
    serving: Serving,
    left: u64,
    client_wait_max: std::time::Duration,
    deadline: std::pin::Pin<Box<tokio::time::Sleep>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Held {
    pub(super) fn serving(&self) -> Serving {
        self.serving.clone()
    }

    fn poll_waited_out(&mut self, context: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        if self.serving.0.in_service.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            return std::task::Poll::Pending;
        }
        let left = self.serving.0.left.load(std::sync::atomic::Ordering::SeqCst);
        if left != self.left {
            self.left = left;
            self.wait_again();
        }
        self.deadline.as_mut().poll(context)
    }

    fn wait_again(&mut self) {
        self.deadline.as_mut().reset(tokio::time::Instant::now() + self.client_wait_max);
    }
}

fn waited_out() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "the client kept the connection waiting past its most",
    )
}

impl tokio::io::AsyncRead for Held {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.poll_waited_out(context).is_ready() {
            return std::task::Poll::Ready(Err(waited_out()));
        }
        std::pin::Pin::new(&mut this.stream).poll_read(context, buffer)
    }
}

impl tokio::io::AsyncWrite for Held {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.poll_waited_out(context).is_ready() {
            return std::task::Poll::Ready(Err(waited_out()));
        }
        let written = std::pin::Pin::new(&mut this.stream).poll_write(context, buffer);
        if let std::task::Poll::Ready(Ok(1..)) = written {
            this.wait_again();
        }
        written
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_flush(context)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use axum::serve::Listener as _;
    use tokio::io::AsyncReadExt as _;
    use tokio::io::AsyncWriteExt as _;

    const WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(10);

    const WAIT_REFUSED: std::time::Duration = std::time::Duration::from_millis(200);

    const CLIENT_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

    async fn limited(permits: usize) -> (crate::serve::limit::Limited, std::net::SocketAddr) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        (crate::serve::limit::Limited::new(listener, permits, CLIENT_WAIT), address)
    }

    async fn connected() -> (tokio::net::TcpStream, crate::serve::limit::Held) {
        let (mut limited, address) = limited(1).await;
        let client = tokio::net::TcpStream::connect(address).await.unwrap();
        let (held, _) = tokio::time::timeout(WAIT_MAX, limited.accept()).await.unwrap();
        (client, held)
    }

    async fn read_error(held: &mut crate::serve::limit::Held) -> std::io::ErrorKind {
        let read = tokio::time::timeout(WAIT_MAX, held.read(&mut [0; 1])).await.unwrap();
        read.unwrap_err().kind()
    }

    #[tokio::test]
    async fn accepts_no_more_than_its_permits_until_a_connection_closes() {
        let (mut limited, address) = limited(1).await;

        let _first = tokio::net::TcpStream::connect(address).await.unwrap();
        let (held, _) = tokio::time::timeout(WAIT_MAX, limited.accept()).await.unwrap();

        let _second = tokio::net::TcpStream::connect(address).await.unwrap();
        assert!(tokio::time::timeout(WAIT_REFUSED, limited.accept()).await.is_err());

        drop(held);
        tokio::time::timeout(WAIT_MAX, limited.accept()).await.unwrap();
    }

    #[tokio::test]
    async fn a_client_that_sends_nothing_is_cut_off_past_the_wait() {
        let started = tokio::time::Instant::now();
        let (_client, mut held) = connected().await;

        assert_eq!(read_error(&mut held).await, std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= CLIENT_WAIT, "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_client_that_sends_a_byte_at_a_time_is_cut_off_all_the_same() {
        let started = tokio::time::Instant::now();
        let (mut client, mut held) = connected().await;
        tokio::spawn(async move {
            while client.write_all(b"a").await.is_ok() {
                tokio::time::sleep(CLIENT_WAIT / 10).await;
            }
        });

        let mut buffer = [0; 1];
        let failed = tokio::time::timeout(WAIT_MAX, async {
            loop {
                match held.read(&mut buffer).await {
                    Ok(0) => panic!("the client closed the connection"),
                    Ok(_) => {},
                    Err(error) => return error.kind(),
                }
            }
        });
        assert_eq!(failed.await.unwrap(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < CLIENT_WAIT * 2, "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_request_in_the_service_isnt_cut_off_and_the_wait_starts_when_it_leaves() {
        let (_client, mut held) = connected().await;

        let in_service = held.serving.enter();
        assert!(tokio::time::timeout(CLIENT_WAIT * 3, held.read(&mut [0; 1])).await.is_err());

        drop(in_service);
        let left = tokio::time::Instant::now();
        assert_eq!(read_error(&mut held).await, std::io::ErrorKind::TimedOut);
        assert!(left.elapsed() >= CLIENT_WAIT, "{:?}", left.elapsed());
    }

    #[tokio::test]
    async fn a_client_that_reads_a_long_response_as_it_comes_isnt_cut_off() {
        const LENGTH: usize = 64 << 20;
        const BURST: usize = 8 << 20;
        let (mut client, mut held) = connected().await;

        let write = tokio::spawn(async move { held.write_all(&vec![0; LENGTH]).await });
        let started = tokio::time::Instant::now();
        let mut buffer = vec![0; 64 << 10];
        let mut read = 0;
        while read < LENGTH {
            tokio::time::sleep(CLIENT_WAIT * 2 / 5).await;
            let burst_end = (read + BURST).min(LENGTH);
            while read < burst_end {
                let length = (burst_end - read).min(buffer.len());
                client.read_exact(&mut buffer[..length]).await.unwrap();
                read += length;
            }
        }

        tokio::time::timeout(WAIT_MAX, write).await.unwrap().unwrap().unwrap();
        assert!(started.elapsed() > CLIENT_WAIT * 2, "{:?}", started.elapsed());
    }
}
