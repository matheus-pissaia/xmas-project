pub mod admin;
mod samples;
mod whole;

use tonic::codegen::tokio_stream::StreamExt as _;

pub const WATCH_STOPPING: &str = "the server is stopping: open the watch again";

struct Scaffold;

#[tonic::async_trait]
impl crate::grpc::whole::public::ScaffoldService for Scaffold {
    const PING_TRANSACTIONS: database::Budget = database::Budget::of(0);

    async fn ping(
        &self,
        _: tonic::Request<crate::grpc::whole::public::PingRequest>,
    ) -> Result<tonic::Response<crate::proto::PingResponse>, tonic::Status> {
        Ok(tonic::Response::new(crate::proto::PingResponse {
            message: features::ping::ping().to_owned(),
        }))
    }
}

impl From<crate::parse::FieldError> for tonic::Status {
    fn from(error: crate::parse::FieldError) -> Self {
        Self::invalid_argument(error.to_string())
    }
}

fn database_status(error: &database::Error) -> tonic::Status {
    tracing::error!(%error, "database error");
    let failure = crate::failure::DatabaseFailure::classify(error);
    let message = failure.message();
    match failure {
        crate::failure::DatabaseFailure::Unavailable => tonic::Status::unavailable(message),
        crate::failure::DatabaseFailure::Conflicted => tonic::Status::aborted(message),
        crate::failure::DatabaseFailure::CommitUnknown => tonic::Status::unknown(message),
        crate::failure::DatabaseFailure::Internal => tonic::Status::internal(message),
    }
}

fn watched<W: features::watch::Watch, M: Send + 'static>(
    first: W::Value,
    watcher: features::watch::Watcher<W>,
    message: fn(W::Value) -> M,
) -> tonic::codegen::BoxStream<M> {
    let after = WatchStream { next: Some(Box::pin(watched_next(watcher))), message };
    Box::pin(tonic::codegen::tokio_stream::once(Ok(message(first))).chain(after))
}

type Next<W> = std::pin::Pin<
    Box<
        dyn Future<
                Output = (
                    features::watch::Watcher<W>,
                    Result<<W as features::watch::Watch>::Value, features::watch::End>,
                ),
            > + Send,
    >,
>;

async fn watched_next<W: features::watch::Watch>(
    mut watcher: features::watch::Watcher<W>,
) -> (features::watch::Watcher<W>, Result<W::Value, features::watch::End>) {
    let next = watcher.next().await;
    (watcher, next)
}

struct WatchStream<W: features::watch::Watch, M> {
    next: Option<Next<W>>,
    message: fn(W::Value) -> M,
}

impl<W: features::watch::Watch, M: Send + 'static> tonic::codegen::tokio_stream::Stream
    for WatchStream<W, M>
{
    type Item = Result<M, tonic::Status>;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let Some(pending) = this.next.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        let std::task::Poll::Ready((watcher, next)) = pending.as_mut().poll(context) else {
            return std::task::Poll::Pending;
        };
        match next {
            Ok(value) => {
                this.next = Some(Box::pin(watched_next(watcher)));
                std::task::Poll::Ready(Some(Ok((this.message)(value))))
            },
            Err(end) => {
                this.next = None;
                let status = match end {
                    features::watch::End::Last => None,
                    features::watch::End::Idle => Some(tonic::Status::unavailable(
                        "the watch went too long without a change: open it again",
                    )),
                    features::watch::End::Stopped => {
                        Some(tonic::Status::unavailable(WATCH_STOPPING))
                    },
                    features::watch::End::Gone => {
                        Some(tonic::Status::not_found("what the watch watched is gone"))
                    },
                };
                std::task::Poll::Ready(status.map(Err))
            },
        }
    }
}

#[must_use]
pub fn routes(state: crate::state::AppState) -> tonic::service::Routes {
    crate::grpc::whole::public::routes(Scaffold, samples::Samples::new(state))
}

#[cfg(test)]
mod tests {
    fn refused(kind: diesel::result::DatabaseErrorKind) -> diesel::result::Error {
        diesel::result::Error::DatabaseError(kind, Box::new("refused on table samples".to_owned()))
    }

    #[test]
    fn a_database_error_is_a_code_for_what_the_client_can_do_and_says_no_more() {
        let cases = [
            (
                database::Error::Pool(database::PoolError::Timeout(
                    deadpool::managed::TimeoutType::Wait,
                )),
                tonic::Code::Unavailable,
            ),
            (
                database::Error::Query(refused(
                    diesel::result::DatabaseErrorKind::SerializationFailure,
                )),
                tonic::Code::Aborted,
            ),
            (
                database::Error::Aborted(diesel::result::DatabaseErrorKind::SerializationFailure),
                tonic::Code::Aborted,
            ),
            (
                database::Error::CommitUnknown(refused(
                    diesel::result::DatabaseErrorKind::UniqueViolation,
                )),
                tonic::Code::Unknown,
            ),
            (
                database::Error::Query(refused(diesel::result::DatabaseErrorKind::UniqueViolation)),
                tonic::Code::Internal,
            ),
            (
                database::Error::Aborted(diesel::result::DatabaseErrorKind::UniqueViolation),
                tonic::Code::Internal,
            ),
            (
                database::Error::RowCount { expected: 1..=1, found: database::Found::Exactly(0) },
                tonic::Code::Internal,
            ),
            (
                database::Error::RowCount { expected: 0..=1, found: database::Found::PastMax },
                tonic::Code::Internal,
            ),
        ];

        for (error, code) in cases {
            let status = crate::grpc::database_status(&error);

            assert_eq!(status.code(), code, "{error}");
            assert!(!status.message().contains("samples"), "{error}: {}", status.message());
            assert!(status.details().is_empty(), "{error}");
        }
    }
}
