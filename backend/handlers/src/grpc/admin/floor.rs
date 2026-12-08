pub const ERROR_FLOOR_MAX: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorFloor(std::time::Duration);

impl ErrorFloor {
    const fn from_millis(millis: u64) -> Result<Self, FloorError> {
        if millis == 0 {
            return Err(FloorError::Zero);
        }
        let floor = std::time::Duration::from_millis(millis);
        if floor.as_millis() > ERROR_FLOOR_MAX.as_millis() {
            return Err(FloorError::PastMax);
        }
        Ok(Self(floor))
    }

    #[must_use]
    pub const fn get(self) -> std::time::Duration {
        self.0
    }

    pub(crate) async fn hold_errors<R>(
        self,
        answer: impl Future<Output = Result<R, tonic::Status>>,
    ) -> Result<R, tonic::Status> {
        let came_in_at = tokio::time::Instant::now();
        let answered = answer.await;
        if answered.is_err() {
            self.hold_from(came_in_at).await;
        }
        answered
    }

    async fn hold_from(self, came_in_at: tokio::time::Instant) {
        assert!(self.0 >= std::time::Duration::from_millis(1), "{:?}", self.0);
        assert!(self.0 <= ERROR_FLOOR_MAX, "{:?}", self.0);
        let answer_at = came_in_at + self.0;
        let late = tokio::time::Instant::now().saturating_duration_since(answer_at);
        if !late.is_zero() {
            tracing::warn!(
                floor_ms = self.0.as_millis(),
                late_ms = late.as_millis(),
                "an admin call that failed took longer than the floor, so it answers now"
            );
        }
        tokio::time::sleep_until(answer_at).await;
        let answered_at = tokio::time::Instant::now();
        assert!(answered_at >= answer_at, "answered at {answered_at:?}, before {answer_at:?}");
    }
}

impl std::str::FromStr for ErrorFloor {
    type Err = FloorError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let millis: u64 = text.parse().map_err(|_| FloorError::NotMillis)?;
        Self::from_millis(millis)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum FloorError {
    NotMillis,
    Zero,
    PastMax,
}

impl std::fmt::Display for FloorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotMillis => formatter.write_str("a whole number of milliseconds"),
            Self::Zero => formatter
                .write_str("at least 1, so that every admin call that fails takes the same time"),
            Self::PastMax => write!(
                formatter,
                "at most {}, so that a held error finishes within a shutdown",
                ERROR_FLOOR_MAX.as_millis()
            ),
        }
    }
}

impl std::error::Error for FloorError {}

#[cfg(test)]
mod tests {
    use tracing_subscriber::layer::SubscriberExt as _;

    #[derive(Default, Clone)]
    struct Said(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Said {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut fields = Fields(vec![event.metadata().level().to_string()]);
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields.0.join(" "));
        }
    }

    struct Fields(Vec<String>);

    impl tracing::field::Visit for Fields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push(format!("{}={value:?}", field.name()));
        }
    }

    async fn held(
        answer_after: std::time::Duration,
        answer: Result<u8, tonic::Status>,
    ) -> (Result<u8, tonic::Status>, std::time::Duration, Vec<String>) {
        let said = Said::default();
        let _said =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(said.clone()));
        let floor: crate::grpc::admin::floor::ErrorFloor = "1000".parse().unwrap();
        let came_in_at = tokio::time::Instant::now();
        let answered = floor
            .hold_errors(async move {
                tokio::time::sleep(answer_after).await;
                answer
            })
            .await;
        let took = came_in_at.elapsed();
        let said = said.0.lock().unwrap().clone();
        (answered, took, said)
    }

    #[tokio::test(start_paused = true)]
    async fn an_error_under_the_floor_answers_at_the_floor_from_when_the_call_came_in() {
        let refused = tonic::Status::unauthenticated("refused");
        let (answered, took, said) =
            held(std::time::Duration::from_millis(300), Err(refused)).await;

        let status = answered.unwrap_err();
        assert_eq!((status.code(), status.message()), (tonic::Code::Unauthenticated, "refused"));
        assert_eq!(took, std::time::Duration::from_millis(1000));
        assert_eq!(said, Vec::<String>::new());
    }

    #[tokio::test(start_paused = true)]
    async fn an_error_at_the_floor_answers_then_and_says_nothing() {
        let refused = tonic::Status::unauthenticated("refused");
        let (answered, took, said) =
            held(std::time::Duration::from_millis(1000), Err(refused)).await;

        assert_eq!(answered.unwrap_err().code(), tonic::Code::Unauthenticated);
        assert_eq!(took, std::time::Duration::from_millis(1000));
        assert_eq!(said, Vec::<String>::new());
    }

    #[tokio::test(start_paused = true)]
    async fn an_error_past_the_floor_answers_at_once_and_warns_how_late_it_is() {
        let refused = tonic::Status::unauthenticated("refused");
        let (answered, took, said) =
            held(std::time::Duration::from_millis(1250), Err(refused)).await;

        assert_eq!(answered.unwrap_err().code(), tonic::Code::Unauthenticated);
        assert_eq!(took, std::time::Duration::from_millis(1250));
        assert_eq!(
            said,
            ["WARN message=an admin call that failed took longer than the floor, so it answers \
              now floor_ms=1000 late_ms=250"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_success_answers_as_soon_as_it_is_ready() {
        let (answered, took, said) = held(std::time::Duration::from_millis(300), Ok(7)).await;

        assert_eq!(answered.unwrap(), 7);
        assert_eq!(took, std::time::Duration::from_millis(300));
        assert_eq!(said, Vec::<String>::new());
    }

    #[test]
    fn an_error_floor_is_whole_milliseconds_from_one_to_its_most() {
        let floor =
            |text: &str| text.parse().map(|floor: crate::grpc::admin::floor::ErrorFloor| floor.0);
        for text in ["1", "+1"] {
            assert_eq!(floor(text), Ok(std::time::Duration::from_millis(1)), "{text}");
        }
        let most = crate::grpc::admin::floor::ERROR_FLOOR_MAX;
        assert_eq!(floor(&most.as_millis().to_string()), Ok(most));
        let past = (most.as_millis() + 1).to_string();
        assert_eq!(
            past.parse::<crate::grpc::admin::floor::ErrorFloor>(),
            Err(crate::grpc::admin::floor::FloorError::PastMax)
        );
        assert_eq!(
            "0".parse::<crate::grpc::admin::floor::ErrorFloor>(),
            Err(crate::grpc::admin::floor::FloorError::Zero)
        );
        for text in ["-1", "1.5", "1ms", " 1", ""] {
            assert_eq!(
                text.parse::<crate::grpc::admin::floor::ErrorFloor>(),
                Err(crate::grpc::admin::floor::FloorError::NotMillis),
                "{text}"
            );
        }
        assert_eq!(
            crate::grpc::admin::floor::FloorError::PastMax.to_string(),
            "at most 5000, so that a held error finishes within a shutdown",
        );
    }
}
