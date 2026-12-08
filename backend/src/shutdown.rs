pub(crate) const SHUTDOWN_MAX: std::time::Duration = std::time::Duration::from_secs(25);

pub(crate) const FLUSH_MAX: std::time::Duration = std::time::Duration::from_secs(5);

pub(crate) const FINISHED_BY: std::time::Duration = SHUTDOWN_MAX.checked_sub(FLUSH_MAX).unwrap();

pub(crate) const DRAIN_MAX: std::time::Duration = std::time::Duration::from_secs(4);

pub(crate) const WAIT_MIN: std::time::Duration = FINISHED_BY.checked_sub(DRAIN_MAX).unwrap();

const _: () = assert!(!WAIT_MIN.is_zero());

pub(crate) const LEADER_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

const _: () = assert!(LEADER_WAIT.as_secs() < WAIT_MIN.as_secs());

const _: () =
    assert!(handlers::grpc::admin::floor::ERROR_FLOOR_MAX.as_millis() < WAIT_MIN.as_millis());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DrainWindow(std::time::Duration);

impl DrainWindow {
    pub(crate) const fn get(self) -> std::time::Duration {
        self.0
    }
}

impl std::str::FromStr for DrainWindow {
    type Err = DrainError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let seconds: u64 = text.parse().map_err(|_| DrainError::NotSeconds)?;
        if seconds > DRAIN_MAX.as_secs() {
            return Err(DrainError::PastMax);
        }
        Ok(Self(std::time::Duration::from_secs(seconds)))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DrainError {
    NotSeconds,
    PastMax,
}

impl std::fmt::Display for DrainError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSeconds => formatter.write_str("a whole number of seconds"),
            Self::PastMax => write!(
                formatter,
                "at most {}, so that what is in flight has {}s to finish within the shutdown's {}s",
                DRAIN_MAX.as_secs(),
                WAIT_MIN.as_secs(),
                SHUTDOWN_MAX.as_secs(),
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Signal {
    Terminate,
    Interrupt,
}

impl Signal {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Terminate => "SIGTERM",
            Self::Interrupt => "SIGINT",
        }
    }
}

pub(crate) struct Signals {
    terminate: tokio::signal::unix::Signal,
    interrupt: tokio::signal::unix::Signal,
}

impl Signals {
    pub(crate) fn new() -> std::io::Result<Self> {
        Ok(Self {
            terminate: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?,
            interrupt: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?,
        })
    }

    pub(crate) async fn next(&mut self) -> Signal {
        let (received, signal) = tokio::select! {
            received = self.terminate.recv() => (received, Signal::Terminate),
            received = self.interrupt.recv() => (received, Signal::Interrupt),
        };
        let name = signal.name();
        assert!(received.is_some(), "{name}: the signal driver outlives every wait for a signal");
        signal
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_drain_window_is_whole_seconds_up_to_its_most() {
        assert_eq!("0".parse(), Ok(crate::shutdown::DrainWindow(std::time::Duration::ZERO)));
        assert_eq!(
            crate::shutdown::DRAIN_MAX.as_secs().to_string().parse(),
            Ok(crate::shutdown::DrainWindow(crate::shutdown::DRAIN_MAX))
        );
        let past = (crate::shutdown::DRAIN_MAX.as_secs() + 1).to_string();
        assert_eq!(
            past.parse::<crate::shutdown::DrainWindow>(),
            Err(crate::shutdown::DrainError::PastMax)
        );
        for text in ["-1", "1.5", "1s", " 1", ""] {
            assert_eq!(
                text.parse::<crate::shutdown::DrainWindow>(),
                Err(crate::shutdown::DrainError::NotSeconds),
                "{text}"
            );
        }
        assert_eq!(
            crate::shutdown::DrainError::PastMax.to_string(),
            "at most 4, so that what is in flight has 16s to finish within the shutdown's 25s",
        );
    }
}
