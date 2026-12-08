use diesel_async::SimpleAsyncConnection as _;
use futures_core::Stream as _;

pub const DRAIN_MAX: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Outbox,
    Watch,
}

impl Channel {
    pub const ALL: [Self; 2] = [Self::Outbox, Self::Watch];

    #[expect(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "ALL holds a handful of channels, which fits u16"
    )]
    pub const COUNT: u16 = Self::ALL.len() as u16;

    const fn index(self) -> usize {
        match self {
            Self::Outbox => 0,
            Self::Watch => 1,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Outbox => "outbox",
            Self::Watch => "watch",
        }
    }
}

const _: () = {
    #[expect(clippy::as_conversions, reason = "u16::MAX widens to usize, and From isn't const")]
    const MAX: usize = u16::MAX as usize;
    assert!(Channel::ALL.len() <= MAX);
    assert!(matches!(Channel::ALL[Channel::Outbox.index()], Channel::Outbox));
    assert!(matches!(Channel::ALL[Channel::Watch.index()], Channel::Watch));
};

pub use crate::lock::Error;

pub(crate) async fn listen(
    config: &tokio_postgres::Config,
    channel: Channel,
) -> Result<Listener, crate::lock::Error> {
    let mut config = config.clone();
    config.application_name(match channel {
        Channel::Outbox => "outbox listener",
        Channel::Watch => "watch listener",
    });
    let mut connection = crate::lock::connect(config).await?;
    let name = channel.name();
    assert!(name.bytes().all(|byte| byte.is_ascii_lowercase()), "{name}");
    connection.batch_execute(&format!("LISTEN {name}")).await.map_err(crate::lock::Error::Query)?;
    Ok(Listener { connection, channel })
}

pub struct Listener {
    connection: crate::Connection,
    channel: Channel,
}

impl Listener {
    pub async fn notified(&mut self) -> Result<(), Ended> {
        self.next().await.map(drop)
    }

    pub async fn next(&mut self) -> Result<String, Ended> {
        let mut notifications = std::pin::pin!(self.connection.notifications_stream());
        let next = std::future::poll_fn(|context| notifications.as_mut().poll_next(context)).await;
        heard(self.channel, next)
    }

    pub fn drain(&mut self) -> Result<usize, Ended> {
        for drained in 0..DRAIN_MAX {
            let Some(next) = self.try_next() else {
                return Ok(drained);
            };
            next?;
        }
        Ok(DRAIN_MAX)
    }

    pub fn try_next(&mut self) -> Option<Result<String, Ended>> {
        let mut notifications = std::pin::pin!(self.connection.notifications_stream());
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        match notifications.as_mut().poll_next(&mut context) {
            std::task::Poll::Pending => None,
            std::task::Poll::Ready(next) => Some(heard(self.channel, next)),
        }
    }
}

fn heard(
    channel: Channel,
    next: Option<Result<diesel::pg::PgNotification, diesel::result::Error>>,
) -> Result<String, Ended> {
    match next {
        None => Err(Ended(None)),
        Some(Err(error)) => Err(Ended(Some(error))),
        Some(Ok(notification)) => {
            assert_eq!(notification.channel, channel.name(), "a session that listens on one");
            Ok(notification.payload)
        },
    }
}

#[derive(Debug)]
pub struct Ended(Option<diesel::result::Error>);

impl std::fmt::Display for Ended {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the session that listened ended")?;
        match &self.0 {
            Some(error) => write!(formatter, ": {error}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for Ended {}
