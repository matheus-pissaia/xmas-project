pub use features::watch::{
    Builder, End, Hub, IDLE_MAX, Opened, READ_KEYS_MAX, ReadOutcome, Refused, STREAMS_MAX,
    TOPIC_SIZE_MAX, Topic, Values, Version, Versioned, Watch, Watcher, Watches, changed,
};

const RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(5);

const LISTEN_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(5);

pub async fn run(
    watches: features::watch::Watches,
    database: database_runtime::Database,
    sessions: database_runtime::Sessions,
    stop: stop::Stop,
) -> Result<(), stop::Error> {
    let session = Session::Paused { until: tokio::time::Instant::now() };
    let mut listening = Listening { watches, database, sessions, session };
    let mut read_at = tokio::time::Instant::now();
    loop {
        if stop.is_closed() {
            return Ok(());
        }
        listening.listen(&stop).await;
        if stop.is_closed() {
            return Ok(());
        }
        let mut wake = None;
        if listening.watches.has_changed() {
            if read_at <= tokio::time::Instant::now() {
                let mut ended = None;
                let Listening { watches, database, sessions: _, session } = &mut listening;
                let pool = database.pool();
                let read = {
                    let read = async {
                        match watches.read_changed(&pool).await {
                            features::watch::ReadOutcome::Succeeded => Read::Succeeded,
                            features::watch::ReadOutcome::Failed => Read::Failed,
                        }
                    };
                    let hearing = async {
                        if let Session::Listening(listener) = session {
                            ended = Some(loop {
                                match listener.next().await {
                                    Ok(payload) => watches.heard(&payload),
                                    Err(ended) => break ended,
                                }
                            });
                        }
                        std::future::pending::<std::convert::Infallible>().await
                    };
                    tokio::select! {
                        biased;
                        () = stop.closed() => Read::Stopped,
                        read = read => read,
                        never = hearing => match never {},
                    }
                };
                if let Some(ended) = ended {
                    listening.listen_again(&ended);
                }
                match read {
                    Read::Succeeded => {},
                    Read::Failed => read_at = tokio::time::Instant::now() + RETRY_AFTER,
                    Read::Stopped => return Ok(()),
                }
                continue;
            }
            wake = Some(read_at);
        }
        if let Session::Paused { until } = listening.session {
            wake = Some(wake.map_or(until, |wake: tokio::time::Instant| wake.min(until)));
        }
        let next = async {
            match &mut listening.session {
                Session::Listening(listener) => listener.next().await,
                Session::Paused { .. } => std::future::pending().await,
            }
        };
        let woken = async {
            match wake {
                Some(wake) => tokio::time::sleep_until(wake).await,
                None => std::future::pending().await,
            }
        };
        let next = tokio::select! {
            biased;
            () = stop.closed() => return Ok(()),
            next = next => next,
            () = woken => continue,
        };
        let ended = match next {
            Ok(payload) => {
                listening.watches.heard(&payload);
                match &mut listening.session {
                    Session::Listening(listener) => drain(listener, &listening.watches).err(),
                    Session::Paused { .. } => None,
                }
            },
            Err(ended) => Some(ended),
        };
        if let Some(ended) = ended {
            listening.listen_again(&ended);
        }
    }
}

struct Listening {
    watches: features::watch::Watches,
    database: database_runtime::Database,
    sessions: database_runtime::Sessions,
    session: Session,
}

#[expect(
    clippy::large_enum_variant,
    reason = "one for the process, so what a paused one leaves unused is held once, and not boxed"
)]
enum Session {
    Listening(database_runtime::listen::Listener),
    Paused { until: tokio::time::Instant },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Read {
    Succeeded,
    Failed,
    Stopped,
}

impl Listening {
    async fn listen(&mut self, stop: &stop::Stop) {
        let Session::Paused { until } = self.session else {
            return;
        };
        if !pause_ended(until, tokio::time::Instant::now()) {
            return;
        }
        let made = tokio::select! {
            biased;
            () = stop.closed() => return,
            made = tokio::time::timeout(
                LISTEN_WAIT_MAX,
                self.sessions.listen(database::listen::Channel::Watch),
            ) => made,
        };
        let error = match made {
            Ok(Ok(listener)) => {
                self.session = Session::Listening(listener);
                self.watches.mark_all();
                return;
            },
            Ok(Err(error)) => error.to_string(),
            Err(_elapsed) => format!("no session within {LISTEN_WAIT_MAX:?}"),
        };
        tracing::warn!(error, "the watches' listener isn't listening, and tries again");
        self.session = Session::Paused { until: tokio::time::Instant::now() + RETRY_AFTER };
    }

    fn listen_again(&mut self, ended: &database_runtime::listen::Ended) {
        self.session = Session::Paused { until: tokio::time::Instant::now() };
        tracing::warn!(error = %ended, "the watches' listener listens again");
    }
}

fn pause_ended(until: tokio::time::Instant, now: tokio::time::Instant) -> bool {
    until <= now
}

fn drain(
    listener: &mut database_runtime::listen::Listener,
    watches: &features::watch::Watches,
) -> Result<(), database_runtime::listen::Ended> {
    for _ in 0..database_runtime::listen::DRAIN_MAX {
        let Some(next) = listener.try_next() else {
            return Ok(());
        };
        watches.heard(&next?);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
