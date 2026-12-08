pub use database::queries::cron_runs::{OVERDUE_AFTER, TIMEOUT_MAX, TIMEOUT_MIN};
pub use features::cron::{Scheduled, Spec};
use tracing::Instrument as _;

#[derive(Clone)]
pub struct Context {
    pub database: database_runtime::Database,
}

pub type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobEnd {
    Finished,
    Interrupted,
}

pub type JobFuture = std::pin::Pin<Box<dyn Future<Output = Result<JobEnd, Error>> + Send>>;

pub type Job = fn(Context, stop::Stop) -> JobFuture;

pub const STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

pub const WRITE_AFTER_STOP: std::time::Duration = std::time::Duration::from_secs(4);

const FINISHED_SPARE: std::time::Duration = std::time::Duration::from_secs(1);

pub const FINISHED_WITHIN: std::time::Duration =
    STOP_WAIT.checked_add(WRITE_AFTER_STOP).unwrap().checked_add(FINISHED_SPARE).unwrap();

const BUILT_IN_COUNT: usize = 1;

static BUILT_IN: [&Cron; BUILT_IN_COUNT] = [&PRUNE];

pub const CONNECTIONS_EXTRA: usize = BUILT_IN_COUNT + 1;

pub const CRONS_MAX: usize = stop::TASKS_MAX;

const _: () = assert!(CRONS_MAX <= database::queries::crons::SWITCHES_MAX);

pub const RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(5);

pub struct Cron {
    key: database::queries::cron_runs::Key,
    interval: database::queries::cron_runs::Interval,
    timeout: database::queries::cron_runs::Timeout,
    transactions: database::Budget,
    job: Job,
}

impl Cron {
    #[must_use]
    pub const fn new(
        key: &'static str,
        interval: std::time::Duration,
        timeout: std::time::Duration,
        transactions: database::Budget,
        job: Job,
    ) -> Self {
        let (key, interval, timeout) = (
            database::queries::cron_runs::Key::new(key),
            database::queries::cron_runs::Interval::new(interval),
            database::queries::cron_runs::Timeout::new(timeout),
        );
        Self { key, interval, timeout, transactions, job }
    }

    #[must_use]
    pub const fn key(&self) -> database::queries::cron_runs::Key {
        self.key
    }

    #[must_use]
    pub const fn interval(&self) -> database::queries::cron_runs::Interval {
        self.interval
    }

    #[must_use]
    pub const fn timeout(&self) -> database::queries::cron_runs::Timeout {
        self.timeout
    }
}

static PRUNE: Cron = Cron::new(
    "prune-cron-runs",
    PRUNE_INTERVAL,
    std::time::Duration::from_secs(60),
    database::Budget::of(1 + PRUNE_BATCHES_MAX.get()),
    |context, stop| {
        Box::pin(async move {
            let abandon = async |connection: &mut database::WriteConnection<'_>| {
                database::queries::cron_runs::abandon_all_overdue(connection, PRUNE_BATCH_ROWS_MAX)
                    .await
            };
            let abandoned = context.database.write(abandon).await?;
            let batch = || {
                context.database.write(async |connection| {
                    let before = connection.now().get() - PRUNE_AFTER;
                    database::queries::cron_runs::prune_finished_before(
                        connection,
                        before,
                        PRUNE_BATCH_ROWS_MAX,
                    )
                    .await
                })
            };
            let deleted =
                delete_in_batches(&stop, PRUNE_BATCH_ROWS_MAX, PRUNE_BATCHES_MAX, batch).await?;
            tracing::info!(
                abandoned,
                pruned = deleted.rows,
                "abandoned the overdue runs that no claim did, and pruned those that finished long \
                 ago"
            );
            Ok::<_, Error>(deleted.end)
        })
    },
);

const PRUNE_INTERVAL: std::time::Duration = std::time::Duration::from_hours(1);

pub const PRUNE_AFTER: std::time::Duration = std::time::Duration::from_hours(30 * 24);

pub const PRUNE_BATCH_ROWS_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(1000).unwrap();

pub const PRUNE_BATCHES_MAX: std::num::NonZeroU16 = std::num::NonZeroU16::new(200).unwrap();

#[expect(clippy::as_conversions, reason = "two u16s to a u64, which widens, as `From` isn't const")]
pub const RUNS_PER_PRUNE_MAX: u64 =
    PRUNE_BATCH_ROWS_MAX.get() as u64 * PRUNE_BATCHES_MAX.get() as u64 / 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deleted {
    pub rows: u64,
    pub end: JobEnd,
}

pub async fn delete_in_batches<B, F>(
    stop: &stop::Stop,
    batch_rows_max: std::num::NonZeroU16,
    batches_max: std::num::NonZeroU16,
    mut batch: B,
) -> Result<Deleted, database::Error>
where
    B: FnMut() -> F,
    F: Future<Output = Result<usize, database::Error>>,
{
    let rows_max = u64::from(batch_rows_max.get());
    let mut rows: u64 = 0;
    for _ in 0..batches_max.get() {
        if stop.is_closed() {
            return Ok(Deleted { rows, end: JobEnd::Interrupted });
        }
        let deleted = u64::try_from(batch().await?).unwrap_or_else(|_| unreachable!());
        assert!(deleted <= rows_max, "{deleted} rows in a batch of {rows_max} at most");
        rows += deleted;
        assert!(rows <= rows_max * u64::from(batches_max.get()));
        if deleted < rows_max {
            return Ok(Deleted { rows, end: JobEnd::Finished });
        }
    }
    tracing::warn!(rows, "a delete ran its batches, and leaves the rest to its next run");
    Ok(Deleted { rows, end: JobEnd::Finished })
}

pub struct Schedule {
    crons: Vec<&'static Cron>,
    specs: Vec<features::cron::Spec>,
    keys: database::queries::crons::Keys,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ScheduleError {
    SameKey(database::queries::cron_runs::Key),
    TooMany(usize),
    TooFrequent(u64),
}

impl std::fmt::Display for ScheduleError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SameKey(key) => write!(formatter, "two crons have the key {}", key.get()),
            Self::TooMany(count) => write!(
                formatter,
                "{count} crons, with the scheduler's own, where {CRONS_MAX} at most can run"
            ),
            Self::TooFrequent(runs) => write!(
                formatter,
                "crons that finish {runs} runs an hour, where the prune keeps up with \
                 {RUNS_PER_PRUNE_MAX}"
            ),
        }
    }
}

impl std::error::Error for ScheduleError {}

impl features::cron::Schedule for Schedule {
    fn specs(&self) -> &[features::cron::Spec] {
        &self.specs
    }

    fn keys(&self) -> &database::queries::crons::Keys {
        &self.keys
    }
}

impl Schedule {
    pub fn new(crons: &'static [Cron]) -> Result<Self, ScheduleError> {
        let crons: Vec<&'static Cron> = BUILT_IN.into_iter().chain(crons).collect();
        if crons.len() > CRONS_MAX {
            return Err(ScheduleError::TooMany(crons.len()));
        }
        let specs: Vec<features::cron::Spec> = crons
            .iter()
            .map(|cron| features::cron::Spec {
                key: cron.key,
                interval: cron.interval,
                timeout: cron.timeout,
            })
            .collect();
        let keys = database::queries::crons::Keys::new(specs.iter().map(|spec| spec.key).collect())
            .map_err(|error| match error {
                database::queries::crons::KeysError::SameKey(key) => ScheduleError::SameKey(key),
                database::queries::crons::KeysError::TooMany(count) => {
                    ScheduleError::TooMany(count)
                },
            })?;
        let runs: u64 = crons.iter().map(|cron| runs_per_prune(cron.interval)).sum();
        if runs > RUNS_PER_PRUNE_MAX {
            return Err(ScheduleError::TooFrequent(runs));
        }
        Ok(Self { crons, specs, keys })
    }

    #[must_use]
    pub fn crons(&self) -> &[&'static Cron] {
        &self.crons
    }

    #[must_use]
    pub const fn keys(&self) -> &database::queries::crons::Keys {
        &self.keys
    }

    #[must_use]
    pub fn find(
        &self,
        key: database::queries::cron_runs::KeyName<'_>,
    ) -> Option<features::cron::Scheduled<Self>> {
        features::cron::find(self, key)
    }
}

fn runs_per_prune(interval: database::queries::cron_runs::Interval) -> u64 {
    let slots = PRUNE_INTERVAL.as_millis().div_ceil(interval.get().as_millis());
    let runs = u64::try_from(slots).unwrap_or_else(|_| unreachable!("{slots}")) + 2;
    assert!(runs >= 3);
    runs
}

pub async fn run(
    schedule: std::sync::Arc<Schedule>,
    context: Context,
    draining: stop::Draining,
    stop: stop::Stop,
) -> Result<(), stop::Error> {
    let turn = std::sync::Arc::new(tokio::sync::Mutex::new(()));
    let mut tasks = stop::Tasks::new();
    let (crons_draining, crons_drain) = stop::Draining::within(&tasks);
    for &cron in schedule.crons() {
        let (context, turn, draining) = (context.clone(), turn.clone(), crons_draining.clone());
        tasks.spawn(cron.key.get(), |stop| async move {
            let writes = Writes { database: context.database.clone(), turn, stop: stop.clone() };
            while !draining.has_begun() {
                let span = tracing::info_span!(
                    "cron slot",
                    cron.key = cron.key.get(),
                    cron.slot = tracing::field::Empty,
                    cron.run = tracing::field::Empty,
                );
                let slot = async {
                    let woke = tokio::time::Instant::now();
                    let (key, interval, timeout) = (cron.key, cron.interval, cron.timeout);
                    let claimed = writes
                        .write(async move |connection| {
                            database::queries::cron_runs::claim(connection, key, interval, timeout)
                                .await
                        })
                        .await;
                    let answered = tokio::time::Instant::now();
                    let claim = match claimed {
                        Ok(claim) => claim,
                        Err(error) => {
                            let retry_after = RETRY_AFTER.min(cron.interval.get());
                            let retry_ms = retry_after.as_millis();
                            tracing::warn!(
                                %error,
                                retry_ms,
                                "the slot's claim has no answer, so the pod skips it"
                            );
                            return answered + retry_after;
                        },
                    };
                    assert!(
                        claim.slot <= claim.now,
                        "{} before its slot {}",
                        claim.now,
                        claim.slot
                    );
                    let span = tracing::Span::current();
                    span.record("cron.slot", tracing::field::display(claim.slot));
                    span.record("cron.run", claim.run.label());
                    if claim.abandoned {
                        tracing::warn!(
                            "a run that was overdue, of a pod that looks dead, is abandoned"
                        );
                    }
                    if let database::queries::cron_runs::SlotRun::Claimed(run) = &claim.run {
                        let deadline = woke + cron.timeout.get();
                        if stop.is_closed() {
                            assert!(
                                draining.has_begun(),
                                "the drain begins by the stop at the latest"
                            );
                        }
                        let ended = if draining.has_begun() {
                            database::queries::cron_runs::Ended::Interrupted
                        } else {
                            tracing::info!("cron run started");
                            'job: {
                                if tokio::time::Instant::now() >= deadline {
                                    break 'job timed_out(cron.timeout.get());
                                }
                                let called =
                                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                        (cron.job)(context.clone(), stop.clone())
                                    }));
                                let job = match called {
                                    Ok(job) => database::within(cron.transactions, caught(job)),
                                    Err(payload) => break 'job panicked(&*payload),
                                };
                                let stop_wait_over = async {
                                    stop.closed().await;
                                    tokio::time::sleep(STOP_WAIT).await;
                                };
                                tokio::select! {
                                    ended = job => ended,
                                    () = tokio::time::sleep_until(deadline) => {
                                        timed_out(cron.timeout.get())
                                    },
                                    () = stop_wait_over => {
                                        database::queries::cron_runs::Ended::Interrupted
                                    },
                                }
                            }
                        };
                        let outcome = ended.outcome().label();
                        match &ended {
                            database::queries::cron_runs::Ended::Failure(error) => {
                                tracing::warn!(outcome, error = &**error, "cron run ended");
                            },
                            database::queries::cron_runs::Ended::Success
                            | database::queries::cron_runs::Ended::Interrupted => {
                                tracing::info!(outcome, "cron run ended");
                            },
                        }
                        let run = run.clone();
                        let finish = writes.write(async move |connection| {
                            database::queries::cron_runs::finish(connection, &run, &ended).await
                        });
                        match finish.await {
                            Ok(database::queries::cron_runs::Finish::Closed(
                                database::queries::cron_runs::Outcome::Abandoned,
                            )) => {
                                tracing::warn!(
                                    outcome =
                                        database::queries::cron_runs::Outcome::Abandoned.label(),
                                    "the run ended past its overdue mark, so it is closed as \
                                     abandoned"
                                );
                            },
                            Ok(database::queries::cron_runs::Finish::Closed(
                                database::queries::cron_runs::Outcome::Success
                                | database::queries::cron_runs::Outcome::Failure
                                | database::queries::cron_runs::Outcome::Interrupted,
                            )) => {},
                            Ok(database::queries::cron_runs::Finish::ClosedAlready) => {
                                tracing::warn!(
                                    "the run was closed already, so its end is left out"
                                );
                            },
                            Err(error) => tracing::warn!(%error, "the run's end wasn't written"),
                        }
                    }
                    next_slot_at(answered, &claim, cron.interval, tokio::time::Instant::now())
                };
                let next = slot.instrument(span).await;
                tokio::select! {
                    biased;
                    () = draining.begun() => break,
                    () = tokio::time::sleep_until(next) => {},
                }
            }
            stop.closed().await;
            Ok(())
        });
    }
    let failure_before_the_drain = tokio::select! {
        biased;
        () = draining.begun() => None,
        failure = tasks.failure() => Some(failure),
        () = stop.closed() => unreachable!("the stop came before the drain"),
    };
    drop(crons_drain);
    let failure = if let Some(failure) = failure_before_the_drain {
        Some(failure)
    } else {
        tokio::select! {
            () = stop.closed() => None,
            failure = tasks.failure() => Some(failure),
        }
    };
    assert!(crons_draining.has_begun());
    if failure.is_none() {
        assert!(stop.is_closed());
    }
    let stopping = tasks.stop();
    let waited = stopping.wait(tokio::time::Instant::now() + FINISHED_WITHIN).await;
    let mut errors: Vec<String> = failure.iter().map(ToString::to_string).collect();
    if let Err(failures) = waited {
        errors.extend(failures.iter().map(ToString::to_string));
    }
    if errors.is_empty() { Ok(()) } else { Err(errors.join("; ").into()) }
}

struct Writes {
    database: database_runtime::Database,
    turn: std::sync::Arc<tokio::sync::Mutex<()>>,
    stop: stop::Stop,
}

impl Writes {
    async fn write<T, Body>(&self, body: Body) -> Result<T, WriteError>
    where
        Body: AsyncFn(&mut database::WriteConnection<'_>) -> Result<T, database::Error>,
    {
        let written = async {
            let turn = self.turn.lock().await;
            let written =
                database::within(database::Budget::of(1), self.database.write(body)).await;
            drop(turn);
            written
        };
        let cut = async {
            self.stop.closed().await;
            tokio::time::sleep(WRITE_AFTER_STOP).await;
        };
        tokio::select! {
            written = written => written.map_err(WriteError::Database),
            () = cut => Err(WriteError::CutShort),
        }
    }
}

#[derive(Debug)]
enum WriteError {
    Database(database::Error),
    CutShort,
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(error) => error.fmt(formatter),
            Self::CutShort => write!(
                formatter,
                "dropped {}s after the stop, still waiting",
                WRITE_AFTER_STOP.as_secs()
            ),
        }
    }
}

fn next_slot_at(
    answered: tokio::time::Instant,
    claim: &database::queries::cron_runs::Claim,
    interval: database::queries::cron_runs::Interval,
    at: tokio::time::Instant,
) -> tokio::time::Instant {
    let interval = interval.get();
    let until = claim.slot + interval - claim.now;
    assert!(until.is_positive(), "{until} from {} to {}", claim.now, claim.slot);
    let until = std::time::Duration::try_from(until).unwrap_or_else(|_| unreachable!("{until}"));
    let next = answered + until;
    if next > at {
        return next;
    }
    let behind = at.duration_since(next).as_nanos() / interval.as_nanos();
    let skipped = u32::try_from(behind + 1).unwrap_or_else(|_| unreachable!("{behind}"));
    let next = next + interval * skipped;
    assert!(next > at);
    next
}

fn caught(job: JobFuture) -> impl Future<Output = database::queries::cron_runs::Ended> + Send {
    let mut guarded = Guarded(Some(job));
    std::future::poll_fn(move |context| {
        let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Some(job) = guarded.0.as_mut() else {
                unreachable!("a job's future is held until dropped")
            };
            match job.as_mut().poll(context) {
                std::task::Poll::Pending => std::task::Poll::Pending,
                std::task::Poll::Ready(Ok(JobEnd::Finished)) => {
                    std::task::Poll::Ready(database::queries::cron_runs::Ended::Success)
                },
                std::task::Poll::Ready(Ok(JobEnd::Interrupted)) => {
                    std::task::Poll::Ready(database::queries::cron_runs::Ended::Interrupted)
                },
                std::task::Poll::Ready(Err(error)) => {
                    std::task::Poll::Ready(database::queries::cron_runs::Ended::Failure(
                        database::queries::cron_runs::CronError::cut(&error.to_string()),
                    ))
                },
            }
        }));
        polled.unwrap_or_else(|payload| std::task::Poll::Ready(panicked(&*payload)))
    })
}

struct Guarded(Option<JobFuture>);

impl Drop for Guarded {
    fn drop(&mut self) {
        let job = self.0.take();
        if let Err(payload) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(job)))
        {
            let panic = crate::panics::panic_text(&*payload);
            tracing::warn!(panic, "the job's future panicked as it was dropped");
        }
    }
}

fn timed_out(timeout: std::time::Duration) -> database::queries::cron_runs::Ended {
    database::queries::cron_runs::Ended::Failure(database::queries::cron_runs::CronError::cut(
        &format!("timed out after {timeout:?}"),
    ))
}

fn panicked(payload: &(dyn std::any::Any + Send)) -> database::queries::cron_runs::Ended {
    database::queries::cron_runs::Ended::Failure(database::queries::cron_runs::CronError::cut(
        &format!("panicked: {}", crate::panics::panic_text(payload)),
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_crons_pool_has_a_connection_for_each_built_in_job_and_one_for_the_runner() {
        assert_eq!(crate::cron::CONNECTIONS_EXTRA, crate::cron::BUILT_IN.len() + 1);
    }

    fn at(seconds: i64) -> time::OffsetDateTime {
        time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(seconds)
    }

    #[test]
    fn the_next_slot_is_the_first_that_starts_after_now() {
        let interval = std::time::Duration::from_millis(300);
        let every = database::queries::cron_runs::Interval::new(interval);
        let answered = tokio::time::Instant::now();
        let claimed = database::queries::cron_runs::Claim {
            now: at(10) + time::Duration::milliseconds(50),
            slot: at(10),
            run: database::queries::cron_runs::SlotRun::Taken,
            abandoned: false,
        };
        let next = answered + std::time::Duration::from_millis(250);

        assert_eq!(crate::cron::next_slot_at(answered, &claimed, every, answered), next);
        let almost = next - std::time::Duration::from_millis(1);
        assert_eq!(crate::cron::next_slot_at(answered, &claimed, every, almost), next);
        assert_eq!(crate::cron::next_slot_at(answered, &claimed, every, next), next + interval);
        let late = next + std::time::Duration::from_millis(299);
        assert_eq!(crate::cron::next_slot_at(answered, &claimed, every, late), next + interval);
        let later = next + std::time::Duration::from_millis(300);
        assert_eq!(
            crate::cron::next_slot_at(answered, &claimed, every, later),
            next + interval * 2
        );
        let much_later = next + std::time::Duration::from_millis(1_000);
        assert_eq!(
            crate::cron::next_slot_at(answered, &claimed, every, much_later),
            next + interval * 4
        );
    }

    static UNIQUE: [crate::cron::Cron; 2] = [
        crate::cron::Cron::new(
            "a",
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
            database::Budget::of(0),
            |_, _| Box::pin(async { Ok(crate::cron::JobEnd::Finished) }),
        ),
        crate::cron::Cron::new(
            "b",
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
            database::Budget::of(0),
            |_, _| Box::pin(async { Ok(crate::cron::JobEnd::Finished) }),
        ),
    ];

    static SAME: [crate::cron::Cron; 3] = [
        crate::cron::Cron::new(
            "a",
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
            database::Budget::of(0),
            |_, _| Box::pin(async { Ok(crate::cron::JobEnd::Finished) }),
        ),
        crate::cron::Cron::new(
            "b",
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
            database::Budget::of(0),
            |_, _| Box::pin(async { Ok(crate::cron::JobEnd::Finished) }),
        ),
        crate::cron::Cron::new(
            "a",
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(1),
            database::Budget::of(0),
            |_, _| Box::pin(async { Err("another".into()) }),
        ),
    ];

    static PRUNE_AGAIN: [crate::cron::Cron; 1] = [crate::cron::Cron::new(
        "prune-cron-runs",
        std::time::Duration::from_secs(1),
        std::time::Duration::from_secs(1),
        database::Budget::of(0),
        |_, _| Box::pin(async { Ok(crate::cron::JobEnd::Finished) }),
    )];

    static TOO_MANY: [crate::cron::Cron; 16] = {
        const SECOND: std::time::Duration = std::time::Duration::from_secs(1);
        [
            crate::cron::Cron::new("c0", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c1", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c2", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c3", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c4", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c5", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c6", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c7", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c8", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c9", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c10", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c11", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c12", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c13", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c14", SECOND, SECOND, database::Budget::of(0), finished),
            crate::cron::Cron::new("c15", SECOND, SECOND, database::Budget::of(0), finished),
        ]
    };

    static TOO_FREQUENT: [crate::cron::Cron; 1] = [crate::cron::Cron::new(
        "too-frequent",
        std::time::Duration::from_millis(10),
        std::time::Duration::from_millis(10),
        database::Budget::of(0),
        finished,
    )];

    fn finished(_: crate::cron::Context, _: stop::Stop) -> crate::cron::JobFuture {
        Box::pin(async { Ok(crate::cron::JobEnd::Finished) })
    }

    #[test]
    fn an_interval_of_a_week_and_a_timeout_of_a_day_are_the_most() {
        let week = std::time::Duration::from_hours(7 * 24);
        let day = std::time::Duration::from_hours(24);
        let cron = crate::cron::Cron::new("most", week, day, database::Budget::of(0), finished);
        assert_eq!((cron.interval.get(), cron.timeout.get()), (week, day));
        let least = crate::cron::Cron::new(
            "least",
            std::time::Duration::from_millis(1),
            std::time::Duration::from_millis(1),
            database::Budget::of(0),
            finished,
        );
        assert_eq!(
            (least.interval.get(), least.timeout.get()),
            (std::time::Duration::from_millis(1), std::time::Duration::from_millis(1))
        );
    }

    #[test]
    #[should_panic = "an interval of a week at most"]
    fn an_interval_past_a_week_is_refused() {
        let past = std::time::Duration::from_hours(7 * 24) + std::time::Duration::from_millis(1);
        let _ = crate::cron::Cron::new(
            "past",
            past,
            std::time::Duration::from_secs(1),
            database::Budget::of(0),
            finished,
        );
    }

    #[test]
    #[should_panic = "an interval of whole milliseconds"]
    fn an_interval_of_part_of_a_millisecond_is_refused() {
        let _ = crate::cron::Cron::new(
            "part",
            std::time::Duration::from_micros(1_500),
            std::time::Duration::from_secs(1),
            database::Budget::of(0),
            finished,
        );
    }

    #[test]
    fn a_schedule_is_the_scheduler_s_cron_then_the_list_s_each_of_a_key_of_its_own() {
        let schedule = crate::cron::Schedule::new(&UNIQUE).unwrap();
        let keys: Vec<_> = schedule.crons.iter().map(|cron| cron.key.get()).collect();
        assert_eq!(keys, ["prune-cron-runs", "a", "b"]);

        let same = crate::cron::Schedule::new(&SAME).err().unwrap();
        assert_eq!(same, crate::cron::ScheduleError::SameKey(SAME[0].key));
        assert_eq!(same.to_string(), "two crons have the key a");
        let again = crate::cron::Schedule::new(&PRUNE_AGAIN).err().unwrap();
        assert_eq!(again.to_string(), "two crons have the key prune-cron-runs");

        let too_many = crate::cron::Schedule::new(&TOO_MANY).err().unwrap();
        assert_eq!(too_many, crate::cron::ScheduleError::TooMany(17));
        assert!(crate::cron::Schedule::new(&TOO_MANY[..15]).is_ok());

        let too_frequent = crate::cron::Schedule::new(&TOO_FREQUENT).err().unwrap();
        assert_eq!(too_frequent, crate::cron::ScheduleError::TooFrequent(360_002 + 3));
        let said = "crons that finish 360005 runs an hour, where the prune keeps up with 100000";
        assert_eq!(too_frequent.to_string(), said);
    }

    #[test]
    fn a_schedule_finds_each_of_its_crons_by_key_and_no_other() {
        let schedule = crate::cron::Schedule::new(&UNIQUE).unwrap();

        for key in ["prune-cron-runs", "a", "b"] {
            let parsed = database::queries::cron_runs::KeyName::parse(key).unwrap();
            let found = schedule.find(parsed).map(|cron| cron.key().get());
            assert_eq!(found, Some(key));
        }
        for key in ["c", "a-removed-cron"] {
            let parsed = database::queries::cron_runs::KeyName::parse(key).unwrap();
            assert!(schedule.find(parsed).is_none(), "{key}");
        }
        for key in ["Not A Key", ""] {
            assert!(database::queries::cron_runs::KeyName::parse(key).is_none(), "{key}");
        }
    }

    #[test]
    fn the_runs_in_a_prune_s_interval_are_its_slots_and_two() {
        assert_eq!(
            crate::cron::runs_per_prune(database::queries::cron_runs::Interval::new(
                std::time::Duration::from_hours(1)
            )),
            3
        );
        assert_eq!(
            crate::cron::runs_per_prune(database::queries::cron_runs::Interval::new(
                std::time::Duration::from_hours(7 * 24)
            )),
            3
        );
        assert_eq!(
            crate::cron::runs_per_prune(database::queries::cron_runs::Interval::new(
                std::time::Duration::from_secs(1)
            )),
            3_602
        );
        assert_eq!(
            crate::cron::runs_per_prune(database::queries::cron_runs::Interval::new(
                std::time::Duration::from_millis(7)
            )),
            514_288
        );
        assert_eq!(crate::cron::RUNS_PER_PRUNE_MAX, 100_000);
    }

    #[test]
    fn prune_budgets_its_abandon_write_and_each_delete_batch() {
        assert_eq!(crate::cron::PRUNE.transactions, database::Budget::of(201));
    }

    #[tokio::test]
    async fn a_delete_in_batches_ends_at_a_short_batch_its_most_or_the_stop() {
        let rows_max = std::num::NonZeroU16::new(3).unwrap();
        let batches_max = std::num::NonZeroU16::new(4).unwrap();
        let delete = async |stop: &stop::Stop, rows: u64| {
            let (left, batches) = (std::cell::Cell::new(rows), std::cell::Cell::new(0_u16));
            let batch = || {
                let deleted = left.get().min(3);
                left.set(left.get() - deleted);
                batches.set(batches.get() + 1);
                std::future::ready(Ok(usize::try_from(deleted).unwrap()))
            };
            let deleted =
                crate::cron::delete_in_batches(stop, rows_max, batches_max, batch).await.unwrap();
            (deleted, batches.get(), left.get())
        };
        let (stop, guard) = stop::new();

        let finished = |rows| crate::cron::Deleted { rows, end: crate::cron::JobEnd::Finished };
        assert_eq!(delete(&stop, 7).await, (finished(7), 3, 0));
        assert_eq!(delete(&stop, 6).await, (finished(6), 3, 0));
        assert_eq!(delete(&stop, 0).await, (finished(0), 1, 0));
        assert_eq!(delete(&stop, 20).await, (finished(12), 4, 8));
        drop(guard);
        let interrupted = crate::cron::Deleted { rows: 0, end: crate::cron::JobEnd::Interrupted };
        assert_eq!(delete(&stop, 7).await, (interrupted, 0, 7));
    }

    #[test]
    fn a_write_cut_short_says_how_long_after_the_stop() {
        assert_eq!(
            crate::cron::WriteError::CutShort.to_string(),
            "dropped 4s after the stop, still waiting"
        );
    }

    struct PanicsAsDropped;

    impl Drop for PanicsAsDropped {
        fn drop(&mut self) {
            panic!("a bug in the job's drop");
        }
    }

    #[test]
    fn a_job_dropped_before_its_first_poll_panics_within_the_catch() {
        let dropped = PanicsAsDropped;
        let job: crate::cron::JobFuture = Box::pin(async move {
            let _dropped = dropped;
            Ok(crate::cron::JobEnd::Finished)
        });
        drop(crate::cron::caught(job));
    }
}
