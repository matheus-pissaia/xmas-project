#[cfg(doctest)]
mod doctests;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

pub const TASKS_MAX: usize = 16;

#[must_use = "dropping the guard brings the stop"]
pub fn new() -> (Stop, Guard) {
    let token = tokio_util::sync::CancellationToken::new();
    (Stop(token.clone()), Guard(token))
}

#[derive(Clone, Debug)]
pub struct Stop(tokio_util::sync::CancellationToken);

impl Stop {
    pub fn closed(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
        self.0.clone().cancelled_owned()
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.0.is_cancelled()
    }
}

#[derive(Debug)]
pub struct Guard(tokio_util::sync::CancellationToken);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

#[derive(Clone, Debug)]
pub struct Draining(Stop);

impl Draining {
    #[must_use = "dropping the drain begins it"]
    pub fn within(tasks: &Tasks) -> (Self, Drain) {
        let (stop, guard) = tasks.child();
        (Self(stop), Drain { _guard: guard })
    }

    #[must_use]
    pub fn has_begun(&self) -> bool {
        self.0.is_closed()
    }

    pub fn begun(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
        self.0.closed()
    }
}

#[derive(Debug)]
pub struct Drain {
    _guard: Guard,
}

pub struct Tasks {
    guard: Guard,
    stop: Stop,
    set: Set,
}

impl Tasks {
    #[expect(
        clippy::new_without_default,
        reason = "a set is made where its stop is to come, and is no value of nothing"
    )]
    #[must_use = "dropping the set brings its stop"]
    pub fn new() -> Self {
        let (stop, guard) = new();
        Self {
            guard,
            stop,
            set: Set {
                running: tokio::task::JoinSet::new(),
                names: std::collections::HashMap::new(),
            },
        }
    }

    #[must_use = "dropping the guard brings the stop"]
    pub fn child(&self) -> (Stop, Guard) {
        let token = self.stop.0.child_token();
        (Stop(token.clone()), Guard(token))
    }

    pub fn spawn<T>(&mut self, name: &'static str, task: impl FnOnce(Stop) -> T)
    where
        T: Future<Output = Result<(), Error>> + Send + 'static,
    {
        let Set { running, names } = &mut self.set;
        assert!(names.len() < TASKS_MAX, "{name}: past the {TASKS_MAX} tasks at most");
        assert!(!names.values().any(|named| *named == name), "{name}: spawned twice");
        let task = task(self.stop.clone());
        let stop = self.stop.clone();
        let handle = running.spawn(async move {
            match task.await {
                Ok(()) if stop.is_closed() => End::Stopped,
                Ok(()) => End::Early,
                Err(error) => End::Failed(error),
            }
        });
        let named = names.insert(handle.id(), name);
        assert!(named.is_none(), "{name}: the id of a task that runs");
        assert_eq!(names.len(), running.len());
    }

    pub async fn failure(&mut self) -> Failure {
        let Some(joined) = self.set.running.join_next_with_id().await else {
            unreachable!("no task to fail: none was spawned, or each has failed already");
        };
        let (task, end) = self.set.end(joined);
        let Some(failure) = Failure::from_end(task, end) else {
            unreachable!("{task}: ended after a stop that the set holds back");
        };
        failure
    }

    #[must_use = "dropping what waits aborts every task"]
    pub fn stop(self) -> Stopping {
        let Self { guard, stop: _, set } = self;
        drop(guard);
        Stopping(set)
    }
}

pub struct Stopping(Set);

impl Stopping {
    pub async fn wait(self, deadline: tokio::time::Instant) -> Result<(), Failures> {
        let Self(mut set) = self;
        let mut failures = Vec::with_capacity(TASKS_MAX + 1);
        'waited: {
            for _ in 0..=TASKS_MAX {
                match tokio::time::timeout_at(deadline, set.running.join_next_with_id()).await {
                    Ok(None) => {
                        assert!(set.names.is_empty(), "the set is empty, and so are its names");
                        break 'waited;
                    },
                    Ok(Some(joined)) => {
                        let (task, end) = set.end(joined);
                        failures.extend(Failure::from_end(task, end));
                    },
                    Err(_elapsed) => {
                        let mut unfinished: Vec<_> = set.names.values().copied().collect();
                        unfinished.sort_unstable();
                        let mut unfinished = unfinished.into_iter();
                        let Some(first) = unfinished.next() else {
                            unreachable!("the deadline, with no task left");
                        };
                        failures.push(Failure::Unfinished { first, rest: unfinished.collect() });
                        break 'waited;
                    },
                }
            }
            unreachable!("a task joined past the {TASKS_MAX} that the set holds at most");
        }
        assert!(failures.len() <= TASKS_MAX + 1);
        let mut failures = failures.into_iter();
        match failures.next() {
            Some(first) => Err(Failures { first, rest: failures.collect() }),
            None => Ok(()),
        }
    }
}

struct Set {
    running: tokio::task::JoinSet<End>,
    names: std::collections::HashMap<tokio::task::Id, &'static str>,
}

impl Set {
    fn end(
        &mut self,
        joined: Result<(tokio::task::Id, End), tokio::task::JoinError>,
    ) -> (&'static str, Result<End, tokio::task::JoinError>) {
        let id = match &joined {
            Ok((id, _)) => *id,
            Err(error) => error.id(),
        };
        let Some(task) = self.names.remove(&id) else {
            unreachable!("a task that ended has the name that it was spawned with");
        };
        assert_eq!(self.names.len(), self.running.len());
        (task, joined.map(|(_, ended)| ended))
    }
}

enum End {
    Stopped,
    Early,
    Failed(Error),
}

#[derive(Debug)]
pub struct Failures {
    first: Failure,
    rest: Vec<Failure>,
}

impl Failures {
    pub fn iter(&self) -> impl Iterator<Item = &Failure> {
        std::iter::once(&self.first).chain(&self.rest)
    }
}

#[derive(Debug)]
pub enum Failure {
    Ended(&'static str),
    Failed(&'static str, Error),
    Panicked(&'static str),
    Unfinished { first: &'static str, rest: Vec<&'static str> },
}

impl Failure {
    fn from_end(task: &'static str, end: Result<End, tokio::task::JoinError>) -> Option<Self> {
        match end {
            Ok(End::Stopped) => None,
            Ok(End::Early) => Some(Self::Ended(task)),
            Ok(End::Failed(error)) => Some(Self::Failed(task, error)),
            Err(error) => {
                assert!(error.is_panic(), "{task}: {error}");
                Some(Self::Panicked(task))
            },
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ended(task) => write!(formatter, "{task} ended before the stop"),
            Self::Failed(task, error) => write!(formatter, "{task}: {error}"),
            Self::Panicked(task) => write!(formatter, "{task} panicked"),
            Self::Unfinished { first, rest } => {
                write!(formatter, "still running at the deadline: {first}")?;
                rest.iter().try_for_each(|task| write!(formatter, ", {task}"))
            },
        }
    }
}

impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Failed(_, error) => Some(error.as_ref()),
            Self::Ended(_) | Self::Panicked(_) | Self::Unfinished { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    const DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

    async fn finishing(stop: crate::Stop, rest: std::time::Duration) -> Result<(), crate::Error> {
        stop.closed().await;
        tokio::time::sleep(rest).await;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_guards_drop_brings_the_stop_and_every_clone_sees_it() {
        let (stop, guard) = crate::new();
        let clone = stop.clone();
        assert!(!stop.is_closed());
        assert!(tokio::time::timeout(DEADLINE, clone.closed()).await.is_err());
        let closed = stop.closed();

        drop(guard);
        assert!(stop.is_closed());
        assert!(clone.is_closed());
        tokio::time::timeout(std::time::Duration::ZERO, closed).await.unwrap();
        tokio::time::timeout(std::time::Duration::ZERO, clone.closed()).await.unwrap();
        assert!(stop.clone().is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_child_comes_by_its_guard_or_with_the_set_and_never_after_it() {
        let tasks = crate::Tasks::new();
        let (first, first_guard) = tasks.child();
        let (second, _second_guard) = tasks.child();

        drop(first_guard);
        assert!(first.is_closed());
        assert!(!second.is_closed());
        let stopping = tasks.stop();
        assert!(second.is_closed());
        stopping.wait(tokio::time::Instant::now()).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_drain_begins_by_its_drop_or_with_the_set_and_never_after_it() {
        let tasks = crate::Tasks::new();
        let (early, early_drain) = crate::Draining::within(&tasks);
        let (late, _late_drain) = crate::Draining::within(&tasks);
        let clone = early.clone();
        assert!(tokio::time::timeout(DEADLINE, early.begun()).await.is_err());

        drop(early_drain);
        assert!(early.has_begun());
        assert!(clone.has_begun());
        tokio::time::timeout(std::time::Duration::ZERO, clone.begun()).await.unwrap();
        assert!(!late.has_begun());
        let stopping = tasks.stop();
        assert!(late.has_begun());
        stopping.wait(tokio::time::Instant::now()).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn tasks_that_finish_by_the_deadline_end_well() {
        let mut tasks = crate::Tasks::new();
        let almost = DEADLINE.checked_sub(std::time::Duration::from_millis(1)).unwrap();
        tasks.spawn("quick", |stop| finishing(stop, std::time::Duration::ZERO));
        tasks.spawn("slow", |stop| finishing(stop, almost));

        let started = tokio::time::Instant::now();
        tasks.stop().wait(started + DEADLINE).await.unwrap();
        assert_eq!(started.elapsed(), almost);
    }

    #[tokio::test(start_paused = true)]
    async fn tasks_still_running_at_the_deadline_are_named() {
        let mut tasks = crate::Tasks::new();
        let past = DEADLINE + std::time::Duration::from_millis(1);
        tasks.spawn("c", |stop| finishing(stop, past));
        tasks.spawn("b", |stop| finishing(stop, std::time::Duration::ZERO));
        tasks.spawn("a", |stop| finishing(stop, past));

        let started = tokio::time::Instant::now();
        let failures = tasks.stop().wait(started + DEADLINE).await.unwrap_err();
        let failures: Vec<_> = failures.iter().collect();
        assert_eq!(started.elapsed(), DEADLINE);
        assert!(
            matches!(
                failures.as_slice(),
                [crate::Failure::Unfinished { first: "a", rest }] if *rest == ["c"]
            ),
            "{failures:?}",
        );
        assert_eq!(failures[0].to_string(), "still running at the deadline: a, c");
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_fails_after_the_stop_leaves_the_others_their_time() {
        let mut tasks = crate::Tasks::new();
        let almost = DEADLINE.checked_sub(std::time::Duration::from_millis(1)).unwrap();
        tasks.spawn("finishing", |stop| finishing(stop, almost));
        tasks.spawn("failing", |stop| async move {
            stop.closed().await;
            Err("refused".into())
        });
        let started = tokio::time::Instant::now();
        let failures = tasks.stop().wait(started + DEADLINE).await.unwrap_err();
        assert_eq!(started.elapsed(), almost);
        let failures: Vec<_> = failures.iter().map(ToString::to_string).collect();
        assert_eq!(failures, ["failing: refused"]);

        let mut tasks = crate::Tasks::new();
        tasks.spawn("running", |stop| finishing(stop, DEADLINE * 2));
        tasks.spawn("failing", |stop| async move {
            stop.closed().await;
            Err("refused".into())
        });
        let started = tokio::time::Instant::now();
        let failures = tasks.stop().wait(started + DEADLINE).await.unwrap_err();
        assert_eq!(started.elapsed(), DEADLINE);
        let failures: Vec<_> = failures.iter().map(ToString::to_string).collect();
        assert_eq!(failures, ["failing: refused", "still running at the deadline: running"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_ends_before_the_stop_is_a_failure_that_names_it() {
        use std::error::Error as _;

        let mut tasks = crate::Tasks::new();
        tasks.spawn("ended", |_| async { Ok(()) });
        let failure = tasks.failure().await;
        assert!(matches!(failure, crate::Failure::Ended("ended")), "{failure:?}");
        assert_eq!(failure.to_string(), "ended ended before the stop");
        assert!(failure.source().is_none());

        tasks.spawn("failed", |_| async { Err("bind".into()) });
        let failure = tasks.failure().await;
        assert_eq!(failure.to_string(), "failed: bind");
        assert_eq!(failure.source().unwrap().to_string(), "bind");

        tasks.spawn("panicked", |_| async { panic!("a bug") });
        let failure = tasks.failure().await;
        assert!(matches!(failure, crate::Failure::Panicked("panicked")), "{failure:?}");
        assert_eq!(failure.to_string(), "panicked panicked");
        assert!(failure.source().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn no_failure_while_every_task_runs() {
        let mut tasks = crate::Tasks::new();
        tasks.spawn("running", |stop| finishing(stop, std::time::Duration::ZERO));
        tasks.spawn("late", |_| async {
            tokio::time::sleep(DEADLINE * 2).await;
            Err("late".into())
        });

        assert!(tokio::time::timeout(DEADLINE, tasks.failure()).await.is_err());
        let failure = tokio::time::timeout(DEADLINE * 2, tasks.failure()).await.unwrap();
        assert_eq!(failure.to_string(), "late: late");
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_ends_before_the_stop_is_judged_so_however_late_it_is_joined() {
        let mut tasks = crate::Tasks::new();
        tasks.spawn("early", |_| std::future::ready(Ok(())));
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;

        let started = tokio::time::Instant::now();
        let failures = tasks.stop().wait(started + DEADLINE).await.unwrap_err();
        let failures: Vec<_> = failures.iter().collect();
        assert!(matches!(failures.as_slice(), [crate::Failure::Ended("early")]), "{failures:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn with_no_tasks_the_wait_ends_at_once() {
        crate::Tasks::new().stop().wait(tokio::time::Instant::now()).await.unwrap();
    }

    #[tokio::test]
    #[should_panic = "no task to fail"]
    async fn the_wait_for_a_failure_needs_a_task() {
        let _unreached = crate::Tasks::new().failure().await;
    }

    #[tokio::test]
    #[should_panic = "past: past the 16 tasks at most"]
    async fn no_more_than_the_most_tasks() {
        const NAMES: [&str; crate::TASKS_MAX] =
            ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"];
        let mut tasks = crate::Tasks::new();
        for name in NAMES {
            tasks.spawn(name, |stop| finishing(stop, std::time::Duration::ZERO));
        }
        tasks.spawn("past", |stop| finishing(stop, std::time::Duration::ZERO));
    }

    #[tokio::test]
    #[should_panic = "twice: spawned twice"]
    async fn each_task_has_a_name_of_its_own() {
        let mut tasks = crate::Tasks::new();
        tasks.spawn("twice", |stop| finishing(stop, std::time::Duration::ZERO));
        tasks.spawn("twice", |stop| finishing(stop, std::time::Duration::ZERO));
    }
}
