#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spec {
    pub key: database::queries::cron_runs::Key,
    pub interval: database::queries::cron_runs::Interval,
    pub timeout: database::queries::cron_runs::Timeout,
}

pub trait Schedule: Send + Sync {
    fn specs(&self) -> &[Spec];

    fn keys(&self) -> &database::queries::crons::Keys;
}

pub struct Scheduled<S: ?Sized> {
    key: database::queries::cron_runs::Key,
    _schedule: std::marker::PhantomData<fn() -> S>,
}

impl<S: ?Sized> Clone for Scheduled<S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: ?Sized> Copy for Scheduled<S> {}

impl<S: ?Sized> Scheduled<S> {
    #[must_use]
    pub const fn key(self) -> database::queries::cron_runs::Key {
        self.key
    }
}

#[must_use]
pub fn find<S: Schedule + ?Sized>(
    schedule: &S,
    key: database::queries::cron_runs::KeyName<'_>,
) -> Option<Scheduled<S>> {
    schedule
        .specs()
        .iter()
        .find(|spec| spec.key.get() == key.as_str())
        .map(|spec| Scheduled { key: spec.key, _schedule: std::marker::PhantomData })
}
