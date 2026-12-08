drop(scaffold::cron::Scheduled::<scaffold::cron::Schedule> {
    key: database::queries::cron_runs::Key::new("a-removed-cron"),
    _schedule: std::marker::PhantomData,
});
