let _ = database::queries::cron_runs::Claimed {
    key: database::queries::cron_runs::Key::new("a-cron"),
    slot: time::OffsetDateTime::UNIX_EPOCH,
};
