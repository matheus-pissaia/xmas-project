const LIVES: database::queries::outbox::TimeToLive =
    database::queries::outbox::TimeToLive::new(std::time::Duration::from_secs(1));
