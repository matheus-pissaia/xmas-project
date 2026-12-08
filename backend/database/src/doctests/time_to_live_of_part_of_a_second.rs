const LIVES: database::queries::outbox::TimeToLive =
    database::queries::outbox::TimeToLive::new(std::time::Duration::from_millis(1_500));
