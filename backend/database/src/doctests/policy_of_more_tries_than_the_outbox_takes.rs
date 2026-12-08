const RETRY: database::queries::outbox::Policy = database::queries::outbox::Policy::new_or_panic(
    101,
    std::time::Duration::from_secs(1),
    std::time::Duration::from_mins(10),
);
