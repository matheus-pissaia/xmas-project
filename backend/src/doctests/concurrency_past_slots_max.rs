const PAST: scaffold::outbox::Concurrency =
    scaffold::outbox::Concurrency::concurrent(scaffold::outbox::SLOTS_MAX + 1);
