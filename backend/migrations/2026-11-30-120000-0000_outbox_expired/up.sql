CREATE INDEX outbox_expired ON outbox (expired_at) WHERE expired_at IS NOT NULL;
