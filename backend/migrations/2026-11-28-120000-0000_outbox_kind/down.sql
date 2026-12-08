ALTER TABLE outbox DROP CONSTRAINT outbox_state;

ALTER TABLE outbox ADD CONSTRAINT outbox_state CHECK (
  CASE
    WHEN dead_at IS NOT NULL THEN
      expired_at IS NULL AND claim IS NULL AND last_error IS NOT NULL AND attempts = tries_max
    WHEN expired_at IS NOT NULL THEN
      claim IS NULL AND expires_at IS NOT NULL
      AND (attempts = 0 AND revivals = 0) = (last_error IS NULL)
    WHEN claim IS NOT NULL THEN
      attempts > 0 AND (uuid_extract_timestamp(claim) < expires_at) IS NOT FALSE
    WHEN attempts = 0 THEN
      (revivals = 0) = (last_error IS NULL) AND (available_at < expires_at) IS NOT FALSE
    WHEN attempts < tries_max THEN
      last_error IS NOT NULL AND (available_at < expires_at) IS NOT FALSE
    ELSE FALSE
  END
);

ALTER TABLE outbox DROP CONSTRAINT outbox_timestamps_ordered;

ALTER TABLE outbox DROP CONSTRAINT outbox_expires_after_sent;

ALTER TABLE outbox ADD CONSTRAINT outbox_expires_after_sent CHECK (
  expires_at > created_at AND expires_at <= created_at + INTERVAL '168 hours'
);

ALTER TABLE outbox DROP CONSTRAINT outbox_expiry_of_its_kind;

ALTER TABLE outbox DROP CONSTRAINT outbox_id_positive;

ALTER TABLE outbox DROP COLUMN kind;

DROP TYPE outbox_kind;
