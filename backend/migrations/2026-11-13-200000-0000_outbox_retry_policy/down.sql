DELETE FROM outbox
  WHERE attempts > 12
    OR (attempts = 12 AND claim IS NULL AND dead_at IS NULL AND expired_at IS NULL)
    OR (attempts = 0 AND last_error IS NOT NULL);

DROP TRIGGER outbox_revived_notify ON outbox;

CREATE OR REPLACE FUNCTION outbox_message_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.dead_at IS NULL
     AND OLD.expired_at IS NULL
     AND (OLD.claim IS NOT NULL OR (NEW.expired_at >= NEW.expires_at) IS NOT FALSE)
     AND NEW.attempts
       = OLD.attempts + (NEW.claim IS NOT NULL AND NEW.claim IS DISTINCT FROM OLD.claim)::int
     AND to_jsonb(NEW)
         - ARRAY['attempts', 'available_at', 'claim', 'last_error', 'dead_at', 'expired_at']
       = to_jsonb(OLD)
         - ARRAY['attempts', 'available_at', 'claim', 'last_error', 'dead_at', 'expired_at'] THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'a message keeps what was sent, and a dead or expired one changes no more'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'outbox_message_kept';
END
$$;

DROP INDEX outbox_dead_of_address;

DROP INDEX outbox_dead;

ALTER TABLE outbox DROP CONSTRAINT outbox_state;

ALTER TABLE outbox DROP CONSTRAINT outbox_attempts_max;

ALTER TABLE outbox DROP CONSTRAINT outbox_pause_max_bounds;

ALTER TABLE outbox DROP CONSTRAINT outbox_pauses_ordered;

ALTER TABLE outbox DROP COLUMN revivals;

ALTER TABLE outbox DROP COLUMN pause_max_ms;

ALTER TABLE outbox DROP COLUMN pause_first_ms;

ALTER TABLE outbox DROP COLUMN tries_max;

ALTER TABLE outbox ADD CONSTRAINT outbox_attempts_max CHECK (attempts <= 12);

ALTER TABLE outbox ADD CONSTRAINT outbox_state CHECK (
  CASE
    WHEN dead_at IS NOT NULL THEN
      expired_at IS NULL AND claim IS NULL AND last_error IS NOT NULL AND attempts > 0
    WHEN expired_at IS NOT NULL THEN
      claim IS NULL AND expires_at IS NOT NULL AND (attempts = 0) = (last_error IS NULL)
    WHEN claim IS NOT NULL THEN
      attempts > 0 AND (uuid_extract_timestamp(claim) < expires_at) IS NOT FALSE
    WHEN attempts = 0 THEN last_error IS NULL AND (available_at < expires_at) IS NOT FALSE
    WHEN attempts < 12 THEN last_error IS NOT NULL AND (available_at < expires_at) IS NOT FALSE
    ELSE FALSE
  END
);
