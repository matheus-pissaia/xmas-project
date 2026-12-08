DELETE FROM outbox WHERE expired_at IS NOT NULL;

CREATE OR REPLACE FUNCTION outbox_message_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.dead_at IS NULL
     AND NEW.attempts
       = OLD.attempts + (NEW.claim IS NOT NULL AND NEW.claim IS DISTINCT FROM OLD.claim)::int
     AND to_jsonb(NEW) - ARRAY['attempts', 'available_at', 'claim', 'last_error', 'dead_at']
       = to_jsonb(OLD) - ARRAY['attempts', 'available_at', 'claim', 'last_error', 'dead_at'] THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'a message keeps what was sent, and a dead one changes no more'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'outbox_message_kept';
END
$$;

DROP INDEX outbox_expiring;

DROP INDEX outbox_available;

CREATE INDEX outbox_available ON outbox (available_at) WHERE dead_at IS NULL;

ALTER TABLE outbox DROP CONSTRAINT outbox_state;

ALTER TABLE outbox DROP CONSTRAINT outbox_expires_after_sent;

ALTER TABLE outbox DROP COLUMN expired_at;

ALTER TABLE outbox DROP COLUMN expires_at;

ALTER TABLE outbox ADD CONSTRAINT outbox_state CHECK (
  CASE
    WHEN dead_at IS NOT NULL THEN claim IS NULL AND last_error IS NOT NULL AND attempts > 0
    WHEN claim IS NOT NULL THEN attempts > 0
    WHEN attempts = 0 THEN last_error IS NULL
    WHEN attempts < 12 THEN last_error IS NOT NULL
    ELSE FALSE
  END
);
