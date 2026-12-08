ALTER TABLE outbox ADD COLUMN tries_max positive_smallint
  CONSTRAINT outbox_tries_max_bounds CHECK (tries_max <= 100);

ALTER TABLE outbox ADD COLUMN pause_first_ms positive_integer;

ALTER TABLE outbox ADD COLUMN pause_max_ms positive_integer;

ALTER TABLE outbox ADD CONSTRAINT outbox_pauses_ordered CHECK (pause_first_ms <= pause_max_ms);

ALTER TABLE outbox ADD CONSTRAINT outbox_pause_max_bounds CHECK (pause_max_ms <= 86400000);

ALTER TABLE outbox ADD COLUMN revivals non_negative_integer;

ALTER TABLE outbox DISABLE TRIGGER outbox_message_kept;

UPDATE outbox SET
  tries_max = CASE WHEN dead_at IS NULL THEN 12 ELSE attempts END,
  pause_first_ms = 1000,
  pause_max_ms = 600000,
  revivals = 0;

ALTER TABLE outbox ENABLE TRIGGER outbox_message_kept;

ALTER TABLE outbox ALTER COLUMN tries_max SET NOT NULL;

ALTER TABLE outbox ALTER COLUMN pause_first_ms SET NOT NULL;

ALTER TABLE outbox ALTER COLUMN pause_max_ms SET NOT NULL;

ALTER TABLE outbox ALTER COLUMN revivals SET NOT NULL;

ALTER TABLE outbox DROP CONSTRAINT outbox_attempts_max;

ALTER TABLE outbox ADD CONSTRAINT outbox_attempts_max CHECK (attempts <= tries_max);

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

CREATE INDEX outbox_dead ON outbox (id) WHERE dead_at IS NOT NULL;

CREATE INDEX outbox_dead_of_address ON outbox (address, id) WHERE dead_at IS NOT NULL;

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
  IF OLD.dead_at IS NOT NULL
     AND NEW.dead_at IS NULL
     AND NEW.attempts = 0
     AND NEW.revivals = OLD.revivals + 1
     AND to_jsonb(NEW) - ARRAY['attempts', 'available_at', 'dead_at', 'revivals']
       = to_jsonb(OLD) - ARRAY['attempts', 'available_at', 'dead_at', 'revivals'] THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION
    'a message keeps what was sent, a dead one only waits again, and an expired one changes no more'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'outbox_message_kept';
END
$$;

CREATE TRIGGER outbox_revived_notify AFTER UPDATE OF dead_at ON outbox
  FOR EACH ROW WHEN (OLD.dead_at IS NOT NULL AND NEW.dead_at IS NULL)
  EXECUTE FUNCTION outbox_notify();
