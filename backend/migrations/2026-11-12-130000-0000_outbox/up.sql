CREATE DOMAIN outbox_address AS TEXT
  CONSTRAINT outbox_address_words CHECK (
    VALUE ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND octet_length(VALUE) <= 64
  );

CREATE DOMAIN outbox_error AS non_empty_text
  CONSTRAINT outbox_error_size CHECK (octet_length(VALUE) <= 1024);

CREATE TABLE outbox (
  id uuidv7 CONSTRAINT outbox_pkey PRIMARY KEY,
  address outbox_address NOT NULL,
  payload JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  attempts non_neg_smallint NOT NULL CONSTRAINT outbox_attempts_max CHECK (attempts <= 12),
  available_at TIMESTAMPTZ NOT NULL,
  claim uuidv7,
  last_error outbox_error,
  dead_at TIMESTAMPTZ,
  CONSTRAINT outbox_state CHECK (
    CASE
      WHEN dead_at IS NOT NULL THEN claim IS NULL AND last_error IS NOT NULL AND attempts > 0
      WHEN claim IS NOT NULL THEN attempts > 0
      WHEN attempts = 0 THEN last_error IS NULL
      WHEN attempts < 12 THEN last_error IS NOT NULL
      ELSE FALSE
    END
  )
);

CREATE INDEX outbox_available ON outbox (available_at) WHERE dead_at IS NULL;

CREATE FUNCTION outbox_message_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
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

CREATE TRIGGER outbox_message_kept BEFORE UPDATE ON outbox
  FOR EACH ROW EXECUTE FUNCTION outbox_message_kept();

CREATE FUNCTION outbox_notify() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('outbox', '');
  RETURN NULL;
END
$$;

CREATE TRIGGER outbox_notify AFTER INSERT ON outbox
  FOR EACH STATEMENT EXECUTE FUNCTION outbox_notify();
