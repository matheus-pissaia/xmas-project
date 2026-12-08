ALTER TABLE outbox RENAME TO outbox_uuid;

ALTER INDEX outbox_pkey RENAME TO outbox_uuid_pkey;

ALTER INDEX outbox_available RENAME TO outbox_uuid_available;

CREATE TABLE outbox (
  id BIGINT GENERATED ALWAYS AS IDENTITY CONSTRAINT outbox_pkey PRIMARY KEY,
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

INSERT INTO outbox OVERRIDING SYSTEM VALUE
  SELECT row_number() OVER (ORDER BY created_at, id), address, payload, created_at, attempts,
         available_at, claim, last_error, dead_at
    FROM outbox_uuid;

SELECT setval(pg_get_serial_sequence('outbox', 'id'), count(*) + 1, FALSE) FROM outbox;

DROP TABLE outbox_uuid;

CREATE INDEX outbox_available ON outbox (available_at) WHERE dead_at IS NULL;

CREATE TRIGGER outbox_message_kept BEFORE UPDATE ON outbox
  FOR EACH ROW EXECUTE FUNCTION outbox_message_kept();

CREATE TRIGGER outbox_notify AFTER INSERT ON outbox
  FOR EACH STATEMENT EXECUTE FUNCTION outbox_notify();
