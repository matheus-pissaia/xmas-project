CREATE TYPE outbox_concurrency AS ENUM ('concurrent', 'serial');

ALTER TABLE outbox ADD COLUMN concurrency outbox_concurrency;

UPDATE outbox SET concurrency = 'concurrent';

ALTER TABLE outbox ALTER COLUMN concurrency SET NOT NULL;

CREATE INDEX outbox_available_of_address ON outbox (address, available_at, id)
  WHERE claim IS NULL AND dead_at IS NULL AND expired_at IS NULL;

CREATE INDEX outbox_claimed_of_address ON outbox (address, available_at)
  WHERE claim IS NOT NULL AND dead_at IS NULL AND expired_at IS NULL;

CREATE UNIQUE INDEX outbox_serial_claimed ON outbox (address)
  WHERE concurrency = 'serial' AND claim IS NOT NULL AND dead_at IS NULL AND expired_at IS NULL;
