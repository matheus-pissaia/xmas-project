DROP INDEX outbox_serial_claimed;

DROP INDEX outbox_claimed_of_address;

DROP INDEX outbox_available_of_address;

ALTER TABLE outbox DROP COLUMN concurrency;

DROP TYPE outbox_concurrency;
