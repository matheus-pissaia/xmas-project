CREATE TYPE outbox_kind AS ENUM ('expiring', 'lasting');

ALTER TABLE outbox ADD COLUMN kind outbox_kind;

UPDATE outbox
  SET kind = CASE WHEN expires_at IS NOT NULL THEN 'expiring' ELSE 'lasting' END::outbox_kind;

ALTER TABLE outbox ALTER COLUMN kind SET NOT NULL;

ALTER TABLE outbox ADD CONSTRAINT outbox_id_positive CHECK (id > 0);

ALTER TABLE outbox ADD CONSTRAINT outbox_expiry_of_its_kind CHECK (
  CASE kind
    WHEN 'expiring' THEN expires_at IS NOT NULL
    WHEN 'lasting' THEN expires_at IS NULL
    ELSE FALSE
  END
);

ALTER TABLE outbox DROP CONSTRAINT outbox_expires_after_sent;

ALTER TABLE outbox ADD CONSTRAINT outbox_expires_after_sent CHECK (
  expires_at >= created_at + INTERVAL '1 second'
  AND expires_at <= created_at + INTERVAL '168 hours'
  AND (expires_at - created_at) = date_trunc('second', expires_at - created_at)
);

ALTER TABLE outbox ADD CONSTRAINT outbox_timestamps_ordered CHECK (
  isfinite(created_at)
  AND isfinite(available_at)
  AND available_at >= created_at
  AND (dead_at IS NULL OR (isfinite(dead_at) AND dead_at >= created_at))
  AND (expired_at IS NULL OR (isfinite(expired_at) AND expired_at >= created_at))
);

ALTER TABLE outbox DROP CONSTRAINT outbox_state;

ALTER TABLE outbox ADD CONSTRAINT outbox_state CHECK (
  CASE
    WHEN dead_at IS NOT NULL THEN
      expired_at IS NULL AND claim IS NULL AND last_error IS NOT NULL AND attempts = tries_max
      AND CASE kind
        WHEN 'expiring' THEN dead_at < expires_at
        WHEN 'lasting' THEN TRUE
        ELSE FALSE
      END
    WHEN expired_at IS NOT NULL THEN
      claim IS NULL AND kind = 'expiring'
      AND (attempts = 0 AND revivals = 0) = (last_error IS NULL)
      AND ((attempts > 0 AND attempts < tries_max) OR expired_at >= expires_at)
    WHEN claim IS NOT NULL THEN
      attempts > 0
      AND (revivals = 0 OR last_error IS NOT NULL)
      AND (attempts > 1 OR revivals > 0 OR last_error IS NULL)
      AND (uuid_extract_timestamp(claim) < expires_at) IS NOT FALSE
    WHEN attempts = 0 THEN
      (revivals = 0) = (last_error IS NULL) AND (available_at < expires_at) IS NOT FALSE
    WHEN attempts < tries_max THEN
      last_error IS NOT NULL AND (available_at < expires_at) IS NOT FALSE
    ELSE FALSE
  END
);
