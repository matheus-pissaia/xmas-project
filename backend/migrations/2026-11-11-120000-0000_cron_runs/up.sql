CREATE TYPE cron_outcome AS ENUM ('success', 'failure', 'interrupted', 'abandoned');

CREATE DOMAIN cron_key AS TEXT
  CONSTRAINT cron_key_words CHECK (
    VALUE ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND octet_length(VALUE) <= 64
  );

CREATE DOMAIN cron_error AS non_empty_text
  CONSTRAINT cron_error_size CHECK (octet_length(VALUE) <= 1024);

CREATE TABLE cron_runs (
  id BIGINT GENERATED ALWAYS AS IDENTITY CONSTRAINT cron_runs_id_unique UNIQUE,
  key cron_key NOT NULL,
  interval_ms pos_int NOT NULL CONSTRAINT cron_runs_interval_max CHECK (interval_ms <= 604800000),
  slot TIMESTAMPTZ NOT NULL,
  started_at TIMESTAMPTZ NOT NULL,
  deadline TIMESTAMPTZ NOT NULL,
  finished_at TIMESTAMPTZ,
  outcome cron_outcome,
  error cron_error,
  CONSTRAINT cron_runs_pkey PRIMARY KEY (key, slot),
  CONSTRAINT cron_runs_started_in_slot CHECK (
    started_at >= slot
    AND started_at < slot + interval_ms * INTERVAL '1 millisecond'
    AND (EXTRACT(EPOCH FROM slot) * 1000) % interval_ms = 0
  ),
  CONSTRAINT cron_runs_deadline_after_start CHECK (deadline > started_at),
  CONSTRAINT cron_runs_finished_after_start CHECK (finished_at >= started_at),
  CONSTRAINT cron_runs_state CHECK (
    CASE
      WHEN outcome IS NULL THEN finished_at IS NULL AND error IS NULL
      WHEN outcome = 'failure' THEN finished_at IS NOT NULL AND error IS NOT NULL
      WHEN outcome = 'interrupted'
        THEN finished_at IS NOT NULL AND error IS NULL
          AND finished_at <= deadline + INTERVAL '120 seconds'
      WHEN outcome IN ('success', 'abandoned') THEN finished_at IS NOT NULL AND error IS NULL
      ELSE FALSE
    END
  )
);

CREATE UNIQUE INDEX cron_runs_one_open ON cron_runs (key) WHERE finished_at IS NULL;

CREATE INDEX cron_runs_finished ON cron_runs (finished_at) WHERE finished_at IS NOT NULL;

CREATE FUNCTION cron_runs_finish_once() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.finished_at IS NULL AND NEW.finished_at IS NOT NULL
     AND to_jsonb(NEW) - ARRAY['finished_at', 'outcome', 'error']
       = to_jsonb(OLD) - ARRAY['finished_at', 'outcome', 'error'] THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'a cron run changes only when it finishes, once'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'cron_runs_finish_once';
END
$$;

CREATE TRIGGER cron_runs_finish_once BEFORE UPDATE ON cron_runs
  FOR EACH ROW EXECUTE FUNCTION cron_runs_finish_once();

CREATE INDEX samples_archived_at ON samples (archived_at) WHERE archived_at IS NOT NULL;
