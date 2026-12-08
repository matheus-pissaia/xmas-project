ALTER TABLE cron_runs DROP CONSTRAINT cron_runs_state;

ALTER TABLE cron_runs ADD CONSTRAINT cron_runs_state CHECK (
  CASE
    WHEN outcome IS NULL THEN finished_at IS NULL AND error IS NULL
    WHEN outcome = 'failure' THEN finished_at IS NOT NULL AND error IS NOT NULL
    WHEN outcome = 'interrupted'
      THEN finished_at IS NOT NULL AND error IS NULL
        AND finished_at <= deadline + INTERVAL '120 seconds'
    WHEN outcome = 'abandoned'
      THEN finished_at IS NOT NULL AND error IS NULL
        AND finished_at > deadline + INTERVAL '120 seconds'
    WHEN outcome = 'success' THEN finished_at IS NOT NULL AND error IS NULL
    ELSE FALSE
  END
);

ALTER TABLE cron_runs
  ADD CONSTRAINT cron_runs_key_fkey
  FOREIGN KEY (key) REFERENCES crons (key) ON DELETE RESTRICT;
