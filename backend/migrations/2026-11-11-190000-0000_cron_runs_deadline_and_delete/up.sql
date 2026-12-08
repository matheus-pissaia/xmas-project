ALTER TABLE cron_runs ADD CONSTRAINT cron_runs_deadline_max
  CHECK (deadline <= started_at + INTERVAL '24 hours');

CREATE FUNCTION cron_runs_delete_finished() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.finished_at IS NOT NULL THEN
      RETURN OLD;
    END IF;
  ELSIF NOT EXISTS (SELECT FROM cron_runs WHERE finished_at IS NULL) THEN
    RETURN NULL;
  END IF;
  RAISE EXCEPTION 'a cron run is deleted only once it has finished'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'cron_runs_delete_finished';
END
$$;

CREATE TRIGGER cron_runs_delete_finished BEFORE DELETE ON cron_runs
  FOR EACH ROW EXECUTE FUNCTION cron_runs_delete_finished();

CREATE TRIGGER cron_runs_truncate_finished BEFORE TRUNCATE ON cron_runs
  FOR EACH STATEMENT EXECUTE FUNCTION cron_runs_delete_finished();
