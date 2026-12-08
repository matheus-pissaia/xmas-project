  END IF;

  END IF;

    END IF;

  END IF;

  RETURN NEW;

END
$body$;

CREATE FUNCTION cron_runs_delete_finished() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION cron_runs_finish_once() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION outbox_message_kept() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION outbox_notify() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('outbox', '');
  RETURN NULL;
END
$$;

CREATE FUNCTION samples_archive_once() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.archived_at IS NULL AND NEW.archived_at IS NOT NULL
     AND to_jsonb(NEW) - 'archived_at' = to_jsonb(OLD) - 'archived_at' THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'a sample changes only when it is archived, once'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'samples_archive_once';
END
$$;

  END IF;

  PERFORM pg_notify('watch', TG_ARGV[0] || ' ' || key);

  RETURN NULL;

END
$body$;

CREATE TRIGGER cron_runs_delete_finished BEFORE DELETE
  ON cron_runs
  FOR EACH ROW
  EXECUTE FUNCTION cron_runs_delete_finished();

CREATE TRIGGER cron_runs_finish_once BEFORE UPDATE
  ON cron_runs
  FOR EACH ROW
  EXECUTE FUNCTION cron_runs_finish_once();

CREATE TRIGGER cron_runs_truncate_finished BEFORE TRUNCATE
  ON cron_runs
  FOR EACH STATEMENT
  EXECUTE FUNCTION cron_runs_delete_finished();

CREATE TRIGGER outbox_message_kept BEFORE UPDATE
  ON outbox
  FOR EACH ROW
  EXECUTE FUNCTION outbox_message_kept();

CREATE TRIGGER outbox_notify AFTER INSERT
  ON outbox
  FOR EACH STATEMENT
  EXECUTE FUNCTION outbox_notify();

CREATE TRIGGER outbox_revived_notify AFTER UPDATE OF dead_at
  ON outbox
  FOR EACH ROW WHEN (((old.dead_at IS NOT NULL) AND (new.dead_at IS NULL)))
  EXECUTE FUNCTION outbox_notify();

CREATE TRIGGER samples_archive_once BEFORE UPDATE
  ON samples
  FOR EACH ROW
  EXECUTE FUNCTION samples_archive_once();
