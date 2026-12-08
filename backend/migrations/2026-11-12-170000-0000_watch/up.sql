CREATE FUNCTION watch_notify() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  key TEXT := COALESCE(to_jsonb(NEW), to_jsonb(OLD)) ->> TG_ARGV[1];
BEGIN
  IF TG_NARGS <> 2 OR TG_ARGV[0] !~ '^[a-z0-9]+(-[a-z0-9]+)*$' OR octet_length(TG_ARGV[0]) > 64
     OR key IS NULL THEN
    RAISE EXCEPTION 'watch_notify takes a topic and the column of a key that is never NULL';
  END IF;
  PERFORM pg_notify('watch', TG_ARGV[0] || ' ' || key);
  RETURN NULL;
END
$$;

CREATE TRIGGER samples_watch_notify AFTER UPDATE ON samples
  FOR EACH ROW EXECUTE FUNCTION watch_notify('sample', 'public_id');

CREATE TRIGGER samples_watch_notify_delete AFTER DELETE ON samples
  FOR EACH ROW WHEN (OLD.archived_at IS NULL)
  EXECUTE FUNCTION watch_notify('sample', 'public_id');
