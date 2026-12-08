DO $$
BEGIN
  IF EXISTS (SELECT FROM crons) THEN
    RAISE EXCEPTION 'an admin''s switch of a cron is kept, so it is not undone'
      USING ERRCODE = 'object_in_use';
  END IF;
END
$$;

DROP TABLE crons;

DROP FUNCTION crons_kept();

DROP FUNCTION crons_changed_by_a_holder();

DROP FUNCTION crons_changes();

DROP FUNCTION crons_made_on();
