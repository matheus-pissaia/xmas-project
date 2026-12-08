DROP TRIGGER admin_users_changes ON admin_users;

ALTER TABLE admin_users
  ADD COLUMN failed_sign_ins non_negative_integer,
  ADD COLUMN last_failed_at TIMESTAMPTZ,
  ADD COLUMN locked_until TIMESTAMPTZ,
  ADD COLUMN deactivated_at_after_its_count TIMESTAMPTZ;

UPDATE admin_users SET failed_sign_ins = 0, deactivated_at_after_its_count = deactivated_at;

ALTER TABLE admin_users DROP COLUMN deactivated_at;

ALTER TABLE admin_users RENAME COLUMN deactivated_at_after_its_count TO deactivated_at;

ALTER TABLE admin_users
  ALTER COLUMN failed_sign_ins SET NOT NULL,
  ADD CONSTRAINT admin_users_failed_at_when_counted CHECK (
    (last_failed_at IS NULL) = (failed_sign_ins = 0)
  ),
  ADD CONSTRAINT admin_users_failed_after_created CHECK (last_failed_at >= created_at),
  ADD CONSTRAINT admin_users_locked_after_five_failures CHECK (
    (locked_until IS NOT NULL) = (failed_sign_ins >= 5)
  ),
  ADD CONSTRAINT admin_users_locked_for_a_minute_to_an_hour CHECK (
    locked_until >= last_failed_at + INTERVAL '1 minute'
    AND locked_until <= last_failed_at + INTERVAL '1 hour'
  ),
  ADD CONSTRAINT admin_users_deactivated_after_created CHECK (deactivated_at >= created_at);

CREATE OR REPLACE FUNCTION admin_users_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  changing CONSTANT TEXT[] :=
    ARRAY['failed_sign_ins', 'last_failed_at', 'locked_until', 'deactivated_at'];
BEGIN
  IF OLD.deactivated_at IS NOT NULL THEN
    RAISE EXCEPTION 'a deactivated admin changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_deactivated_fixed';
  END IF;
  IF to_jsonb(NEW) - changing <> to_jsonb(OLD) - changing THEN
    RAISE EXCEPTION 'an admin changes only its sign-ins and its deactivation'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_fixed';
  END IF;
  IF NEW.deactivated_at IS NOT NULL AND EXISTS (
    SELECT FROM admin_sessions WHERE admin_user_id = NEW.id AND ended_at IS NULL
  ) THEN
    RAISE EXCEPTION 'an admin is deactivated once its session has ended'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_deactivated_without_a_session';
  END IF;
  IF NEW.failed_sign_ins = OLD.failed_sign_ins THEN
    IF NEW.last_failed_at IS DISTINCT FROM OLD.last_failed_at
      OR NEW.locked_until IS DISTINCT FROM OLD.locked_until THEN
      RAISE EXCEPTION 'an admin''s failed sign-ins are counted one at a time, each with its time'
        USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_counted_one_at_a_time';
    END IF;
  ELSIF NEW.failed_sign_ins - OLD.failed_sign_ins = 1 THEN
    IF NEW.last_failed_at < OLD.locked_until THEN
      RAISE EXCEPTION 'a failed sign-in during a lockout isn''t counted'
        USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_not_counted_while_locked_out';
    END IF;
  ELSIF NEW.failed_sign_ins <> 0 THEN
    RAISE EXCEPTION 'an admin''s failed sign-ins are counted one at a time, each with its time'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_counted_one_at_a_time';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_users_changes BEFORE UPDATE ON admin_users
  FOR EACH ROW EXECUTE FUNCTION admin_users_changes();

CREATE OR REPLACE FUNCTION admin_sessions_of_an_active_admin() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
  deactivated TIMESTAMPTZ;
BEGIN
  SELECT deactivated_at INTO deactivated FROM admin_users WHERE id = NEW.admin_user_id FOR SHARE;
  IF NEW.ended_at IS NOT NULL OR deactivated IS NOT NULL OR EXISTS (
    SELECT FROM admin_user_passwords
    WHERE admin_user_id = NEW.admin_user_id AND set_at > NEW.created_at
  ) THEN
    RAISE EXCEPTION 'a session starts open, of an active admin, and after its password'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_sessions_of_an_active_admin';
  END IF;
  RETURN NEW;
END
$$;

ALTER TABLE admin_sessions DROP COLUMN sign_in_attempt_id;

DROP TRIGGER admin_user_passwords_chosen_by_its_attempt ON admin_user_passwords;

DROP FUNCTION admin_user_passwords_chosen_by_its_attempt();

DROP TABLE admin_user_auth_attempts;

DROP FUNCTION admin_user_auth_attempts_kept();

DROP FUNCTION admin_user_auth_attempts_succeeded_with_its_change();

DROP FUNCTION admin_user_auth_attempts_of_the_admin_then();

DROP FUNCTION admin_users_locked_until(INT);

DROP TYPE admin_auth_outcome;

DROP TYPE admin_auth_method;

DROP TYPE admin_auth_kind;

DROP DOMAIN client_address;
