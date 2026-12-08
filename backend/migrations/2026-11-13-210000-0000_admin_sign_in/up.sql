DROP TRIGGER admin_users_password_only ON admin_users;

DROP FUNCTION admin_users_password_only();

CREATE TYPE admin_password_source AS ENUM ('issued', 'chosen');

CREATE TABLE admin_user_passwords (
  admin_user_id INT PRIMARY KEY REFERENCES admin_users (id) ON DELETE CASCADE,
  source admin_password_source NOT NULL,
  password_hash argon2id_hash NOT NULL,
  set_at TIMESTAMPTZ NOT NULL
);

INSERT INTO admin_user_passwords (admin_user_id, source, password_hash, set_at)
SELECT id, 'issued', password_hash, created_at FROM admin_users;

ALTER TABLE admin_users
  DROP COLUMN password_hash,
  ADD COLUMN failed_sign_ins non_negative_integer,
  ADD COLUMN last_failed_at TIMESTAMPTZ,
  ADD COLUMN locked_until TIMESTAMPTZ,
  ADD COLUMN deactivated_at TIMESTAMPTZ;

UPDATE admin_users SET failed_sign_ins = 0;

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

CREATE FUNCTION admin_users_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_users_with_a_password() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_users WHERE id = NEW.id)
    AND NOT EXISTS (SELECT FROM admin_user_passwords WHERE admin_user_id = NEW.id) THEN
    RAISE EXCEPTION 'an admin is made with its password'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_with_a_password';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER admin_users_with_a_password AFTER INSERT ON admin_users
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION admin_users_with_a_password();

CREATE FUNCTION admin_user_passwords_issued_at_creation() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.source <> 'issued' OR NOT EXISTS (
    SELECT FROM admin_users WHERE id = NEW.admin_user_id AND created_at = NEW.set_at
  ) THEN
    RAISE EXCEPTION 'an admin''s first password is issued when the admin is made'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passwords_issued_at_creation';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_passwords_issued_at_creation BEFORE INSERT ON admin_user_passwords
  FOR EACH ROW EXECUTE FUNCTION admin_user_passwords_issued_at_creation();

CREATE FUNCTION admin_user_passwords_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (
    SELECT FROM admin_users WHERE id = OLD.admin_user_id AND deactivated_at IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'a deactivated admin changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_deactivated_fixed';
  END IF;
  IF NEW.admin_user_id <> OLD.admin_user_id THEN
    RAISE EXCEPTION 'a password stays the password of its admin'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passwords_fixed';
  END IF;
  IF NEW.set_at <> OLD.set_at THEN
    IF NEW.set_at < OLD.set_at OR NEW.password_hash = OLD.password_hash THEN
      RAISE EXCEPTION 'a password is set to a new hash, at a later set_at'
        USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passwords_set_later';
    END IF;
  ELSIF NEW.source <> OLD.source THEN
    RAISE EXCEPTION 'a password''s source changes with the password, at a later set_at'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passwords_set_later';
  ELSIF NEW.password_hash <> OLD.password_hash
    AND split_part(NEW.password_hash, '$', 4) = split_part(OLD.password_hash, '$', 4) THEN
    RAISE EXCEPTION 'a new hash of the same parameters is a new password, at a later set_at'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passwords_set_later';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_passwords_changes BEFORE UPDATE ON admin_user_passwords
  FOR EACH ROW EXECUTE FUNCTION admin_user_passwords_changes();

CREATE FUNCTION admin_user_passwords_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_users WHERE id = OLD.admin_user_id) THEN
    RAISE EXCEPTION 'an admin keeps its password'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passwords_kept';
  END IF;
  RETURN OLD;
END
$$;

CREATE TRIGGER admin_user_passwords_kept BEFORE DELETE ON admin_user_passwords
  FOR EACH ROW EXECUTE FUNCTION admin_user_passwords_kept();

CREATE DOMAIN sha256 AS BYTEA CONSTRAINT sha256_32_bytes CHECK (octet_length(VALUE) = 32);

CREATE TYPE admin_session_end AS ENUM (
  'signed_out', 'replaced', 'idle', 'expired', 'deactivated'
);

CREATE TABLE admin_sessions (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  admin_user_id INT NOT NULL REFERENCES admin_users (id) ON DELETE CASCADE,
  token_sha256 sha256 CONSTRAINT admin_sessions_token_sha256_unique UNIQUE,
  created_at TIMESTAMPTZ NOT NULL,
  last_seen_at TIMESTAMPTZ NOT NULL,
  ended_at TIMESTAMPTZ,
  ended_by admin_session_end,
  CONSTRAINT admin_sessions_seen_within_its_life CHECK (
    last_seen_at >= created_at AND last_seen_at < created_at + INTERVAL '8 hours'
  ),
  CONSTRAINT admin_sessions_ended_without_its_token CHECK (
    (ended_at IS NULL) = (ended_by IS NULL) AND (ended_at IS NULL) = (token_sha256 IS NOT NULL)
  ),
  CONSTRAINT admin_sessions_ended_after_seen CHECK (ended_at >= last_seen_at),
  CONSTRAINT admin_sessions_ended_for_its_reason CHECK (
    CASE
      WHEN ended_by IS NULL THEN TRUE
      WHEN ended_by = 'expired' THEN ended_at >= created_at + INTERVAL '8 hours'
      WHEN ended_by = 'idle' THEN ended_at >= last_seen_at + INTERVAL '30 minutes'
      WHEN ended_by IN ('signed_out', 'replaced', 'deactivated') THEN
        ended_at < created_at + INTERVAL '8 hours'
        AND ended_at < last_seen_at + INTERVAL '30 minutes'
      ELSE FALSE
    END
  )
);

CREATE UNIQUE INDEX admin_sessions_one_per_admin ON admin_sessions (admin_user_id)
  WHERE ended_at IS NULL;

CREATE FUNCTION admin_sessions_of_an_active_admin() RETURNS TRIGGER LANGUAGE plpgsql AS $$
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

CREATE TRIGGER admin_sessions_of_an_active_admin BEFORE INSERT ON admin_sessions
  FOR EACH ROW EXECUTE FUNCTION admin_sessions_of_an_active_admin();

CREATE FUNCTION admin_sessions_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  changing CONSTANT TEXT[] := ARRAY['last_seen_at', 'token_sha256', 'ended_at', 'ended_by'];
BEGIN
  IF OLD.ended_at IS NOT NULL THEN
    RAISE EXCEPTION 'an ended session changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_sessions_ended_fixed';
  END IF;
  IF to_jsonb(NEW) - changing <> to_jsonb(OLD) - changing
    OR NEW.last_seen_at < OLD.last_seen_at
    OR (NEW.ended_at IS NULL AND NEW.token_sha256 <> OLD.token_sha256) THEN
    RAISE EXCEPTION 'a session changes only when it is seen, later, and when it ends'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_sessions_fixed';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_sessions_changes BEFORE UPDATE ON admin_sessions
  FOR EACH ROW EXECUTE FUNCTION admin_sessions_changes();

CREATE FUNCTION admin_sessions_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_users WHERE id = OLD.admin_user_id) THEN
    RAISE EXCEPTION 'a session is kept once it ends'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_sessions_kept';
  END IF;
  RETURN OLD;
END
$$;

CREATE TRIGGER admin_sessions_kept BEFORE DELETE ON admin_sessions
  FOR EACH ROW EXECUTE FUNCTION admin_sessions_kept();
