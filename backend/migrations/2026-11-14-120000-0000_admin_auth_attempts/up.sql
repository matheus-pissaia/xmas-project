CREATE DOMAIN client_address AS INET
  CONSTRAINT client_address_one_host CHECK (
    masklen(VALUE) = CASE family(VALUE) WHEN 4 THEN 32 ELSE 128 END
  )
  CONSTRAINT client_address_not_ipv4_mapped CHECK (
    family(VALUE) = 4 OR NOT VALUE <<= INET '::ffff:0.0.0.0/96'
  );

CREATE TYPE admin_auth_kind AS ENUM ('sign_in', 'change_password');

CREATE TYPE admin_auth_method AS ENUM ('password');

CREATE TYPE admin_auth_outcome AS ENUM (
  'succeeded', 'wrong_password', 'locked_out', 'deactivated', 'no_admin'
);

CREATE TABLE admin_user_auth_attempts (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  admin_user_id INT REFERENCES admin_users (id) ON DELETE RESTRICT,
  email_blind_index blind_index,
  kind admin_auth_kind NOT NULL,
  method admin_auth_method NOT NULL,
  outcome admin_auth_outcome NOT NULL,
  client_address client_address NOT NULL,
  at TIMESTAMPTZ NOT NULL,
  CONSTRAINT admin_user_auth_attempts_of_an_admin_or_an_email CHECK (
    (admin_user_id IS NULL) <> (email_blind_index IS NULL)
  ),
  CONSTRAINT admin_user_auth_attempts_no_admin_of_an_email CHECK (
    (outcome = 'no_admin') = (admin_user_id IS NULL)
  ),
  CONSTRAINT admin_user_auth_attempts_change_password_on_a_session CHECK (
    kind <> 'change_password' OR outcome IN ('succeeded', 'wrong_password', 'locked_out')
  )
);

CREATE INDEX admin_user_auth_attempts_of_an_admin
  ON admin_user_auth_attempts (admin_user_id, outcome, id);

CREATE INDEX admin_user_auth_attempts_of_an_email
  ON admin_user_auth_attempts (email_blind_index, outcome, id);

CREATE FUNCTION admin_users_locked_until(admin INT) RETURNS TIMESTAMPTZ LANGUAGE sql STABLE AS $$
  WITH failures AS (
    SELECT id, at FROM admin_user_auth_attempts
    WHERE admin_user_id = admin AND outcome = 'wrong_password' AND id > coalesce((
      SELECT max(id) FROM admin_user_auth_attempts
      WHERE admin_user_id = admin AND outcome = 'succeeded'
    ), 0)
    ORDER BY id DESC
    LIMIT 11
  )
  SELECT CASE WHEN count(*) >= 5 THEN
    (array_agg(at ORDER BY id DESC))[1]
      + least(INTERVAL '1 minute' * 2 ^ (count(*) - 5), INTERVAL '1 hour')
  END
  FROM failures
$$;

CREATE FUNCTION admin_user_auth_attempts_of_the_admin_then() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  deactivated TIMESTAMPTZ;
BEGIN
  IF NEW.admin_user_id IS NULL THEN
    IF EXISTS (SELECT FROM admin_users WHERE email_blind_index = NEW.email_blind_index) THEN
      RAISE EXCEPTION 'an attempt of an admin''s email is the admin''s'
        USING ERRCODE = 'check_violation',
          CONSTRAINT = 'admin_user_auth_attempts_no_admin_of_its_email';
    END IF;
    RETURN NEW;
  END IF;
  SELECT deactivated_at INTO deactivated FROM admin_users WHERE id = NEW.admin_user_id FOR SHARE;
  IF (NEW.outcome = 'deactivated') <> (deactivated IS NOT NULL) THEN
    RAISE EXCEPTION 'an attempt is deactivated exactly when its admin is'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_auth_attempts_deactivated_when_the_admin_is';
  END IF;
  IF deactivated IS NULL AND (NEW.outcome = 'locked_out')
    <> coalesce(NEW.at < admin_users_locked_until(NEW.admin_user_id), FALSE) THEN
    RAISE EXCEPTION 'an attempt is locked out exactly when its admin is, at its time'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_auth_attempts_locked_out_when_the_admin_is';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_auth_attempts_of_the_admin_then
  BEFORE INSERT ON admin_user_auth_attempts
  FOR EACH ROW EXECUTE FUNCTION admin_user_auth_attempts_of_the_admin_then();

CREATE FUNCTION admin_user_auth_attempts_succeeded_with_its_change() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
  changed BOOLEAN;
BEGIN
  IF NEW.outcome <> 'succeeded' THEN
    RETURN NULL;
  END IF;
  changed := CASE NEW.kind
    WHEN 'sign_in' THEN EXISTS (SELECT FROM admin_sessions WHERE sign_in_attempt_id = NEW.id)
    WHEN 'change_password' THEN EXISTS (
      SELECT FROM admin_user_passwords
      WHERE admin_user_id = NEW.admin_user_id AND source = 'chosen' AND set_at = NEW.at
    )
    ELSE FALSE
  END;
  IF NOT changed THEN
    RAISE EXCEPTION 'an attempt that succeeds opens its session or sets its password'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_auth_attempts_succeeded_with_its_change';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER admin_user_auth_attempts_succeeded_with_its_change
  AFTER INSERT ON admin_user_auth_attempts
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION admin_user_auth_attempts_succeeded_with_its_change();

CREATE FUNCTION admin_user_auth_attempts_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'an attempt is never changed or deleted'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_auth_attempts_kept';
END
$$;

CREATE TRIGGER admin_user_auth_attempts_kept BEFORE UPDATE OR DELETE ON admin_user_auth_attempts
  FOR EACH ROW EXECUTE FUNCTION admin_user_auth_attempts_kept();

CREATE FUNCTION admin_user_passwords_chosen_by_its_attempt() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.source = 'chosen' AND NEW.set_at <> OLD.set_at AND NOT EXISTS (
    SELECT FROM admin_user_auth_attempts
    WHERE admin_user_id = NEW.admin_user_id AND kind = 'change_password'
      AND outcome = 'succeeded' AND at = NEW.set_at
  ) THEN
    RAISE EXCEPTION 'a password is chosen by a password change that succeeded, at its time'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_passwords_chosen_by_its_attempt';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER admin_user_passwords_chosen_by_its_attempt
  AFTER UPDATE OF set_at ON admin_user_passwords
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION admin_user_passwords_chosen_by_its_attempt();

ALTER TABLE admin_sessions
  ADD COLUMN sign_in_attempt_id BIGINT NOT NULL
    CONSTRAINT admin_sessions_sign_in_attempt_id_unique UNIQUE
    REFERENCES admin_user_auth_attempts (id);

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
  IF NOT EXISTS (
    SELECT FROM admin_user_auth_attempts
    WHERE id = NEW.sign_in_attempt_id AND admin_user_id = NEW.admin_user_id
      AND kind = 'sign_in' AND outcome = 'succeeded' AND at = NEW.created_at
  ) THEN
    RAISE EXCEPTION 'a session is made by a sign-in of its admin that succeeded, at its time'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_sessions_of_its_sign_in';
  END IF;
  RETURN NEW;
END
$$;

ALTER TABLE admin_users
  DROP CONSTRAINT admin_users_failed_at_when_counted,
  DROP CONSTRAINT admin_users_failed_after_created,
  DROP CONSTRAINT admin_users_locked_after_five_failures,
  DROP CONSTRAINT admin_users_locked_for_a_minute_to_an_hour,
  DROP COLUMN failed_sign_ins,
  DROP COLUMN last_failed_at,
  DROP COLUMN locked_until;

CREATE OR REPLACE FUNCTION admin_users_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.deactivated_at IS NOT NULL THEN
    RAISE EXCEPTION 'a deactivated admin changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_deactivated_fixed';
  END IF;
  IF to_jsonb(NEW) - 'deactivated_at' <> to_jsonb(OLD) - 'deactivated_at' THEN
    RAISE EXCEPTION 'an admin changes only its deactivation'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_fixed';
  END IF;
  IF NEW.deactivated_at IS NOT NULL AND EXISTS (
    SELECT FROM admin_sessions WHERE admin_user_id = NEW.id AND ended_at IS NULL
  ) THEN
    RAISE EXCEPTION 'an admin is deactivated once its session has ended'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_deactivated_without_a_session';
  END IF;
  RETURN NEW;
END
$$;
