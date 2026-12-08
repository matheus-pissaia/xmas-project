ALTER TABLE admin_user_auth_attempts
  DROP CONSTRAINT admin_user_auth_attempts_confirm_totp_with_its_code,
  DROP CONSTRAINT admin_user_auth_attempts_second_factor_of_its_method,
  DROP CONSTRAINT admin_user_auth_attempts_fresh_sign_in_on_a_session,
  DROP CONSTRAINT admin_user_auth_attempts_no_admin_of_an_email;

CREATE OR REPLACE FUNCTION admin_users_locked_until(admin INT) RETURNS TIMESTAMPTZ
LANGUAGE sql STABLE AS $$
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

CREATE OR REPLACE FUNCTION admin_user_auth_attempts_of_the_admin_then() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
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

CREATE OR REPLACE FUNCTION admin_user_auth_attempts_succeeded_with_its_change() RETURNS TRIGGER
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

DROP TABLE admin_user_recovery_codes;

DROP TABLE admin_user_totps;

DROP TABLE admin_user_totp_enrolments;

DROP FUNCTION admin_user_recovery_codes_kept();

DROP FUNCTION admin_user_recovery_codes_used_by_its_attempt();

DROP FUNCTION admin_user_recovery_codes_changes();

DROP FUNCTION admin_user_recovery_codes_of_a_totp_on();

DROP FUNCTION admin_user_totps_kept();

DROP FUNCTION admin_user_totps_removed_whole();

DROP FUNCTION admin_user_totps_stepped_by_its_attempt();

DROP FUNCTION admin_user_totps_changes();

DROP FUNCTION admin_user_totps_confirmed_whole();

DROP FUNCTION admin_user_totps_of_its_enrolment();

DROP FUNCTION admin_user_totp_enrolments_kept();

DROP FUNCTION admin_user_totp_enrolments_changes();

DROP FUNCTION admin_user_totp_enrolments_of_an_active_admin();

DROP TYPE admin_totp_enrolment_end;

ALTER TYPE admin_auth_kind RENAME TO admin_auth_kind_with_totp;

CREATE TYPE admin_auth_kind AS ENUM ('sign_in', 'change_password');

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN kind TYPE admin_auth_kind USING kind::text::admin_auth_kind;

DROP TYPE admin_auth_kind_with_totp;

ALTER TYPE admin_auth_method RENAME TO admin_auth_method_with_totp;

CREATE TYPE admin_auth_method AS ENUM ('password');

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN method TYPE admin_auth_method USING method::text::admin_auth_method;

DROP TYPE admin_auth_method_with_totp;

ALTER TYPE admin_auth_outcome RENAME TO admin_auth_outcome_with_totp;

CREATE TYPE admin_auth_outcome AS ENUM (
  'succeeded', 'wrong_password', 'locked_out', 'deactivated', 'no_admin'
);

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN outcome TYPE admin_auth_outcome USING outcome::text::admin_auth_outcome;

DROP TYPE admin_auth_outcome_with_totp;

ALTER TABLE admin_user_auth_attempts
  ADD CONSTRAINT admin_user_auth_attempts_no_admin_of_an_email CHECK (
    (outcome = 'no_admin') = (admin_user_id IS NULL)
  ),
  ADD CONSTRAINT admin_user_auth_attempts_change_password_on_a_session CHECK (
    kind <> 'change_password' OR outcome IN ('succeeded', 'wrong_password', 'locked_out')
  );

ALTER TABLE key_checks DROP COLUMN totp;

DROP DOMAIN sealed_totp;
