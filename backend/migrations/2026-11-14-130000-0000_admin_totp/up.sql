CREATE DOMAIN sealed_totp AS sealed_bytea CONSTRAINT sealed_totp_class CHECK (
  SUBSTRING(VALUE FROM 1 FOR 2) = '\x0003'::bytea
);

ALTER TABLE key_checks ADD COLUMN totp sealed_totp NOT NULL;

ALTER TABLE admin_user_auth_attempts
  DROP CONSTRAINT admin_user_auth_attempts_no_admin_of_an_email,
  DROP CONSTRAINT admin_user_auth_attempts_change_password_on_a_session;

ALTER TYPE admin_auth_kind RENAME TO admin_auth_kind_before_totp;

CREATE TYPE admin_auth_kind AS ENUM ('sign_in', 'change_password', 'confirm_totp', 'remove_totp');

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN kind TYPE admin_auth_kind USING kind::text::admin_auth_kind;

DROP TYPE admin_auth_kind_before_totp;

ALTER TYPE admin_auth_method RENAME TO admin_auth_method_before_totp;

CREATE TYPE admin_auth_method AS ENUM (
  'password', 'password_and_totp', 'password_and_recovery_code'
);

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN method TYPE admin_auth_method USING method::text::admin_auth_method;

DROP TYPE admin_auth_method_before_totp;

ALTER TYPE admin_auth_outcome RENAME TO admin_auth_outcome_before_totp;

CREATE TYPE admin_auth_outcome AS ENUM (
  'succeeded', 'wrong_password', 'wrong_second_factor', 'missing_second_factor', 'locked_out',
  'deactivated', 'no_admin'
);

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN outcome TYPE admin_auth_outcome USING outcome::text::admin_auth_outcome;

DROP TYPE admin_auth_outcome_before_totp;

CREATE TYPE admin_totp_enrolment_end AS ENUM ('confirmed', 'replaced', 'expired');

CREATE TABLE admin_user_totp_enrolments (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  admin_user_id INT NOT NULL REFERENCES admin_users (id) ON DELETE CASCADE,
  secret sealed_totp CONSTRAINT admin_user_totp_enrolments_secret_of_20_bytes CHECK (
    octet_length(secret) = 50
  ),
  created_at TIMESTAMPTZ NOT NULL,
  ended_at TIMESTAMPTZ,
  ended_by admin_totp_enrolment_end,
  CONSTRAINT admin_user_totp_enrolments_ended_without_its_secret CHECK (
    (ended_at IS NULL) = (ended_by IS NULL) AND (ended_at IS NULL) = (secret IS NOT NULL)
  ),
  CONSTRAINT admin_user_totp_enrolments_ended_for_its_reason CHECK (
    CASE
      WHEN ended_by IS NULL THEN TRUE
      WHEN ended_by = 'expired' THEN ended_at >= created_at + INTERVAL '10 minutes'
      WHEN ended_by IN ('confirmed', 'replaced') THEN
        ended_at >= created_at AND ended_at < created_at + INTERVAL '10 minutes'
      ELSE FALSE
    END
  )
);

CREATE UNIQUE INDEX admin_user_totp_enrolments_one_pending_per_admin
  ON admin_user_totp_enrolments (admin_user_id) WHERE ended_at IS NULL;

CREATE INDEX admin_user_totp_enrolments_pending_by_age
  ON admin_user_totp_enrolments (created_at) WHERE ended_at IS NULL;

CREATE TABLE admin_user_totps (
  id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  admin_user_id INT NOT NULL REFERENCES admin_users (id) ON DELETE CASCADE,
  enrolment_id BIGINT NOT NULL CONSTRAINT admin_user_totps_enrolment_id_unique UNIQUE
    REFERENCES admin_user_totp_enrolments (id),
  secret sealed_totp CONSTRAINT admin_user_totps_secret_of_20_bytes CHECK (
    octet_length(secret) = 50
  ),
  confirmed_at TIMESTAMPTZ NOT NULL,
  last_step non_negative_bigint NOT NULL,
  last_step_at TIMESTAMPTZ NOT NULL,
  removed_at TIMESTAMPTZ,
  CONSTRAINT admin_user_totps_removed_without_its_secret CHECK (
    (removed_at IS NULL) = (secret IS NOT NULL)
  ),
  CONSTRAINT admin_user_totps_removed_after_confirmed CHECK (removed_at >= confirmed_at),
  CONSTRAINT admin_user_totps_step_of_its_time CHECK (
    last_step BETWEEN floor(extract(epoch FROM last_step_at) / 30) - 1
      AND floor(extract(epoch FROM last_step_at) / 30) + 1
  ),
  CONSTRAINT admin_user_totps_stepped_after_confirmed CHECK (last_step_at >= confirmed_at)
);

CREATE UNIQUE INDEX admin_user_totps_one_on_per_admin
  ON admin_user_totps (admin_user_id) WHERE removed_at IS NULL;

CREATE TABLE admin_user_recovery_codes (
  admin_user_totp_id INT NOT NULL REFERENCES admin_user_totps (id) ON DELETE CASCADE,
  slot SMALLINT NOT NULL CONSTRAINT admin_user_recovery_codes_slot_of_ten CHECK (
    slot BETWEEN 1 AND 10
  ),
  code_blind_index blind_index
    CONSTRAINT admin_user_recovery_codes_code_blind_index_unique UNIQUE,
  used_by_attempt_id BIGINT
    CONSTRAINT admin_user_recovery_codes_used_by_attempt_id_unique UNIQUE
    REFERENCES admin_user_auth_attempts (id),
  PRIMARY KEY (admin_user_totp_id, slot),
  CONSTRAINT admin_user_recovery_codes_used_without_its_tag CHECK (
    used_by_attempt_id IS NULL OR code_blind_index IS NULL
  )
);

CREATE FUNCTION admin_user_totp_enrolments_of_an_active_admin() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
  deactivated TIMESTAMPTZ;
BEGIN
  SELECT deactivated_at INTO deactivated FROM admin_users WHERE id = NEW.admin_user_id FOR SHARE;
  IF NEW.ended_at IS NOT NULL OR deactivated IS NOT NULL OR EXISTS (
    SELECT FROM admin_user_totps WHERE admin_user_id = NEW.admin_user_id AND removed_at IS NULL
  ) THEN
    RAISE EXCEPTION 'an enrolment starts pending, of an active admin whose TOTP is off'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_totp_enrolments_of_an_active_admin';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_totp_enrolments_of_an_active_admin
  BEFORE INSERT ON admin_user_totp_enrolments
  FOR EACH ROW EXECUTE FUNCTION admin_user_totp_enrolments_of_an_active_admin();

CREATE FUNCTION admin_user_totp_enrolments_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  changing CONSTANT TEXT[] := ARRAY['secret', 'ended_at', 'ended_by'];
BEGIN
  IF OLD.ended_at IS NOT NULL THEN
    RAISE EXCEPTION 'an ended enrolment changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_totp_enrolments_ended_fixed';
  END IF;
  IF to_jsonb(NEW) - changing <> to_jsonb(OLD) - changing OR NEW.ended_at IS NULL THEN
    RAISE EXCEPTION 'an enrolment changes only as it ends'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_totp_enrolments_fixed';
  END IF;
  IF NEW.ended_by = 'confirmed' AND NOT EXISTS (
    SELECT FROM admin_user_totps WHERE enrolment_id = NEW.id AND confirmed_at = NEW.ended_at
  ) THEN
    RAISE EXCEPTION 'an enrolment is confirmed by its TOTP, at its time'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_totp_enrolments_confirmed_by_its_totp';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_totp_enrolments_changes BEFORE UPDATE ON admin_user_totp_enrolments
  FOR EACH ROW EXECUTE FUNCTION admin_user_totp_enrolments_changes();

CREATE FUNCTION admin_user_totp_enrolments_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_users WHERE id = OLD.admin_user_id) THEN
    RAISE EXCEPTION 'an enrolment is kept once it ends'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_totp_enrolments_kept';
  END IF;
  RETURN OLD;
END
$$;

CREATE TRIGGER admin_user_totp_enrolments_kept BEFORE DELETE ON admin_user_totp_enrolments
  FOR EACH ROW EXECUTE FUNCTION admin_user_totp_enrolments_kept();

CREATE FUNCTION admin_user_totps_of_its_enrolment() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  deactivated TIMESTAMPTZ;
BEGIN
  SELECT deactivated_at INTO deactivated FROM admin_users WHERE id = NEW.admin_user_id FOR SHARE;
  IF NEW.removed_at IS NOT NULL OR NEW.last_step_at <> NEW.confirmed_at
    OR deactivated IS NOT NULL OR NOT EXISTS (
    SELECT FROM admin_user_totp_enrolments
    WHERE id = NEW.enrolment_id AND admin_user_id = NEW.admin_user_id AND ended_at IS NULL
      AND secret = NEW.secret AND NEW.confirmed_at >= created_at
      AND NEW.confirmed_at < created_at + INTERVAL '10 minutes'
  ) THEN
    RAISE EXCEPTION 'a TOTP is turned on from its admin''s pending enrolment, with its secret'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_totps_of_its_enrolment';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_totps_of_its_enrolment BEFORE INSERT ON admin_user_totps
  FOR EACH ROW EXECUTE FUNCTION admin_user_totps_of_its_enrolment();

CREATE FUNCTION admin_user_totps_confirmed_whole() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF (SELECT count(*) FROM admin_user_recovery_codes WHERE admin_user_totp_id = NEW.id) <> 10
    OR NOT EXISTS (
      SELECT FROM admin_user_totp_enrolments
      WHERE id = NEW.enrolment_id AND ended_by = 'confirmed' AND ended_at = NEW.confirmed_at
    )
    OR NOT EXISTS (
      SELECT FROM admin_user_auth_attempts
      WHERE admin_user_id = NEW.admin_user_id AND kind = 'confirm_totp' AND outcome = 'succeeded'
        AND at = NEW.confirmed_at
    ) THEN
    RAISE EXCEPTION 'a TOTP is confirmed with its 10 codes, its enrolment and its attempt'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_totps_confirmed_whole';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER admin_user_totps_confirmed_whole AFTER INSERT ON admin_user_totps
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION admin_user_totps_confirmed_whole();

CREATE FUNCTION admin_user_totps_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  changing CONSTANT TEXT[] := ARRAY['secret', 'last_step', 'last_step_at', 'removed_at'];
BEGIN
  IF OLD.removed_at IS NOT NULL THEN
    RAISE EXCEPTION 'a removed TOTP changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_totps_removed_fixed';
  END IF;
  IF EXISTS (
    SELECT FROM admin_users WHERE id = OLD.admin_user_id AND deactivated_at IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'a deactivated admin changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_deactivated_fixed';
  END IF;
  IF to_jsonb(NEW) - changing <> to_jsonb(OLD) - changing
    OR (NEW.removed_at IS NULL AND NEW.secret IS DISTINCT FROM OLD.secret)
    OR NEW.last_step < OLD.last_step
    OR NEW.last_step_at < OLD.last_step_at
    OR (NEW.last_step = OLD.last_step) <> (NEW.last_step_at = OLD.last_step_at)
    OR (NEW.removed_at IS NULL AND NEW.last_step = OLD.last_step) THEN
    RAISE EXCEPTION 'a TOTP changes only as its last step moves forward, and as it is removed'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_totps_fixed';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_totps_changes BEFORE UPDATE ON admin_user_totps
  FOR EACH ROW EXECUTE FUNCTION admin_user_totps_changes();

CREATE FUNCTION admin_user_totps_stepped_by_its_attempt() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.last_step_at <> OLD.last_step_at AND NOT EXISTS (
    SELECT FROM admin_user_auth_attempts
    WHERE admin_user_id = NEW.admin_user_id AND method = 'password_and_totp'
      AND outcome = 'succeeded' AND at = NEW.last_step_at
  ) THEN
    RAISE EXCEPTION 'a TOTP''s step is spent by an attempt that succeeded with it, at its time'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_totps_stepped_by_its_attempt';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER admin_user_totps_stepped_by_its_attempt
  AFTER UPDATE OF last_step_at ON admin_user_totps
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION admin_user_totps_stepped_by_its_attempt();

CREATE FUNCTION admin_user_totps_removed_whole() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.removed_at IS NULL THEN
    RETURN NULL;
  END IF;
  IF EXISTS (
    SELECT FROM admin_user_recovery_codes
    WHERE admin_user_totp_id = NEW.id AND code_blind_index IS NOT NULL
  ) OR NOT EXISTS (
    SELECT FROM admin_user_auth_attempts
    WHERE admin_user_id = NEW.admin_user_id AND kind = 'remove_totp' AND outcome = 'succeeded'
      AND at = NEW.removed_at
  ) THEN
    RAISE EXCEPTION 'a TOTP is removed with its codes'' tags, by its attempt'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_totps_removed_whole';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER admin_user_totps_removed_whole
  AFTER UPDATE OF removed_at ON admin_user_totps
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION admin_user_totps_removed_whole();

CREATE FUNCTION admin_user_totps_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_users WHERE id = OLD.admin_user_id) THEN
    RAISE EXCEPTION 'a TOTP is kept once it is removed'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_totps_kept';
  END IF;
  RETURN OLD;
END
$$;

CREATE TRIGGER admin_user_totps_kept BEFORE DELETE ON admin_user_totps
  FOR EACH ROW EXECUTE FUNCTION admin_user_totps_kept();

CREATE FUNCTION admin_user_recovery_codes_of_a_totp_on() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.code_blind_index IS NULL OR NEW.used_by_attempt_id IS NOT NULL OR NOT EXISTS (
    SELECT FROM admin_user_totps WHERE id = NEW.admin_user_totp_id AND removed_at IS NULL
  ) THEN
    RAISE EXCEPTION 'a recovery code starts with its tag, unused, of a TOTP that is on'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_recovery_codes_of_a_totp_on';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_recovery_codes_of_a_totp_on
  BEFORE INSERT ON admin_user_recovery_codes
  FOR EACH ROW EXECUTE FUNCTION admin_user_recovery_codes_of_a_totp_on();

CREATE FUNCTION admin_user_recovery_codes_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  removed TIMESTAMPTZ;
  admin INT;
BEGIN
  IF OLD.code_blind_index IS NULL THEN
    RAISE EXCEPTION 'a cleared recovery code changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_recovery_codes_cleared_fixed';
  END IF;
  IF NEW.admin_user_totp_id <> OLD.admin_user_totp_id OR NEW.slot <> OLD.slot
    OR NEW.code_blind_index IS NOT NULL THEN
    RAISE EXCEPTION 'a recovery code changes only as its tag is cleared'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_recovery_codes_fixed';
  END IF;
  SELECT removed_at, admin_user_id INTO removed, admin
  FROM admin_user_totps WHERE id = OLD.admin_user_totp_id;
  IF EXISTS (SELECT FROM admin_users WHERE id = admin AND deactivated_at IS NOT NULL) THEN
    RAISE EXCEPTION 'a deactivated admin changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_deactivated_fixed';
  END IF;
  IF (NEW.used_by_attempt_id IS NULL) = (removed IS NULL) THEN
    RAISE EXCEPTION 'a recovery code''s tag is cleared as it is used, or as its TOTP is removed'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_recovery_codes_cleared_for_its_reason';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_recovery_codes_changes BEFORE UPDATE ON admin_user_recovery_codes
  FOR EACH ROW EXECUTE FUNCTION admin_user_recovery_codes_changes();

CREATE FUNCTION admin_user_recovery_codes_used_by_its_attempt() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.used_by_attempt_id IS NOT NULL AND NOT EXISTS (
    SELECT FROM admin_user_auth_attempts
    WHERE id = NEW.used_by_attempt_id AND admin_user_id = (
        SELECT admin_user_id FROM admin_user_totps WHERE id = NEW.admin_user_totp_id
      )
      AND method = 'password_and_recovery_code' AND outcome = 'succeeded'
  ) THEN
    RAISE EXCEPTION 'a recovery code is used by an attempt of its admin that succeeded with it'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_recovery_codes_used_by_its_attempt';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER admin_user_recovery_codes_used_by_its_attempt
  AFTER UPDATE OF used_by_attempt_id ON admin_user_recovery_codes
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION admin_user_recovery_codes_used_by_its_attempt();

CREATE FUNCTION admin_user_recovery_codes_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_user_totps WHERE id = OLD.admin_user_totp_id) THEN
    RAISE EXCEPTION 'a recovery code is kept once it is cleared'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_recovery_codes_kept';
  END IF;
  RETURN OLD;
END
$$;

CREATE TRIGGER admin_user_recovery_codes_kept BEFORE DELETE ON admin_user_recovery_codes
  FOR EACH ROW EXECUTE FUNCTION admin_user_recovery_codes_kept();

ALTER TABLE admin_user_auth_attempts
  ADD CONSTRAINT admin_user_auth_attempts_no_admin_of_an_email CHECK (
    (outcome = 'no_admin') = (admin_user_id IS NULL)
  ),
  ADD CONSTRAINT admin_user_auth_attempts_fresh_sign_in_on_a_session CHECK (
    kind = 'sign_in' OR outcome IN (
      'succeeded', 'wrong_password', 'wrong_second_factor', 'missing_second_factor', 'locked_out'
    )
  ),
  ADD CONSTRAINT admin_user_auth_attempts_second_factor_of_its_method CHECK (
    (outcome <> 'missing_second_factor' OR method = 'password')
    AND (outcome <> 'wrong_second_factor' OR method <> 'password')
  ),
  ADD CONSTRAINT admin_user_auth_attempts_confirm_totp_with_its_code CHECK (
    kind <> 'confirm_totp' OR method = 'password_and_totp'
  );

CREATE OR REPLACE FUNCTION admin_users_locked_until(admin INT) RETURNS TIMESTAMPTZ
LANGUAGE sql STABLE AS $$
  WITH failures AS (
    SELECT id, at FROM admin_user_auth_attempts
    WHERE admin_user_id = admin
      AND outcome IN ('wrong_password', 'wrong_second_factor', 'missing_second_factor')
      AND id > coalesce((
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
  totp_on BOOLEAN;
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
  totp_on := EXISTS (
    SELECT FROM admin_user_totps WHERE admin_user_id = NEW.admin_user_id AND removed_at IS NULL
  );
  IF (NEW.kind = 'confirm_totp' AND totp_on) OR (NEW.kind = 'remove_totp' AND NOT totp_on)
    OR (NEW.outcome = 'missing_second_factor' AND NOT totp_on)
    OR (
      NEW.outcome = 'succeeded' AND NEW.kind <> 'confirm_totp'
      AND (NEW.method = 'password') = totp_on
    ) THEN
    RAISE EXCEPTION 'an attempt asks for a second factor exactly when its admin''s TOTP is on'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_auth_attempts_second_factor_when_the_totp_is_on';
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
    WHEN 'confirm_totp' THEN EXISTS (
      SELECT FROM admin_user_totps
      WHERE admin_user_id = NEW.admin_user_id AND confirmed_at = NEW.at
    )
    WHEN 'remove_totp' THEN EXISTS (
      SELECT FROM admin_user_totps WHERE admin_user_id = NEW.admin_user_id AND removed_at = NEW.at
    )
    ELSE FALSE
  END;
  IF NOT changed THEN
    RAISE EXCEPTION 'an attempt that succeeds makes its change'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_auth_attempts_succeeded_with_its_change';
  END IF;
  IF NEW.method = 'password_and_recovery_code' AND NOT EXISTS (
    SELECT FROM admin_user_recovery_codes WHERE used_by_attempt_id = NEW.id
  ) THEN
    RAISE EXCEPTION 'an attempt that succeeds with a recovery code uses it'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_auth_attempts_succeeded_with_its_recovery_code';
  END IF;
  IF NEW.method = 'password_and_totp' AND NOT EXISTS (
    SELECT FROM admin_user_totps WHERE admin_user_id = NEW.admin_user_id AND last_step_at = NEW.at
  ) THEN
    RAISE EXCEPTION 'an attempt that succeeds with a TOTP code spends its step'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_auth_attempts_succeeded_with_its_step';
  END IF;
  RETURN NULL;
END
$$;
