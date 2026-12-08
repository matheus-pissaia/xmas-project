CREATE DOMAIN webauthn_challenge AS BYTEA
  CONSTRAINT webauthn_challenge_of_32_bytes CHECK (octet_length(VALUE) = 32);

CREATE DOMAIN webauthn_credential_id AS BYTEA
  CONSTRAINT webauthn_credential_id_of_1_to_1023_bytes CHECK (
    octet_length(VALUE) BETWEEN 1 AND 1023
  );

CREATE DOMAIN webauthn_public_key AS BYTEA
  CONSTRAINT webauthn_public_key_within_an_attestation_object CHECK (
    octet_length(VALUE) BETWEEN 1 AND 2048
  );

CREATE DOMAIN webauthn_counter AS BIGINT
  CONSTRAINT webauthn_counter_of_32_bits CHECK (VALUE BETWEEN 0 AND 4294967295);

CREATE DOMAIN admin_passkey_name AS non_empty_text
  CONSTRAINT admin_passkey_name_of_at_most_64_characters CHECK (char_length(VALUE) <= 64);

CREATE TYPE admin_passkey_ceremony AS ENUM ('add_passkey', 'sign_in', 'step_up');

CREATE TABLE admin_passkey_challenges (
  challenge webauthn_challenge PRIMARY KEY,
  admin_user_id INT NOT NULL REFERENCES admin_users (id) ON DELETE CASCADE,
  ceremony admin_passkey_ceremony NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX admin_passkey_challenges_one_pending_per_admin_and_ceremony
  ON admin_passkey_challenges (admin_user_id, ceremony);

CREATE INDEX admin_passkey_challenges_by_age ON admin_passkey_challenges (created_at);

CREATE FUNCTION admin_passkey_challenges_of_an_active_admin() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
  deactivated TIMESTAMPTZ;
BEGIN
  SELECT deactivated_at INTO deactivated FROM admin_users WHERE id = NEW.admin_user_id FOR SHARE;
  IF deactivated IS NOT NULL THEN
    RAISE EXCEPTION 'a challenge is of an active admin'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_passkey_challenges_of_an_active_admin';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_passkey_challenges_of_an_active_admin
  BEFORE INSERT ON admin_passkey_challenges
  FOR EACH ROW EXECUTE FUNCTION admin_passkey_challenges_of_an_active_admin();

CREATE FUNCTION admin_passkey_challenges_fixed() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'a challenge is used once, by deleting it'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_passkey_challenges_fixed';
END
$$;

CREATE TRIGGER admin_passkey_challenges_fixed BEFORE UPDATE ON admin_passkey_challenges
  FOR EACH ROW EXECUTE FUNCTION admin_passkey_challenges_fixed();

CREATE TABLE admin_user_passkeys (
  id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  admin_user_id INT NOT NULL REFERENCES admin_users (id) ON DELETE CASCADE,
  name admin_passkey_name NOT NULL,
  credential_id webauthn_credential_id
    CONSTRAINT admin_user_passkeys_credential_id_unique UNIQUE,
  public_key webauthn_public_key,
  counter webauthn_counter NOT NULL,
  added_at TIMESTAMPTZ NOT NULL,
  added_by_attempt_id BIGINT NOT NULL
    CONSTRAINT admin_user_passkeys_added_by_attempt_id_unique UNIQUE
    REFERENCES admin_user_auth_attempts (id),
  removed_at TIMESTAMPTZ,
  removed_by_attempt_id BIGINT
    CONSTRAINT admin_user_passkeys_removed_by_attempt_id_unique UNIQUE
    REFERENCES admin_user_auth_attempts (id),
  CONSTRAINT admin_user_passkeys_removed_without_its_credential_id CHECK (
    (removed_at IS NULL) = (credential_id IS NOT NULL)
  ),
  CONSTRAINT admin_user_passkeys_removed_without_its_public_key CHECK (
    (removed_at IS NULL) = (public_key IS NOT NULL)
  ),
  CONSTRAINT admin_user_passkeys_removed_with_its_attempt CHECK (
    (removed_at IS NULL) = (removed_by_attempt_id IS NULL)
  ),
  CONSTRAINT admin_user_passkeys_removed_after_added CHECK (removed_at >= added_at)
);

CREATE UNIQUE INDEX admin_user_passkeys_name_unique_among_live
  ON admin_user_passkeys (admin_user_id, name) WHERE removed_at IS NULL;

CREATE FUNCTION admin_user_passkeys_of_an_active_admin() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  deactivated TIMESTAMPTZ;
BEGIN
  SELECT deactivated_at INTO deactivated FROM admin_users WHERE id = NEW.admin_user_id FOR SHARE;
  IF deactivated IS NOT NULL THEN
    RAISE EXCEPTION 'a passkey is added to an active admin'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passkeys_of_an_active_admin';
  END IF;
  IF NEW.removed_at IS NOT NULL THEN
    RAISE EXCEPTION 'a passkey is added live'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passkeys_added_live';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_passkeys_of_an_active_admin BEFORE INSERT ON admin_user_passkeys
  FOR EACH ROW EXECUTE FUNCTION admin_user_passkeys_of_an_active_admin();

CREATE FUNCTION admin_user_passkeys_added_by_its_attempt() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT FROM admin_user_auth_attempts
    WHERE id = NEW.added_by_attempt_id AND admin_user_id = NEW.admin_user_id
      AND kind = 'add_passkey' AND outcome = 'succeeded' AND at = NEW.added_at
  ) THEN
    RAISE EXCEPTION 'a passkey is added by a fresh sign-in of its admin, at its time'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passkeys_added_by_its_attempt';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER admin_user_passkeys_added_by_its_attempt
  AFTER INSERT ON admin_user_passkeys
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION admin_user_passkeys_added_by_its_attempt();

CREATE FUNCTION admin_user_passkeys_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  changing CONSTANT TEXT[] :=
    ARRAY['credential_id', 'public_key', 'removed_at', 'removed_by_attempt_id'];
BEGIN
  IF OLD.removed_at IS NOT NULL THEN
    RAISE EXCEPTION 'a removed passkey changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passkeys_removed_fixed';
  END IF;
  IF EXISTS (
    SELECT FROM admin_users WHERE id = OLD.admin_user_id AND deactivated_at IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'a deactivated admin changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_deactivated_fixed';
  END IF;
  IF to_jsonb(NEW) - changing <> to_jsonb(OLD) - changing THEN
    RAISE EXCEPTION 'a passkey changes only its credential and its removal'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passkeys_fixed';
  END IF;
  IF NEW.removed_at IS NULL THEN
    RAISE EXCEPTION 'a passkey changes only as it is removed'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_passkeys_changed_only_by_removal';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_passkeys_changes BEFORE UPDATE ON admin_user_passkeys
  FOR EACH ROW EXECUTE FUNCTION admin_user_passkeys_changes();

CREATE FUNCTION admin_user_passkeys_removed_by_its_attempt() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT FROM admin_user_auth_attempts
    WHERE id = NEW.removed_by_attempt_id AND admin_user_id = NEW.admin_user_id
      AND kind = 'remove_passkey' AND outcome = 'succeeded' AND at = NEW.removed_at
  ) THEN
    RAISE EXCEPTION 'a passkey is removed by a fresh sign-in of its admin, at its time'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_passkeys_removed_by_its_attempt';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER admin_user_passkeys_removed_by_its_attempt
  AFTER UPDATE OF removed_at ON admin_user_passkeys
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION admin_user_passkeys_removed_by_its_attempt();

CREATE FUNCTION admin_user_passkeys_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_users WHERE id = OLD.admin_user_id) THEN
    RAISE EXCEPTION 'a passkey is kept once added'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passkeys_kept';
  END IF;
  RETURN OLD;
END
$$;

CREATE TRIGGER admin_user_passkeys_kept BEFORE DELETE ON admin_user_passkeys
  FOR EACH ROW EXECUTE FUNCTION admin_user_passkeys_kept();

ALTER TABLE admin_user_auth_attempts
  DROP CONSTRAINT admin_user_auth_attempts_confirm_totp_with_its_code,
  DROP CONSTRAINT admin_user_auth_attempts_fresh_sign_in_on_a_session;

ALTER TYPE admin_auth_kind RENAME TO admin_auth_kind_before_passkeys;

CREATE TYPE admin_auth_kind AS ENUM (
  'sign_in', 'change_password', 'confirm_totp', 'remove_totp', 'grant_permission',
  'revoke_permission', 'add_passkey', 'remove_passkey'
);

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN kind TYPE admin_auth_kind USING kind::text::admin_auth_kind;

DROP TYPE admin_auth_kind_before_passkeys;

ALTER TABLE admin_user_auth_attempts
  ADD CONSTRAINT admin_user_auth_attempts_fresh_sign_in_on_a_session CHECK (
    kind = 'sign_in' OR outcome IN (
      'succeeded', 'wrong_password', 'wrong_second_factor', 'missing_second_factor', 'locked_out'
    )
  ),
  ADD CONSTRAINT admin_user_auth_attempts_confirm_totp_with_its_code CHECK (
    kind <> 'confirm_totp' OR method = 'password_and_totp'
  );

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
    WHEN 'grant_permission' THEN EXISTS (
      SELECT FROM admin_user_permissions
      WHERE granted_by_admin_user_id = NEW.admin_user_id AND granted_at = NEW.at
    )
    WHEN 'revoke_permission' THEN EXISTS (
      SELECT FROM admin_user_permissions
      WHERE revoked_by_admin_user_id = NEW.admin_user_id AND revoked_at = NEW.at
    )
    WHEN 'add_passkey' THEN EXISTS (
      SELECT FROM admin_user_passkeys WHERE added_by_attempt_id = NEW.id
    )
    WHEN 'remove_passkey' THEN EXISTS (
      SELECT FROM admin_user_passkeys WHERE removed_by_attempt_id = NEW.id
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
  IF NEW.deactivated_at IS NOT NULL AND EXISTS (
    SELECT FROM admin_passkey_challenges WHERE admin_user_id = NEW.id
  ) THEN
    RAISE EXCEPTION 'an admin is deactivated once its passkey challenges are gone'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_users_deactivated_without_a_challenge';
  END IF;
  RETURN NEW;
END
$$;
