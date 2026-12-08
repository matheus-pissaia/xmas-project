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

ALTER TABLE admin_user_auth_attempts
  DROP CONSTRAINT admin_user_auth_attempts_confirm_totp_with_its_code,
  DROP CONSTRAINT admin_user_auth_attempts_fresh_sign_in_on_a_session;

ALTER TYPE admin_auth_kind RENAME TO admin_auth_kind_with_passkeys;

CREATE TYPE admin_auth_kind AS ENUM (
  'sign_in', 'change_password', 'confirm_totp', 'remove_totp', 'grant_permission',
  'revoke_permission'
);

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN kind TYPE admin_auth_kind USING kind::text::admin_auth_kind;

DROP TYPE admin_auth_kind_with_passkeys;

ALTER TABLE admin_user_auth_attempts
  ADD CONSTRAINT admin_user_auth_attempts_fresh_sign_in_on_a_session CHECK (
    kind = 'sign_in' OR outcome IN (
      'succeeded', 'wrong_password', 'wrong_second_factor', 'missing_second_factor', 'locked_out'
    )
  ),
  ADD CONSTRAINT admin_user_auth_attempts_confirm_totp_with_its_code CHECK (
    kind <> 'confirm_totp' OR method = 'password_and_totp'
  );

DROP TABLE admin_user_passkeys;

DROP FUNCTION admin_user_passkeys_kept();

DROP FUNCTION admin_user_passkeys_removed_by_its_attempt();

DROP FUNCTION admin_user_passkeys_changes();

DROP FUNCTION admin_user_passkeys_added_by_its_attempt();

DROP FUNCTION admin_user_passkeys_of_an_active_admin();

DROP TABLE admin_passkey_challenges;

DROP FUNCTION admin_passkey_challenges_fixed();

DROP FUNCTION admin_passkey_challenges_of_an_active_admin();

DROP TYPE admin_passkey_ceremony;

DROP DOMAIN admin_passkey_name;

DROP DOMAIN webauthn_counter;

DROP DOMAIN webauthn_public_key;

DROP DOMAIN webauthn_credential_id;

DROP DOMAIN webauthn_challenge;
