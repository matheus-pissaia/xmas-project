CREATE TABLE admin_user_permissions (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  admin_user_id INT NOT NULL REFERENCES admin_users (id) ON DELETE RESTRICT,
  method admin_method NOT NULL,
  granted_at TIMESTAMPTZ NOT NULL,
  granted_by_admin_user_id INT REFERENCES admin_users (id) ON DELETE RESTRICT,
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  revoked_by_admin_user_id INT REFERENCES admin_users (id) ON DELETE RESTRICT,
  CONSTRAINT admin_user_permissions_not_granted_to_oneself CHECK (
    granted_by_admin_user_id <> admin_user_id
  ),
  CONSTRAINT admin_user_permissions_granted_by_an_admin_or_at_creation CHECK (
    granted_by_admin_user_id IS NOT NULL
    OR method = '/scaffold.admin.v1.AdminService/GrantPermission'
  ),
  CONSTRAINT admin_user_permissions_expires_within_a_year CHECK (
    expires_at > granted_at AND expires_at <= granted_at + INTERVAL '8760 hours'
  ),
  CONSTRAINT admin_user_permissions_revoked_by_an_admin CHECK (
    (revoked_at IS NULL) = (revoked_by_admin_user_id IS NULL)
  ),
  CONSTRAINT admin_user_permissions_revoked_after_granted CHECK (revoked_at >= granted_at),
  CONSTRAINT admin_user_permissions_revoked_before_expired CHECK (revoked_at < expires_at)
);

CREATE INDEX admin_user_permissions_of_an_admin
  ON admin_user_permissions (admin_user_id, method, id);

CREATE FUNCTION admin_user_permissions_of_an_active_admin() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  created TIMESTAMPTZ;
  deactivated TIMESTAMPTZ;
BEGIN
  SELECT created_at, deactivated_at INTO created, deactivated
    FROM admin_users WHERE id = NEW.admin_user_id FOR SHARE;
  IF deactivated IS NOT NULL OR NEW.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'a grant starts unrevoked, to an active admin'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_permissions_of_an_active_admin';
  END IF;
  IF NEW.granted_by_admin_user_id IS NULL
    AND NEW.method = '/scaffold.admin.v1.AdminService/GrantPermission'
    AND (created <> NEW.granted_at OR EXISTS (
      SELECT FROM admin_user_permissions
      JOIN admin_users ON admin_users.id = admin_user_permissions.admin_user_id
      WHERE admin_user_permissions.method = NEW.method
        AND admin_user_permissions.revoked_at IS NULL
        AND (
          admin_user_permissions.expires_at IS NULL
          OR admin_user_permissions.expires_at > NEW.granted_at
        )
        AND admin_users.deactivated_at IS NULL
    )) THEN
    RAISE EXCEPTION 'a grant with no granter is made with its admin, while no active admin holds it'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_permissions_granted_at_creation';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_permissions_of_an_active_admin BEFORE INSERT ON admin_user_permissions
  FOR EACH ROW EXECUTE FUNCTION admin_user_permissions_of_an_active_admin();

CREATE FUNCTION admin_user_permissions_granted_by_its_attempt() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.granted_by_admin_user_id IS NULL THEN
    RETURN NULL;
  END IF;
  IF NOT EXISTS (
    SELECT FROM admin_user_auth_attempts
    WHERE admin_user_id = NEW.granted_by_admin_user_id AND kind = 'grant_permission'
      AND outcome = 'succeeded' AND at = NEW.granted_at
  ) OR NOT EXISTS (
    SELECT FROM admin_user_permissions
    WHERE admin_user_id = NEW.granted_by_admin_user_id
      AND method = '/scaffold.admin.v1.AdminService/GrantPermission'
      AND granted_at <= NEW.granted_at
      AND (revoked_at IS NULL OR revoked_at > NEW.granted_at)
      AND (expires_at IS NULL OR expires_at > NEW.granted_at)
  ) THEN
    RAISE EXCEPTION 'a grant is made by a fresh sign-in of an admin who may grant, at its time'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_permissions_granted_by_its_attempt';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER admin_user_permissions_granted_by_its_attempt
  AFTER INSERT ON admin_user_permissions
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION admin_user_permissions_granted_by_its_attempt();

CREATE FUNCTION admin_user_permissions_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  changing CONSTANT TEXT[] := ARRAY['revoked_at', 'revoked_by_admin_user_id'];
BEGIN
  IF OLD.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'a revoked grant changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_permissions_revoked_fixed';
  END IF;
  IF EXISTS (
    SELECT FROM admin_users WHERE id = OLD.admin_user_id AND deactivated_at IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'a deactivated admin changes no more'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_deactivated_fixed';
  END IF;
  IF to_jsonb(NEW) - changing <> to_jsonb(OLD) - changing OR NEW.revoked_at IS NULL THEN
    RAISE EXCEPTION 'a grant changes only as it is revoked'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_permissions_fixed';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER admin_user_permissions_changes BEFORE UPDATE ON admin_user_permissions
  FOR EACH ROW EXECUTE FUNCTION admin_user_permissions_changes();

CREATE FUNCTION admin_user_permissions_revoked_by_its_attempt() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT FROM admin_user_auth_attempts
    WHERE admin_user_id = NEW.revoked_by_admin_user_id AND kind = 'revoke_permission'
      AND outcome = 'succeeded' AND at = NEW.revoked_at
  ) OR NOT EXISTS (
    SELECT FROM admin_user_permissions
    WHERE admin_user_id = NEW.revoked_by_admin_user_id
      AND method = '/scaffold.admin.v1.AdminService/RevokePermission'
      AND granted_at <= NEW.revoked_at
      AND (id = NEW.id OR revoked_at IS NULL OR revoked_at > NEW.revoked_at)
      AND (expires_at IS NULL OR expires_at > NEW.revoked_at)
  ) THEN
    RAISE EXCEPTION 'a grant is revoked by a fresh sign-in of an admin who may revoke, at its time'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_permissions_revoked_by_its_attempt';
  END IF;
  RETURN NULL;
END
$$;

CREATE CONSTRAINT TRIGGER admin_user_permissions_revoked_by_its_attempt
  AFTER UPDATE OF revoked_at ON admin_user_permissions
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION admin_user_permissions_revoked_by_its_attempt();

CREATE FUNCTION admin_user_permissions_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'TRUNCATE' AND NOT EXISTS (SELECT FROM admin_user_permissions) THEN
    RETURN NULL;
  END IF;
  RAISE EXCEPTION 'a grant is kept once made'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_permissions_kept';
END
$$;

CREATE TRIGGER admin_user_permissions_kept BEFORE DELETE ON admin_user_permissions
  FOR EACH ROW EXECUTE FUNCTION admin_user_permissions_kept();

CREATE TRIGGER admin_user_permissions_kept_truncate BEFORE TRUNCATE ON admin_user_permissions
  FOR EACH STATEMENT EXECUTE FUNCTION admin_user_permissions_kept();

CREATE INDEX admin_user_permissions_unrevoked_of_a_method
  ON admin_user_permissions (method, admin_user_id) WHERE revoked_at IS NULL;

ALTER TABLE admin_user_auth_attempts
  DROP CONSTRAINT admin_user_auth_attempts_confirm_totp_with_its_code,
  DROP CONSTRAINT admin_user_auth_attempts_fresh_sign_in_on_a_session;

ALTER TYPE admin_auth_kind RENAME TO admin_auth_kind_before_permissions;

CREATE TYPE admin_auth_kind AS ENUM (
  'sign_in', 'change_password', 'confirm_totp', 'remove_totp', 'grant_permission',
  'revoke_permission'
);

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN kind TYPE admin_auth_kind USING kind::text::admin_auth_kind;

DROP TYPE admin_auth_kind_before_permissions;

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
