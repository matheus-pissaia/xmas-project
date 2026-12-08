CREATE FUNCTION admin_passkey_challenges_fixed() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'a challenge is used once, by deleting it'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_passkey_challenges_fixed';
END
$$;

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

CREATE FUNCTION admin_sessions_changes() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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
  IF NEW.ended_by = 'passkeys_removed' AND NOT EXISTS (
    SELECT FROM admin_user_passkeys
    WHERE admin_user_id = NEW.admin_user_id AND removed_on_host IS NOT NULL
      AND removed_at = NEW.ended_at
  ) THEN
    RAISE EXCEPTION 'a session ends by a removal of its admin''s passkeys on a host, at its time'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_sessions_ended_by_its_passkeys_removal';
  END IF;
  RETURN NEW;
END
$$;

CREATE FUNCTION admin_sessions_kept() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_users WHERE id = OLD.admin_user_id) THEN
    RAISE EXCEPTION 'a session is kept once it ends'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_sessions_kept';
  END IF;
  RETURN OLD;
END
$$;

CREATE FUNCTION admin_sessions_of_an_active_admin() RETURNS TRIGGER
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

CREATE FUNCTION admin_user_auth_attempts_of_the_admin_then() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
DECLARE
  deactivated TIMESTAMPTZ;
  totp_on BOOLEAN;
  passkey_live BOOLEAN;
  second_asked BOOLEAN;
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
  IF deactivated IS NULL AND NEW.method <> 'passkey' AND (NEW.outcome = 'locked_out')
    <> coalesce(NEW.at < admin_users_locked_until(NEW.admin_user_id), FALSE) THEN
    RAISE EXCEPTION 'an attempt is locked out exactly when its admin is, at its time'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_auth_attempts_locked_out_when_the_admin_is';
  END IF;
  totp_on := EXISTS (
    SELECT FROM admin_user_totps WHERE admin_user_id = NEW.admin_user_id AND removed_at IS NULL
  );
  passkey_live := EXISTS (
    SELECT FROM admin_user_passkeys
    WHERE admin_user_id = NEW.admin_user_id AND removed_at IS NULL
  );
  second_asked := totp_on OR (passkey_live AND NEW.kind <> 'change_password');
  IF (NEW.kind = 'confirm_totp' AND totp_on) OR (NEW.kind = 'remove_totp' AND NOT totp_on)
    OR (NEW.outcome = 'missing_second_factor' AND NOT second_asked)
    OR (
      NEW.outcome = 'succeeded' AND NEW.kind <> 'confirm_totp' AND NEW.method <> 'passkey'
      AND (NEW.method = 'password') = totp_on
    ) THEN
    RAISE EXCEPTION 'an attempt asks for a second factor exactly when its admin''s TOTP is on, '
      'or a passkey is live outside a password change'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_auth_attempts_second_factor_when_one_is_on';
  END IF;
  IF NEW.outcome = 'succeeded' AND NEW.method = 'password' AND NEW.kind <> 'change_password'
    AND passkey_live THEN
    RAISE EXCEPTION 'a password alone doesn''t sign in an admin with a live passkey'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_auth_attempts_password_alone_without_a_passkey';
  END IF;
  IF NEW.passkey_id IS NOT NULL AND NOT EXISTS (
    SELECT FROM admin_user_passkeys WHERE id = NEW.passkey_id AND removed_at IS NULL
  ) THEN
    RAISE EXCEPTION 'a passkey attempt names a live passkey of its admin'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_auth_attempts_passkey_of_a_live_one';
  END IF;
  RETURN NEW;
END
$$;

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

CREATE FUNCTION admin_user_passkeys_changes() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
DECLARE
  changing CONSTANT TEXT[] := ARRAY[
    'credential_id', 'public_key', 'counter', 'removed_at', 'removed_by_attempt_id',
    'removed_on_host'
  ];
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
    RAISE EXCEPTION 'a passkey changes only its credential, its counter and its removal'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passkeys_fixed';
  END IF;
  IF NEW.removed_at IS NULL AND to_jsonb(NEW) - 'counter' <> to_jsonb(OLD) - 'counter' THEN
    RAISE EXCEPTION 'a live passkey changes only its counter, until it is removed'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_passkeys_changed_only_by_removal';
  END IF;
  IF NEW.counter < OLD.counter OR (NEW.removed_at IS NULL AND NEW.counter = OLD.counter) THEN
    RAISE EXCEPTION 'a passkey''s counter only grows, and a live passkey''s grows as it is used'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passkeys_counter_grows';
  END IF;
  RETURN NEW;
END
$$;

CREATE FUNCTION admin_user_passkeys_kept() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_users WHERE id = OLD.admin_user_id) THEN
    RAISE EXCEPTION 'a passkey is kept once added'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passkeys_kept';
  END IF;
  RETURN OLD;
END
$$;

CREATE FUNCTION admin_user_passkeys_of_an_active_admin() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_user_passkeys_removed_by_its_attempt() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.removed_by_attempt_id IS NULL THEN
    RETURN NULL;
  END IF;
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

CREATE FUNCTION admin_user_passkeys_removed_on_a_host_at_once() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.removed_on_host IS NULL THEN
    RETURN NULL;
  END IF;
  IF EXISTS (
    SELECT FROM admin_user_passkeys
    WHERE admin_user_id = NEW.admin_user_id AND removed_at IS NULL
  ) THEN
    RAISE EXCEPTION 'a removal on a host removes every live passkey of its admin'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_passkeys_removed_on_a_host_all_at_once';
  END IF;
  IF EXISTS (
    SELECT FROM admin_sessions WHERE admin_user_id = NEW.admin_user_id AND ended_at IS NULL
  ) THEN
    RAISE EXCEPTION 'a removal on a host ends its admin''s session'
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'admin_user_passkeys_removed_on_a_host_without_a_session';
  END IF;
  RETURN NULL;
END
$$;

CREATE FUNCTION admin_user_passwords_changes() RETURNS TRIGGER
  LANGUAGE plpgsql AS $body$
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
$body$;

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

CREATE FUNCTION admin_user_passwords_issued_at_creation() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_user_passwords_kept() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_users WHERE id = OLD.admin_user_id) THEN
    RAISE EXCEPTION 'an admin keeps its password'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_passwords_kept';
  END IF;
  RETURN OLD;
END
$$;

CREATE FUNCTION admin_user_permissions_changes() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_user_permissions_of_an_active_admin() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_user_recovery_codes_changes() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_user_recovery_codes_kept() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_user_totps WHERE id = OLD.admin_user_totp_id) THEN
    RAISE EXCEPTION 'a recovery code is kept once it is cleared'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_recovery_codes_kept';
  END IF;
  RETURN OLD;
END
$$;

CREATE FUNCTION admin_user_recovery_codes_of_a_totp_on() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_user_totp_enrolments_changes() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_user_totp_enrolments_kept() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_users WHERE id = OLD.admin_user_id) THEN
    RAISE EXCEPTION 'an enrolment is kept once it ends'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_totp_enrolments_kept';
  END IF;
  RETURN OLD;
END
$$;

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

CREATE FUNCTION admin_user_totps_changes() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_user_totps_confirmed_whole() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_user_totps_kept() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_users WHERE id = OLD.admin_user_id) THEN
    RAISE EXCEPTION 'a TOTP is kept once it is removed'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_user_totps_kept';
  END IF;
  RETURN OLD;
END
$$;

CREATE FUNCTION admin_user_totps_of_its_enrolment() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_user_totps_removed_whole() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_users_changes() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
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

CREATE FUNCTION admin_users_locked_until(admin integer) RETURNS TIMESTAMPTZ
  LANGUAGE sql STABLE AS $$
  WITH failures AS (
    SELECT id, at FROM admin_user_auth_attempts
    WHERE admin_user_id = admin
      AND outcome IN ('wrong_password', 'wrong_second_factor', 'missing_second_factor')
      AND id > coalesce((
        SELECT max(id) FROM admin_user_auth_attempts
        WHERE admin_user_id = admin AND outcome = 'succeeded' AND method <> 'passkey'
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

CREATE FUNCTION admin_users_with_a_password() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT FROM admin_users WHERE id = NEW.id)
    AND NOT EXISTS (SELECT FROM admin_user_passwords WHERE admin_user_id = NEW.id) THEN
    RAISE EXCEPTION 'an admin is made with its password'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_with_a_password';
  END IF;
  RETURN NULL;
END
$$;

CREATE FUNCTION cron_runs_delete_finished() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.finished_at IS NOT NULL THEN
      RETURN OLD;
    END IF;
  ELSIF NOT EXISTS (SELECT FROM cron_runs WHERE finished_at IS NULL) THEN
    RETURN NULL;
  END IF;
  RAISE EXCEPTION 'a cron run is deleted only once it has finished'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'cron_runs_delete_finished';
END
$$;

CREATE FUNCTION cron_runs_finish_once() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.finished_at IS NULL AND NEW.finished_at IS NOT NULL
     AND to_jsonb(NEW) - ARRAY['finished_at', 'outcome', 'error']
       = to_jsonb(OLD) - ARRAY['finished_at', 'outcome', 'error'] THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'a cron run changes only when it finishes, once'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'cron_runs_finish_once';
END
$$;

CREATE FUNCTION crons_changed_by_a_holder() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT FROM admin_user_permissions
    JOIN admin_users ON admin_users.id = admin_user_permissions.admin_user_id
    WHERE admin_user_permissions.admin_user_id = NEW.changed_by_admin_user_id
      AND admin_user_permissions.method = '/scaffold.admin.v1.AdminService/SetCronEnabled'
      AND admin_user_permissions.granted_at <= NEW.changed_at
      AND (
        admin_user_permissions.revoked_at IS NULL
        OR admin_user_permissions.revoked_at > NEW.changed_at
      )
      AND (
        admin_user_permissions.expires_at IS NULL
        OR admin_user_permissions.expires_at > NEW.changed_at
      )
      AND admin_users.deactivated_at IS NULL
    FOR SHARE OF admin_users
  ) THEN
    RAISE EXCEPTION 'a cron is switched by an active admin who holds the grant, at its time'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'crons_changed_by_a_holder';
  END IF;
  RETURN NEW;
END
$$;

CREATE FUNCTION crons_changes() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
DECLARE
  changing CONSTANT TEXT[] := ARRAY['enabled', 'changed_at', 'changed_by_admin_user_id'];
BEGIN
  IF to_jsonb(NEW) - changing <> to_jsonb(OLD) - changing THEN
    RAISE EXCEPTION 'a cron changes only its switch, with who switched it and when'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'crons_fixed';
  END IF;
  IF NEW.enabled = OLD.enabled THEN
    RAISE EXCEPTION 'a cron is switched only the other way'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'crons_switched_the_other_way';
  END IF;
  RETURN NEW;
END
$$;

CREATE FUNCTION crons_made_on() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF NOT NEW.enabled THEN
    RAISE EXCEPTION 'a cron with no row is off, so its first switch turns it on'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'crons_made_on';
  END IF;
  RETURN NEW;
END
$$;

CREATE FUNCTION outbox_message_kept() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.dead_at IS NULL
     AND OLD.expired_at IS NULL
     AND (OLD.claim IS NOT NULL OR (NEW.expired_at >= NEW.expires_at) IS NOT FALSE)
     AND NEW.attempts
       = OLD.attempts + (NEW.claim IS NOT NULL AND NEW.claim IS DISTINCT FROM OLD.claim)::int
     AND to_jsonb(NEW)
         - ARRAY['attempts', 'available_at', 'claim', 'last_error', 'dead_at', 'expired_at']
       = to_jsonb(OLD)
         - ARRAY['attempts', 'available_at', 'claim', 'last_error', 'dead_at', 'expired_at'] THEN
    RETURN NEW;
  END IF;
  IF OLD.dead_at IS NOT NULL
     AND NEW.dead_at IS NULL
     AND NEW.attempts = 0
     AND NEW.revivals = OLD.revivals + 1
     AND to_jsonb(NEW) - ARRAY['attempts', 'available_at', 'dead_at', 'revivals']
       = to_jsonb(OLD) - ARRAY['attempts', 'available_at', 'dead_at', 'revivals'] THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION
    'a message keeps what was sent, a dead one only waits again, and an expired one changes no more'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'outbox_message_kept';
END
$$;

CREATE FUNCTION outbox_notify() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('outbox', '');
  RETURN NULL;
END
$$;

CREATE FUNCTION samples_archive_once() RETURNS TRIGGER
  LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.archived_at IS NULL AND NEW.archived_at IS NOT NULL
     AND to_jsonb(NEW) - 'archived_at' = to_jsonb(OLD) - 'archived_at' THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'a sample changes only when it is archived, once'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'samples_archive_once';
END
$$;

CREATE FUNCTION watch_notify() RETURNS TRIGGER
  LANGUAGE plpgsql AS $body$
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
$body$;

CREATE TRIGGER admin_passkey_challenges_fixed BEFORE UPDATE
  ON admin_passkey_challenges
  FOR EACH ROW
  EXECUTE FUNCTION admin_passkey_challenges_fixed();

CREATE TRIGGER admin_passkey_challenges_of_an_active_admin BEFORE INSERT
  ON admin_passkey_challenges
  FOR EACH ROW
  EXECUTE FUNCTION admin_passkey_challenges_of_an_active_admin();

CREATE TRIGGER admin_sessions_changes BEFORE UPDATE
  ON admin_sessions
  FOR EACH ROW
  EXECUTE FUNCTION admin_sessions_changes();

CREATE TRIGGER admin_sessions_kept BEFORE DELETE
  ON admin_sessions
  FOR EACH ROW
  EXECUTE FUNCTION admin_sessions_kept();

CREATE TRIGGER admin_sessions_of_an_active_admin BEFORE INSERT
  ON admin_sessions
  FOR EACH ROW
  EXECUTE FUNCTION admin_sessions_of_an_active_admin();

CREATE TRIGGER admin_user_auth_attempts_of_the_admin_then BEFORE INSERT
  ON admin_user_auth_attempts
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_auth_attempts_of_the_admin_then();

CREATE CONSTRAINT TRIGGER admin_user_auth_attempts_succeeded_with_its_change
  AFTER INSERT
  ON admin_user_auth_attempts
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_auth_attempts_succeeded_with_its_change();

CREATE CONSTRAINT TRIGGER admin_user_passkeys_added_by_its_attempt
  AFTER INSERT
  ON admin_user_passkeys
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_passkeys_added_by_its_attempt();

CREATE TRIGGER admin_user_passkeys_changes BEFORE UPDATE
  ON admin_user_passkeys
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_passkeys_changes();

CREATE TRIGGER admin_user_passkeys_kept BEFORE DELETE
  ON admin_user_passkeys
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_passkeys_kept();

CREATE TRIGGER admin_user_passkeys_of_an_active_admin BEFORE INSERT
  ON admin_user_passkeys
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_passkeys_of_an_active_admin();

CREATE CONSTRAINT TRIGGER admin_user_passkeys_removed_by_its_attempt
  AFTER UPDATE OF removed_at
  ON admin_user_passkeys
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_passkeys_removed_by_its_attempt();

CREATE CONSTRAINT TRIGGER admin_user_passkeys_removed_on_a_host_at_once
  AFTER UPDATE OF removed_on_host
  ON admin_user_passkeys
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_passkeys_removed_on_a_host_at_once();

CREATE TRIGGER admin_user_passwords_changes BEFORE UPDATE
  ON admin_user_passwords
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_passwords_changes();

CREATE CONSTRAINT TRIGGER admin_user_passwords_chosen_by_its_attempt
  AFTER UPDATE OF set_at
  ON admin_user_passwords
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_passwords_chosen_by_its_attempt();

CREATE TRIGGER admin_user_passwords_issued_at_creation BEFORE INSERT
  ON admin_user_passwords
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_passwords_issued_at_creation();

CREATE TRIGGER admin_user_passwords_kept BEFORE DELETE
  ON admin_user_passwords
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_passwords_kept();

CREATE TRIGGER admin_user_permissions_changes BEFORE UPDATE
  ON admin_user_permissions
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_permissions_changes();

CREATE CONSTRAINT TRIGGER admin_user_permissions_granted_by_its_attempt
  AFTER INSERT
  ON admin_user_permissions
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_permissions_granted_by_its_attempt();

CREATE TRIGGER admin_user_permissions_of_an_active_admin BEFORE INSERT
  ON admin_user_permissions
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_permissions_of_an_active_admin();

CREATE CONSTRAINT TRIGGER admin_user_permissions_revoked_by_its_attempt
  AFTER UPDATE OF revoked_at
  ON admin_user_permissions
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_permissions_revoked_by_its_attempt();

CREATE TRIGGER admin_user_recovery_codes_changes BEFORE UPDATE
  ON admin_user_recovery_codes
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_recovery_codes_changes();

CREATE TRIGGER admin_user_recovery_codes_kept BEFORE DELETE
  ON admin_user_recovery_codes
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_recovery_codes_kept();

CREATE TRIGGER admin_user_recovery_codes_of_a_totp_on BEFORE INSERT
  ON admin_user_recovery_codes
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_recovery_codes_of_a_totp_on();

CREATE CONSTRAINT TRIGGER admin_user_recovery_codes_used_by_its_attempt
  AFTER UPDATE OF used_by_attempt_id
  ON admin_user_recovery_codes
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_recovery_codes_used_by_its_attempt();

CREATE TRIGGER admin_user_totp_enrolments_changes BEFORE UPDATE
  ON admin_user_totp_enrolments
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_totp_enrolments_changes();

CREATE TRIGGER admin_user_totp_enrolments_kept BEFORE DELETE
  ON admin_user_totp_enrolments
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_totp_enrolments_kept();

CREATE TRIGGER admin_user_totp_enrolments_of_an_active_admin BEFORE INSERT
  ON admin_user_totp_enrolments
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_totp_enrolments_of_an_active_admin();

CREATE TRIGGER admin_user_totps_changes BEFORE UPDATE
  ON admin_user_totps
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_totps_changes();

CREATE CONSTRAINT TRIGGER admin_user_totps_confirmed_whole
  AFTER INSERT
  ON admin_user_totps
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_totps_confirmed_whole();

CREATE TRIGGER admin_user_totps_kept BEFORE DELETE
  ON admin_user_totps
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_totps_kept();

CREATE TRIGGER admin_user_totps_of_its_enrolment BEFORE INSERT
  ON admin_user_totps
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_totps_of_its_enrolment();

CREATE CONSTRAINT TRIGGER admin_user_totps_removed_whole
  AFTER UPDATE OF removed_at
  ON admin_user_totps
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_totps_removed_whole();

CREATE CONSTRAINT TRIGGER admin_user_totps_stepped_by_its_attempt
  AFTER UPDATE OF last_step_at
  ON admin_user_totps
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION admin_user_totps_stepped_by_its_attempt();

CREATE TRIGGER admin_users_changes BEFORE UPDATE
  ON admin_users
  FOR EACH ROW
  EXECUTE FUNCTION admin_users_changes();

CREATE CONSTRAINT TRIGGER admin_users_with_a_password
  AFTER INSERT
  ON admin_users
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION admin_users_with_a_password();

CREATE TRIGGER cron_runs_delete_finished BEFORE DELETE
  ON cron_runs
  FOR EACH ROW
  EXECUTE FUNCTION cron_runs_delete_finished();

CREATE TRIGGER cron_runs_finish_once BEFORE UPDATE
  ON cron_runs
  FOR EACH ROW
  EXECUTE FUNCTION cron_runs_finish_once();

CREATE TRIGGER cron_runs_truncate_finished BEFORE TRUNCATE
  ON cron_runs
  FOR EACH STATEMENT
  EXECUTE FUNCTION cron_runs_delete_finished();

CREATE TRIGGER crons_changed_by_a_holder BEFORE INSERT OR UPDATE
  ON crons
  FOR EACH ROW
  EXECUTE FUNCTION crons_changed_by_a_holder();

CREATE TRIGGER crons_changes BEFORE UPDATE
  ON crons
  FOR EACH ROW
  EXECUTE FUNCTION crons_changes();

CREATE TRIGGER crons_made_on BEFORE INSERT
  ON crons
  FOR EACH ROW
  EXECUTE FUNCTION crons_made_on();

CREATE TRIGGER outbox_message_kept BEFORE UPDATE
  ON outbox
  FOR EACH ROW
  EXECUTE FUNCTION outbox_message_kept();

CREATE TRIGGER outbox_notify AFTER INSERT
  ON outbox
  FOR EACH STATEMENT
  EXECUTE FUNCTION outbox_notify();

CREATE TRIGGER outbox_revived_notify AFTER UPDATE OF dead_at
  ON outbox
  FOR EACH ROW WHEN (((old.dead_at IS NOT NULL) AND (new.dead_at IS NULL)))
  EXECUTE FUNCTION outbox_notify();

CREATE TRIGGER samples_archive_once BEFORE UPDATE
  ON samples
  FOR EACH ROW
  EXECUTE FUNCTION samples_archive_once();

CREATE TRIGGER samples_watch_notify AFTER UPDATE
  ON samples
  FOR EACH ROW
  EXECUTE FUNCTION watch_notify('sample', 'public_id');

CREATE TRIGGER samples_watch_notify_delete AFTER DELETE
  ON samples
  FOR EACH ROW WHEN ((old.archived_at IS NULL))
  EXECUTE FUNCTION watch_notify('sample', 'public_id');
