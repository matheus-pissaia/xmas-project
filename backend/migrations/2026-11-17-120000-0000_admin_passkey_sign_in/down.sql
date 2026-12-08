DO $$
BEGIN
  IF EXISTS (SELECT FROM admin_user_auth_attempts WHERE method = 'passkey')
    OR EXISTS (SELECT FROM admin_user_passkeys WHERE removed_on_host IS NOT NULL)
    OR EXISTS (SELECT FROM admin_sessions WHERE ended_by = 'passkeys_removed') THEN
    RAISE EXCEPTION 'a passkey attempt, a removal on a host and its session''s end are kept, '
      'so they are not undone'
      USING ERRCODE = 'object_in_use';
  END IF;
END
$$;

DROP TRIGGER admin_user_passkeys_removed_on_a_host_at_once ON admin_user_passkeys;

DROP FUNCTION admin_user_passkeys_removed_on_a_host_at_once();

CREATE OR REPLACE FUNCTION admin_sessions_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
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

ALTER TABLE admin_sessions DROP CONSTRAINT admin_sessions_ended_for_its_reason;

ALTER TYPE admin_session_end RENAME TO admin_session_end_with_passkey_sign_in;

CREATE TYPE admin_session_end AS ENUM (
  'signed_out', 'replaced', 'idle', 'expired', 'deactivated'
);

ALTER TABLE admin_sessions
  ALTER COLUMN ended_by TYPE admin_session_end USING ended_by::text::admin_session_end;

DROP TYPE admin_session_end_with_passkey_sign_in;

ALTER TABLE admin_sessions
  ADD CONSTRAINT admin_sessions_ended_for_its_reason CHECK (
    CASE
      WHEN ended_by IS NULL THEN TRUE
      WHEN ended_by = 'expired' THEN ended_at >= created_at + INTERVAL '8 hours'
      WHEN ended_by = 'idle' THEN ended_at >= last_seen_at + INTERVAL '30 minutes'
      WHEN ended_by IN ('signed_out', 'replaced', 'deactivated') THEN
        ended_at < created_at + INTERVAL '8 hours'
        AND ended_at < last_seen_at + INTERVAL '30 minutes'
      ELSE FALSE
    END
  );

CREATE OR REPLACE FUNCTION admin_user_passkeys_removed_by_its_attempt() RETURNS TRIGGER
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

CREATE OR REPLACE FUNCTION admin_user_passkeys_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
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

ALTER TABLE admin_user_passkeys
  DROP CONSTRAINT admin_user_passkeys_removed_by_one,
  DROP CONSTRAINT admin_user_passkeys_removed_by_an_attempt_or_on_a_host,
  DROP COLUMN removed_on_host,
  ADD CONSTRAINT admin_user_passkeys_removed_with_its_attempt CHECK (
    (removed_at IS NULL) = (removed_by_attempt_id IS NULL)
  );

DROP INDEX admin_user_auth_attempts_passkey_challenge_used_once;

ALTER TABLE admin_user_auth_attempts
  DROP CONSTRAINT admin_user_auth_attempts_passkey_of_its_admin,
  DROP CONSTRAINT admin_user_auth_attempts_succeeded_by_its_passkey,
  DROP CONSTRAINT admin_user_auth_attempts_passkey_id_of_a_checked_passkey,
  DROP CONSTRAINT admin_user_auth_attempts_passkey_with_its_challenge,
  DROP COLUMN passkey_id,
  DROP COLUMN passkey_challenge;

ALTER TABLE admin_user_passkeys DROP CONSTRAINT admin_user_passkeys_id_of_its_admin;

ALTER TYPE admin_passkey_ceremony RENAME TO admin_passkey_ceremony_with_passkey_sign_in;

CREATE TYPE admin_passkey_ceremony AS ENUM ('add_passkey', 'sign_in', 'step_up');

ALTER TABLE admin_passkey_challenges
  ALTER COLUMN ceremony TYPE admin_passkey_ceremony USING ceremony::text::admin_passkey_ceremony;

DROP TYPE admin_passkey_ceremony_with_passkey_sign_in;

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

ALTER TABLE admin_user_auth_attempts
  DROP CONSTRAINT admin_user_auth_attempts_passkey_of_no_email,
  DROP CONSTRAINT admin_user_auth_attempts_of_an_admin_or_an_email,
  DROP CONSTRAINT admin_user_auth_attempts_passkey_changes_no_password,
  DROP CONSTRAINT admin_user_auth_attempts_passkey_outcomes,
  DROP CONSTRAINT admin_user_auth_attempts_wrong_passkey_of_a_passkey,
  DROP CONSTRAINT admin_user_auth_attempts_confirm_totp_with_its_code,
  DROP CONSTRAINT admin_user_auth_attempts_second_factor_of_its_method,
  DROP CONSTRAINT admin_user_auth_attempts_fresh_sign_in_on_a_session,
  DROP CONSTRAINT admin_user_auth_attempts_no_admin_of_an_email;

ALTER TYPE admin_auth_outcome RENAME TO admin_auth_outcome_with_passkey_sign_in;

CREATE TYPE admin_auth_outcome AS ENUM (
  'succeeded', 'wrong_password', 'wrong_second_factor', 'missing_second_factor', 'locked_out',
  'deactivated', 'no_admin'
);

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN outcome TYPE admin_auth_outcome USING outcome::text::admin_auth_outcome;

DROP TYPE admin_auth_outcome_with_passkey_sign_in;

ALTER TYPE admin_auth_method RENAME TO admin_auth_method_with_passkey_sign_in;

CREATE TYPE admin_auth_method AS ENUM (
  'password', 'password_and_totp', 'password_and_recovery_code'
);

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN method TYPE admin_auth_method USING method::text::admin_auth_method;

DROP TYPE admin_auth_method_with_passkey_sign_in;

ALTER TABLE admin_user_auth_attempts
  ADD CONSTRAINT admin_user_auth_attempts_of_an_admin_or_an_email CHECK (
    (admin_user_id IS NULL) <> (email_blind_index IS NULL)
  ),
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
