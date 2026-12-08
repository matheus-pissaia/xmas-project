ALTER TABLE admin_user_auth_attempts
  DROP CONSTRAINT admin_user_auth_attempts_no_admin_of_an_email,
  DROP CONSTRAINT admin_user_auth_attempts_fresh_sign_in_on_a_session,
  DROP CONSTRAINT admin_user_auth_attempts_second_factor_of_its_method,
  DROP CONSTRAINT admin_user_auth_attempts_confirm_totp_with_its_code;

ALTER TYPE admin_auth_method RENAME TO admin_auth_method_before_passkey_sign_in;

CREATE TYPE admin_auth_method AS ENUM (
  'password', 'password_and_totp', 'password_and_recovery_code', 'passkey'
);

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN method TYPE admin_auth_method USING method::text::admin_auth_method;

DROP TYPE admin_auth_method_before_passkey_sign_in;

ALTER TYPE admin_auth_outcome RENAME TO admin_auth_outcome_before_passkey_sign_in;

CREATE TYPE admin_auth_outcome AS ENUM (
  'succeeded', 'wrong_password', 'wrong_second_factor', 'missing_second_factor', 'wrong_passkey',
  'locked_out', 'deactivated', 'no_admin'
);

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN outcome TYPE admin_auth_outcome USING outcome::text::admin_auth_outcome;

DROP TYPE admin_auth_outcome_before_passkey_sign_in;

ALTER TABLE admin_user_auth_attempts
  DROP CONSTRAINT admin_user_auth_attempts_of_an_admin_or_an_email,
  ADD CONSTRAINT admin_user_auth_attempts_of_an_admin_or_an_email CHECK (
    method = 'passkey' OR (admin_user_id IS NULL) <> (email_blind_index IS NULL)
  ),
  ADD CONSTRAINT admin_user_auth_attempts_passkey_of_no_email CHECK (
    method <> 'passkey' OR email_blind_index IS NULL
  ),
  ADD CONSTRAINT admin_user_auth_attempts_no_admin_of_an_email CHECK (
    (outcome = 'no_admin') = (admin_user_id IS NULL)
  ),
  ADD CONSTRAINT admin_user_auth_attempts_fresh_sign_in_on_a_session CHECK (
    kind = 'sign_in' OR outcome IN (
      'succeeded', 'wrong_password', 'wrong_second_factor', 'missing_second_factor',
      'wrong_passkey', 'locked_out'
    )
  ),
  ADD CONSTRAINT admin_user_auth_attempts_second_factor_of_its_method CHECK (
    (outcome <> 'missing_second_factor' OR method = 'password')
    AND (
      outcome <> 'wrong_second_factor'
      OR method IN ('password_and_totp', 'password_and_recovery_code')
    )
  ),
  ADD CONSTRAINT admin_user_auth_attempts_confirm_totp_with_its_code CHECK (
    kind <> 'confirm_totp' OR method = 'password_and_totp'
  ),
  ADD CONSTRAINT admin_user_auth_attempts_wrong_passkey_of_a_passkey CHECK (
    outcome <> 'wrong_passkey' OR method = 'passkey'
  ),
  ADD CONSTRAINT admin_user_auth_attempts_passkey_outcomes CHECK (
    method <> 'passkey' OR outcome IN ('succeeded', 'wrong_passkey', 'deactivated', 'no_admin')
  ),
  ADD CONSTRAINT admin_user_auth_attempts_passkey_changes_no_password CHECK (
    method <> 'passkey' OR kind <> 'change_password'
  );

CREATE OR REPLACE FUNCTION admin_users_locked_until(admin INT) RETURNS TIMESTAMPTZ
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

CREATE OR REPLACE FUNCTION admin_user_auth_attempts_of_the_admin_then() RETURNS TRIGGER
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

ALTER TYPE admin_passkey_ceremony RENAME TO admin_passkey_ceremony_before_passkey_sign_in;

CREATE TYPE admin_passkey_ceremony AS ENUM ('add_passkey', 'step_up');

ALTER TABLE admin_passkey_challenges
  ALTER COLUMN ceremony TYPE admin_passkey_ceremony USING ceremony::text::admin_passkey_ceremony;

DROP TYPE admin_passkey_ceremony_before_passkey_sign_in;

ALTER TABLE admin_user_passkeys
  ADD CONSTRAINT admin_user_passkeys_id_of_its_admin UNIQUE (id, admin_user_id);

ALTER TABLE admin_user_auth_attempts
  ADD COLUMN passkey_challenge webauthn_challenge,
  ADD COLUMN passkey_id INT,
  ADD CONSTRAINT admin_user_auth_attempts_passkey_with_its_challenge CHECK (
    (passkey_challenge IS NOT NULL) = (method = 'passkey')
  ),
  ADD CONSTRAINT admin_user_auth_attempts_passkey_id_of_a_checked_passkey CHECK (
    passkey_id IS NULL OR (method = 'passkey' AND outcome IN ('succeeded', 'wrong_passkey'))
  ),
  ADD CONSTRAINT admin_user_auth_attempts_succeeded_by_its_passkey CHECK (
    method <> 'passkey' OR outcome <> 'succeeded' OR passkey_id IS NOT NULL
  ),
  ADD CONSTRAINT admin_user_auth_attempts_passkey_of_its_admin
    FOREIGN KEY (passkey_id, admin_user_id) REFERENCES admin_user_passkeys (id, admin_user_id);

CREATE UNIQUE INDEX admin_user_auth_attempts_passkey_challenge_used_once
  ON admin_user_auth_attempts (passkey_challenge);

ALTER TABLE admin_user_passkeys
  ADD COLUMN removed_on_host hostname,
  DROP CONSTRAINT admin_user_passkeys_removed_with_its_attempt,
  ADD CONSTRAINT admin_user_passkeys_removed_by_an_attempt_or_on_a_host CHECK (
    (removed_at IS NULL) = (removed_by_attempt_id IS NULL AND removed_on_host IS NULL)
  ),
  ADD CONSTRAINT admin_user_passkeys_removed_by_one CHECK (
    removed_by_attempt_id IS NULL OR removed_on_host IS NULL
  );

CREATE OR REPLACE FUNCTION admin_user_passkeys_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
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

CREATE OR REPLACE FUNCTION admin_user_passkeys_removed_by_its_attempt() RETURNS TRIGGER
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

CREATE CONSTRAINT TRIGGER admin_user_passkeys_removed_on_a_host_at_once
  AFTER UPDATE OF removed_on_host ON admin_user_passkeys
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION admin_user_passkeys_removed_on_a_host_at_once();

ALTER TABLE admin_sessions DROP CONSTRAINT admin_sessions_ended_for_its_reason;

ALTER TYPE admin_session_end RENAME TO admin_session_end_before_passkey_sign_in;

CREATE TYPE admin_session_end AS ENUM (
  'signed_out', 'replaced', 'idle', 'expired', 'deactivated', 'passkeys_removed'
);

ALTER TABLE admin_sessions
  ALTER COLUMN ended_by TYPE admin_session_end USING ended_by::text::admin_session_end;

DROP TYPE admin_session_end_before_passkey_sign_in;

ALTER TABLE admin_sessions
  ADD CONSTRAINT admin_sessions_ended_for_its_reason CHECK (
    CASE
      WHEN ended_by IS NULL THEN TRUE
      WHEN ended_by = 'expired' THEN ended_at >= created_at + INTERVAL '8 hours'
      WHEN ended_by = 'idle' THEN ended_at >= last_seen_at + INTERVAL '30 minutes'
      WHEN ended_by IN ('signed_out', 'replaced', 'deactivated', 'passkeys_removed') THEN
        ended_at < created_at + INTERVAL '8 hours'
        AND ended_at < last_seen_at + INTERVAL '30 minutes'
      ELSE FALSE
    END
  );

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
