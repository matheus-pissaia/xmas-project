ALTER TABLE admin_users
  ADD COLUMN active tautology
    GENERATED ALWAYS AS (CASE WHEN deactivated_at IS NULL THEN TRUE ELSE NULL END) STORED,
  ADD CONSTRAINT admin_users_active_id UNIQUE (id, active);

ALTER TABLE admin_user_auth_attempts
  ADD COLUMN succeeded_sign_in tautology
    GENERATED ALWAYS AS (
      CASE WHEN kind = 'sign_in' AND outcome = 'succeeded' THEN TRUE ELSE NULL END
    ) STORED,
  ADD CONSTRAINT admin_user_auth_attempts_succeeded_sign_in
    UNIQUE (id, admin_user_id, at, succeeded_sign_in);

ALTER TABLE admin_sessions
  ADD COLUMN open tautology
    GENERATED ALWAYS AS (CASE WHEN ended_at IS NULL THEN TRUE ELSE NULL END) STORED,
  ADD COLUMN sign_in_succeeded tautology NOT NULL GENERATED ALWAYS AS (TRUE) STORED,
  DROP CONSTRAINT admin_sessions_sign_in_attempt_id_fkey,
  ADD CONSTRAINT admin_sessions_open_of_an_active_admin
    FOREIGN KEY (admin_user_id, open) REFERENCES admin_users (id, active) ON DELETE CASCADE,
  ADD CONSTRAINT admin_sessions_of_its_sign_in
    FOREIGN KEY (sign_in_attempt_id, admin_user_id, created_at, sign_in_succeeded)
    REFERENCES admin_user_auth_attempts (id, admin_user_id, at, succeeded_sign_in);

CREATE INDEX admin_sessions_open_of_an_admin
  ON admin_sessions (admin_user_id, open) WHERE open IS NOT NULL;
