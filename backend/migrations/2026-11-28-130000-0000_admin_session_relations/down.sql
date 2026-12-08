DROP INDEX admin_sessions_open_of_an_admin;

ALTER TABLE admin_sessions
  DROP CONSTRAINT admin_sessions_of_its_sign_in,
  DROP CONSTRAINT admin_sessions_open_of_an_active_admin,
  DROP COLUMN sign_in_succeeded,
  DROP COLUMN open,
  ADD CONSTRAINT admin_sessions_sign_in_attempt_id_fkey
    FOREIGN KEY (sign_in_attempt_id) REFERENCES admin_user_auth_attempts (id);

ALTER TABLE admin_user_auth_attempts
  DROP CONSTRAINT admin_user_auth_attempts_succeeded_sign_in,
  DROP COLUMN succeeded_sign_in;

ALTER TABLE admin_users
  DROP CONSTRAINT admin_users_active_id,
  DROP COLUMN active;
