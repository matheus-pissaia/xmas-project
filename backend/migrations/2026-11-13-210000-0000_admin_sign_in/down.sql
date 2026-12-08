DROP TABLE admin_sessions;

DROP FUNCTION admin_sessions_kept();

DROP FUNCTION admin_sessions_changes();

DROP FUNCTION admin_sessions_of_an_active_admin();

DROP TYPE admin_session_end;

DROP DOMAIN sha256;

DROP TRIGGER admin_users_with_a_password ON admin_users;

DROP FUNCTION admin_users_with_a_password();

DROP TRIGGER admin_users_changes ON admin_users;

DROP FUNCTION admin_users_changes();

ALTER TABLE admin_users
  DROP COLUMN failed_sign_ins,
  DROP COLUMN last_failed_at,
  DROP COLUMN locked_until,
  DROP COLUMN deactivated_at,
  ADD COLUMN password_hash argon2id_hash,
  ADD COLUMN created_on_host_after_its_password hostname;

UPDATE admin_users SET
  password_hash = (
    SELECT password_hash FROM admin_user_passwords WHERE admin_user_id = admin_users.id
  ),
  created_on_host_after_its_password = created_on_host;

ALTER TABLE admin_users DROP COLUMN created_on_host;

ALTER TABLE admin_users RENAME COLUMN created_on_host_after_its_password TO created_on_host;

ALTER TABLE admin_users
  ALTER COLUMN password_hash SET NOT NULL,
  ALTER COLUMN created_on_host SET NOT NULL;

DROP TABLE admin_user_passwords;

DROP FUNCTION admin_user_passwords_kept();

DROP FUNCTION admin_user_passwords_changes();

DROP FUNCTION admin_user_passwords_issued_at_creation();

DROP TYPE admin_password_source;

CREATE FUNCTION admin_users_password_only() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF to_jsonb(NEW) - 'password_hash' = to_jsonb(OLD) - 'password_hash' THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'an admin changes only its password'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_users_password_only';
END
$$;

CREATE TRIGGER admin_users_password_only BEFORE UPDATE ON admin_users
  FOR EACH ROW EXECUTE FUNCTION admin_users_password_only();
