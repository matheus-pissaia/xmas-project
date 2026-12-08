CREATE DOMAIN argon2id_hash AS TEXT CONSTRAINT argon2id_hash_phc CHECK (
  VALUE ~ (
    '^\$argon2id\$v=19\$m=65536,t=3,p=4'
    || '\$[A-Za-z0-9+/]{21}[AQgw]\$[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]$'
  )
);

CREATE DOMAIN hostname AS TEXT CONSTRAINT hostname_of_a_host CHECK (
  VALUE ~ '^[A-Za-z0-9][A-Za-z0-9.-]*$' AND octet_length(VALUE) <= 64
);

CREATE TABLE admin_users (
  id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id uuidv7 NOT NULL CONSTRAINT admin_users_public_id_unique UNIQUE,
  created_at TIMESTAMPTZ NOT NULL,
  email sealed_sensitive NOT NULL,
  email_blind_index blind_index NOT NULL CONSTRAINT admin_users_email_blind_index_unique UNIQUE,
  password_hash argon2id_hash NOT NULL,
  created_on_host hostname NOT NULL,
  CONSTRAINT admin_users_public_id_of_created_at CHECK (
    created_at >= uuid_extract_timestamp(public_id)
    AND created_at < uuid_extract_timestamp(public_id) + INTERVAL '1 millisecond'
  )
);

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
