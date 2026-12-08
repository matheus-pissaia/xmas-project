ALTER DOMAIN blind_index DROP CONSTRAINT blind_index_32_bytes;

ALTER DOMAIN blind_index ADD CONSTRAINT blind_index_34_bytes CHECK (
  LENGTH(VALUE) = 34 AND SUBSTRING(VALUE FROM 1 FOR 1) = '\x00'::bytea
);

CREATE DOMAIN sample_secret_lower_blind_index AS blind_index
  CONSTRAINT sample_secret_lower_blind_index_kind CHECK (
    SUBSTRING(VALUE FROM 1 FOR 2) = '\x0001'::bytea
  );

CREATE DOMAIN key_check_blind_index AS blind_index
  CONSTRAINT key_check_blind_index_kind CHECK (
    SUBSTRING(VALUE FROM 1 FOR 2) = '\x0002'::bytea
  );

CREATE DOMAIN admin_email_lower_blind_index AS blind_index
  CONSTRAINT admin_email_lower_blind_index_kind CHECK (
    SUBSTRING(VALUE FROM 1 FOR 2) = '\x0003'::bytea
  );

CREATE DOMAIN admin_recovery_code_blind_index AS blind_index
  CONSTRAINT admin_recovery_code_blind_index_kind CHECK (
    SUBSTRING(VALUE FROM 1 FOR 2) = '\x0004'::bytea
  );

ALTER TABLE samples ALTER COLUMN secret_blind_index TYPE sample_secret_lower_blind_index;

ALTER TABLE key_checks ALTER COLUMN blind_index TYPE key_check_blind_index;

ALTER TABLE admin_users ALTER COLUMN email_blind_index TYPE admin_email_lower_blind_index;

ALTER TABLE admin_user_auth_attempts
  ALTER COLUMN email_blind_index TYPE admin_email_lower_blind_index;

ALTER TABLE admin_user_recovery_codes
  ALTER COLUMN code_blind_index TYPE admin_recovery_code_blind_index;

ALTER TABLE admin_users
  ADD CONSTRAINT admin_users_email_length CHECK (octet_length(email) BETWEEN 33 AND 284);
