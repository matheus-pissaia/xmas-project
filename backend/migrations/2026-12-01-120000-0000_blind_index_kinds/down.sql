ALTER TABLE admin_users DROP CONSTRAINT admin_users_email_length;

ALTER TABLE admin_user_recovery_codes ALTER COLUMN code_blind_index TYPE blind_index;

ALTER TABLE admin_user_auth_attempts ALTER COLUMN email_blind_index TYPE blind_index;

ALTER TABLE admin_users ALTER COLUMN email_blind_index TYPE blind_index;

ALTER TABLE key_checks ALTER COLUMN blind_index TYPE blind_index;

ALTER TABLE samples ALTER COLUMN secret_blind_index TYPE blind_index;

DROP DOMAIN admin_recovery_code_blind_index;

DROP DOMAIN admin_email_lower_blind_index;

DROP DOMAIN key_check_blind_index;

DROP DOMAIN sample_secret_lower_blind_index;

ALTER DOMAIN blind_index DROP CONSTRAINT blind_index_34_bytes;

ALTER DOMAIN blind_index ADD CONSTRAINT blind_index_32_bytes CHECK (LENGTH(VALUE) = 32);
