ALTER TABLE key_checks ALTER COLUMN blind_index TYPE blind_index;

ALTER TABLE samples ALTER COLUMN secret_blind_index TYPE blind_index;

DROP DOMAIN user_email_lower_blind_index;

DROP DOMAIN key_check_blind_index;

DROP DOMAIN sample_secret_lower_blind_index;

ALTER DOMAIN blind_index DROP CONSTRAINT blind_index_34_bytes;

ALTER DOMAIN blind_index ADD CONSTRAINT blind_index_32_bytes CHECK (LENGTH(VALUE) = 32);
