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

CREATE DOMAIN user_email_lower_blind_index AS blind_index
  CONSTRAINT user_email_lower_blind_index_kind CHECK (
    SUBSTRING(VALUE FROM 1 FOR 2) = '\x0003'::bytea
  );

ALTER TABLE samples ALTER COLUMN secret_blind_index TYPE sample_secret_lower_blind_index;

ALTER TABLE key_checks ALTER COLUMN blind_index TYPE key_check_blind_index;
