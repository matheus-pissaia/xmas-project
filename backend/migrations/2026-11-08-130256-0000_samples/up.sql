CREATE DOMAIN non_empty_text AS TEXT
  CONSTRAINT non_empty_text_not_empty CHECK (LENGTH(VALUE) > 0);

CREATE DOMAIN non_empty_bytea AS BYTEA
  CONSTRAINT non_empty_bytea_not_empty CHECK (LENGTH(VALUE) > 0);

CREATE DOMAIN sealed_bytea AS BYTEA CONSTRAINT sealed_bytea_sealed CHECK (
  LENGTH(VALUE) > 30 AND SUBSTRING(VALUE FROM 1 FOR 1) = '\x00'::bytea
);

CREATE DOMAIN sealed_sensitive AS sealed_bytea CONSTRAINT sealed_sensitive_class CHECK (
  SUBSTRING(VALUE FROM 1 FOR 2) = '\x0001'::bytea
);

CREATE DOMAIN sealed_regular AS sealed_bytea CONSTRAINT sealed_regular_class CHECK (
  SUBSTRING(VALUE FROM 1 FOR 2) = '\x0002'::bytea
);

CREATE DOMAIN bidx AS BYTEA CONSTRAINT bidx_32_bytes CHECK (LENGTH(VALUE) = 32);

CREATE DOMAIN pos_smallint AS SMALLINT CONSTRAINT pos_smallint_positive CHECK (VALUE > 0);

CREATE DOMAIN pos_int AS INTEGER CONSTRAINT pos_int_positive CHECK (VALUE > 0);

CREATE DOMAIN pos_bigint AS BIGINT CONSTRAINT pos_bigint_positive CHECK (VALUE > 0);

CREATE DOMAIN non_neg_smallint AS SMALLINT
  CONSTRAINT non_neg_smallint_not_negative CHECK (VALUE >= 0);

CREATE DOMAIN non_neg_int AS INTEGER CONSTRAINT non_neg_int_not_negative CHECK (VALUE >= 0);

CREATE DOMAIN non_neg_bigint AS BIGINT CONSTRAINT non_neg_bigint_not_negative CHECK (VALUE >= 0);

CREATE DOMAIN tautology AS BOOLEAN CONSTRAINT tautology_true CHECK (VALUE);

CREATE DOMAIN uuidv7 AS UUID CONSTRAINT uuidv7_version_7 CHECK (
  VALUE IS NULL OR uuid_extract_version(VALUE) IS NOT DISTINCT FROM 7
);

CREATE TABLE samples (
  id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  public_id uuidv7 NOT NULL CONSTRAINT samples_public_id_unique UNIQUE,
  created_at TIMESTAMPTZ NOT NULL,
  archived_at TIMESTAMPTZ,
  secret sealed_sensitive NOT NULL,
  secret_bidx bidx NOT NULL CONSTRAINT samples_secret_bidx_unique UNIQUE,
  note sealed_regular,
  non_empty_text non_empty_text NOT NULL,
  non_empty_bytea non_empty_bytea NOT NULL,
  pos_smallint pos_smallint NOT NULL,
  pos_int pos_int NOT NULL,
  pos_bigint pos_bigint NOT NULL,
  non_neg_smallint non_neg_smallint NOT NULL,
  non_neg_int non_neg_int NOT NULL,
  non_neg_bigint non_neg_bigint NOT NULL,
  tautology tautology NOT NULL,
  uuidv7 uuidv7 NOT NULL,
  CONSTRAINT samples_public_id_of_created_at CHECK (
    created_at >= uuid_extract_timestamp(public_id)
    AND created_at < uuid_extract_timestamp(public_id) + INTERVAL '1 millisecond'
  ),
  CONSTRAINT samples_archived_after_created CHECK (archived_at >= created_at)
);

CREATE FUNCTION samples_archive_once() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.archived_at IS NULL AND NEW.archived_at IS NOT NULL
     AND to_jsonb(NEW) - 'archived_at' = to_jsonb(OLD) - 'archived_at' THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'a sample changes only when it is archived, once'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'samples_archive_once';
END
$$;

CREATE TRIGGER samples_archive_once BEFORE UPDATE ON samples
  FOR EACH ROW EXECUTE FUNCTION samples_archive_once();
