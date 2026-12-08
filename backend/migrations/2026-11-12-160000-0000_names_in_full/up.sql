ALTER DOMAIN pos_smallint RENAME TO positive_smallint;

ALTER DOMAIN positive_smallint
  RENAME CONSTRAINT pos_smallint_positive TO positive_smallint_positive;

ALTER DOMAIN pos_int RENAME TO positive_integer;

ALTER DOMAIN positive_integer RENAME CONSTRAINT pos_int_positive TO positive_integer_positive;

ALTER DOMAIN pos_bigint RENAME TO positive_bigint;

ALTER DOMAIN positive_bigint RENAME CONSTRAINT pos_bigint_positive TO positive_bigint_positive;

ALTER DOMAIN non_neg_smallint RENAME TO non_negative_smallint;

ALTER DOMAIN non_negative_smallint
  RENAME CONSTRAINT non_neg_smallint_not_negative TO non_negative_smallint_not_negative;

ALTER DOMAIN non_neg_int RENAME TO non_negative_integer;

ALTER DOMAIN non_negative_integer
  RENAME CONSTRAINT non_neg_int_not_negative TO non_negative_integer_not_negative;

ALTER DOMAIN non_neg_bigint RENAME TO non_negative_bigint;

ALTER DOMAIN non_negative_bigint
  RENAME CONSTRAINT non_neg_bigint_not_negative TO non_negative_bigint_not_negative;

ALTER DOMAIN bidx RENAME TO blind_index;

ALTER DOMAIN blind_index RENAME CONSTRAINT bidx_32_bytes TO blind_index_32_bytes;

ALTER TABLE samples RENAME COLUMN pos_smallint TO positive_smallint;

ALTER TABLE samples RENAME COLUMN pos_int TO positive_integer;

ALTER TABLE samples RENAME COLUMN pos_bigint TO positive_bigint;

ALTER TABLE samples RENAME COLUMN non_neg_smallint TO non_negative_smallint;

ALTER TABLE samples RENAME COLUMN non_neg_int TO non_negative_integer;

ALTER TABLE samples RENAME COLUMN non_neg_bigint TO non_negative_bigint;

ALTER TABLE samples RENAME COLUMN secret_bidx TO secret_blind_index;

ALTER TABLE key_checks RENAME COLUMN bidx TO blind_index;

ALTER TABLE samples
  RENAME CONSTRAINT samples_secret_bidx_unique TO samples_secret_blind_index_unique;
