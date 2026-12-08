ALTER TABLE samples
  RENAME CONSTRAINT samples_secret_blind_index_unique TO samples_secret_bidx_unique;

ALTER TABLE key_checks RENAME COLUMN blind_index TO bidx;

ALTER TABLE samples RENAME COLUMN secret_blind_index TO secret_bidx;

ALTER TABLE samples RENAME COLUMN non_negative_bigint TO non_neg_bigint;

ALTER TABLE samples RENAME COLUMN non_negative_integer TO non_neg_int;

ALTER TABLE samples RENAME COLUMN non_negative_smallint TO non_neg_smallint;

ALTER TABLE samples RENAME COLUMN positive_bigint TO pos_bigint;

ALTER TABLE samples RENAME COLUMN positive_integer TO pos_int;

ALTER TABLE samples RENAME COLUMN positive_smallint TO pos_smallint;

ALTER DOMAIN blind_index RENAME CONSTRAINT blind_index_32_bytes TO bidx_32_bytes;

ALTER DOMAIN blind_index RENAME TO bidx;

ALTER DOMAIN non_negative_bigint
  RENAME CONSTRAINT non_negative_bigint_not_negative TO non_neg_bigint_not_negative;

ALTER DOMAIN non_negative_bigint RENAME TO non_neg_bigint;

ALTER DOMAIN non_negative_integer
  RENAME CONSTRAINT non_negative_integer_not_negative TO non_neg_int_not_negative;

ALTER DOMAIN non_negative_integer RENAME TO non_neg_int;

ALTER DOMAIN non_negative_smallint
  RENAME CONSTRAINT non_negative_smallint_not_negative TO non_neg_smallint_not_negative;

ALTER DOMAIN non_negative_smallint RENAME TO non_neg_smallint;

ALTER DOMAIN positive_bigint RENAME CONSTRAINT positive_bigint_positive TO pos_bigint_positive;

ALTER DOMAIN positive_bigint RENAME TO pos_bigint;

ALTER DOMAIN positive_integer RENAME CONSTRAINT positive_integer_positive TO pos_int_positive;

ALTER DOMAIN positive_integer RENAME TO pos_int;

ALTER DOMAIN positive_smallint
  RENAME CONSTRAINT positive_smallint_positive TO pos_smallint_positive;

ALTER DOMAIN positive_smallint RENAME TO pos_smallint;
