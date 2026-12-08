ALTER TABLE key_checks
  DROP CONSTRAINT key_checks_sensitive,
  DROP CONSTRAINT key_checks_regular,
  ALTER COLUMN sensitive TYPE sealed_sensitive USING sensitive::bytea::sealed_sensitive,
  ALTER COLUMN regular TYPE sealed_regular USING regular::bytea::sealed_regular;
