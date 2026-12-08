ALTER TABLE key_checks
  ALTER COLUMN sensitive TYPE sealed_bytea USING sensitive::bytea::sealed_bytea,
  ALTER COLUMN regular TYPE sealed_bytea USING regular::bytea::sealed_bytea,
  ADD CONSTRAINT key_checks_sensitive CHECK (SUBSTRING(sensitive FROM 1 FOR 2) = '\x0001'::bytea),
  ADD CONSTRAINT key_checks_regular CHECK (SUBSTRING(regular FROM 1 FOR 2) = '\x0002'::bytea);
