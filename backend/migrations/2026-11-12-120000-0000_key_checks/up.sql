CREATE TABLE key_checks (
  id tautology PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL,
  sensitive sealed_bytea NOT NULL CONSTRAINT key_checks_sensitive CHECK (
    SUBSTRING(sensitive FROM 1 FOR 2) = '\x0001'::bytea
  ),
  regular sealed_bytea NOT NULL CONSTRAINT key_checks_regular CHECK (
    SUBSTRING(regular FROM 1 FOR 2) = '\x0002'::bytea
  ),
  bidx bidx NOT NULL
);

CREATE FUNCTION key_checks_fixed() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'the key checks are written once, by the first boot'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'key_checks_fixed';
END
$$;

CREATE TRIGGER key_checks_fixed BEFORE UPDATE OR DELETE ON key_checks
  FOR EACH ROW EXECUTE FUNCTION key_checks_fixed();

CREATE TRIGGER key_checks_fixed_truncate BEFORE TRUNCATE ON key_checks
  FOR EACH STATEMENT EXECUTE FUNCTION key_checks_fixed();
