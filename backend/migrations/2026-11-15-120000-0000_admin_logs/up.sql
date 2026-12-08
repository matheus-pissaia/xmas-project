CREATE DOMAIN sealed_admin_log AS sealed_bytea CONSTRAINT sealed_admin_log_class CHECK (
  SUBSTRING(VALUE FROM 1 FOR 2) = '\x0004'::bytea
);

ALTER TABLE key_checks ADD COLUMN admin_log sealed_admin_log NOT NULL;

CREATE DOMAIN admin_method AS TEXT CONSTRAINT admin_method_of_the_admin_service CHECK (
  VALUE ~ '^/scaffold\.admin\.v1\.AdminService/[A-Z][A-Za-z0-9]{0,63}$'
);

CREATE DOMAIN git_commit AS TEXT CONSTRAINT git_commit_of_40_hex_digits CHECK (
  VALUE ~ '^[0-9a-f]{40}$'
);

CREATE DOMAIN trace_id AS BYTEA
  CONSTRAINT trace_id_of_16_bytes CHECK (octet_length(VALUE) = 16)
  CONSTRAINT trace_id_not_all_zero CHECK (VALUE <> '\x00000000000000000000000000000000'::bytea);

CREATE DOMAIN grpc_code AS SMALLINT CONSTRAINT grpc_code_known CHECK (VALUE BETWEEN 0 AND 16);

CREATE TABLE admin_logs (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  admin_session_id BIGINT REFERENCES admin_sessions (id) ON DELETE RESTRICT,
  method admin_method NOT NULL,
  body sealed_admin_log,
  commit git_commit,
  trace_id trace_id,
  at TIMESTAMPTZ NOT NULL
);

CREATE INDEX admin_logs_of_a_session ON admin_logs (admin_session_id, id);

CREATE TABLE admin_log_answers (
  admin_log_id BIGINT PRIMARY KEY REFERENCES admin_logs (id) ON DELETE RESTRICT,
  code grpc_code NOT NULL
);

CREATE FUNCTION admin_logs_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'TRUNCATE' AND NOT EXISTS (SELECT FROM admin_logs) THEN
    RETURN NULL;
  END IF;
  RAISE EXCEPTION 'an admin log and its answer are never changed or deleted'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'admin_logs_kept';
END
$$;

CREATE TRIGGER admin_logs_kept BEFORE UPDATE OR DELETE ON admin_logs
  FOR EACH ROW EXECUTE FUNCTION admin_logs_kept();

CREATE TRIGGER admin_logs_kept_truncate BEFORE TRUNCATE ON admin_logs
  FOR EACH STATEMENT EXECUTE FUNCTION admin_logs_kept();

CREATE TRIGGER admin_log_answers_kept BEFORE UPDATE OR DELETE ON admin_log_answers
  FOR EACH ROW EXECUTE FUNCTION admin_logs_kept();

CREATE TRIGGER admin_log_answers_kept_truncate BEFORE TRUNCATE ON admin_log_answers
  FOR EACH STATEMENT EXECUTE FUNCTION admin_logs_kept();
