DROP TABLE admin_log_answers;

DROP TABLE admin_logs;

DROP FUNCTION admin_logs_kept();

DROP DOMAIN grpc_code;

DROP DOMAIN trace_id;

DROP DOMAIN git_commit;

DROP DOMAIN admin_method;

ALTER TABLE key_checks DROP COLUMN admin_log;

DROP DOMAIN sealed_admin_log;
