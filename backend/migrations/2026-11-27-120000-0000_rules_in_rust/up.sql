DROP TRIGGER cron_runs_delete_finished ON cron_runs;
DROP TRIGGER cron_runs_finish_once ON cron_runs;
DROP TRIGGER cron_runs_truncate_finished ON cron_runs;
DROP TRIGGER outbox_message_kept ON outbox;
DROP TRIGGER outbox_notify ON outbox;
DROP TRIGGER outbox_revived_notify ON outbox;
DROP TRIGGER samples_archive_once ON samples;

DROP FUNCTION cron_runs_delete_finished();
DROP FUNCTION cron_runs_finish_once();
DROP FUNCTION outbox_message_kept();
DROP FUNCTION outbox_notify();
DROP FUNCTION samples_archive_once();
