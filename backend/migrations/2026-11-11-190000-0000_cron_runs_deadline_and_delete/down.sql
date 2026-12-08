DROP TRIGGER cron_runs_truncate_finished ON cron_runs;

DROP TRIGGER cron_runs_delete_finished ON cron_runs;

DROP FUNCTION cron_runs_delete_finished();

ALTER TABLE cron_runs DROP CONSTRAINT cron_runs_deadline_max;
