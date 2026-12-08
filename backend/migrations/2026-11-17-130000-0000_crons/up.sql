CREATE TABLE crons (
  key cron_key PRIMARY KEY,
  enabled BOOLEAN NOT NULL,
  changed_at TIMESTAMPTZ NOT NULL,
  changed_by_admin_user_id INT NOT NULL REFERENCES admin_users (id) ON DELETE RESTRICT
);

CREATE INDEX crons_of_an_admin ON crons (changed_by_admin_user_id);

CREATE FUNCTION crons_made_on() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF NOT NEW.enabled THEN
    RAISE EXCEPTION 'a cron with no row is off, so its first switch turns it on'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'crons_made_on';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER crons_made_on BEFORE INSERT ON crons
  FOR EACH ROW EXECUTE FUNCTION crons_made_on();

CREATE FUNCTION crons_changes() RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  changing CONSTANT TEXT[] := ARRAY['enabled', 'changed_at', 'changed_by_admin_user_id'];
BEGIN
  IF to_jsonb(NEW) - changing <> to_jsonb(OLD) - changing THEN
    RAISE EXCEPTION 'a cron changes only its switch, with who switched it and when'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'crons_fixed';
  END IF;
  IF NEW.enabled = OLD.enabled THEN
    RAISE EXCEPTION 'a cron is switched only the other way'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'crons_switched_the_other_way';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER crons_changes BEFORE UPDATE ON crons
  FOR EACH ROW EXECUTE FUNCTION crons_changes();

CREATE FUNCTION crons_changed_by_a_holder() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT FROM admin_user_permissions
    JOIN admin_users ON admin_users.id = admin_user_permissions.admin_user_id
    WHERE admin_user_permissions.admin_user_id = NEW.changed_by_admin_user_id
      AND admin_user_permissions.method = '/scaffold.admin.v1.AdminService/SetCronEnabled'
      AND admin_user_permissions.granted_at <= NEW.changed_at
      AND (
        admin_user_permissions.revoked_at IS NULL
        OR admin_user_permissions.revoked_at > NEW.changed_at
      )
      AND (
        admin_user_permissions.expires_at IS NULL
        OR admin_user_permissions.expires_at > NEW.changed_at
      )
      AND admin_users.deactivated_at IS NULL
    FOR SHARE OF admin_users
  ) THEN
    RAISE EXCEPTION 'a cron is switched by an active admin who holds the grant, at its time'
      USING ERRCODE = 'check_violation', CONSTRAINT = 'crons_changed_by_a_holder';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER crons_changed_by_a_holder BEFORE INSERT OR UPDATE ON crons
  FOR EACH ROW EXECUTE FUNCTION crons_changed_by_a_holder();

CREATE FUNCTION crons_kept() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'TRUNCATE' AND NOT EXISTS (SELECT FROM crons) THEN
    RETURN NULL;
  END IF;
  RAISE EXCEPTION 'a cron''s switch is kept once made'
    USING ERRCODE = 'check_violation', CONSTRAINT = 'crons_kept';
END
$$;

CREATE TRIGGER crons_kept BEFORE DELETE ON crons
  FOR EACH ROW EXECUTE FUNCTION crons_kept();

CREATE TRIGGER crons_kept_truncate BEFORE TRUNCATE ON crons
  FOR EACH STATEMENT EXECUTE FUNCTION crons_kept();
