ALTER TABLE admin_user_permissions
  ADD CONSTRAINT admin_user_permissions_at_creation_never_expires CHECK (
    granted_by_admin_user_id IS NOT NULL OR expires_at IS NULL
  );
