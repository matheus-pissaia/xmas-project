CREATE DOMAIN admin_permission_method AS admin_method
  CONSTRAINT admin_permission_method_of_a_permissioned_rpc CHECK (VALUE IN (
    '/scaffold.admin.v1.AdminService/GrantPermission',
    '/scaffold.admin.v1.AdminService/RevokePermission',
    '/scaffold.admin.v1.AdminService/ListPermissions',
    '/scaffold.admin.v1.AdminService/SetCronEnabled',
    '/scaffold.admin.v1.AdminService/ListCrons'
  ));

ALTER TABLE admin_user_permissions ALTER COLUMN method TYPE admin_permission_method;
