fn make(
    id: database::types::AdminUserId,
    public_id: database::types::Uuidv7,
    password: database::queries::admin_user_passwords::Password,
) -> database::queries::admin_users::ActiveAdmin {
    database::queries::admin_users::ActiveAdmin { id, public_id, password }
}
