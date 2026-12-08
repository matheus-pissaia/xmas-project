async fn store(
    connection: &mut database::WriteConnection<'_>,
    email: &database::queries::admin_users::SealedEmail,
    password_hash: &password::Hash,
    host: &database::queries::admin_users::Host,
) {
    let created = database::queries::admin_users::create(connection, email, password_hash, host);
    drop(created.await);
}
