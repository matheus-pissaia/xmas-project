use database::Run as _;
use diesel::expression_methods::ExpressionMethods as _;

async fn email(
    connection: &mut database::WriteConnection<'_>,
    tag: database::types::BlindIndex<blind_index::SampleSecretLowerBlindIndex>,
) {
    let set = database::schema::admin_users::email_blind_index.eq(tag);
    let update = diesel::update(database::schema::admin_users::table).set(set);
    let _ = update.execute_one(connection).await;
}
