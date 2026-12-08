use database::Run as _;
use diesel::expression_methods::ExpressionMethods as _;

async fn secret(
    connection: &mut database::WriteConnection<'_>,
    tag: database::types::BlindIndex<blind_index::AdminEmailLowerBlindIndex>,
) {
    let set = database::schema::samples::secret_blind_index.eq(tag);
    let update = diesel::update(database::schema::samples::table).set(set);
    let _ = update.execute_one(connection).await;
}
