use database::Run as _;
use diesel::expression_methods::ExpressionMethods as _;

async fn note(
    connection: &mut database::WriteConnection<'_>,
    sealed: database::types::SealedBytea<seal::Sensitive>,
) {
    let set = database::schema::samples::note.eq(sealed);
    let _ = diesel::update(database::schema::samples::table).set(set).execute_one(connection).await;
}
