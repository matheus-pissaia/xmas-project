use database::Run as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

async fn write(
    connection: &mut database::WriteConnection<'_>,
    tag: database::types::BlindIndex<blind_index::AdminEmailLowerBlindIndex>,
) {
    let set = database::schema::admin_users::email_blind_index.eq(tag);
    let update = diesel::update(database::schema::admin_users::table).set(set);
    let _ = update.execute_one(connection).await;
}

async fn read(connection: &mut database::ReadConnection<'_>) {
    type Tag = database::types::BlindIndex<blind_index::SampleSecretLowerBlindIndex>;

    let samples = database::schema::samples::table;
    let tag = samples.select(database::schema::samples::secret_blind_index);
    let _ = tag.load_one::<Tag>(connection).await;
}
