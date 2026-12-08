use database::Run as _;
use diesel::query_dsl::QueryDsl as _;

async fn secret(connection: &mut database::ReadConnection<'_>) {
    let samples = database::schema::samples::table;
    let tag = samples.select(database::schema::samples::secret_blind_index);
    let _ = tag
        .load_one::<database::types::BlindIndex<blind_index::AdminEmailLowerBlindIndex>>(connection)
        .await;
}
