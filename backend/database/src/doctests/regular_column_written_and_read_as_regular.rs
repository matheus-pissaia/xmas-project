use database::Run as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

async fn write(
    connection: &mut database::WriteConnection<'_>,
    sealed: database::types::SealedBytea<seal::Regular>,
) {
    let set = database::schema::samples::note.eq(sealed);
    let _ = diesel::update(database::schema::samples::table).set(set).execute_one(connection).await;
}

async fn read(connection: &mut database::ReadConnection<'_>) {
    let note = database::schema::samples::table.select(database::schema::samples::note);
    let _ = note.load_one::<Option<database::types::SealedBytea<seal::Regular>>>(connection).await;
}
