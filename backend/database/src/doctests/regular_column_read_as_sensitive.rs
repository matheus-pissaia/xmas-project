use database::Run as _;
use diesel::query_dsl::QueryDsl as _;

async fn note(connection: &mut database::ReadConnection<'_>) {
    let note = database::schema::samples::table.select(database::schema::samples::note);
    let _ =
        note.load_one::<Option<database::types::SealedBytea<seal::Sensitive>>>(connection).await;
}
