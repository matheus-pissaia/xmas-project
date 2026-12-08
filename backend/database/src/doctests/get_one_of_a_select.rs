use diesel::query_dsl::QueryDsl as _;
use database::Run as _;

diesel::table! {
    notes (id) {
        id -> Int4,
        body -> Text,
    }
}

async fn first(
    connection: &mut database::WriteConnection<'_>,
) -> Result<i32, database::Error> {
    notes::table.select(notes::id).get_one(connection).await
}
