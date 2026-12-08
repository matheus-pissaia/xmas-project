use diesel::expression_methods::ExpressionMethods as _;
use database::Run as _;

diesel::table! {
    notes (id) {
        id -> Int4,
        body -> Text,
    }
}

async fn create(
    connection: &mut database::WriteConnection<'_>,
    body: String,
) -> Result<i32, database::Error> {
    let insert = diesel::insert_into(notes::table).values(notes::body.eq(body));
    insert.returning(notes::id).get_one(connection).await
}
