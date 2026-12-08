use diesel::expression_methods::ExpressionMethods as _;
use database::Run as _;

diesel::table! {
    notes (id) {
        id -> Int4,
        body -> Text,
    }
}

async fn clear(
    connection: &mut database::WriteConnection<'_>,
) -> Result<usize, database::Error> {
    diesel::update(notes::table).set(notes::body.eq("")).execute_any(connection).await
}
