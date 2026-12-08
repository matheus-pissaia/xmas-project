use diesel::expression_methods::ExpressionMethods as _;
use database::Run as _;

diesel::table! {
    notes (id) {
        id -> Int4,
        body -> Text,
    }
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = notes, check_for_backend(diesel::pg::Pg))]
pub struct Note {
    pub id: i32,
    pub body: String,
}

async fn create(
    connection: &mut database::WriteConnection<'_>,
    body: String,
) -> Result<Note, database::Error> {
    let insert = diesel::insert_into(notes::table).values(notes::body.eq(body));
    insert.returning((notes::id, notes::body)).get_one(connection).await
}
