use diesel::query_dsl::QueryDsl as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::expression::SelectableHelper as _;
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

async fn note(
    connection: &mut database::ReadConnection<'_>,
    id: i32,
) -> Result<Note, database::Error> {
    notes::table.find(id).select(Note::as_select()).load_one(connection).await
}

async fn notes(
    connection: &mut database::ReadConnection<'_>,
) -> Result<Vec<Note>, database::Error> {
    notes::table.select(Note::as_select()).load_at_most(connection, 100).await
}

async fn create(
    connection: &mut database::WriteConnection<'_>,
    body: String,
) -> Result<Note, database::Error> {
    let insert = diesel::insert_into(notes::table).values(notes::body.eq(body));
    insert.returning(Note::as_returning()).get_one(connection).await
}
