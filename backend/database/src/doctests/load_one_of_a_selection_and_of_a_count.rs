use diesel::query_dsl::QueryDsl as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::expression::SelectableHelper as _;
use database::Run as _;

diesel::table! {
    notes (id) {
        id -> Int4,
        body -> Text,
        author -> Text,
    }
}

#[derive(diesel::deserialize::Queryable, diesel::expression::Selectable)]
#[diesel(table_name = notes, check_for_backend(diesel::pg::Pg))]
pub struct Body {
    pub id: i32,
    pub body: String,
}

async fn body(
    connection: &mut database::ReadConnection<'_>,
    id: i32,
) -> Result<Body, database::Error> {
    notes::table.find(id).select(Body::as_select()).load_one(connection).await
}

async fn count(
    connection: &mut database::ReadConnection<'_>,
    author: String,
) -> Result<i64, database::Error> {
    notes::table.filter(notes::author.eq(author)).count().load_one(connection).await
}
