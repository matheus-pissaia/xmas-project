use diesel::query_dsl::QueryDsl as _;
use diesel::expression_methods::ExpressionMethods as _;
use database::Run as _;

diesel::table! {
    notes (id) {
        id -> Int4,
        body -> Text,
    }
}

async fn rename(database: &database::Pool, id: i32, body: &str) -> Result<(), database::Error> {
    let body = body.to_owned();
    database.write(async move |connection| {
        let rename = diesel::update(notes::table.find(id)).set(notes::body.eq(&body));
        rename.execute_one(connection).await
    })
    .await
}

fn serve(database: database::Pool) {
    tokio::spawn(async move { rename(&database, 1, "renamed").await });
}
