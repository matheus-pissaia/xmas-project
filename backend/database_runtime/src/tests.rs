use crate::connection::sealed::Session as _;
use diesel_async::RunQueryDsl as _;

use crate::Run as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

#[derive(diesel::deserialize::QueryableByName)]
struct Shown {
    #[diesel(sql_type = diesel::sql_types::Text)]
    name: String,
    #[diesel(sql_type = diesel::sql_types::Text)]
    setting: String,
}

async fn show(
    session: &mut impl crate::connection::sealed::Session,
    names: &[&str],
) -> Result<Vec<String>, crate::Error> {
    #[expect(
        clippy::disallowed_methods,
        reason = "`SHOW ALL` is no statement `Run` takes, and its every row is wanted"
    )]
    let shown: Vec<Shown> = diesel::sql_query("SHOW ALL")
        .load(session.raw())
        .await
        .map_err(|error| session.record_failure(error))?;

    let settings = names.iter().map(|name| {
        let row = shown.iter().find(|row| row.name == *name);
        row.map_or_else(|| format!("{name} isn't in SHOW ALL"), |row| row.setting.clone())
    });
    Ok(settings.collect())
}

const SESSION_DEFAULT: &str = "read committed";

async fn read_committed_database() -> (crate::testing::TestDatabase, crate::Database) {
    let test_database = crate::testing::test_database().await;

    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    client
        .batch_execute(&format!(
            "DO $$ BEGIN
               EXECUTE format('ALTER DATABASE %I SET default_transaction_isolation = %L',
                              current_database(), '{SESSION_DEFAULT}');
             END $$"
        ))
        .await
        .unwrap();

    let wait = crate::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();
    let (database, _close) = crate::Database::build_with_budgeting(
        test_database.database_url(),
        crate::PoolOptions::new("test", std::num::NonZeroU16::MIN, wait),
        crate::budget::Budgeting::WhenScoped,
    );
    (test_database, database)
}

const TRANSACTION: [&str; 4] = [
    "transaction_isolation",
    "transaction_read_only",
    "transaction_deferrable",
    "default_transaction_isolation",
];

#[tokio::test]
async fn a_read_is_serializable_and_read_only_whatever_the_default() {
    let (_test_database, database) = read_committed_database().await;

    let shown = database
        .read(async |connection: &mut crate::ReadConnection<'_>| {
            show(connection, &TRANSACTION).await
        })
        .await;

    assert_eq!(shown.unwrap(), ["serializable", "on", "off", SESSION_DEFAULT]);
}

#[tokio::test]
async fn a_write_is_serializable_and_may_write_whatever_the_default() {
    let (_test_database, database) = read_committed_database().await;

    let shown = database
        .write(async |connection: &mut crate::WriteConnection<'_>| {
            show(connection, &TRANSACTION).await
        })
        .await;

    assert_eq!(shown.unwrap(), ["serializable", "off", "off", SESSION_DEFAULT]);
}

#[tokio::test]
async fn every_connection_limits_its_statements_lock_waits_idling_and_transactions() {
    let (_test_database, database) = read_committed_database().await;
    let names = [
        "statement_timeout",
        "lock_timeout",
        "idle_in_transaction_session_timeout",
        "transaction_timeout",
    ];

    let read = database
        .read(async |connection: &mut crate::ReadConnection<'_>| show(connection, &names).await)
        .await;
    let write = database
        .write(async |connection: &mut crate::WriteConnection<'_>| show(connection, &names).await)
        .await;

    assert_eq!(read.unwrap(), ["5s", "2s", "1s", "10s"]);
    assert_eq!(write.unwrap(), ["5s", "2s", "1s", "10s"]);
    assert_eq!(crate::TRANSACTION_TIMEOUT, std::time::Duration::from_secs(10));
    assert_eq!(crate::LOCK_TIMEOUT, std::time::Duration::from_secs(2));
}

diesel::table! {
    marks (id) {
        id -> Int4,
    }
}

#[tokio::test]
async fn rows_back_read_to_their_end_settle_the_write_and_rows_left_unread_miscount_it() {
    let (test_database, database) = read_committed_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    client.batch_execute("CREATE TABLE marks (id INT PRIMARY KEY)").await.unwrap();

    let standings = std::cell::Cell::new(None);
    let written = database
        .write(async |connection: &mut crate::WriteConnection<'_>| {
            let made = diesel::insert_into(marks::table)
                .values(vec![marks::id.eq(1), marks::id.eq(2)])
                .returning(marks::id);
            made.get_exact::<i32>(connection, 2).await?;
            let all = connection.standing();
            let gone = diesel::delete(marks::table.filter(marks::id.eq(3))).returning(marks::id);
            assert_eq!(gone.get_at_most_one::<i32>(connection).await?, None);
            let none = connection.standing();
            let touched = diesel::update(marks::table).set(marks::id.eq(marks::id + 10));
            let past = touched.returning(marks::id).get_one::<i32>(connection).await;
            assert!(matches!(past, Err(crate::Error::RowCount { .. })), "{past:?}");
            standings.set(Some([all, none, connection.standing()]));
            Ok(())
        })
        .await;

    let past = crate::connection::sealed::Standing::Miscounted {
        least: 1,
        most: 1,
        found: crate::Found::PastMax,
    };
    assert_eq!(
        standings.into_inner(),
        Some([
            crate::connection::sealed::Standing::Alive,
            crate::connection::sealed::Standing::Alive,
            past
        ])
    );
    assert!(
        matches!(written, Err(crate::Error::RowCount { found: crate::Found::PastMax, .. })),
        "{written:?}"
    );
}
