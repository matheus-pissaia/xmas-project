#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

use database::Run as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

diesel::table! {
    items (id) {
        id -> Int4,
        at -> Nullable<Timestamptz>,
    }
}

#[diesel::expression::functions::declare_sql_function]
extern "SQL" {
    fn setval(
        sequence: diesel::sql_types::Text,
        value: diesel::sql_types::BigInt,
        is_called: diesel::sql_types::Bool,
    ) -> BigInt;
}

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

const ITEMS: i32 = 4;

async fn setup() -> Result<
    (database::testing::TestDatabase, tokio_postgres::Client, database_runtime::Database),
    Box<dyn std::error::Error>,
> {
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await?;
    tokio::spawn(connection);
    client
        .batch_execute(&format!(
            "CREATE TABLE items (id INT PRIMARY KEY, at TIMESTAMPTZ);
             INSERT INTO items (id) SELECT generate_series(1, {ITEMS});
             CREATE SEQUENCE made;
             CREATE FUNCTION fail_with(sqlstate TEXT) RETURNS INT LANGUAGE plpgsql AS $body$
             BEGIN
               RAISE EXCEPTION 'failed on purpose' USING ERRCODE = sqlstate;
             END $body$;"
        ))
        .await?;
    let (database, _close) = database_runtime::Database::build_with_budgeting(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
        database::Budgeting::WhenScoped,
    );
    Ok((test_database, client, database))
}

#[track_caller]
fn assert_row_count<T: std::fmt::Debug>(
    result: &Result<T, database::Error>,
    expected: std::ops::RangeInclusive<usize>,
    found: database::Found,
) {
    let matched = matches!(
        result,
        Err(database::Error::RowCount { expected: was_expected, found: was_found })
            if *was_expected == expected && *was_found == found
    );
    assert!(matched, "expected {expected:?} and {found:?}: {result:?}");
}

async fn miscounted<T>(
    database: &database_runtime::Database,
    body: impl AsyncFn(&mut database::WriteConnection<'_>) -> Result<T, database::Error>,
) -> Option<(T, Result<(), database::Error>)> {
    let returned = std::cell::Cell::new(None);
    let written = database
        .write(async |connection| {
            returned.set(Some(body(connection).await?));
            Ok(())
        })
        .await;
    returned.into_inner().map(|value| (value, written))
}

async fn stamped(client: &tokio_postgres::Client) -> Result<i64, tokio_postgres::Error> {
    let stamped = client.query_one("SELECT count(at) FROM items", &[]).await?;
    stamped.try_get(0)
}

type FirstItems = diesel::dsl::Filter<items::table, diesel::dsl::LtEq<items::id, i32>>;

type FirstIds = diesel::dsl::Filter<
    diesel::dsl::Select<items::table, items::id>,
    diesel::dsl::LtEq<items::id, i32>,
>;

type Touch = diesel::dsl::Update<FirstItems, diesel::dsl::Eq<items::at, database::TransactionAt>>;

fn first(count: i32) -> FirstIds {
    items::table.select(items::id).filter(items::id.le(count))
}

#[tokio::test]
async fn load_one_takes_one_row_and_no_other_number() {
    let (_test_database, _client, database) = setup().await.unwrap();

    let (none, one, two) = database
        .read(async |connection| {
            let none = first(0).load_one::<i32>(connection).await;
            let one = first(1).load_one::<i32>(connection).await;
            let two = first(2).load_one::<i32>(connection).await;
            Ok((none, one, two))
        })
        .await
        .unwrap();

    assert_row_count(&none, 1..=1, database::Found::Exactly(0));
    assert!(matches!(one, Ok(1)), "{one:?}");
    assert_row_count(&two, 1..=1, database::Found::PastMax);
}

#[tokio::test]
async fn load_at_most_one_takes_none_or_one_row() {
    let (_test_database, _client, database) = setup().await.unwrap();

    let (none, one, two) = database
        .read(async |connection| {
            let none = first(0).load_at_most_one::<i32>(connection).await;
            let one = first(1).load_at_most_one::<i32>(connection).await;
            let two = first(2).load_at_most_one::<i32>(connection).await;
            Ok((none, one, two))
        })
        .await
        .unwrap();

    assert!(matches!(none, Ok(None)), "{none:?}");
    assert!(matches!(one, Ok(Some(1))), "{one:?}");
    assert_row_count(&two, 0..=1, database::Found::PastMax);
}

#[tokio::test]
async fn load_exact_takes_its_count_and_no_other() {
    let (_test_database, _client, database) = setup().await.unwrap();

    let (under, exact, over, none, past_none) = database
        .read(async |connection| {
            let under = first(1).load_exact::<i32>(connection, 2).await;
            let exact = first(2).load_exact::<i32>(connection, 2).await;
            let over = first(3).load_exact::<i32>(connection, 2).await;
            let none = first(0).load_exact::<i32>(connection, 0).await;
            let past_none = first(1).load_exact::<i32>(connection, 0).await;
            Ok((under, exact, over, none, past_none))
        })
        .await
        .unwrap();

    assert_row_count(&under, 2..=2, database::Found::Exactly(1));
    assert_eq!(exact.unwrap(), [1, 2]);
    assert_row_count(&over, 2..=2, database::Found::PastMax);
    assert_eq!(none.unwrap(), [0; 0]);
    assert_row_count(&past_none, 0..=0, database::Found::PastMax);
}

#[tokio::test]
async fn load_at_most_takes_up_to_its_count() {
    let (_test_database, _client, database) = setup().await.unwrap();

    let (none, under, most, over) = database
        .read(async |connection| {
            let none = first(0).load_at_most::<i32>(connection, 2).await;
            let under = first(1).load_at_most::<i32>(connection, 2).await;
            let most = first(2).load_at_most::<i32>(connection, 2).await;
            let over = first(3).load_at_most::<i32>(connection, 2).await;
            Ok((none, under, most, over))
        })
        .await
        .unwrap();

    assert_eq!(none.unwrap(), [0; 0]);
    assert_eq!(under.unwrap(), [1]);
    assert_eq!(most.unwrap(), [1, 2]);
    assert_row_count(&over, 0..=2, database::Found::PastMax);
}

const TWO: std::num::NonZeroU16 = std::num::NonZeroU16::MIN.saturating_add(1);

#[tokio::test]
async fn load_page_takes_up_to_its_count_and_says_whether_more_come() {
    let (_test_database, _client, database) = setup().await.unwrap();

    let pages = database
        .read(async |connection| {
            let ordered = |count| first(count).order(items::id);
            let mut pages = Vec::new();
            for count in [0, 1, 2, 3, ITEMS] {
                let page = ordered(count).load_page::<i32>(connection, TWO).await?;
                pages.push((page.rows().to_vec(), page.more_after().copied()));
            }
            Ok(pages)
        })
        .await
        .unwrap();

    let expected: [(&[i32], _); 5] =
        [(&[], None), (&[1], None), (&[1, 2], None), (&[1, 2], Some(2)), (&[1, 2], Some(2))];
    let expected = expected.map(|(rows, more_after)| (rows.to_vec(), more_after));
    assert_eq!(pages, expected);
}

#[tokio::test]
async fn a_mapped_page_keeps_its_order_and_whether_more_come() {
    let (_test_database, _client, database) = setup().await.unwrap();
    let pages = database
        .read(async |connection| {
            let mut pages = Vec::new();
            for count in [2, 3] {
                pages.push(first(count).order(items::id).load_page::<i32>(connection, TWO).await?);
            }
            Ok(pages)
        })
        .await
        .unwrap();

    let mapped: Vec<_> = pages
        .iter()
        .map(|page| {
            let page = page.clone().try_map(|row| Ok::<_, i32>(row * 10)).unwrap();
            (page.rows().to_vec(), page.more_after().copied())
        })
        .collect();
    assert_eq!(mapped, [(vec![10, 20], None), (vec![10, 20], Some(20))]);

    let mut seen = Vec::new();
    let failed = pages[1].clone().try_map(|row| {
        seen.push(row);
        if row == 1 { Err(row) } else { Ok(row) }
    });
    assert_eq!((failed, seen), (Err(1), vec![1]));
}

async fn read_counting<T: std::fmt::Debug>(
    connection: &mut database::WriteConnection<'_>,
    rows_max: u16,
    read: impl AsyncFnOnce(
        &mut database::WriteConnection<'_>,
        diesel::expression::SqlLiteral<diesel::sql_types::Integer>,
    ) -> Result<T, database::Error>,
) -> Result<Result<T, database::Error>, database::Error> {
    let restart = diesel::select(setval("made", 1, false)).load_one::<i64>(connection).await?;
    assert_eq!(restart, 1);
    let row = format!("CASE WHEN nextval('made') > {rows_max} THEN fail_with('P0001') ELSE id END");
    #[expect(clippy::disallowed_methods, reason = "one column, a CASE diesel can't write")]
    let row = diesel::dsl::sql::<diesel::sql_types::Integer>(&row);
    Ok(read(connection, row).await)
}

#[tokio::test]
async fn each_load_reads_no_row_past_the_one_after_its_count() {
    let (_test_database, _client, database) = setup().await.unwrap();

    let (one, at_most_one, exact, at_most, page) = database
        .write(async |connection| {
            let one = read_counting(connection, 2, async |connection, row| {
                items::table.select(row).load_one::<i32>(connection).await
            });
            let one = one.await?;
            let at_most_one = read_counting(connection, 2, async |connection, row| {
                items::table.select(row).load_at_most_one::<i32>(connection).await
            });
            let at_most_one = at_most_one.await?;
            let exact = read_counting(connection, 3, async |connection, row| {
                items::table.select(row).load_exact::<i32>(connection, 2).await
            });
            let exact = exact.await?;
            let at_most = read_counting(connection, 3, async |connection, row| {
                items::table.select(row).load_at_most::<i32>(connection, 2).await
            });
            let at_most = at_most.await?;
            let page = read_counting(connection, 3, async |connection, row| {
                items::table.select(row).load_page::<i32>(connection, TWO).await
            });
            let page = page.await?;
            Ok((one, at_most_one, exact, at_most, page))
        })
        .await
        .unwrap();

    assert_row_count(&one, 1..=1, database::Found::PastMax);
    assert_row_count(&at_most_one, 0..=1, database::Found::PastMax);
    assert_row_count(&exact, 2..=2, database::Found::PastMax);
    assert_row_count(&at_most, 0..=2, database::Found::PastMax);
    let page = page.unwrap();
    assert_eq!((page.rows().len(), page.more_after().is_some()), (2, true));
}

fn stamp(
    connection: &database::WriteConnection<'_>,
    count: i32,
) -> diesel::dsl::Returning<Touch, items::id> {
    let now = connection.now();
    diesel::update(items::table.filter(items::id.le(count)))
        .set(items::at.eq(now))
        .returning(items::id)
}

#[tokio::test]
async fn get_one_takes_one_row_back_and_no_other_number() {
    let (_test_database, client, database) = setup().await.unwrap();

    let ((none, one, two), written) = miscounted(&database, async |connection| {
        let gone = diesel::delete(items::table.filter(items::id.eq(0)));
        let none = gone.returning(items::id).get_one::<i32>(connection).await;
        let made = diesel::insert_into(items::table).values(items::id.eq(ITEMS + 1));
        let one = made.returning(items::id).get_one::<i32>(connection).await;
        let two = stamp(connection, 2).get_one::<i32>(connection).await;
        Ok((none, one, two))
    })
    .await
    .unwrap();

    assert_row_count(&none, 1..=1, database::Found::Exactly(0));
    assert_eq!(one.unwrap(), ITEMS + 1);
    assert_row_count(&two, 1..=1, database::Found::PastMax);
    assert_row_count(&written, 1..=1, database::Found::Exactly(0));
    let count = client.query_one("SELECT count(*) FROM items", &[]).await.unwrap();
    assert_eq!((count.get::<_, i64>(0), stamped(&client).await.unwrap()), (i64::from(ITEMS), 0));
}

#[tokio::test]
async fn a_get_past_its_count_rolls_the_write_back() {
    let (_test_database, client, database) = setup().await.unwrap();

    let (two, written) = miscounted(&database, async |connection| {
        Ok(stamp(connection, 2).get_one::<i32>(connection).await)
    })
    .await
    .unwrap();

    assert_row_count(&two, 1..=1, database::Found::PastMax);
    assert_row_count(&written, 1..=1, database::Found::PastMax);
    assert_eq!(stamped(&client).await.unwrap(), 0);
}

#[tokio::test]
async fn get_at_most_one_takes_none_or_one_row_back() {
    let (_test_database, _client, database) = setup().await.unwrap();

    let ((none, one, two), written) = miscounted(&database, async |connection| {
        let none = stamp(connection, 0).get_at_most_one::<i32>(connection).await;
        let one = stamp(connection, 1).get_at_most_one::<i32>(connection).await;
        let two = stamp(connection, 2).get_at_most_one::<i32>(connection).await;
        Ok((none, one, two))
    })
    .await
    .unwrap();

    assert!(matches!(none, Ok(None)), "{none:?}");
    assert!(matches!(one, Ok(Some(1))), "{one:?}");
    assert_row_count(&two, 0..=1, database::Found::PastMax);
    assert_row_count(&written, 0..=1, database::Found::PastMax);
}

#[tokio::test]
async fn get_exact_takes_its_count_back_and_no_other() {
    let (_test_database, _client, database) = setup().await.unwrap();

    let ((under, exact, over), written) = miscounted(&database, async |connection| {
        let under = stamp(connection, 1).get_exact::<i32>(connection, 2).await;
        let exact = stamp(connection, 2).get_exact::<i32>(connection, 2).await;
        let over = stamp(connection, 3).get_exact::<i32>(connection, 2).await;
        Ok((under, exact, over))
    })
    .await
    .unwrap();

    assert_row_count(&written, 2..=2, database::Found::Exactly(1));
    assert_row_count(&under, 2..=2, database::Found::Exactly(1));
    let mut exact = exact.unwrap();
    exact.sort_unstable();
    assert_eq!(exact, [1, 2]);
    assert_row_count(&over, 2..=2, database::Found::PastMax);
}

#[tokio::test]
async fn get_at_most_takes_up_to_its_count_back() {
    let (_test_database, _client, database) = setup().await.unwrap();

    let ((none, most, over), written) = miscounted(&database, async |connection| {
        let none = stamp(connection, 0).get_at_most::<i32>(connection, 2).await;
        let most = stamp(connection, 2).get_at_most::<i32>(connection, 2).await;
        let over = stamp(connection, 3).get_at_most::<i32>(connection, 2).await;
        Ok((none, most, over))
    })
    .await
    .unwrap();

    assert_row_count(&written, 0..=2, database::Found::PastMax);
    assert_eq!(none.unwrap(), [0; 0]);
    let mut most = most.unwrap();
    most.sort_unstable();
    assert_eq!(most, [1, 2]);
    assert_row_count(&over, 0..=2, database::Found::PastMax);
}

fn stamp_with_a_null(
    connection: &database::WriteConnection<'_>,
    count: i32,
) -> diesel::dsl::Returning<Touch, diesel::expression::SqlLiteral<diesel::sql_types::Integer>> {
    #[expect(clippy::disallowed_methods, reason = "one column, a CASE diesel can't write")]
    let id =
        diesel::dsl::sql::<diesel::sql_types::Integer>("CASE WHEN id = 1 THEN NULL ELSE id END");
    touch(connection, count).returning(id)
}

#[track_caller]
fn assert_undecoded<T: std::fmt::Debug>(result: &Result<T, database::Error>) {
    let undecoded = matches!(
        result,
        Err(database::Error::Query(diesel::result::Error::DeserializationError(_)))
    );
    assert!(undecoded, "{result:?}");
}

#[tokio::test]
async fn a_row_back_that_does_not_decode_counts_and_a_miscount_rolls_back() {
    let (_test_database, client, database) = setup().await.unwrap();

    let (past, past_written) = miscounted(&database, async |connection| {
        Ok(stamp_with_a_null(connection, 3).get_at_most::<i32>(connection, 2).await)
    })
    .await
    .unwrap();
    let (under, under_written) = miscounted(&database, async |connection| {
        Ok(stamp_with_a_null(connection, 2).get_exact::<i32>(connection, 3).await)
    })
    .await
    .unwrap();

    assert_undecoded(&past);
    assert_row_count(&past_written, 0..=2, database::Found::PastMax);
    assert_undecoded(&under);
    assert_row_count(&under_written, 3..=3, database::Found::Exactly(2));
    assert_eq!(stamped(&client).await.unwrap(), 0);
}

#[tokio::test]
async fn a_row_back_that_does_not_decode_in_the_count_leaves_the_write_to_its_closure() {
    let (_test_database, client, database) = setup().await.unwrap();

    let (within, written) = miscounted(&database, async |connection| {
        Ok(stamp_with_a_null(connection, 2).get_at_most::<i32>(connection, 2).await)
    })
    .await
    .unwrap();

    assert_undecoded(&within);
    assert!(written.is_ok(), "{written:?}");
    assert_eq!(stamped(&client).await.unwrap(), 2);
}

fn touch(connection: &database::WriteConnection<'_>, count: i32) -> Touch {
    let now = connection.now();
    diesel::update(items::table.filter(items::id.le(count))).set(items::at.eq(now))
}

#[tokio::test]
async fn each_execute_takes_its_count_of_touched_rows() {
    let (_test_database, client, database) = setup().await.unwrap();

    let ((), written) = miscounted(&database, async |connection| {
        assert_row_count(
            &touch(connection, 0).execute_one(connection).await,
            1..=1,
            database::Found::Exactly(0),
        );
        touch(connection, 1).execute_one(connection).await?;
        assert_row_count(
            &touch(connection, 2).execute_one(connection).await,
            1..=1,
            database::Found::Exactly(2),
        );

        assert!(!touch(connection, 0).execute_at_most_one(connection).await?);
        assert!(touch(connection, 1).execute_at_most_one(connection).await?);
        let two = touch(connection, 2).execute_at_most_one(connection).await;
        assert_row_count(&two, 0..=1, database::Found::Exactly(2));

        assert_row_count(
            &touch(connection, 1).execute_exact(connection, 2).await,
            2..=2,
            database::Found::Exactly(1),
        );
        touch(connection, 2).execute_exact(connection, 2).await?;
        assert_row_count(
            &touch(connection, 3).execute_exact(connection, 2).await,
            2..=2,
            database::Found::Exactly(3),
        );

        assert_eq!(touch(connection, 0).execute_at_most(connection, 2).await?, 0);
        assert_eq!(touch(connection, 2).execute_at_most(connection, 2).await?, 2);
        let over = touch(connection, 3).execute_at_most(connection, 2).await;
        assert_row_count(&over, 0..=2, database::Found::Exactly(3));

        let under = touch(connection, 0).execute_interval(connection, 1..=2).await;
        assert_row_count(&under, 1..=2, database::Found::Exactly(0));
        assert_eq!(touch(connection, 1).execute_interval(connection, 1..=2).await?, 1);
        assert_eq!(touch(connection, 2).execute_interval(connection, 1..=2).await?, 2);
        let over = touch(connection, 3).execute_interval(connection, 1..=2).await;
        assert_row_count(&over, 1..=2, database::Found::Exactly(3));

        touch(connection, 0).execute_command(connection).await?;
        assert_row_count(
            &touch(connection, 1).execute_command(connection).await,
            0..=0,
            database::Found::Exactly(1),
        );

        assert_eq!(touch(connection, 0).execute_any(connection).await?, 0);
        assert_eq!(touch(connection, ITEMS).execute_any(connection).await?, 4);
        Ok(())
    })
    .await
    .unwrap();

    assert_row_count(&written, 1..=1, database::Found::Exactly(0));
    assert_eq!(stamped(&client).await.unwrap(), 0);
}
