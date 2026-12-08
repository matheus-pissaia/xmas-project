#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

use database::Run as _;

#[diesel::expression::functions::declare_sql_function]
extern "SQL" {
    fn fail_with(sqlstate: diesel::sql_types::Text) -> Integer;
}

const SERIALIZATION_FAILURE: &str = "40001";

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

async fn setup()
-> Result<(database::testing::TestDatabase, database_runtime::Database), Box<dyn std::error::Error>>
{
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await?;
    tokio::spawn(connection);
    client
        .batch_execute(
            "CREATE FUNCTION fail_with(sqlstate TEXT) RETURNS INT LANGUAGE plpgsql AS $body$
             BEGIN
               RAISE EXCEPTION 'failed on purpose' USING ERRCODE = sqlstate;
             END $body$;",
        )
        .await?;
    let (database, _close) = database_runtime::Database::build(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
    );
    Ok((test_database, database))
}

async fn setup_when_scoped()
-> Result<(database::testing::TestDatabase, database_runtime::Database), Box<dyn std::error::Error>>
{
    let test_database = database::testing::test_database().await;
    let (database, _close) = database_runtime::Database::build_with_budgeting(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
        database::Budgeting::WhenScoped,
    );
    Ok((test_database, database))
}

async fn read_and_write(
    database: &database_runtime::Database,
    bodies: &std::sync::atomic::AtomicU8,
) -> Result<(), database::Error> {
    database
        .read(async |_| {
            bodies.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .await?;
    database
        .write(async |_| {
            bodies.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .await
}

#[tokio::test]
async fn a_budget_runs_as_many_transactions_as_it_holds_and_returns_their_answer() {
    let (_test_database, database) = setup().await.unwrap();
    let bodies = std::sync::atomic::AtomicU8::new(0);

    let ran = database::within(database::Budget::of(2), read_and_write(&database, &bodies)).await;

    assert!(ran.is_ok(), "{ran:?}");
    assert_eq!(bodies.into_inner(), 2);
}

#[tokio::test]
async fn a_transaction_past_its_budget_panics_before_its_body_runs() {
    let (_test_database, database) = setup().await.unwrap();
    let bodies = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
    let counted = std::sync::Arc::clone(&bodies);
    let over = async move {
        for _ in 0..3 {
            let counted = std::sync::Arc::clone(&counted);
            let read = database.read(async move |_| {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            });
            read.await?;
        }
        Ok::<(), database::Error>(())
    };

    let ran = tokio::spawn(database::within(database::Budget::of(2), over)).await;

    let panic = ran.unwrap_err().into_panic();
    assert_eq!(panic.downcast_ref::<String>().unwrap(), "transaction 3 of a budget of 2");
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
#[should_panic = "transaction 1 of a budget of 0"]
async fn a_budget_of_none_refuses_the_first_transaction() {
    let (_test_database, database) = setup().await.unwrap();
    let bodies = std::sync::atomic::AtomicU8::new(0);

    let ran = database::within(database::Budget::of(0), read_and_write(&database, &bodies)).await;

    drop(ran);
}

#[tokio::test]
async fn an_attempt_retried_after_a_serialization_failure_is_spent_once() {
    let (_test_database, database) = setup().await.unwrap();
    let attempts = std::sync::atomic::AtomicU8::new(0);
    let retried = database.write(async |connection| {
        let attempt = attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if attempt == 1 {
            let _: i32 =
                diesel::select(fail_with(SERIALIZATION_FAILURE)).load_one(connection).await?;
        }
        Ok(attempt)
    });

    let ran = database::within(database::Budget::of(1), retried).await;

    assert_eq!(ran.unwrap(), 2);
}

#[tokio::test]
#[should_panic = "a budget of Budget(1) is spent inside another: Ok(Budget(2))"]
async fn a_budget_is_never_spent_inside_another() {
    let inner = database::within(database::Budget::of(1), async {});

    database::within(database::Budget::of(2), inner).await;
}

#[tokio::test]
async fn a_required_budget_refuses_an_unscoped_or_spawned_transaction_before_its_body_runs() {
    let (_test_database, database) = setup().await.unwrap();
    let bodies = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));

    let unscoped_db = database.clone();
    let unscoped_bodies = std::sync::Arc::clone(&bodies);
    let unscoped = tokio::spawn(async move {
        let read = unscoped_db.read(async move |_| {
            unscoped_bodies.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        });
        read.await
    })
    .await;
    let panic = unscoped.unwrap_err().into_panic();
    let message = panic.downcast_ref::<&str>().copied().unwrap();
    assert!(message.contains("a transaction opened outside a budget"), "{message}");

    let spawned_db = database.clone();
    let spawned_bodies = std::sync::Arc::clone(&bodies);
    let escaped = database::within(database::Budget::of(1), async move {
        tokio::spawn(async move {
            let write = spawned_db.write(async move |_| {
                spawned_bodies.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            });
            write.await
        })
        .await
    })
    .await;
    let panic = escaped.unwrap_err().into_panic();
    let message = panic.downcast_ref::<&str>().copied().unwrap();
    assert!(message.contains("a transaction opened outside a budget"), "{message}");
    assert_eq!(bodies.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_task_s_budget_is_its_own_and_one_after_another_each_start_from_none() {
    let (_test_database, database) = setup_when_scoped().await.unwrap();
    let bodies = std::sync::atomic::AtomicU8::new(0);

    for _ in 0..2 {
        let ran = database::within(database::Budget::of(2), read_and_write(&database, &bodies));
        assert!(ran.await.is_ok());
    }
    read_and_write(&database, &bodies).await.unwrap();

    assert_eq!(bodies.into_inner(), 6);
}
