async fn acquire(database: &database_runtime::Database) {
    let _ = database.acquire(database_runtime::lock::Lock::Leader).await;
}
