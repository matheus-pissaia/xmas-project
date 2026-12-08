async fn acquire(pool: &database::Pool) {
    drop(pool.acquire(()).await);
}
