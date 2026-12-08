async fn listen(pool: &database::Pool) {
    drop(pool.listen(database::listen::Channel::Outbox).await);
}
