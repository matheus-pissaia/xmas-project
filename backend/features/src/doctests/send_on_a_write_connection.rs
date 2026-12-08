async fn send(
    connection: &mut database::WriteConnection<'_>,
    outgoing: &features::outbox::Outgoing,
) -> Result<(), database::Error> {
    features::outbox::send(connection, outgoing).await.map(drop)
}
