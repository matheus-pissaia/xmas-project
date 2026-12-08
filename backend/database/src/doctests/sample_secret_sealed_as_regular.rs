async fn store(
    connection: &mut database::WriteConnection<'_>,
    sample: &database::queries::samples::NewSample,
    secret: &seal::Ciphertext<seal::Regular>,
    note: Option<&seal::Ciphertext<seal::Regular>>,
) {
    let _ = database::queries::samples::create(connection, sample, secret, note).await;
}
