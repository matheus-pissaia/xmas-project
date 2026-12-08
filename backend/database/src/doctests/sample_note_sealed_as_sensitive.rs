async fn store(
    connection: &mut database::WriteConnection<'_>,
    sample: &database::queries::samples::NewSample,
    secret: &database::queries::samples::SealedSecret,
    note: Option<&seal::Ciphertext<seal::Sensitive>>,
) {
    let _ = database::queries::samples::create(connection, sample, secret, note).await;
}
