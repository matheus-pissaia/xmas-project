fn seal(
    cipher: &impl seal::Seal,
) -> Result<(seal::Ciphertext<seal::Sensitive>, seal::Ciphertext<seal::Regular>), seal::SealError>
{
    let (secret, note): (seal::Ciphertext<seal::Sensitive>, seal::Ciphertext<seal::Regular>) =
        cipher.seal(&("a secret", "a note"))?;
    Ok((note, secret))
}
