fn sealed(cipher: &impl seal::Seal) {
    let _: Result<seal::Ciphertext<seal::Sensitive>, _> = cipher.seal(b"a");
}
