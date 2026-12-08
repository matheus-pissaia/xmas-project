fn raw(cipher: &impl seal::Seal) {
    let _ = cipher.seal_bytes::<seal::Sensitive>(b"a", seal::inside::Inside(()));
}
