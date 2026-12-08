pub fn run(data: &[u8]) {
    let Ok(key) = webauthn::PublicKey::from_cose(data) else {
        return;
    };
    assert_eq!(key.cose(), data, "a key keeps the bytes it was read from");
    assert_eq!(webauthn::PublicKey::from_cose(key.cose()).as_ref(), Ok(&key));
    assert!(webauthn::ALGORITHMS.contains(&key.algorithm()));
}
