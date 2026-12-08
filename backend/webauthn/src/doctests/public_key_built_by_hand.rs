fn rebuilt(key: webauthn::PublicKey) -> webauthn::PublicKey {
    webauthn::PublicKey { cose: Box::new([]), ..key }
}
