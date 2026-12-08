let _ = webauthn::RelyingParty {
    id: "example.com".into(),
    origin: "https://example.com".into(),
    id_hash: [0; 32],
};
