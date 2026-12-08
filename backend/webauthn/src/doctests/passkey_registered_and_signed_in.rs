let relying_party = webauthn::RelyingParty::new("example.com", "https://example.com").unwrap();
let mut authenticator = webauthn::testing::Authenticator::new(webauthn::Algorithm::Es256);
let challenge = webauthn::Challenge::generate().unwrap();
let response = authenticator.register(&relying_party, &challenge);
let credential = relying_party.verify_registration(&challenge, &response.registration()).unwrap();
let challenge = webauthn::Challenge::generate().unwrap();
let response = authenticator.assert(&relying_party, &challenge);
let user_handle = b"the user's handle";
let signed = relying_party
    .verify_assertion(
        &challenge,
        user_handle,
        &credential.public_key,
        credential.counter,
        &response.assertion(),
    )
    .unwrap();
assert_eq!(signed, webauthn::Signed::Counter(std::num::NonZeroU32::MIN));
