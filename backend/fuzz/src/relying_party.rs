#[derive(Debug, arbitrary::Arbitrary)]
struct Input<'text> {
    id: &'text str,
    origin: &'text str,
}

pub fn run(data: &[u8]) {
    let Ok(Input { id, origin }) =
        arbitrary::Arbitrary::arbitrary_take_rest(arbitrary::Unstructured::new(data))
    else {
        return;
    };
    let Ok(relying_party) = webauthn::RelyingParty::new(id, origin) else {
        return;
    };
    assert_eq!(relying_party.id(), id);
    assert_eq!(relying_party.origin(), origin);
    assert!(!id.is_empty(), "{id}");
    assert!(id.len() <= webauthn::HOST_BYTES_MAX, "{id}");
    assert!(origin.len() <= webauthn::ORIGIN_BYTES_MAX, "{origin}");
    if !origin.starts_with("https://") {
        assert_eq!(id, "localhost", "{origin}");
        assert!(origin.starts_with("http://"), "{origin}");
    }
}
