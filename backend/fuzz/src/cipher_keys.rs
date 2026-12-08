use base64::Engine as _;

const SEALING_KEY_BYTES: usize = 32;
const INDEXING_KEY_BYTES: usize = 64;

pub fn run(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let decoded = base64::engine::general_purpose::STANDARD.decode(text);
    let sealing = text.parse::<seal::Key>();
    let indexing = text.parse::<blind_index::Key>();
    assert_eq!(
        sealing.is_ok(),
        decoded.as_ref().is_ok_and(|bytes| bytes.len() == SEALING_KEY_BYTES),
        "{text:?}"
    );
    assert_eq!(
        indexing.is_ok(),
        decoded.as_ref().is_ok_and(|bytes| bytes.len() == INDEXING_KEY_BYTES),
        "{text:?}"
    );
    if let Ok(bytes) = decoded {
        assert_eq!(base64::engine::general_purpose::STANDARD.encode(bytes), text);
    }
}
