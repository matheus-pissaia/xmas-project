#[must_use]
pub fn code(secret: &crate::Secret, step: crate::Step) -> crate::Code {
    crate::Code(Box::new(zeroize::Zeroizing::new(secret.code_at(step.get()))))
}

#[must_use]
pub fn code_text(secret: &crate::Secret, step: crate::Step) -> String {
    format!("{:06}", secret.code_at(step.get()))
}

#[must_use]
pub fn secret_of_uri(uri: &str) -> crate::Secret {
    let (_, query) = uri.split_once("?secret=").unwrap_or_else(|| unreachable!("{uri}: no secret"));
    let text = query.split_once('&').map_or(query, |(text, _)| text);
    assert_eq!(text.len(), crate::SECRET_CHARACTERS, "{text}: a secret's characters");
    let mut bytes = Vec::with_capacity(crate::SECRET_BYTES);
    for group in text.as_bytes().chunks(crate::GROUP_CHARACTERS) {
        let mut bits: u64 = 0;
        for &character in group {
            let value = crate::base32_value(character)
                .unwrap_or_else(|| unreachable!("{character}: not base32"));
            bits = (bits << crate::CHARACTER_BITS) + value;
        }
        bytes.extend_from_slice(&bits.to_be_bytes()[3..]);
    }
    crate::Secret::from_bytes(&bytes).unwrap_or_else(|error| unreachable!("{error}"))
}
