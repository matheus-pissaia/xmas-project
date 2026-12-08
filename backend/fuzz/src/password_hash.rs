static HASHER: std::sync::LazyLock<password::Hasher> =
    std::sync::LazyLock::new(|| password::Hasher::new(std::num::NonZeroU8::MIN));

#[derive(Debug, arbitrary::Arbitrary)]
struct Input<'text> {
    password: &'text str,
    stored: &'text str,
}

pub fn run(data: &[u8]) {
    let Ok(Input { password, stored }) = <Input<'_> as arbitrary::Arbitrary>::arbitrary_take_rest(
        arbitrary::Unstructured::new(data),
    ) else {
        return;
    };
    let Ok(password) = password::Password::try_from(password.to_owned()) else {
        assert!(password.is_empty() || password.len() > password::BYTES_MAX);
        return;
    };
    let slot = HASHER.slot().unwrap_or_else(|error| unreachable!("one input at a time: {error}"));
    match slot.verify(password, stored) {
        Ok(password::Verified::Current | password::Verified::Weaker(_)) => {
            assert!(stored.starts_with("$argon2id$v=19$m="), "{stored}");
        },
        Ok(password::Verified::Wrong) | Err(_) => {},
    }
}
