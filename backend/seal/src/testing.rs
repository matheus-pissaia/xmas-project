const SENSITIVE: [u8; crate::key::KEY_BYTES] = [0x53; crate::key::KEY_BYTES];
const REGULAR: [u8; crate::key::KEY_BYTES] = [0x52; crate::key::KEY_BYTES];
const TOTP: [u8; crate::key::KEY_BYTES] = [0x54; crate::key::KEY_BYTES];
const ADMIN_LOG: [u8; crate::key::KEY_BYTES] = [0x4c; crate::key::KEY_BYTES];

#[must_use]
pub fn cipher() -> crate::Cipher {
    let cipher = crate::Cipher::new(crate::Keys {
        sensitive: crate::Key(Box::new(SENSITIVE.into())),
        regular: crate::Key(Box::new(REGULAR.into())),
        totp: crate::Key(Box::new(TOTP.into())),
        admin_log: crate::Key(Box::new(ADMIN_LOG.into())),
    });
    #[expect(clippy::expect_used, reason = "the four keys above differ")]
    cipher.expect("the testing keys differ")
}
