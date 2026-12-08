const KEY: [u8; crate::KEY_BYTES] = [0x42; crate::KEY_BYTES];

#[must_use]
pub fn indexes() -> crate::Indexes {
    crate::Indexes::new(&crate::Key(Box::new(KEY.into())))
}
