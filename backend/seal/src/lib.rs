use aes_gcm::AeadInOut as _;
use aes_gcm::KeyInit as _;
use aes_gcm::aead::Generate as _;
#[cfg(doctest)]
mod doctests;
mod each;
mod key;
#[cfg(feature = "testing")]
pub mod testing;

pub use self::each::Opens;
pub use self::each::Seals;
pub use self::key::AdminLog;
pub use self::key::Class;
pub use self::key::Key;
pub use self::key::KeyError;
pub use self::key::KeyId;
pub use self::key::Keys;
pub use self::key::Regular;
pub use self::key::Sensitive;
pub use self::key::Totp;

const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
pub const OVERHEAD_BYTES: usize = crate::key::ID_BYTES + NONCE_BYTES + TAG_BYTES;

pub trait Seal {
    fn seal_bytes<C: crate::key::Class>(
        &self,
        plaintext: &[u8],
        inside: crate::inside::Inside,
    ) -> Result<Ciphertext<C>, SealError>;

    fn seal<P: crate::each::Seals<S> + ?Sized, S>(&self, plaintext: &P) -> Result<S, SealError> {
        plaintext.seal_with(self)
    }
}

pub trait Open {
    fn open_bytes<C: crate::key::Class>(
        &self,
        ciphertext: &[u8],
        inside: crate::inside::Inside,
    ) -> Result<Vec<u8>, OpenError>;

    fn open<Classes, O, S: crate::each::Opens<Classes, O> + ?Sized>(
        &self,
        sealed: &S,
    ) -> Result<O, OpenError> {
        sealed.open_with(self)
    }
}

mod inside {
    pub struct Inside(pub(crate) ());
}

pub struct Ciphertext<C: crate::key::Class>(Vec<u8>, std::marker::PhantomData<fn() -> C>);

impl<C: crate::key::Class> std::fmt::Debug for Ciphertext<C> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_tuple("Ciphertext").field(&C::ID).field(&self.0).finish()
    }
}

impl<C: crate::key::Class> Clone for Ciphertext<C> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), std::marker::PhantomData)
    }
}

impl<C: crate::key::Class> PartialEq for Ciphertext<C> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<C: crate::key::Class> Eq for Ciphertext<C> {}

impl<C: crate::key::Class> Ciphertext<C> {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

#[derive(Debug, PartialEq)]
pub enum SealError {
    Empty,
    NoRandomness(aes_gcm::aead::common::getrandom::Error),
    TooLong,
}

impl std::fmt::Display for SealError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => formatter.write_str("the value to seal is empty"),
            Self::NoRandomness(error) => write!(formatter, "the OS's RNG gave no nonce: {error}"),
            Self::TooLong => formatter.write_str("the value to seal is over what GCM seals"),
        }
    }
}

impl std::error::Error for SealError {}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OpenError {
    TooShort(usize),
    UnknownKey(u16),
    OtherClass { found: crate::key::KeyId, expected: crate::key::KeyId },
    TagMismatch,
    Empty,
    NotUtf8,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort(bytes) => write!(
                formatter,
                "a ciphertext of {bytes} bytes, under the {OVERHEAD_BYTES} of an id, a nonce and \
                 a tag"
            ),
            Self::UnknownKey(id) => write!(formatter, "a ciphertext of key id {id}, of no class"),
            Self::OtherClass { found, expected } => {
                write!(formatter, "a ciphertext of {found:?}, where {expected:?} was asked for")
            },
            Self::TagMismatch => formatter.write_str("a ciphertext whose tag doesn't match"),
            Self::Empty => formatter.write_str("a ciphertext that opens to nothing"),
            Self::NotUtf8 => formatter.write_str("a ciphertext that opens to bytes, not UTF-8"),
        }
    }
}

impl std::error::Error for OpenError {}

#[derive(Debug, PartialEq)]
pub struct SameKeys(pub crate::key::KeyId, pub crate::key::KeyId);

impl std::fmt::Display for SameKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self(first, second) = self;
        write!(formatter, "one key for {first:?} and {second:?}, where each class has its own")
    }
}

impl std::error::Error for SameKeys {}

pub struct Cipher {
    sensitive: Box<aes_gcm::Aes256Gcm>,
    regular: Box<aes_gcm::Aes256Gcm>,
    totp: Box<aes_gcm::Aes256Gcm>,
    admin_log: Box<aes_gcm::Aes256Gcm>,
}

impl zeroize::ZeroizeOnDrop for Cipher {}

const _: fn(&Cipher) = |cipher| {
    wipes(&*cipher.sensitive);
    wipes(&*cipher.regular);
    wipes(&*cipher.totp);
    wipes(&*cipher.admin_log);
};
const _: () = assert!(size_of::<Cipher>() == 4 * size_of::<usize>());
const _: () = assert!(size_of::<crate::key::Keys>() == 4 * size_of::<usize>());

const fn wipes<T: zeroize::ZeroizeOnDrop>(_: &T) {}

impl Cipher {
    pub fn new(keys: crate::key::Keys) -> Result<Self, SameKeys> {
        let crate::key::Keys { sensitive, regular, totp, admin_log } = keys;
        let each: [(crate::key::KeyId, &crate::key::Key); crate::key::KeyId::ALL.len()] = [
            (crate::key::KeyId::Sensitive, &sensitive),
            (crate::key::KeyId::Regular, &regular),
            (crate::key::KeyId::Totp, &totp),
            (crate::key::KeyId::AdminLog, &admin_log),
        ];
        for (index, &(first, key)) in each.iter().enumerate() {
            for &(second, other) in &each[index + 1..] {
                if key.0 == other.0 {
                    return Err(SameKeys(first, second));
                }
            }
        }

        let aead = |key: &crate::key::Key| Box::new(aes_gcm::Aes256Gcm::new((&**key.0).into()));
        Ok(Self {
            sensitive: aead(&sensitive),
            regular: aead(&regular),
            totp: aead(&totp),
            admin_log: aead(&admin_log),
        })
    }

    const fn aead(&self, id: crate::key::KeyId) -> &aes_gcm::Aes256Gcm {
        match id {
            crate::key::KeyId::Sensitive => &self.sensitive,
            crate::key::KeyId::Regular => &self.regular,
            crate::key::KeyId::Totp => &self.totp,
            crate::key::KeyId::AdminLog => &self.admin_log,
        }
    }

    fn seal_with_nonce(
        &self,
        id: crate::key::KeyId,
        nonce: &aes_gcm::aead::Nonce<aes_gcm::Aes256Gcm>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        let length = plaintext.len() + OVERHEAD_BYTES;
        let mut bytes = Vec::with_capacity(length);
        bytes.extend_from_slice(&id.to_bytes());
        bytes.extend_from_slice(nonce);
        bytes.extend_from_slice(plaintext);
        let sealed = &mut bytes[crate::key::ID_BYTES + NONCE_BYTES..];
        let tag = self.aead(id).encrypt_inout_detached(nonce, &[], sealed.into());
        bytes.extend_from_slice(&tag.map_err(|_| SealError::TooLong)?);
        assert_eq!(bytes.len(), length);
        Ok(bytes)
    }

    fn open_of(
        &self,
        expected: crate::key::KeyId,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, OpenError> {
        let too_short = OpenError::TooShort(ciphertext.len());
        let (&id, rest) =
            ciphertext.split_first_chunk::<{ crate::key::ID_BYTES }>().ok_or(too_short)?;
        let (&nonce, rest) = rest.split_first_chunk::<NONCE_BYTES>().ok_or(too_short)?;
        let (sealed, &tag) = rest.split_last_chunk::<TAG_BYTES>().ok_or(too_short)?;
        let found = crate::key::KeyId::ALL.into_iter().find(|known| known.to_bytes() == id);
        let id = found.ok_or(OpenError::UnknownKey(u16::from_be_bytes(id)))?;
        if id != expected {
            return Err(OpenError::OtherClass { found: id, expected });
        }

        let mut plaintext = sealed.to_vec();
        let (nonce, tag) = (
            aes_gcm::aead::Nonce::<aes_gcm::Aes256Gcm>::from(nonce),
            aes_gcm::aead::Tag::<aes_gcm::Aes256Gcm>::from(tag),
        );
        let opened = self.aead(id).decrypt_inout_detached(
            &nonce,
            &[],
            plaintext.as_mut_slice().into(),
            &tag,
        );
        opened.map_err(|_| OpenError::TagMismatch)?;
        if plaintext.is_empty() {
            return Err(OpenError::Empty);
        }
        Ok(plaintext)
    }
}

impl Seal for Cipher {
    fn seal_bytes<C: crate::key::Class>(
        &self,
        plaintext: &[u8],
        _: crate::inside::Inside,
    ) -> Result<Ciphertext<C>, SealError> {
        const {
            assert!(C::ID.listed_in(&crate::key::KeyId::ALL), "a class missing from KeyId::ALL");
        };
        if plaintext.is_empty() {
            return Err(SealError::Empty);
        }
        let nonce = aes_gcm::aead::Nonce::<aes_gcm::Aes256Gcm>::try_generate()
            .map_err(SealError::NoRandomness)?;
        let sealed = self.seal_with_nonce(C::ID, &nonce, plaintext)?;
        assert_eq!(sealed[..crate::key::ID_BYTES], C::ID.to_bytes());
        Ok(Ciphertext(sealed, std::marker::PhantomData))
    }
}

impl Open for Cipher {
    fn open_bytes<C: crate::key::Class>(
        &self,
        ciphertext: &[u8],
        _: crate::inside::Inside,
    ) -> Result<Vec<u8>, OpenError> {
        self.open_of(C::ID, ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use crate::Open as _;
    fn nonce(byte: u8) -> aes_gcm::aead::Nonce<aes_gcm::Aes256Gcm> {
        aes_gcm::aead::Nonce::<aes_gcm::Aes256Gcm>::from([byte; crate::NONCE_BYTES])
    }

    const KNOWN: [u8; 34] = [
        0x00, 0x01, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x66,
        0xb9, 0x71, 0x82, 0x96, 0x1d, 0x01, 0x18, 0x52, 0xec, 0x4d, 0x9b, 0x1c, 0x5d, 0x6d, 0xb0,
        0x5a, 0x16, 0x2f, 0xec,
    ];

    #[test]
    fn a_known_value_seals_to_known_bytes_and_opens_from_them() {
        let cipher = crate::testing::cipher();

        let sealed = cipher.seal_with_nonce(crate::KeyId::Sensitive, &nonce(7), b"CPF!").unwrap();

        assert_eq!(sealed, KNOWN);
        assert_eq!(cipher.open::<crate::Sensitive, Vec<u8>, _>(&KNOWN[..]).unwrap(), b"CPF!");
    }

    #[test]
    fn a_ciphertext_that_opens_to_nothing_is_refused() {
        let cipher = crate::testing::cipher();
        for id in crate::KeyId::ALL {
            let sealed = cipher.seal_with_nonce(id, &nonce(1), &[]).unwrap();
            assert_eq!(sealed.len(), crate::OVERHEAD_BYTES);

            assert_eq!(cipher.open_of(id, &sealed), Err(crate::OpenError::Empty), "{id:?}");
            let short = &sealed[..crate::OVERHEAD_BYTES - 1];
            let refused = cipher.open_of(id, short);
            assert_eq!(refused, Err(crate::OpenError::TooShort(crate::OVERHEAD_BYTES - 1)));
        }
    }

    #[test]
    #[should_panic(expected = "a Ciphertext<C> of another id than C's")]
    fn a_ciphertext_of_another_id_than_its_class_panics_as_it_opens() {
        let cipher = crate::testing::cipher();
        let sensitive = cipher.seal_with_nonce(crate::KeyId::Sensitive, &nonce(1), b"a").unwrap();
        let mislabelled = crate::Ciphertext::<crate::Regular>(sensitive, std::marker::PhantomData);

        let _ = cipher.open::<crate::Regular, Vec<u8>, _>(&mislabelled);
    }
}
