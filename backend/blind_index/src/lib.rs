use hmac::KeyInit as _;
use hmac::Mac as _;
#[cfg(doctest)]
mod doctests;
#[cfg(feature = "testing")]
pub mod testing;

pub(crate) const KEY_BYTES: usize = 64;
pub const ID_BYTES: usize = 2;
pub const MAC_BYTES: usize = 32;
pub const TAG_BYTES: usize = ID_BYTES + MAC_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum TagId {
    SampleSecret = 1,
    KeyCheck = 2,
    AdminEmail = 3,
    AdminRecoveryCode = 4,
}

impl TagId {
    pub const ALL: [Self; 4] =
        [Self::SampleSecret, Self::KeyCheck, Self::AdminEmail, Self::AdminRecoveryCode];

    #[must_use]
    pub const fn to_bytes(self) -> [u8; ID_BYTES] {
        self.discriminant().to_be_bytes()
    }

    const fn discriminant(self) -> u16 {
        #[expect(clippy::as_conversions, reason = "the discriminant of a fieldless repr(u16) enum")]
        let id = self as u16;
        id
    }
}

pub struct Key(pub(crate) Box<zeroize::Zeroizing<[u8; KEY_BYTES]>>);

impl zeroize::ZeroizeOnDrop for Key {}

const _: fn(&Key) = |key| wipes(&*key.0);
const _: () = assert!(size_of::<Key>() == size_of::<usize>());

pub type KeyError = keytext::KeyError<KEY_BYTES>;

impl std::str::FromStr for Key {
    type Err = KeyError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        keytext::decode(text).map(Self)
    }
}

pub struct Indexes {
    mac: Box<hmac::Hmac<sha2::Sha256>>,
}

impl zeroize::ZeroizeOnDrop for Indexes {}

const _: fn(
    &<sha2::Sha256 as hmac::EagerHash>::Core,
    &hmac::digest::block_api::Buffer<hmac::block_api::HmacCore<sha2::Sha256>>,
) = |core, buffer| {
    wipes(core);
    wipes(buffer);
};
const _: fn(&Indexes) -> &hmac::Hmac<sha2::Sha256> = |indexes| &indexes.mac;
const _: fn(
    <hmac::Hmac<sha2::Sha256> as hmac::digest::block_api::CoreProxy>::Core,
) -> hmac::block_api::HmacCore<sha2::Sha256> = |core| core;
const _: () = assert!(size_of::<Indexes>() == size_of::<usize>());

const fn wipes<T: zeroize::ZeroizeOnDrop>(_: &T) {}

impl Indexes {
    #[must_use]
    pub fn new(key: &Key) -> Self {
        Self { mac: Box::new(hmac::Hmac::new((&**key.0).into())) }
    }

    fn mac_of<T: Kind>(&self) -> hmac::Hmac<sha2::Sha256> {
        const {
            assert!(T::KIND.index() < KindId::ALL.len());
            assert!(KindId::ALL[T::KIND.index()].same(T::KIND));
            assert!(names_one_kind(T::KIND.name()));
        }
        let mut mac: hmac::Hmac<sha2::Sha256> = hmac::Hmac::clone(&self.mac);
        mac.update(NUL);
        mac.update(T::KIND.name().as_bytes());
        mac
    }

    fn mac_of_value<T: Kind>(&self, value: &[u8]) -> hmac::Hmac<sha2::Sha256> {
        const {
            assert!(!T::KIND.same(KindId::KeyCheck));
        }
        let mut mac = self.mac_of::<T>();
        mac.update(NUL);
        mac.update(value);
        mac
    }

    fn mac_bytes<T: Kind>(&self, value: &[u8]) -> [u8; MAC_BYTES] {
        self.mac_of_value::<T>(value).finalize().into_bytes().into()
    }

    fn stored_tag<T: Kind + Tag>(&self, value: &[u8]) -> [u8; TAG_BYTES] {
        with_tag_id::<T>(self.mac_bytes::<T>(value))
    }
}

fn with_tag_id<T: Kind + Tag>(mac: [u8; MAC_BYTES]) -> [u8; TAG_BYTES] {
    const {
        assert!(match T::KIND.tag_id() {
            Some(id) => id.discriminant() == T::ID.discriminant(),
            None => false,
        });
        assert!(T::ID.to_bytes()[0] == 0);
    }
    let mut bytes = [0; TAG_BYTES];
    bytes[..ID_BYTES].copy_from_slice(&T::ID.to_bytes());
    bytes[ID_BYTES..].copy_from_slice(&mac);
    bytes
}

const NUL: &[u8] = b"\0";
const NAME_BYTES_MAX: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum KindId {
    SampleSecret,
    KeyCheck,
    AdminEmail,
    AdminRecoveryCode,
    AdminPasskeySignInChallenge,
}

impl KindId {
    const ALL: [Self; 5] = [
        Self::SampleSecret,
        Self::KeyCheck,
        Self::AdminEmail,
        Self::AdminRecoveryCode,
        Self::AdminPasskeySignInChallenge,
    ];

    const fn index(self) -> usize {
        match self {
            Self::SampleSecret => 0,
            Self::KeyCheck => 1,
            Self::AdminEmail => 2,
            Self::AdminRecoveryCode => 3,
            Self::AdminPasskeySignInChallenge => 4,
        }
    }

    const fn same(self, other: Self) -> bool {
        match (self, other) {
            (Self::SampleSecret, Self::SampleSecret)
            | (Self::KeyCheck, Self::KeyCheck)
            | (Self::AdminEmail, Self::AdminEmail)
            | (Self::AdminRecoveryCode, Self::AdminRecoveryCode)
            | (Self::AdminPasskeySignInChallenge, Self::AdminPasskeySignInChallenge) => true,
            (
                Self::SampleSecret
                | Self::KeyCheck
                | Self::AdminEmail
                | Self::AdminRecoveryCode
                | Self::AdminPasskeySignInChallenge,
                _,
            ) => false,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::SampleSecret => "sample secret",
            Self::KeyCheck => "key check",
            Self::AdminEmail => "admin email",
            Self::AdminRecoveryCode => "admin recovery code",
            Self::AdminPasskeySignInChallenge => "admin passkey sign-in challenge",
        }
    }

    const fn tag_id(self) -> Option<TagId> {
        match self {
            Self::SampleSecret => Some(TagId::SampleSecret),
            Self::KeyCheck => Some(TagId::KeyCheck),
            Self::AdminEmail => Some(TagId::AdminEmail),
            Self::AdminRecoveryCode => Some(TagId::AdminRecoveryCode),
            Self::AdminPasskeySignInChallenge => None,
        }
    }
}

trait Kind {
    const KIND: KindId;
}

const fn names_one_kind(name: &str) -> bool {
    let mut rest = name.as_bytes();
    if rest.is_empty() {
        return false;
    }
    if rest.len() > NAME_BYTES_MAX {
        return false;
    }
    while let [first, after @ ..] = rest {
        if *first == 0 {
            return false;
        }
        rest = after;
    }
    true
}

const fn same_bytes(first: &[u8], other: &[u8]) -> bool {
    assert!(first.len() <= NAME_BYTES_MAX);
    assert!(other.len() <= NAME_BYTES_MAX);
    if first.len() != other.len() {
        return false;
    }
    let mut index = 0;
    while index < first.len() {
        if first[index] != other[index] {
            return false;
        }
        index += 1;
    }
    true
}

const fn names_are_valid_and_distinct(names: &[&str]) -> bool {
    assert!(names.len() <= KindId::ALL.len());
    let mut first = 0;
    while first < names.len() {
        if !names_one_kind(names[first]) {
            return false;
        }
        let name = names[first].as_bytes();
        let mut other = first + 1;
        while other < names.len() {
            if same_bytes(name, names[other].as_bytes()) {
                return false;
            }
            other += 1;
        }
        first += 1;
    }
    true
}

pub trait Tag: sealed::Sealed {
    const ID: TagId;

    fn as_bytes(&self) -> &[u8; TAG_BYTES];
}

mod sealed {
    pub trait Sealed {}

    impl Sealed for crate::SampleSecretLowerBlindIndex {}
    impl Sealed for crate::KeyCheckBlindIndex {}
    impl Sealed for crate::AdminEmailLowerBlindIndex {}
    impl Sealed for crate::AdminRecoveryCodeBlindIndex {}
}

#[derive(Debug, PartialEq)]
pub struct SampleSecretLowerBlindIndex([u8; TAG_BYTES]);

impl Kind for SampleSecretLowerBlindIndex {
    const KIND: KindId = KindId::SampleSecret;
}

impl SampleSecretLowerBlindIndex {
    #[must_use]
    pub fn generate(indexes: &Indexes, secret: &str) -> Self {
        Self(indexes.stored_tag::<Self>(secret.to_lowercase().as_bytes()))
    }
}

impl Tag for SampleSecretLowerBlindIndex {
    const ID: TagId = TagId::SampleSecret;

    fn as_bytes(&self) -> &[u8; TAG_BYTES] {
        &self.0
    }
}

#[derive(Debug, PartialEq)]
pub struct KeyCheckBlindIndex([u8; TAG_BYTES]);

impl Kind for KeyCheckBlindIndex {
    const KIND: KindId = KindId::KeyCheck;
}

impl KeyCheckBlindIndex {
    #[must_use]
    pub fn generate(indexes: &Indexes) -> Self {
        let mac: [u8; MAC_BYTES] = indexes.mac_of::<Self>().finalize().into_bytes().into();
        Self(with_tag_id::<Self>(mac))
    }
}

impl Tag for KeyCheckBlindIndex {
    const ID: TagId = TagId::KeyCheck;

    fn as_bytes(&self) -> &[u8; TAG_BYTES] {
        &self.0
    }
}

#[derive(Debug, PartialEq)]
pub struct AdminEmailLowerBlindIndex([u8; TAG_BYTES]);

impl Kind for AdminEmailLowerBlindIndex {
    const KIND: KindId = KindId::AdminEmail;
}

impl AdminEmailLowerBlindIndex {
    #[must_use]
    pub fn generate(indexes: &Indexes, email: &str) -> Self {
        Self(indexes.stored_tag::<Self>(email.to_lowercase().as_bytes()))
    }
}

impl Tag for AdminEmailLowerBlindIndex {
    const ID: TagId = TagId::AdminEmail;

    fn as_bytes(&self) -> &[u8; TAG_BYTES] {
        &self.0
    }
}

#[derive(Debug, PartialEq)]
pub struct AdminRecoveryCodeBlindIndex([u8; TAG_BYTES]);

impl Kind for AdminRecoveryCodeBlindIndex {
    const KIND: KindId = KindId::AdminRecoveryCode;
}

impl AdminRecoveryCodeBlindIndex {
    pub const CODE_BYTES: usize = 10;

    #[must_use]
    pub fn generate(indexes: &Indexes, code: &[u8; Self::CODE_BYTES]) -> Self {
        Self(indexes.stored_tag::<Self>(code))
    }
}

impl Tag for AdminRecoveryCodeBlindIndex {
    const ID: TagId = TagId::AdminRecoveryCode;

    fn as_bytes(&self) -> &[u8; TAG_BYTES] {
        &self.0
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct AdminPasskeySignInChallengeTag([u8; Self::BYTES]);

impl Kind for AdminPasskeySignInChallengeTag {
    const KIND: KindId = KindId::AdminPasskeySignInChallenge;
}

impl AdminPasskeySignInChallengeTag {
    pub const BYTES: usize = 16;
    pub const STAMP_BYTES: usize = 16;

    #[must_use]
    pub fn generate(indexes: &Indexes, stamp: &[u8; Self::STAMP_BYTES]) -> Self {
        let tag = indexes.mac_bytes::<Self>(stamp);
        let mut truncated = [0; Self::BYTES];
        truncated.copy_from_slice(&tag[..Self::BYTES]);
        Self(truncated)
    }

    #[must_use]
    pub fn verifies(
        indexes: &Indexes,
        stamp: &[u8; Self::STAMP_BYTES],
        tag: &[u8; Self::BYTES],
    ) -> bool {
        indexes.mac_of_value::<Self>(stamp).verify_truncated_left(tag).is_ok()
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::BYTES] {
        &self.0
    }
}

const TAGGED_KINDS: [KindId; 5] = [
    SampleSecretLowerBlindIndex::KIND,
    KeyCheckBlindIndex::KIND,
    AdminEmailLowerBlindIndex::KIND,
    AdminRecoveryCodeBlindIndex::KIND,
    AdminPasskeySignInChallengeTag::KIND,
];
const STORED_TAG_IDS: [TagId; 4] = [
    SampleSecretLowerBlindIndex::ID,
    KeyCheckBlindIndex::ID,
    AdminEmailLowerBlindIndex::ID,
    AdminRecoveryCodeBlindIndex::ID,
];

const KIND_NAMES: [&str; 5] = [
    KindId::ALL[0].name(),
    KindId::ALL[1].name(),
    KindId::ALL[2].name(),
    KindId::ALL[3].name(),
    KindId::ALL[4].name(),
];

const _: () = {
    assert!(TAGGED_KINDS.len() == KindId::ALL.len());
    assert!(KindId::ALL[0].same(KindId::SampleSecret));
    assert!(KindId::ALL[1].same(KindId::KeyCheck));
    assert!(KindId::ALL[2].same(KindId::AdminEmail));
    assert!(KindId::ALL[3].same(KindId::AdminRecoveryCode));
    assert!(KindId::ALL[4].same(KindId::AdminPasskeySignInChallenge));
    assert!(TAGGED_KINDS[0].same(KindId::SampleSecret));
    assert!(TAGGED_KINDS[1].same(KindId::KeyCheck));
    assert!(TAGGED_KINDS[2].same(KindId::AdminEmail));
    assert!(TAGGED_KINDS[3].same(KindId::AdminRecoveryCode));
    assert!(TAGGED_KINDS[4].same(KindId::AdminPasskeySignInChallenge));
    assert!(KindId::SampleSecret.index() == 0);
    assert!(KindId::KeyCheck.index() == 1);
    assert!(KindId::AdminEmail.index() == 2);
    assert!(KindId::AdminRecoveryCode.index() == 3);
    assert!(KindId::AdminPasskeySignInChallenge.index() == 4);
    assert!(names_are_valid_and_distinct(&KIND_NAMES));
};
const _: () = {
    assert!(STORED_TAG_IDS.len() == TagId::ALL.len());
    assert!(STORED_TAG_IDS[0].discriminant() == TagId::SampleSecret.discriminant());
    assert!(STORED_TAG_IDS[1].discriminant() == TagId::KeyCheck.discriminant());
    assert!(STORED_TAG_IDS[2].discriminant() == TagId::AdminEmail.discriminant());
    assert!(STORED_TAG_IDS[3].discriminant() == TagId::AdminRecoveryCode.discriminant());
    assert!(TagId::ALL[0].discriminant() == TagId::SampleSecret.discriminant());
    assert!(TagId::ALL[1].discriminant() == TagId::KeyCheck.discriminant());
    assert!(TagId::ALL[2].discriminant() == TagId::AdminEmail.discriminant());
    assert!(TagId::ALL[3].discriminant() == TagId::AdminRecoveryCode.discriminant());
    assert!(TagId::SampleSecret.discriminant() == 1);
    assert!(TagId::KeyCheck.discriminant() == 2);
    assert!(TagId::AdminEmail.discriminant() == 3);
    assert!(TagId::AdminRecoveryCode.discriminant() == 4);
    assert!(TagId::SampleSecret.to_bytes()[0] == 0);
    assert!(TagId::KeyCheck.to_bytes()[0] == 0);
    assert!(TagId::AdminEmail.to_bytes()[0] == 0);
    assert!(TagId::AdminRecoveryCode.to_bytes()[0] == 0);
};
const _: () = assert!(AdminPasskeySignInChallengeTag::BYTES > 0);
const _: () = assert!(AdminPasskeySignInChallengeTag::BYTES < MAC_BYTES);

#[cfg(test)]
mod tests {
    #[test]
    fn a_kind_is_named_by_some_text_with_no_nul() {
        let longest = "a".repeat(crate::NAME_BYTES_MAX);
        for name in ["a", "admin email", "key check", longest.as_str()] {
            assert!(crate::names_one_kind(name), "{name}");
        }
        let too_long = "a".repeat(crate::NAME_BYTES_MAX + 1);
        for name in ["", "\0", "a\0", "\0a", "a\0b", too_long.as_str()] {
            assert!(!crate::names_one_kind(name), "{name:?}");
        }
        assert!(crate::names_are_valid_and_distinct(&crate::KIND_NAMES));
        assert!(crate::names_are_valid_and_distinct(&["ab", "ac"]));
        assert!(!crate::names_are_valid_and_distinct(&[""]));
        assert!(!crate::names_are_valid_and_distinct(&["a", ""]));
        assert!(!crate::names_are_valid_and_distinct(&["ab", "ab"]));
    }

    #[test]
    fn a_sign_in_challenge_tag_verifies_for_its_stamp_alone_under_its_key() {
        let indexes = crate::testing::indexes();
        let other_key = crate::Indexes::new(&crate::Key(Box::new([9; crate::KEY_BYTES].into())));
        let stamp = [7; crate::AdminPasskeySignInChallengeTag::STAMP_BYTES];
        let tag = crate::AdminPasskeySignInChallengeTag::generate(&indexes, &stamp);
        let full = indexes.mac_bytes::<crate::AdminPasskeySignInChallengeTag>(&stamp);

        assert_eq!(tag.as_bytes()[..], full[..crate::AdminPasskeySignInChallengeTag::BYTES]);
        assert_eq!(tag, crate::AdminPasskeySignInChallengeTag::generate(&indexes, &stamp));
        let verifies = |indexes, stamp: &[u8; 16], tag: &[u8; 16]| {
            crate::AdminPasskeySignInChallengeTag::verifies(indexes, stamp, tag)
        };
        assert!(verifies(&indexes, &stamp, tag.as_bytes()));
        assert!(!verifies(&other_key, &stamp, tag.as_bytes()));
        for index in 0..crate::AdminPasskeySignInChallengeTag::STAMP_BYTES {
            let mut later = stamp;
            later[index] ^= 1;
            assert!(!verifies(&indexes, &later, tag.as_bytes()), "{index}");
        }
        for index in 0..crate::AdminPasskeySignInChallengeTag::BYTES {
            let mut forged = *tag.as_bytes();
            forged[index] ^= 1;
            assert!(!verifies(&indexes, &stamp, &forged), "{index}");
        }
    }
}
