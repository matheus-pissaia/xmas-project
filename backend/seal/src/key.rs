pub(crate) const KEY_BYTES: usize = 32;
pub(crate) const ID_BYTES: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u16)]
pub enum KeyId {
    Sensitive = 1,
    Regular = 2,
    Totp = 3,
    AdminLog = 4,
}

impl KeyId {
    pub const ALL: [Self; 4] = [Self::Sensitive, Self::Regular, Self::Totp, Self::AdminLog];

    #[must_use]
    pub const fn to_bytes(self) -> [u8; ID_BYTES] {
        self.discriminant().to_be_bytes()
    }

    pub(crate) const fn listed_in(self, ids: &[Self]) -> bool {
        let mut index = 0;
        while index < ids.len() {
            if ids[index].discriminant() == self.discriminant() {
                return true;
            }
            index += 1;
        }
        false
    }

    const fn discriminant(self) -> u16 {
        #[expect(clippy::as_conversions, reason = "the discriminant of a fieldless repr(u16) enum")]
        let id = self as u16;
        id
    }
}

pub trait Class: sealed::Sealed {
    const ID: KeyId;
}

pub enum Sensitive {}

pub enum Regular {}

pub enum Totp {}

pub enum AdminLog {}

impl Class for Sensitive {
    const ID: KeyId = KeyId::Sensitive;
}

impl Class for Regular {
    const ID: KeyId = KeyId::Regular;
}

impl Class for Totp {
    const ID: KeyId = KeyId::Totp;
}

impl Class for AdminLog {
    const ID: KeyId = KeyId::AdminLog;
}

mod sealed {
    pub trait Sealed {}

    impl Sealed for crate::key::Sensitive {}
    impl Sealed for crate::key::Regular {}
    impl Sealed for crate::key::Totp {}
    impl Sealed for crate::key::AdminLog {}
}

pub struct Key(pub(crate) Box<zeroize::Zeroizing<[u8; KEY_BYTES]>>);

impl zeroize::ZeroizeOnDrop for Key {}

const _: fn(&Key) = |key| crate::wipes(&*key.0);
const _: () = assert!(size_of::<Key>() == size_of::<usize>());

pub type KeyError = keytext::KeyError<KEY_BYTES>;

impl std::str::FromStr for Key {
    type Err = KeyError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        keytext::decode(text).map(Self)
    }
}

pub struct Keys {
    pub sensitive: Key,
    pub regular: Key,
    pub totp: Key,
    pub admin_log: Key,
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_class_is_listed_where_the_list_holds_it() {
        let held: [(crate::key::KeyId, &[crate::key::KeyId]); 3] = [
            (
                crate::key::KeyId::Sensitive,
                &[crate::key::KeyId::Sensitive, crate::key::KeyId::Regular],
            ),
            (
                crate::key::KeyId::Regular,
                &[crate::key::KeyId::Sensitive, crate::key::KeyId::Regular],
            ),
            (crate::key::KeyId::Regular, &[crate::key::KeyId::Regular]),
        ];
        for (id, ids) in held {
            assert!(id.listed_in(ids), "{id:?} in {ids:?}");
        }
        let missing: [(crate::key::KeyId, &[crate::key::KeyId]); 3] = [
            (crate::key::KeyId::Sensitive, &[]),
            (crate::key::KeyId::Sensitive, &[crate::key::KeyId::Regular]),
            (crate::key::KeyId::Regular, &[crate::key::KeyId::Sensitive]),
        ];
        for (id, ids) in missing {
            assert!(!id.listed_in(ids), "{id:?} in {ids:?}");
        }
        assert!(crate::key::KeyId::ALL.into_iter().all(|id| id.listed_in(&crate::key::KeyId::ALL)));
    }
}
