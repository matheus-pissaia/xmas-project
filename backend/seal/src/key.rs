pub(crate) const KEY_BYTES: usize = 32;
pub(crate) const ID_BYTES: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u16)]
pub enum KeyId {
    Sensitive = 1,
    Regular = 2,
}

impl KeyId {
    pub const ALL: [Self; 2] = [Self::Sensitive, Self::Regular];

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

impl Class for Sensitive {
    const ID: KeyId = KeyId::Sensitive;
}

impl Class for Regular {
    const ID: KeyId = KeyId::Regular;
}

mod sealed {
    pub trait Sealed {}

    impl Sealed for crate::key::Sensitive {}
    impl Sealed for crate::key::Regular {}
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
