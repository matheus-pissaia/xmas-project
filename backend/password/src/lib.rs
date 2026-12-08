#[cfg(doctest)]
mod doctests;

use ctutils::CtEq as _;
use zeroize::Zeroize as _;

pub const MEMORY_KIB: u32 = 64 * 1024;
pub const PASSES: u32 = 3;
pub const LANES: u32 = 4;
pub const SALT_BYTES: usize = 16;
pub const HASH_BYTES: usize = 32;

const PARAMETERS: argon2::Params =
    match argon2::Params::new(MEMORY_KIB, PASSES, LANES, Some(HASH_BYTES)) {
        Ok(parameters) => parameters,
        Err(_) => panic!("the parameters are Argon2's"),
    };

const PARAMETER_NAMES: [argon2::password_hash::phc::Ident; 3] = [
    argon2::password_hash::phc::Ident::new_unwrap("m"),
    argon2::password_hash::phc::Ident::new_unwrap("t"),
    argon2::password_hash::phc::Ident::new_unwrap("p"),
];

const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
const CHARACTER_BITS: usize = 5;
const BYTE_VALUES: usize = 2_usize.pow(u8::BITS);

pub const GENERATED_CHARACTERS: usize = 26;
const GENERATED_BITS_MIN: usize = 128;

const _: () = assert!(ALPHABET.len() == 1 << CHARACTER_BITS);
const _: () = assert!(BYTE_VALUES.is_multiple_of(ALPHABET.len()));
const _: () = assert!(GENERATED_CHARACTERS * CHARACTER_BITS >= GENERATED_BITS_MIN);

pub struct Password(Box<zeroize::Zeroizing<String>>);

impl zeroize::ZeroizeOnDrop for Password {}

const _: fn(&Password) = |password| wipes(&*password.0);
const _: () = assert!(size_of::<Password>() == size_of::<usize>());

const fn wipes<T: zeroize::ZeroizeOnDrop>(_: &T) {}

impl Password {
    pub fn generate() -> Result<Self, GenerateError> {
        let mut bytes = zeroize::Zeroizing::new([0_u8; GENERATED_CHARACTERS]);
        getrandom::fill(&mut *bytes).map_err(GenerateError)?;
        let mut text =
            Box::new(zeroize::Zeroizing::new(String::with_capacity(GENERATED_CHARACTERS)));
        for byte in bytes.iter() {
            text.push(char::from(ALPHABET[usize::from(*byte) % ALPHABET.len()]));
        }
        assert_eq!(text.len(), GENERATED_CHARACTERS);
        assert_eq!(text.capacity(), GENERATED_CHARACTERS);
        Ok(Self(text))
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

#[derive(Debug)]
pub struct GenerateError(pub getrandom::Error);

impl std::fmt::Display for GenerateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "the OS's RNG gave no password: {}", self.0)
    }
}

impl std::error::Error for GenerateError {}

pub const BYTES_MAX: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordError {
    Empty,
    TooLong,
}

impl std::fmt::Display for PasswordError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => formatter.write_str("a password is not empty"),
            Self::TooLong => write!(formatter, "a password is at most {BYTES_MAX} bytes"),
        }
    }
}

impl std::error::Error for PasswordError {}

impl TryFrom<String> for Password {
    type Error = PasswordError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let text = Box::new(zeroize::Zeroizing::new(text));
        if text.is_empty() {
            return Err(PasswordError::Empty);
        }
        if text.len() > BYTES_MAX {
            return Err(PasswordError::TooLong);
        }
        Ok(Self(text))
    }
}

const REFUSED: &str = "$argon2id$v=19$m=65536,t=3,p=4$c2NhZmZvbGQtcmVmdXNlIQ$\
                       S535wVe+mm3nuEgC88Q9TZQTr1FrylLXNHoKR4wHUVU";

pub const CHOSEN_CHARACTERS_MIN: usize = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChosenError {
    TooShort,
    TooLong,
}

impl std::fmt::Display for ChosenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => {
                write!(formatter, "a new password is at least {CHOSEN_CHARACTERS_MIN} characters")
            },
            Self::TooLong => write!(formatter, "a new password is at most {BYTES_MAX} bytes"),
        }
    }
}

impl std::error::Error for ChosenError {}

pub struct Chosen(Password);

impl zeroize::ZeroizeOnDrop for Chosen {}

const _: fn(&Chosen) = |chosen| wipes(&chosen.0);

impl std::ops::Deref for Chosen {
    type Target = Password;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Password {
    pub fn chosen(text: String) -> Result<Chosen, ChosenError> {
        let text = Box::new(zeroize::Zeroizing::new(text));
        if text.len() > BYTES_MAX {
            return Err(ChosenError::TooLong);
        }
        if text.chars().count() < CHOSEN_CHARACTERS_MIN {
            return Err(ChosenError::TooShort);
        }
        Ok(Chosen(Self(text)))
    }

    #[must_use]
    pub fn is(&self, other: &Self) -> bool {
        bool::from(self.expose().as_bytes().ct_eq(other.expose().as_bytes()))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Hash(String);

impl std::fmt::Debug for Hash {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Hash(..)")
    }
}

impl Hash {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

type Memory = zeroize::Zeroizing<Box<[argon2::Block]>>;

const _: fn(&Memory) = |memory| wipes(memory);

struct Pool {
    free: std::sync::Mutex<Vec<Memory>>,
    slots: u8,
}

pub struct Hasher(std::sync::Arc<Pool>);

impl Hasher {
    #[must_use]
    pub fn new(slots: std::num::NonZeroU8) -> Self {
        let free: Vec<Memory> = (0..slots.get())
            .map(|_| {
                zeroize::Zeroizing::new(vec![argon2::Block::new(); PARAMETERS.block_count()].into())
            })
            .collect();
        assert_eq!(free.len(), usize::from(slots.get()));
        assert!(free.capacity() >= usize::from(slots.get()));
        Self(std::sync::Arc::new(Pool { free: std::sync::Mutex::new(free), slots: slots.get() }))
    }

    pub fn slot(&self) -> Result<Slot, Busy> {
        let memory = self.0.free.lock().unwrap_or_else(std::sync::PoisonError::into_inner).pop();
        let Some(memory) = memory else {
            return Err(Busy);
        };
        assert_eq!(memory.len(), PARAMETERS.block_count());
        Ok(Slot { memory, pool: std::sync::Arc::clone(&self.0) })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy;

impl std::fmt::Display for Busy {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("every slot of the password hasher is in use")
    }
}

impl std::error::Error for Busy {}

pub struct Slot {
    memory: Memory,
    pool: std::sync::Arc<Pool>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.memory.zeroize();
        let memory = std::mem::replace(&mut self.memory, zeroize::Zeroizing::new(Box::default()));
        assert_eq!(memory.len(), PARAMETERS.block_count());
        let mut free = self.pool.free.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(free.len() < usize::from(self.pool.slots), "{}", free.len());
        free.push(memory);
    }
}

#[derive(Debug)]
pub struct HashError(pub getrandom::Error);

impl std::fmt::Display for HashError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "the OS's RNG gave no salt: {}", self.0)
    }
}

impl std::error::Error for HashError {}

impl Slot {
    pub fn hash(self, password: &Password) -> Result<Hash, HashError> {
        let mut salt = [0_u8; SALT_BYTES];
        getrandom::fill(&mut salt).map_err(HashError)?;
        Ok(self.hash_with_salt(password.expose().as_bytes(), &salt))
    }

    pub fn verify(mut self, password: Password, stored: &str) -> Result<Verified, VerifyError> {
        let check = self.check(password.expose().as_bytes(), stored)?;
        Ok(check.verified(password, stored))
    }

    pub fn verify_and_keep(
        mut self,
        password: Password,
        stored: &str,
    ) -> (Result<Verified, VerifyError>, Self) {
        let check = self.check(password.expose().as_bytes(), stored);
        self.memory.zeroize();
        (check.map(|check| check.verified(password, stored)), self)
    }

    #[must_use]
    pub fn refuse(self, password: Password) -> Verified {
        self.verify(password, REFUSED)
            .unwrap_or_else(|error| unreachable!("the code's own hash is checked: {error}"))
    }

    pub fn rehash(self, weaker: Weaker) -> Result<Rehashed, HashError> {
        let Weaker { password, stored } = weaker;
        let hash = self.hash(&password)?;
        assert_ne!(hash.as_str(), stored, "a rehash is a hash under other parameters");
        Ok(Rehashed { replaces: stored, hash })
    }

    fn hash_with_salt(mut self, password: &[u8], salt: &[u8; SALT_BYTES]) -> Hash {
        let output = argon2id(&mut self.memory, &PARAMETERS, password, salt);
        let parameters = argon2::password_hash::phc::ParamsString::try_from(&PARAMETERS)
            .unwrap_or_else(|error| unreachable!("the parameters encode: {error}"));
        let salt = argon2::password_hash::phc::Salt::new(salt)
            .unwrap_or_else(|error| unreachable!("a salt encodes: {error}"));
        let output = argon2::password_hash::phc::Output::new(&output)
            .unwrap_or_else(|error| unreachable!("a hash encodes: {error}"));
        let hashed = argon2::PasswordHash {
            algorithm: argon2::ARGON2ID_IDENT,
            version: Some(argon2::Version::V0x13.into()),
            params: parameters,
            salt: Some(salt),
            hash: Some(output),
        };
        assert!(matches!(stored_of(&hashed), Ok(Stored { standing: Standing::Current, .. })));
        Hash(hashed.to_string())
    }

    fn check(&mut self, password: &[u8], stored: &str) -> Result<Check, VerifyError> {
        let parsed = argon2::PasswordHash::new(stored).map_err(|_| VerifyError::NotPhc)?;
        let Stored { standing, parameters, salt, expected } = stored_of(&parsed)?;
        let output = argon2id(&mut self.memory, &parameters, password, salt);
        let output = argon2::password_hash::phc::Output::new(&output)
            .unwrap_or_else(|error| unreachable!("a hash encodes: {error}"));
        if bool::from(output.ct_eq(expected)) {
            Ok(Check::Matches(standing))
        } else {
            Ok(Check::Wrong)
        }
    }
}

fn argon2id(
    memory: &mut [argon2::Block],
    parameters: &argon2::Params,
    password: &[u8],
    salt: &[u8],
) -> [u8; HASH_BYTES] {
    assert!(parameters.m_cost() <= PARAMETERS.m_cost(), "{}", parameters.m_cost());
    assert!(parameters.t_cost() <= PARAMETERS.t_cost(), "{}", parameters.t_cost());
    assert!(parameters.p_cost() <= PARAMETERS.p_cost(), "{}", parameters.p_cost());
    assert!(parameters.block_count() <= memory.len(), "{}", parameters.block_count());
    assert!(password.len() <= BYTES_MAX, "{}", password.len());
    assert_eq!(salt.len(), SALT_BYTES);
    let argon2 = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        parameters.clone(),
    );
    let mut output = [0_u8; HASH_BYTES];
    argon2
        .hash_password_into_with_memory(password, salt, &mut output, memory)
        .unwrap_or_else(|error| unreachable!("Argon2id takes what it was given: {error}"));
    output
}

#[derive(Debug, PartialEq, Eq)]
enum Check {
    Matches(Standing),
    Wrong,
}

impl Check {
    fn verified(self, password: Password, stored: &str) -> Verified {
        match self {
            Self::Matches(Standing::Current) => Verified::Current,
            Self::Matches(Standing::Weaker) => {
                Verified::Weaker(Weaker { password, stored: stored.to_owned() })
            },
            Self::Wrong => Verified::Wrong,
        }
    }
}

#[derive(Debug)]
pub enum Verified {
    Current,
    Weaker(Weaker),
    Wrong,
}

pub struct Weaker {
    password: Password,
    stored: String,
}

const _: fn(&Weaker) = |weaker| wipes(&weaker.password);

impl std::fmt::Debug for Weaker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Weaker(..)")
    }
}

pub struct Rehashed {
    replaces: String,
    hash: Hash,
}

impl std::fmt::Debug for Rehashed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Rehashed(..)")
    }
}

impl Rehashed {
    #[must_use]
    pub fn replaces(&self) -> &str {
        &self.replaces
    }

    #[must_use]
    pub fn hash(&self) -> &Hash {
        &self.hash
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    NotPhc,
    NotArgon2id,
    OtherShape,
    PastParameters,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::NotPhc => "a stored password hash that isn't a PHC string of Argon2's",
            Self::NotArgon2id => "a stored password hash of another algorithm than Argon2id v19",
            Self::OtherShape => "a stored password hash of a shape that the code never makes",
            Self::PastParameters => "a stored password hash under parameters past the code's",
        })
    }
}

impl std::error::Error for VerifyError {}

#[derive(Debug, PartialEq, Eq)]
enum Standing {
    Current,
    Weaker,
}

struct Stored<'hash> {
    standing: Standing,
    parameters: argon2::Params,
    salt: &'hash argon2::password_hash::phc::Salt,
    expected: &'hash argon2::password_hash::phc::Output,
}

fn stored_of(hash: &argon2::PasswordHash) -> Result<Stored<'_>, VerifyError> {
    if hash.algorithm != argon2::ARGON2ID_IDENT {
        return Err(VerifyError::NotArgon2id);
    }
    if hash.version != Some(argon2::Version::V0x13.into()) {
        return Err(VerifyError::NotArgon2id);
    }
    if hash.params.iter().map(|(name, _)| name).ne(PARAMETER_NAMES) {
        return Err(VerifyError::OtherShape);
    }
    let Some(salt) = &hash.salt else {
        return Err(VerifyError::OtherShape);
    };
    if salt.len() != SALT_BYTES {
        return Err(VerifyError::OtherShape);
    }
    let Some(expected) = &hash.hash else {
        return Err(VerifyError::OtherShape);
    };
    if expected.len() != HASH_BYTES {
        return Err(VerifyError::OtherShape);
    }
    let parameters = argon2::Params::try_from(hash).map_err(|_| VerifyError::NotPhc)?;
    let each = [
        (parameters.m_cost(), PARAMETERS.m_cost()),
        (parameters.t_cost(), PARAMETERS.t_cost()),
        (parameters.p_cost(), PARAMETERS.p_cost()),
    ];
    if each.iter().any(|(stored, current)| stored > current) {
        return Err(VerifyError::PastParameters);
    }
    let standing = if each.iter().all(|(stored, current)| stored == current) {
        Standing::Current
    } else {
        Standing::Weaker
    };
    Ok(Stored { standing, parameters, salt, expected })
}

#[cfg(test)]
mod tests {
    use argon2::PasswordHasher as _;

    const KNOWN: &str = "$argon2id$v=19$m=65536,t=3,p=4$BwcHBwcHBwcHBwcHBwcHBw$\
                         IxQ8XQNLJVfIQnKB3y93POS66vFs3QMdfISZvazHzuo";

    fn hasher() -> crate::Hasher {
        crate::Hasher::new(std::num::NonZeroU8::MIN)
    }

    fn hash_under(
        algorithm: argon2::Algorithm,
        parameters: argon2::Params,
        password: &[u8],
    ) -> String {
        let argon2 = argon2::Argon2::new(algorithm, argon2::Version::V0x13, parameters);
        argon2.hash_password_with_salt(password, &[7; crate::SALT_BYTES]).unwrap().to_string()
    }

    fn check(
        hasher: &crate::Hasher,
        password: &[u8],
        stored: &str,
    ) -> Result<crate::Check, crate::VerifyError> {
        hasher.slot().unwrap().check(password, stored)
    }

    fn wiped(hasher: &crate::Hasher) -> bool {
        let free = hasher.0.free.lock().unwrap();
        assert_eq!(free.len(), 1);
        free.iter()
            .all(|memory| memory.iter().all(|block| block.as_ref().iter().all(|&word| word == 0)))
    }

    #[test]
    fn a_known_password_hashes_to_a_known_string_under_the_parameters() {
        let hasher = hasher();

        let made = hasher.slot().unwrap().hash_with_salt(b"password", &[7; crate::SALT_BYTES]);

        assert_eq!(made.as_str(), KNOWN);
        let matches = Ok(crate::Check::Matches(crate::Standing::Current));
        assert_eq!(check(&hasher, b"password", KNOWN), matches);
        assert_eq!(check(&hasher, b"passwore", KNOWN), Ok(crate::Check::Wrong));
    }

    #[test]
    fn a_generated_password_is_of_the_alphabet_and_another_each_time() {
        let first = crate::Password::generate().unwrap();
        let second = crate::Password::generate().unwrap();

        for password in [&first, &second] {
            assert_eq!(password.expose().len(), crate::GENERATED_CHARACTERS);
            assert!(password.expose().bytes().all(|byte| crate::ALPHABET.contains(&byte)));
        }
        assert_ne!(first.expose(), second.expose());
    }

    #[test]
    fn every_character_of_the_alphabet_comes_up() {
        let mut seen = [false; crate::ALPHABET.len()];
        for _ in 0..50 {
            for byte in crate::Password::generate().unwrap().expose().bytes() {
                let index =
                    crate::ALPHABET.iter().position(|&character| character == byte).unwrap();
                seen[index] = true;
            }
        }
        assert_eq!(seen, [true; crate::ALPHABET.len()]);
    }

    #[test]
    fn a_password_is_text_of_a_byte_to_its_most() {
        let longest = "a".repeat(crate::BYTES_MAX);
        for text in ["a", " ", "hunter2", "são paulo", &longest] {
            assert_eq!(crate::Password::try_from(text.to_owned()).unwrap().expose(), text);
        }
        let refused = |text: String| crate::Password::try_from(text).err();
        assert_eq!(refused(String::new()), Some(crate::PasswordError::Empty));
        assert_eq!(refused("a".repeat(crate::BYTES_MAX + 1)), Some(crate::PasswordError::TooLong));
        assert_eq!(
            refused("é".repeat(crate::BYTES_MAX / 2 + 1)),
            Some(crate::PasswordError::TooLong)
        );
    }

    #[test]
    fn a_chosen_password_is_of_fifteen_characters_to_its_most_bytes() {
        let shortest = "a".repeat(crate::CHOSEN_CHARACTERS_MIN);
        let longest = "a".repeat(crate::BYTES_MAX);
        let accented = "é".repeat(crate::CHOSEN_CHARACTERS_MIN);
        for text in [&shortest, &longest, &accented, "correct horse battery"] {
            assert_eq!(crate::Password::chosen(text.to_owned()).unwrap().expose(), text);
        }
        let refused = |text: String| crate::Password::chosen(text).err();
        let short = "é".repeat(crate::CHOSEN_CHARACTERS_MIN - 1);
        assert!(short.len() >= crate::CHOSEN_CHARACTERS_MIN);
        assert_eq!(refused(short), Some(crate::ChosenError::TooShort));
        assert_eq!(refused(String::new()), Some(crate::ChosenError::TooShort));
        assert_eq!(refused("a".repeat(crate::BYTES_MAX + 1)), Some(crate::ChosenError::TooLong));
        assert_eq!(
            refused("é".repeat(crate::BYTES_MAX / 2 + 1)),
            Some(crate::ChosenError::TooLong)
        );
    }

    #[test]
    fn a_password_is_another_only_where_their_bytes_are() {
        let password = |text: &str| crate::Password::try_from(text.to_owned()).unwrap();

        assert!(password("hunter2").is(&password("hunter2")));
        for other in ["hunter3", "hunter", "hunter22", "Hunter2"] {
            assert!(!password("hunter2").is(&password(other)), "{other}");
        }
    }

    #[test]
    fn a_refusal_takes_a_slot_and_gives_it_back_wiped() {
        let hasher = hasher();
        let held = hasher.slot().unwrap();
        assert_eq!(hasher.slot().err(), Some(crate::Busy));

        let refused = held.refuse(crate::Password::generate().unwrap());

        assert!(matches!(refused, crate::Verified::Wrong), "{refused:?}");
        assert!(wiped(&hasher));
        let checked =
            hasher.slot().unwrap().refuse(crate::Password::try_from("refused".to_owned()).unwrap());
        assert!(matches!(checked, crate::Verified::Current), "{checked:?}");
        assert!(wiped(&hasher));
    }

    #[test]
    fn a_password_matches_its_hash_and_no_other_password_does() {
        let hasher = hasher();
        let password = || crate::Password::try_from("password".to_owned()).unwrap();
        let other = || crate::Password::try_from("passwore".to_owned()).unwrap();

        let first = hasher.slot().unwrap().hash(&password()).unwrap();
        let second = hasher.slot().unwrap().hash(&password()).unwrap();

        assert_ne!(first, second);
        for made in [&first, &second] {
            assert!(made.as_str().starts_with("$argon2id$v=19$m=65536,t=3,p=4$"));
            let verified = hasher.slot().unwrap().verify(password(), made.as_str());
            assert!(matches!(verified, Ok(crate::Verified::Current)), "{verified:?}");
            let verified = hasher.slot().unwrap().verify(other(), made.as_str());
            assert!(matches!(verified, Ok(crate::Verified::Wrong)), "{verified:?}");
        }
        assert_eq!(format!("{first:?}"), "Hash(..)");
    }

    #[test]
    fn a_hasher_lends_each_slot_to_one_holder_until_it_comes_back() {
        let hasher = crate::Hasher::new(std::num::NonZeroU8::new(2).unwrap());

        let first = hasher.slot().unwrap();
        let second = hasher.slot().unwrap();
        assert_eq!(hasher.slot().err(), Some(crate::Busy));
        drop(first);
        let third = hasher.slot().unwrap();
        assert_eq!(hasher.slot().err(), Some(crate::Busy));
        drop((second, third));

        let both = (hasher.slot().unwrap(), hasher.slot().unwrap());
        let busy = hasher.slot().err().unwrap();
        assert_eq!(busy.to_string(), "every slot of the password hasher is in use");
        drop(both);
    }

    #[test]
    fn a_slot_s_memory_comes_back_wiped_after_a_hash_and_after_a_check() {
        let hasher = hasher();
        assert!(wiped(&hasher));

        let made = hasher.slot().unwrap().hash_with_salt(b"password", &[7; crate::SALT_BYTES]);
        assert!(wiped(&hasher));

        let verified = check(&hasher, b"password", made.as_str());
        assert_eq!(verified, Ok(crate::Check::Matches(crate::Standing::Current)));
        assert!(wiped(&hasher));
    }

    #[test]
    fn a_slot_kept_after_a_check_stays_held_wiped_and_hashes_again() {
        let hasher = hasher();
        let password = || crate::Password::try_from("password".to_owned()).unwrap();
        let other = || crate::Password::try_from("passwore".to_owned()).unwrap();
        let made = hasher.slot().unwrap().hash(&password()).unwrap();

        for (offered, matches) in [(password(), true), (other(), false)] {
            let (verified, kept) = hasher.slot().unwrap().verify_and_keep(offered, made.as_str());

            assert_eq!(matches!(verified, Ok(crate::Verified::Current)), matches, "{verified:?}");
            assert_eq!(matches!(verified, Ok(crate::Verified::Wrong)), !matches, "{verified:?}");
            assert_eq!(hasher.slot().err(), Some(crate::Busy));
            assert!(kept.memory.iter().all(|block| block.as_ref().iter().all(|&word| word == 0)));
            let again = kept.hash(&other()).unwrap();
            assert!(wiped(&hasher));
            let checked = hasher.slot().unwrap().verify(other(), again.as_str());
            assert!(matches!(checked, Ok(crate::Verified::Current)), "{checked:?}");
        }
    }

    #[test]
    fn a_hash_under_weaker_parameters_matches_and_asks_to_be_hashed_again() {
        let hasher = hasher();
        let weaker = [
            argon2::Params::new(19 * 1024, 2, 1, Some(crate::HASH_BYTES)).unwrap(),
            argon2::Params::new(64 * 1024 - 8, 3, 4, Some(crate::HASH_BYTES)).unwrap(),
            argon2::Params::new(64 * 1024, 2, 4, Some(crate::HASH_BYTES)).unwrap(),
            argon2::Params::new(64 * 1024, 3, 3, Some(crate::HASH_BYTES)).unwrap(),
        ];
        for parameters in weaker {
            let stored = hash_under(argon2::Algorithm::Argon2id, parameters.clone(), b"password");

            let verified = check(&hasher, b"password", &stored);
            assert_eq!(verified, Ok(crate::Check::Matches(crate::Standing::Weaker)), "{stored}");
            let wrong = check(&hasher, b"passwore", &stored);
            assert_eq!(wrong, Ok(crate::Check::Wrong), "{stored}");
        }
    }

    #[test]
    fn a_rehash_is_of_the_password_that_matched_under_the_parameters_and_replaces_its_hash() {
        let hasher = hasher();
        let parameters = argon2::Params::new(19 * 1024, 2, 1, Some(crate::HASH_BYTES)).unwrap();
        let stored = hash_under(argon2::Algorithm::Argon2id, parameters, b"password");
        let password = || crate::Password::try_from("password".to_owned()).unwrap();

        let verified = hasher.slot().unwrap().verify(password(), &stored).unwrap();
        let crate::Verified::Weaker(weaker) = verified else {
            panic!("{verified:?}");
        };
        assert_eq!(format!("{weaker:?}"), "Weaker(..)");
        let rehashed = hasher.slot().unwrap().rehash(weaker).unwrap();

        assert_eq!(rehashed.replaces(), stored);
        assert!(rehashed.hash().as_str().starts_with("$argon2id$v=19$m=65536,t=3,p=4$"));
        let verified = hasher.slot().unwrap().verify(password(), rehashed.hash().as_str());
        assert!(matches!(verified, Ok(crate::Verified::Current)), "{verified:?}");
        assert_eq!(format!("{rehashed:?}"), "Rehashed(..)");
        assert!(wiped(&hasher));
    }

    #[test]
    fn a_hash_past_the_parameters_is_refused_unchecked() {
        let hasher = hasher();
        let salt = "BwcHBwcHBwcHBwcHBwcHBw";
        let output = "IxQ8XQNLJVfIQnKB3y93POS66vFs3QMdfISZvazHzuo";
        let past = [
            format!("$argon2id$v=19$m=1048576,t=3,p=4${salt}${output}"),
            format!("$argon2id$v=19$m=65536,t=4,p=4${salt}${output}"),
            format!("$argon2id$v=19$m=65536,t=3,p=5${salt}${output}"),
        ];
        for stored in past {
            let refused = check(&hasher, b"password", &stored);
            assert_eq!(refused, Err(crate::VerifyError::PastParameters), "{stored}");
        }
    }

    #[test]
    fn a_hash_of_a_shape_that_the_code_never_makes_is_refused_unchecked() {
        let hasher = hasher();
        let salt = "BwcHBwcHBwcHBwcHBwcHBw";
        let output = "IxQ8XQNLJVfIQnKB3y93POS66vFs3QMdfISZvazHzuo";
        let other = [
            format!("$argon2id$v=19$m=65536,t=3,p=4,keyid=AAAA${salt}${output}"),
            format!("$argon2id$v=19$m=65536,t=3,p=4,data=AAAA${salt}${output}"),
            format!("$argon2id$v=19$m=65536,t=3${salt}${output}"),
            format!("$argon2id$v=19$m=65536,t=3,data=AAAA${salt}${output}"),
            format!("$argon2id$v=19$t=3,p=4,keyid=AAAA${salt}${output}"),
            format!("$argon2id$v=19$p=4,t=3,m=65536${salt}${output}"),
            format!("$argon2id$v=19$m=65536,t=3,p=4$BwcHBwcHBwcHBwcHBwcHBwcH${output}"),
            format!("$argon2id$v=19$m=65536,t=3,p=4${salt}$IxQ8XQNLJVfIQnKB3y93POS66vFs3QMd"),
            format!("$argon2id$v=19$m=65536,t=3,p=4${salt}"),
        ];
        for stored in other {
            let refused = check(&hasher, b"password", &stored);
            assert_eq!(refused, Err(crate::VerifyError::OtherShape), "{stored}");
        }
    }

    #[test]
    fn a_hash_of_another_algorithm_or_version_or_no_phc_string_is_refused() {
        let hasher = hasher();
        let parameters = argon2::Params::new(64 * 1024, 3, 4, Some(crate::HASH_BYTES)).unwrap();
        for algorithm in [argon2::Algorithm::Argon2i, argon2::Algorithm::Argon2d] {
            let stored = hash_under(algorithm, parameters.clone(), b"password");
            let refused = check(&hasher, b"password", &stored);
            assert_eq!(refused, Err(crate::VerifyError::NotArgon2id), "{stored}");
        }
        let salt_and_output = "BwcHBwcHBwcHBwcHBwcHBw$IxQ8XQNLJVfIQnKB3y93POS66vFs3QMdfISZvazHzuo";
        let older = format!("$argon2id$v=16$m=65536,t=3,p=4${salt_and_output}");
        assert_eq!(check(&hasher, b"password", &older), Err(crate::VerifyError::NotArgon2id));
        let unversioned = format!("$argon2id$m=65536,t=3,p=4${salt_and_output}");
        let refused = check(&hasher, b"password", &unversioned);
        assert_eq!(refused, Err(crate::VerifyError::NotArgon2id));
        for stored in ["", "password", "$argon2id$", "$argon2id$v=19$m=x,t=3,p=4$a$b"] {
            let refused = check(&hasher, b"password", stored);
            assert_eq!(refused, Err(crate::VerifyError::NotPhc), "{stored}");
        }
    }
}
