#[cfg(doctest)]
mod doctests;
#[cfg(feature = "testing")]
pub mod testing;

use ctutils::CtSelect as _;
use hmac::Mac as _;

pub const SECRET_BYTES: usize = 20;
pub const DIGITS: usize = 6;
pub const STEP_SECONDS: u64 = 30;
pub const ISSUER_BYTES_MAX: usize = 64;
pub const ACCOUNT_BYTES_MAX: usize = 254;
pub const RECOVERY_CODES: usize = 10;
pub const RECOVERY_CODE_BYTES: usize = 10;
pub const RECOVERY_CODE_CHARACTERS: usize = 16;
pub const RECOVERY_CODE_GROUP: usize = 4;
pub const RECOVERY_CODE_TEXT_BYTES: usize =
    RECOVERY_CODE_CHARACTERS + RECOVERY_CODE_CHARACTERS / RECOVERY_CODE_GROUP - 1;

const MODULUS: u32 = 1_000_000;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const CHARACTER_BITS: u32 = 5;
const GROUP_BYTES: usize = 5;
const GROUP_CHARACTERS: usize = 8;
const SECRET_CHARACTERS: usize = SECRET_BYTES / GROUP_BYTES * GROUP_CHARACTERS;
const MAC_BYTES: usize = 20;

const _: () = assert!(MODULUS == 10_u32.pow(6));
const _: () = assert!(DIGITS == 6);
const _: () = assert!(ISSUER_BYTES_MAX == 64);
const _: () = assert!(ACCOUNT_BYTES_MAX == 254);
const _: () = assert!(ALPHABET.len() == 1 << CHARACTER_BITS);
const _: () = assert!(GROUP_BYTES * 8 == GROUP_CHARACTERS * 5);
const _: () = assert!(SECRET_BYTES.is_multiple_of(GROUP_BYTES));
const _: () = assert!(RECOVERY_CODE_BYTES.is_multiple_of(GROUP_BYTES));
const _: () =
    assert!(RECOVERY_CODE_CHARACTERS == RECOVERY_CODE_BYTES / GROUP_BYTES * GROUP_CHARACTERS);
const _: () = assert!(RECOVERY_CODE_CHARACTERS.is_multiple_of(RECOVERY_CODE_GROUP));
const _: () = assert!(RECOVERY_CODE_BYTES * 8 == 80);
const _: () = assert!(RECOVERY_CODE_TEXT_BYTES == 19);
const _: () = assert!(SECRET_CHARACTERS == 32);

const fn wipes<T: zeroize::ZeroizeOnDrop>(_: &T) {}

#[derive(Debug)]
pub struct GenerateError(pub getrandom::Error);

impl std::fmt::Display for GenerateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "the OS's RNG gave no TOTP secret or recovery code: {}", self.0)
    }
}

impl std::error::Error for GenerateError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotASecret(pub usize);

impl std::fmt::Display for NotASecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "a TOTP secret is {SECRET_BYTES} bytes, where {} were given", self.0)
    }
}

impl std::error::Error for NotASecret {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Step(u64);

impl Step {
    #[must_use]
    pub const fn new(step: u64) -> Self {
        Self(step)
    }

    #[must_use]
    pub fn at(unix_seconds: i64) -> Option<Self> {
        let Ok(seconds) = u64::try_from(unix_seconds) else {
            return None;
        };
        Some(Self(seconds / STEP_SECONDS))
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

pub struct Secret(Box<zeroize::Zeroizing<[u8; SECRET_BYTES]>>);

impl zeroize::ZeroizeOnDrop for Secret {}

const _: fn(&Secret) = |secret| wipes(&*secret.0);
const _: () = assert!(size_of::<Secret>() == size_of::<usize>());

impl Secret {
    pub fn generate() -> Result<Self, GenerateError> {
        let mut bytes = Box::new(zeroize::Zeroizing::new([0; SECRET_BYTES]));
        getrandom::fill(&mut **bytes).map_err(GenerateError)?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NotASecret> {
        if bytes.len() != SECRET_BYTES {
            return Err(NotASecret(bytes.len()));
        }
        let mut secret = Box::new(zeroize::Zeroizing::new([0; SECRET_BYTES]));
        secret.copy_from_slice(bytes);
        Ok(Self(secret))
    }

    #[must_use]
    pub fn expose(&self) -> &[u8; SECRET_BYTES] {
        &self.0
    }

    #[must_use]
    pub fn uri(&self, issuer: Issuer<'_>, account: Account<'_>) -> zeroize::Zeroizing<String> {
        let Issuer(issuer) = issuer;
        let Account(account) = account;
        assert!(!issuer.is_empty(), "an issuer is named");
        assert!(
            issuer.len() <= ISSUER_BYTES_MAX,
            "{} bytes: an issuer fits its bound",
            issuer.len()
        );
        assert!(!issuer.contains(':'), "{issuer}: an issuer has no ':', which splits a label");
        assert!(!account.is_empty(), "an account is named");
        assert!(
            account.len() <= ACCOUNT_BYTES_MAX,
            "{} bytes: an account fits its bound",
            account.len()
        );
        let capacity = URI_FIXED_BYTES
            + 2 * percent_encoded_bytes(issuer)
            + percent_encoded_bytes(account)
            + SECRET_CHARACTERS;
        let mut uri = zeroize::Zeroizing::new(String::with_capacity(capacity));
        uri.push_str("otpauth://totp/");
        percent_encode(issuer, &mut uri);
        uri.push(':');
        percent_encode(account, &mut uri);
        uri.push_str("?secret=");
        base32(&**self.0, &mut uri);
        uri.push_str("&issuer=");
        percent_encode(issuer, &mut uri);
        uri.push_str("&algorithm=SHA1&digits=6&period=30");
        assert_eq!(uri.len(), capacity, "the URI is as long as it was counted");
        assert_eq!(uri.capacity(), capacity, "the URI is written where it was made");
        uri
    }

    #[must_use]
    pub fn matched(&self, code: &Code, now: Step) -> Option<Step> {
        assert!(now.0 >= 1, "a step is taken one either side");
        assert!(now.0 < u64::MAX, "a step is taken one either side");
        let mut found = ctutils::Choice::FALSE;
        let mut matched = 0;
        for step in [now.0 - 1, now.0, now.0 + 1] {
            let equal = ctutils::Choice::from_u32_eq(self.code_at(step), **code.0);
            matched = matched.ct_select(&step, equal);
            found |= equal;
        }
        if found.to_bool() {
            assert!(matched.abs_diff(now.0) <= 1, "{matched}: a step one either side of now");
        }
        found.to_bool().then_some(Step(matched))
    }

    fn code_at(&self, step: u64) -> u32 {
        let mut mac = <hmac::Hmac<sha1::Sha1> as hmac::KeyInit>::new_from_slice(&**self.0)
            .unwrap_or_else(|_| unreachable!("HMAC takes a key of any length"));
        mac.update(&step.to_be_bytes());
        let digest = zeroize::Zeroizing::new(<[u8; MAC_BYTES]>::from(mac.finalize().into_bytes()));
        let offset = usize::from(digest[MAC_BYTES - 1] & 0x0f);
        let bytes =
            [digest[offset] & 0x7f, digest[offset + 1], digest[offset + 2], digest[offset + 3]];
        let code = u32::from_be_bytes(bytes) % MODULUS;
        assert!(code < MODULUS);
        code
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Issuer<'name>(&'name str);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAnIssuer;

impl std::fmt::Display for NotAnIssuer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "an issuer is 1 to {ISSUER_BYTES_MAX} bytes with no ':', which splits a label"
        )
    }
}

impl std::error::Error for NotAnIssuer {}

impl<'name> Issuer<'name> {
    pub const fn new(name: &'name str) -> Result<Self, NotAnIssuer> {
        let mut rest = name.as_bytes();
        if rest.is_empty() {
            return Err(NotAnIssuer);
        }
        if rest.len() > ISSUER_BYTES_MAX {
            return Err(NotAnIssuer);
        }
        while let [first, after @ ..] = rest {
            if *first == b':' {
                return Err(NotAnIssuer);
            }
            rest = after;
        }
        Ok(Self(name))
    }

    #[must_use]
    pub const fn new_or_panic(name: &'name str) -> Self {
        let made = Self::new(name);
        assert!(made.is_ok(), "an issuer is 1 to 64 bytes with no ':'");
        match made {
            Ok(issuer) => issuer,
            Err(_) => unreachable!(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Account<'name>(&'name str);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAnAccount;

impl std::fmt::Display for NotAnAccount {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "an account is 1 to {ACCOUNT_BYTES_MAX} bytes")
    }
}

impl std::error::Error for NotAnAccount {}

impl<'name> Account<'name> {
    pub const fn new(name: &'name str) -> Result<Self, NotAnAccount> {
        let bytes = name.as_bytes();
        if bytes.is_empty() {
            return Err(NotAnAccount);
        }
        if bytes.len() > ACCOUNT_BYTES_MAX {
            return Err(NotAnAccount);
        }
        Ok(Self(name))
    }

    #[must_use]
    pub const fn new_or_panic(name: &'name str) -> Self {
        let made = Self::new(name);
        assert!(made.is_ok(), "an account is 1 to 254 bytes");
        match made {
            Ok(account) => account,
            Err(_) => unreachable!(),
        }
    }
}

const URI_FIXED_BYTES: usize =
    "otpauth://totp/:?secret=&issuer=&algorithm=SHA1&digits=6&period=30".len();
const PERCENT_BYTES: usize = 3;

fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~@".contains(&byte)
}

fn percent_encoded_bytes(text: &str) -> usize {
    text.bytes().map(|byte| if unreserved(byte) { 1 } else { PERCENT_BYTES }).sum()
}

fn percent_encode(text: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in text.bytes() {
        if unreserved(byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
}

fn base32(bytes: &[u8], out: &mut String) {
    let (groups, rest) = bytes.as_chunks::<GROUP_BYTES>();
    assert!(rest.is_empty(), "{} bytes: whole groups of 5", bytes.len());
    for group in groups {
        let mut wide = zeroize::Zeroizing::new([0; 8]);
        wide[3..].copy_from_slice(group);
        let bits = zeroize::Zeroizing::new(u64::from_be_bytes(*wide));
        for index in (0..GROUP_CHARACTERS).rev() {
            let shift =
                u32::try_from(index).unwrap_or_else(|_| unreachable!("{index}")) * CHARACTER_BITS;
            let value =
                usize::try_from((*bits >> shift) & 0x1f).unwrap_or_else(|_| unreachable!("5 bits"));
            out.push(char::from(ALPHABET[value]));
        }
    }
}

fn base32_value(character: u8) -> Option<u64> {
    let upper = character.to_ascii_uppercase();
    let index = ALPHABET.iter().position(|&letter| letter == upper)?;
    Some(u64::try_from(index).unwrap_or_else(|_| unreachable!("{index}: one of 32")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotACode;

impl std::fmt::Display for NotACode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "a TOTP code is {DIGITS} digits")
    }
}

impl std::error::Error for NotACode {}

pub struct Code(Box<zeroize::Zeroizing<u32>>);

impl zeroize::ZeroizeOnDrop for Code {}

const _: fn(&Code) = |code| wipes(&*code.0);
const _: () = assert!(size_of::<Code>() == size_of::<usize>());

impl Code {
    pub fn from_text(text: &str) -> Result<Self, NotACode> {
        if text.len() != DIGITS || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(NotACode);
        }
        let mut code = Box::new(zeroize::Zeroizing::new(0));
        for byte in text.bytes() {
            **code = **code * 10 + u32::from(byte - b'0');
        }
        assert!(**code < MODULUS);
        Ok(Self(code))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotARecoveryCode;

impl std::fmt::Display for NotARecoveryCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "a recovery code is {RECOVERY_CODE_CHARACTERS} letters and digits 2 to 7, in groups of \
             {RECOVERY_CODE_GROUP} split by '-'"
        )
    }
}

impl std::error::Error for NotARecoveryCode {}

pub struct RecoveryCode(Box<zeroize::Zeroizing<[u8; RECOVERY_CODE_BYTES]>>);

impl zeroize::ZeroizeOnDrop for RecoveryCode {}

const _: fn(&RecoveryCode) = |code| wipes(&*code.0);
const _: () = assert!(size_of::<RecoveryCode>() == size_of::<usize>());

impl RecoveryCode {
    pub fn generate_all() -> Result<[Self; RECOVERY_CODES], GenerateError> {
        let mut bytes = zeroize::Zeroizing::new([[0; RECOVERY_CODE_BYTES]; RECOVERY_CODES]);
        getrandom::fill(bytes.as_flattened_mut()).map_err(GenerateError)?;
        Ok(std::array::from_fn(|index| {
            let mut code = Box::new(zeroize::Zeroizing::new([0; RECOVERY_CODE_BYTES]));
            code.copy_from_slice(&bytes[index]);
            Self(code)
        }))
    }

    pub fn from_text(text: &str) -> Result<Self, NotARecoveryCode> {
        let grouped = text.len() == RECOVERY_CODE_TEXT_BYTES;
        if !grouped && text.len() != RECOVERY_CODE_CHARACTERS {
            return Err(NotARecoveryCode);
        }
        let mut bits = zeroize::Zeroizing::new(0_u128);
        let mut characters = 0;
        for (index, byte) in text.bytes().enumerate() {
            let split = grouped && index % (RECOVERY_CODE_GROUP + 1) == RECOVERY_CODE_GROUP;
            if split {
                if byte != b'-' {
                    return Err(NotARecoveryCode);
                }
                continue;
            }
            let value = base32_value(byte).ok_or(NotARecoveryCode)?;
            *bits = (*bits << CHARACTER_BITS) + u128::from(value);
            characters += 1;
        }
        assert_eq!(characters, RECOVERY_CODE_CHARACTERS);
        let mut code = Box::new(zeroize::Zeroizing::new([0; RECOVERY_CODE_BYTES]));
        let wide = zeroize::Zeroizing::new(bits.to_be_bytes());
        code.copy_from_slice(&wide[wide.len() - RECOVERY_CODE_BYTES..]);
        assert!(wide[..wide.len() - RECOVERY_CODE_BYTES].iter().all(|&byte| byte == 0));
        Ok(Self(code))
    }

    #[must_use]
    pub fn to_text(&self) -> zeroize::Zeroizing<String> {
        let mut characters =
            zeroize::Zeroizing::new(String::with_capacity(RECOVERY_CODE_CHARACTERS));
        base32(&**self.0, &mut characters);
        assert_eq!(characters.len(), RECOVERY_CODE_CHARACTERS);
        let mut text = zeroize::Zeroizing::new(String::with_capacity(RECOVERY_CODE_TEXT_BYTES));
        for (index, character) in characters.chars().enumerate() {
            if index > 0 && index % RECOVERY_CODE_GROUP == 0 {
                text.push('-');
            }
            text.push(character);
        }
        assert_eq!(text.len(), RECOVERY_CODE_TEXT_BYTES);
        assert_eq!(text.capacity(), RECOVERY_CODE_TEXT_BYTES);
        text
    }

    #[must_use]
    pub fn expose(&self) -> &[u8; RECOVERY_CODE_BYTES] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    const RFC_6238_SECRET: &[u8; 20] = b"12345678901234567890";

    fn secret() -> crate::Secret {
        crate::Secret::from_bytes(RFC_6238_SECRET).unwrap()
    }

    fn code(text: &str) -> crate::Code {
        crate::Code::from_text(text).unwrap()
    }

    #[test]
    fn a_code_is_rfc_6238_s_sha1_vector_cut_to_its_last_six_digits() {
        let vectors = [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ];
        for (unix_seconds, expected) in vectors {
            let step = crate::Step::at(unix_seconds).unwrap();

            let matched = secret().matched(&code(expected), step);

            assert_eq!(matched, Some(step), "{unix_seconds}");
            assert_eq!(secret().code_at(step.get()), expected.parse::<u32>().unwrap());
        }
    }

    #[test]
    fn a_code_matches_its_step_and_one_either_side_and_says_which() {
        let at = crate::Step::at(1_111_111_111).unwrap();
        let code_at = |step: u64| format!("{:06}", secret().code_at(step));

        for offset in [-1_i64, 0, 1] {
            let step = at.get().checked_add_signed(offset).unwrap();
            assert_eq!(secret().matched(&code(&code_at(step)), at), Some(crate::Step::new(step)));
        }
        for offset in [-3_i64, -2, 2, 3] {
            let step = at.get().checked_add_signed(offset).unwrap();
            assert_eq!(secret().matched(&code(&code_at(step)), at), None, "{offset}");
        }
        let other = crate::Secret::from_bytes(&[7; 20]).unwrap();
        assert_eq!(other.matched(&code(&code_at(at.get())), at), None);
    }

    #[test]
    fn a_step_is_30_seconds_from_the_epoch() {
        assert_eq!(crate::Step::at(0), Some(crate::Step::new(0)));
        assert_eq!(crate::Step::at(29), Some(crate::Step::new(0)));
        assert_eq!(crate::Step::at(30), Some(crate::Step::new(1)));
        assert_eq!(crate::Step::at(59), Some(crate::Step::new(1)));
        assert_eq!(crate::Step::at(60), Some(crate::Step::new(2)));
        assert_eq!(crate::Step::at(-1), None);
        assert_eq!(
            crate::Step::at(i64::MAX).map(crate::Step::get),
            Some(u64::try_from(i64::MAX).unwrap() / 30)
        );
    }

    #[test]
    fn a_code_is_six_ascii_digits_and_nothing_else() {
        for text in ["000000", "999999", "012345"] {
            assert_eq!(**code(text).0, text.parse::<u32>().unwrap(), "{text}");
        }
        for text in [
            "",
            "12345",
            "1234567",
            "12345a",
            " 12345",
            "12345 ",
            "+12345",
            "-12345",
            "１２３４５６",
        ] {
            assert!(crate::Code::from_text(text).is_err(), "{text}");
        }
        assert_eq!(crate::NotACode.to_string(), "a TOTP code is 6 digits");
    }

    #[test]
    fn a_secret_is_20_bytes_and_its_uri_names_it_in_base32_with_the_rfc_s_defaults() {
        let uri = secret().uri(
            crate::Issuer::new_or_panic("scaffold"),
            crate::Account::new_or_panic("admin@example.com"),
        );

        assert_eq!(
            uri.as_str(),
            "otpauth://totp/scaffold:admin@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\
             &issuer=scaffold&algorithm=SHA1&digits=6&period=30"
        );
        let odd = secret().uri(
            crate::Issuer::new_or_panic("a b"),
            crate::Account::new_or_panic("a+b%c&d?e:f/g#h@i.j"),
        );
        assert_eq!(
            odd.as_str(),
            "otpauth://totp/a%20b:a%2Bb%25c%26d%3Fe%3Af%2Fg%23h@i.j?secret=\
             GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=a%20b&algorithm=SHA1&digits=6&period=30"
        );
        let longest = "a".repeat(crate::ISSUER_BYTES_MAX);
        assert!(crate::Issuer::new(&longest).is_ok());
        let too_long = "a".repeat(crate::ISSUER_BYTES_MAX + 1);
        for name in ["", ":", "a:", ":a", "a:b", too_long.as_str()] {
            assert_eq!(crate::Issuer::new(name), Err(crate::NotAnIssuer), "{name:?}");
        }
        assert_eq!(
            crate::NotAnIssuer.to_string(),
            "an issuer is 1 to 64 bytes with no ':', which splits a label"
        );
        let longest_account = "a".repeat(crate::ACCOUNT_BYTES_MAX);
        assert!(crate::Account::new(&longest_account).is_ok());
        let too_long_account = "a".repeat(crate::ACCOUNT_BYTES_MAX + 1);
        for name in ["", too_long_account.as_str()] {
            assert_eq!(crate::Account::new(name), Err(crate::NotAnAccount), "{name:?}");
        }
        assert_eq!(crate::NotAnAccount.to_string(), "an account is 1 to 254 bytes");
        for length in [0, 19, 21] {
            let refused = crate::Secret::from_bytes(&vec![1; length]).err();
            assert_eq!(refused, Some(crate::NotASecret(length)));
        }
        assert_eq!(
            crate::NotASecret(19).to_string(),
            "a TOTP secret is 20 bytes, where 19 were given"
        );
        let generated = crate::Secret::generate().unwrap();
        assert_ne!(generated.expose(), crate::Secret::generate().unwrap().expose());
    }

    #[test]
    fn a_uri_s_secret_reads_back_and_its_codes_are_the_secret_s() {
        let secret = crate::Secret::generate().unwrap();
        let uri = secret.uri(
            crate::Issuer::new_or_panic("scaffold"),
            crate::Account::new_or_panic("admin@example.com"),
        );

        let read = crate::testing::secret_of_uri(&uri);

        assert_eq!(read.expose(), secret.expose());
        let step = crate::Step::at(1_111_111_111).unwrap();
        let code = crate::testing::code(&read, step);
        assert_eq!(secret.matched(&code, step), Some(step));
        let text = crate::testing::code_text(&read, step);
        assert_eq!(secret.matched(&crate::Code::from_text(&text).unwrap(), step), Some(step));
    }

    #[test]
    fn base32_is_rfc_4648_s_alphabet() {
        let mut text = String::new();
        crate::base32(b"fooba", &mut text);
        assert_eq!(text, "MZXW6YTB");
        text.clear();
        crate::base32(&[0xff; 5], &mut text);
        assert_eq!(text, "77777777");
        text.clear();
        crate::base32(&[0; 10], &mut text);
        assert_eq!(text, "AAAAAAAAAAAAAAAA");
    }

    #[test]
    fn a_recovery_code_is_16_base32_characters_in_groups_of_four_and_reads_back() {
        let codes = crate::RecoveryCode::generate_all().unwrap();
        let code = &codes[0];
        let text = code.to_text();

        assert_eq!(text.len(), 19);
        assert!(text.split('-').all(|group| group.len() == 4), "{}", text.as_str());
        let again = crate::RecoveryCode::from_text(&text).unwrap();
        assert_eq!(again.expose(), code.expose());
        let lower = crate::RecoveryCode::from_text(&text.to_lowercase()).unwrap();
        assert_eq!(lower.expose(), code.expose());
        let joined = crate::RecoveryCode::from_text(&text.replace('-', "")).unwrap();
        assert_eq!(joined.expose(), code.expose());
        let distinct: std::collections::HashSet<_> =
            codes.iter().map(|code| *code.expose()).collect();
        assert_eq!(distinct.len(), crate::RECOVERY_CODES);

        let known = crate::RecoveryCode::from_text("MZXW-6YTB-MZXW-6YTB").unwrap();
        assert_eq!(known.expose(), b"foobafooba");
        assert_eq!(known.to_text().as_str(), "MZXW-6YTB-MZXW-6YTB");
        let refused = [
            "",
            "MZXW-6YTB-MZXW-6YT",
            "MZXW-6YTB-MZXW-6YTBA",
            "MZXW6YTB-MZXW-6YTB-",
            "MZXW_6YTB_MZXW_6YTB",
            "MZXW-6YTB-MZXW-6YT1",
            "MZXW-6YTB-MZXW-6YT0",
            "MZXW-6YTB-MZXW-6YT8",
            "MZXW6YTBMZXW6YT9",
            "MZXW6YTBMZXW6YT=",
            "-MZX-W6YT-BMZX-W6YTB",
        ];
        for text in refused {
            assert!(crate::RecoveryCode::from_text(text).is_err(), "{text}");
        }
        assert_eq!(
            crate::NotARecoveryCode.to_string(),
            "a recovery code is 16 letters and digits 2 to 7, in groups of 4 split by '-'"
        );
    }

    fn runner() -> proptest::test_runner::TestRunner {
        proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
            failure_persistence: None,
            ..proptest::test_runner::Config::default()
        })
    }

    #[test]
    fn every_recovery_code_reads_back_from_its_text_in_any_case_grouped_or_joined() {
        let codes = (
            proptest::arbitrary::any::<[u8; crate::RECOVERY_CODE_BYTES]>(),
            proptest::prop_oneof![
                proptest::strategy::Just(0),
                proptest::strategy::Just(u16::MAX),
                proptest::arbitrary::any::<u16>(),
            ],
            proptest::arbitrary::any::<bool>(),
            proptest::arbitrary::any::<proptest::sample::Index>(),
            proptest::sample::select(b"0189=_ -".to_vec()),
        );
        let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
        runner()
            .run(&codes, |(bytes, lowered, grouped, at, wrong)| {
                let code = crate::RecoveryCode(Box::new(zeroize::Zeroizing::new(bytes)));
                let text = code.to_text();
                let mut written = String::new();
                for (index, character) in text.chars().filter(|&c| c != '-').enumerate() {
                    if grouped && index > 0 && index % crate::RECOVERY_CODE_GROUP == 0 {
                        written.push('-');
                    }
                    if lowered >> index & 1 == 1 {
                        written.push(character.to_ascii_lowercase());
                    } else {
                        written.push(character);
                    }
                }
                let lower = written.bytes().any(|byte| byte.is_ascii_lowercase());
                seen.borrow_mut().insert((grouped, lower));

                let read = crate::RecoveryCode::from_text(&written);

                let read = read.map_err(|error| {
                    proptest::test_runner::TestCaseError::fail(format!("{written}: {error}"))
                })?;
                proptest::prop_assert_eq!(read.expose(), &bytes);
                let again = read.to_text();
                proptest::prop_assert_eq!(again.as_str(), text.as_str());
                let mut broken = written.into_bytes();
                let at = at.index(broken.len());
                if broken[at] != wrong {
                    broken[at] = wrong;
                    let broken = String::from_utf8(broken).unwrap();
                    proptest::prop_assert!(
                        crate::RecoveryCode::from_text(&broken).is_err(),
                        "{}",
                        broken
                    );
                }
                Ok(())
            })
            .unwrap();

        let kinds = [(false, false), (false, true), (true, false), (true, true)];
        assert_eq!(seen.into_inner(), kinds.into_iter().collect());
    }

    fn percent_decoded(text: &str) -> String {
        const ENCODED_BYTES_MAX: usize = crate::ACCOUNT_BYTES_MAX * crate::PERCENT_BYTES;
        assert!(text.len() <= ENCODED_BYTES_MAX, "{} bytes: encoded label fits bound", text.len());
        let mut bytes = Vec::with_capacity(text.len());
        let mut rest = text.as_bytes();
        while let Some((&byte, after)) = rest.split_first() {
            if byte == b'%' {
                assert!(after.len() >= 2, "{text}: percent escape has two hex digits");
                let hex = std::str::from_utf8(&after[..2]).unwrap();
                bytes.push(u8::from_str_radix(hex, 16).unwrap());
                rest = &after[2..];
            } else {
                bytes.push(byte);
                rest = after;
            }
        }
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn a_uri_names_its_secret_issuer_and_account_whatever_they_hold() {
        use proptest::strategy::Strategy as _;

        fn named(
            character: impl proptest::strategy::Strategy<Value = char> + Clone,
        ) -> impl proptest::strategy::Strategy<Value = (String, String)> {
            let issuer =
                proptest::collection::vec(character.clone(), 0..8).prop_map(String::from_iter);
            let account = proptest::collection::vec(character, 0..12).prop_map(String::from_iter);
            (issuer, account)
        }

        let unreserved = proptest::sample::select(vec!['a', 'Z', '0', '-', '.', '_', '~', '@']);
        let reserved = proptest::sample::select(vec!['?', '&', '=', '%', '#', ':', '/', ' ', '+']);
        let ascii = proptest::prop_oneof![unreserved.clone(), reserved.clone()];
        let anything = proptest::prop_oneof![
            2 => unreserved.clone(),
            1 => reserved,
            1 => proptest::arbitrary::any::<char>(),
        ];
        let too_long_issuer = (
            proptest::collection::vec(
                unreserved.clone(),
                crate::ISSUER_BYTES_MAX + 1..=crate::ISSUER_BYTES_MAX + 8,
            )
            .prop_map(String::from_iter),
            proptest::collection::vec(unreserved.clone(), 1..12).prop_map(String::from_iter),
        );
        let too_long_account = (
            proptest::collection::vec(unreserved.clone(), 1..8).prop_map(String::from_iter),
            proptest::collection::vec(
                unreserved.clone(),
                crate::ACCOUNT_BYTES_MAX + 1..=crate::ACCOUNT_BYTES_MAX + 8,
            )
            .prop_map(String::from_iter),
        );
        let query = "a?secret=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&b";
        let issuers_and_accounts = proptest::prop_oneof![
            named(unreserved),
            named(ascii),
            named(anything.clone()),
            named(anything).prop_map(move |(issuer, _)| (issuer, query.to_owned())),
            too_long_issuer,
            too_long_account,
        ];
        let uris = (proptest::arbitrary::any::<[u8; crate::SECRET_BYTES]>(), issuers_and_accounts);
        let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
        runner()
            .run(&uris, |(bytes, (issuer, account))| {
                let Ok(issuer_named) = crate::Issuer::new(&issuer) else {
                    seen.borrow_mut().insert(if issuer.len() > crate::ISSUER_BYTES_MAX {
                        "too long issuer"
                    } else {
                        "not an issuer"
                    });
                    proptest::prop_assert!(
                        issuer.is_empty()
                            || issuer.len() > crate::ISSUER_BYTES_MAX
                            || issuer.contains(':'),
                        "{}",
                        issuer
                    );
                    return Ok(());
                };
                proptest::prop_assert!(!issuer.is_empty(), "{}", issuer);
                proptest::prop_assert!(issuer.len() <= crate::ISSUER_BYTES_MAX, "{}", issuer);
                proptest::prop_assert!(!issuer.contains(':'), "{}", issuer);
                let Ok(account_named) = crate::Account::new(&account) else {
                    seen.borrow_mut().insert(if account.is_empty() {
                        "empty account"
                    } else {
                        "too long account"
                    });
                    proptest::prop_assert!(
                        account.is_empty() || account.len() > crate::ACCOUNT_BYTES_MAX,
                        "{}",
                        account
                    );
                    return Ok(());
                };
                proptest::prop_assert!(!account.is_empty(), "{}", account);
                proptest::prop_assert!(account.len() <= crate::ACCOUNT_BYTES_MAX, "{}", account);
                let named = format!("{issuer}{account}");
                seen.borrow_mut().insert(if named.contains("?secret=") {
                    "a query of its own"
                } else if !named.is_ascii() {
                    "beyond ASCII"
                } else if named.contains(['?', '&', '=', '%', '#', ':', '/', ' ', '+']) {
                    "reserved"
                } else {
                    "unreserved"
                });
                let secret = crate::Secret::from_bytes(&bytes).unwrap();

                let uri = secret.uri(issuer_named, account_named);

                proptest::prop_assert!(uri.is_ascii(), "{}", uri.as_str());
                let read = crate::testing::secret_of_uri(&uri);
                proptest::prop_assert_eq!(read.expose(), &bytes);
                let label = uri.strip_prefix("otpauth://totp/").unwrap();
                let (label, query) = label.split_once('?').unwrap();
                proptest::prop_assert!(!query.contains('?'), "{}", uri.as_str());
                let (label_issuer, label_account) = label.split_once(':').unwrap();
                proptest::prop_assert!(!label_account.contains(':'), "{}", uri.as_str());
                proptest::prop_assert_eq!(percent_decoded(label_issuer), issuer.as_str());
                proptest::prop_assert_eq!(percent_decoded(label_account), account.as_str());
                let parameters: Vec<_> = query.split('&').collect();
                proptest::prop_assert_eq!(parameters.len(), 5, "{}", uri.as_str());
                let issuer_parameter = parameters[1].strip_prefix("issuer=").unwrap();
                proptest::prop_assert_eq!(percent_decoded(issuer_parameter), issuer.as_str());
                Ok(())
            })
            .unwrap();

        let kinds = [
            "a query of its own",
            "beyond ASCII",
            "empty account",
            "not an issuer",
            "reserved",
            "too long account",
            "too long issuer",
            "unreserved",
        ];
        assert_eq!(seen.into_inner(), kinds.into_iter().collect());
    }
}
