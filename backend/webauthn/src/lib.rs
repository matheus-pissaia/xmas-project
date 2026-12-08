#[cfg(not(feature = "testing"))]
mod cbor;
#[cfg(feature = "testing")]
pub mod cbor;
#[cfg(doctest)]
mod doctests;
#[cfg(feature = "testing")]
pub mod testing;

use base64::Engine as _;
use p256::ecdsa::signature::Verifier as _;
use sha2::Digest as _;

pub const CHALLENGE_BYTES: usize = 32;
pub const CREDENTIAL_ID_BYTES_MAX: usize = 1023;
pub const CLIENT_DATA_BYTES_MAX: usize = 2048;
pub const AUTHENTICATOR_DATA_BYTES_MAX: usize = 2048;
pub const ATTESTATION_OBJECT_BYTES_MAX: usize = 2048;
pub const SIGNATURE_BYTES_MAX: usize = 72;
pub const USER_HANDLE_BYTES_MAX: usize = 64;
pub const HOST_BYTES_MAX: usize = 253;
pub const ORIGIN_BYTES_MAX: usize = "https://".len() + HOST_BYTES_MAX + ":65535".len();
pub const ALGORITHMS: [Algorithm; 2] = [Algorithm::Es256, Algorithm::Ed25519];

const HASH_BYTES: usize = 32;
const FLAGS_BYTES: usize = 1;
const COUNTER_BYTES: usize = 4;
const AAGUID_BYTES: usize = 16;
const COORDINATE_BYTES: usize = 32;
const ED25519_SIGNATURE_BYTES: usize = 64;
const LABEL_BYTES_MAX: usize = 63;
const SEC1_UNCOMPRESSED: u8 = 0x04;
const EXTENSION_VALUE_DEPTH: usize = 1;

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;
const ATTESTED_CREDENTIAL: u8 = 0x40;
const EXTENSIONS: u8 = 0x80;

const LOCALHOST: &str = "localhost";
const HTTPS_PORT: &str = "443";
const HTTP_PORT: &str = "80";

const CREATE: &str = "webauthn.create";
const GET: &str = "webauthn.get";

const COSE_KEY_TYPE: i64 = 1;
const COSE_ALGORITHM: i64 = 3;
const COSE_CURVE: i64 = -1;
const COSE_X: i64 = -2;
const COSE_Y: i64 = -3;
const COSE_KEY_TYPE_OKP: i64 = 1;
const COSE_KEY_TYPE_EC2: i64 = 2;
const COSE_CURVE_P256: i64 = 1;
const COSE_CURVE_ED25519: i64 = 6;

const _: () = assert!(HASH_BYTES + FLAGS_BYTES + COUNTER_BYTES <= AUTHENTICATOR_DATA_BYTES_MAX);
const _: () = assert!(COUNTER_BYTES == size_of::<u32>());
const _: () = assert!(CREDENTIAL_ID_BYTES_MAX < AUTHENTICATOR_DATA_BYTES_MAX);
const _: () = assert!(CREDENTIAL_ID_BYTES_MAX < 1 << 16);
const _: () = assert!(ORIGIN_BYTES_MAX == 267);
const _: () = assert!(ATTESTATION_OBJECT_BYTES_MAX <= AUTHENTICATOR_DATA_BYTES_MAX);
const _: () = assert!(ED25519_SIGNATURE_BYTES < SIGNATURE_BYTES_MAX);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    TooLong,
    ClientData,
    Ceremony,
    Challenge,
    Origin,
    CrossOrigin,
    Malformed,
    Attestation,
    RelyingPartyId,
    UserPresent,
    UserVerified,
    BackupState,
    AttestedCredential,
    CredentialId,
    PublicKey,
    Signature,
    Counter,
    UserHandle,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::TooLong => "a part of the response is longer than the crate reads",
            Self::ClientData => "the client data is not the JSON a browser sends",
            Self::Ceremony => "the client data is of another ceremony",
            Self::Challenge => "the client data signs another challenge",
            Self::Origin => "the client data comes from another origin",
            Self::CrossOrigin => "the client data comes from a frame of another origin",
            Self::Malformed => "the authenticator's data or attestation is malformed",
            Self::Attestation => "the attestation is not of format none",
            Self::RelyingPartyId => "the authenticator signed for another relying party",
            Self::UserPresent => "the authenticator saw no user present",
            Self::UserVerified => "the authenticator didn't verify the user",
            Self::BackupState => "the authenticator says backed up but not backup eligible",
            Self::AttestedCredential => {
                "the authenticator's data has no credential to register, or one to sign in"
            },
            Self::CredentialId => "a credential id is 1 to 1023 bytes",
            Self::PublicKey => "the public key is not an ES256 or Ed25519 COSE key",
            Self::Signature => "the signature is not the credential's over this response",
            Self::Counter => "the signature counter didn't grow, so the passkey may be cloned",
            Self::UserHandle => "the assertion names another user than the passkey's",
        })
    }
}

impl std::error::Error for Refused {}

impl From<crate::cbor::Malformed> for Refused {
    fn from(_: crate::cbor::Malformed) -> Self {
        Self::Malformed
    }
}

#[derive(Debug)]
pub struct GenerateError(pub getrandom::Error);

impl std::fmt::Display for GenerateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "the OS's RNG gave no WebAuthn challenge: {}", self.0)
    }
}

impl std::error::Error for GenerateError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotARelyingParty;

impl std::fmt::Display for NotARelyingParty {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "a relying party ID is a lowercase host name of two labels or more, the last not a \
             number, or localhost, and its origin is https:// and that host or one under it, with \
             a port other than 443 or none, or http://localhost with a port other than 80 or none",
        )
    }
}

impl std::error::Error for NotARelyingParty {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAChallenge(pub usize);

impl std::fmt::Display for NotAChallenge {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "a challenge is {CHALLENGE_BYTES} bytes, where {} were given", self.0)
    }
}

impl std::error::Error for NotAChallenge {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    Ed25519,
}

impl Algorithm {
    #[must_use]
    pub const fn cose_identifier(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::Ed25519 => -8,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    id: Box<str>,
    origin: Box<str>,
    id_hash: [u8; HASH_BYTES],
}

impl RelyingParty {
    pub fn new(id: &str, origin: &str) -> Result<Self, NotARelyingParty> {
        let (authority, default_port) = match origin.strip_prefix("https://") {
            Some(authority) => (authority, HTTPS_PORT),
            None if id == LOCALHOST => {
                (origin.strip_prefix("http://").ok_or(NotARelyingParty)?, HTTP_PORT)
            },
            None => return Err(NotARelyingParty),
        };
        let name = match authority.split_once(':') {
            Some((name, port)) => {
                if port.starts_with('0') {
                    return Err(NotARelyingParty);
                }
                if !port.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(NotARelyingParty);
                }
                if port.parse::<u16>().is_err() {
                    return Err(NotARelyingParty);
                }
                if port == default_port {
                    return Err(NotARelyingParty);
                }
                name
            },
            None => authority,
        };
        if !host(name) {
            return Err(NotARelyingParty);
        }
        let name_under_id =
            name.strip_suffix(id).is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'));
        if !name_under_id {
            return Err(NotARelyingParty);
        }
        assert!(host(id), "{id}: the labels at the end of a host are a host");
        let domain_or_localhost = match id.rsplit_once('.') {
            Some((_, last)) => !last.bytes().all(|byte| byte.is_ascii_digit()),
            None => id == LOCALHOST,
        };
        if !domain_or_localhost {
            return Err(NotARelyingParty);
        }
        assert!(origin.len() <= ORIGIN_BYTES_MAX, "{origin}: a scheme, a host and a port");
        let id_hash = <[u8; HASH_BYTES]>::from(sha2::Sha256::digest(id.as_bytes()));
        Ok(Self { id: id.into(), origin: origin.into(), id_hash })
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn verify_registration(
        &self,
        challenge: &Challenge,
        registration: &Registration<'_>,
    ) -> Result<Credential, Refused> {
        self.check_client_data(registration.client_data_json, CREATE, challenge)?;
        if registration.attestation_object.len() > ATTESTATION_OBJECT_BYTES_MAX {
            return Err(Refused::TooLong);
        }
        let mut reader = crate::cbor::Reader::new(registration.attestation_object);
        if reader.map_count()? != 3 {
            return Err(Refused::Malformed);
        }
        let mut format = None;
        let mut statement = None;
        let mut authenticator_data_bytes = None;
        for _ in 0..3 {
            match reader.text()? {
                "fmt" => once(&mut format, reader.text()?)?,
                "attStmt" => {
                    if reader.map_count()? != 0 {
                        return Err(Refused::Attestation);
                    }
                    once(&mut statement, ())?;
                },
                "authData" => once(&mut authenticator_data_bytes, reader.bytes()?)?,
                _ => return Err(Refused::Malformed),
            }
        }
        if !reader.finished() {
            return Err(Refused::Malformed);
        }
        let (Some(format), Some(()), Some(authenticator_data_bytes)) =
            (format, statement, authenticator_data_bytes)
        else {
            unreachable!("three distinct keys of three were read");
        };
        if format != "none" {
            return Err(Refused::Attestation);
        }
        let authenticator_data = self.read_authenticator_data(authenticator_data_bytes)?;
        let Some(attested) = authenticator_data.attested else {
            return Err(Refused::AttestedCredential);
        };
        let credential = Credential {
            id: attested.credential_id,
            public_key: attested.public_key,
            counter: Counter::from(authenticator_data.counter),
        };
        assert_eq!(
            PublicKey::from_cose(credential.public_key.cose()).as_ref(),
            Ok(&credential.public_key),
            "the key stored is the key a later read gives back"
        );
        Ok(credential)
    }

    pub fn verify_assertion(
        &self,
        challenge: &Challenge,
        user_handle: &[u8],
        public_key: &PublicKey,
        counter: Counter,
        assertion: &Assertion<'_>,
    ) -> Result<Signed, Refused> {
        assert!(!user_handle.is_empty(), "a passkey's user handle is a value");
        assert!(user_handle.len() <= USER_HANDLE_BYTES_MAX, "{}", user_handle.len());
        self.check_client_data(assertion.client_data_json, GET, challenge)?;
        if assertion.user_handle.is_some_and(|given| given.len() > USER_HANDLE_BYTES_MAX) {
            return Err(Refused::TooLong);
        }
        if assertion.user_handle.is_some_and(|given| given != user_handle) {
            return Err(Refused::UserHandle);
        }
        if assertion.authenticator_data.len() > AUTHENTICATOR_DATA_BYTES_MAX {
            return Err(Refused::TooLong);
        }
        if assertion.signature.len() > SIGNATURE_BYTES_MAX {
            return Err(Refused::TooLong);
        }
        let authenticator_data = self.read_authenticator_data(assertion.authenticator_data)?;
        if authenticator_data.attested.is_some() {
            return Err(Refused::AttestedCredential);
        }
        let mut message = Vec::with_capacity(assertion.authenticator_data.len() + HASH_BYTES);
        message.extend_from_slice(assertion.authenticator_data);
        message.extend_from_slice(&sha2::Sha256::digest(assertion.client_data_json));
        assert_eq!(message.len(), assertion.authenticator_data.len() + HASH_BYTES);
        public_key.verify(&message, assertion.signature)?;
        match (counter, Counter::from(authenticator_data.counter)) {
            (Counter::Zero, Counter::Zero) => Ok(Signed::NoCounter),
            (Counter::Zero, Counter::At(read)) => Ok(Signed::Counter(read)),
            (Counter::At(stored), Counter::At(read)) if read > stored => Ok(Signed::Counter(read)),
            (Counter::At(_), _) => Err(Refused::Counter),
        }
    }

    fn check_client_data(
        &self,
        client_data_json: &[u8],
        ceremony: &str,
        challenge: &Challenge,
    ) -> Result<(), Refused> {
        if client_data_json.len() > CLIENT_DATA_BYTES_MAX {
            return Err(Refused::TooLong);
        }
        let client_data = serde_json::from_slice::<ClientData>(client_data_json)
            .map_err(|_| Refused::ClientData)?;
        if client_data.ceremony != ceremony {
            return Err(Refused::Ceremony);
        }
        if client_data.challenge != challenge.to_base64url() {
            return Err(Refused::Challenge);
        }
        if *client_data.origin != *self.origin {
            return Err(Refused::Origin);
        }
        if client_data.cross_origin == Some(true) {
            return Err(Refused::CrossOrigin);
        }
        if client_data.top_origin.is_some() {
            return Err(Refused::CrossOrigin);
        }
        Ok(())
    }

    fn read_authenticator_data(&self, bytes: &[u8]) -> Result<AuthenticatorData, Refused> {
        assert!(
            bytes.len() <= AUTHENTICATOR_DATA_BYTES_MAX,
            "{}: bounded by the caller",
            bytes.len()
        );
        let mut reader = crate::cbor::Reader::new(bytes);
        if reader.take_array::<HASH_BYTES>()? != self.id_hash {
            return Err(Refused::RelyingPartyId);
        }
        let [flags] = reader.take_array::<FLAGS_BYTES>()?;
        let counter = u32::from_be_bytes(reader.take_array::<COUNTER_BYTES>()?);
        if flags & USER_PRESENT == 0 {
            return Err(Refused::UserPresent);
        }
        if flags & USER_VERIFIED == 0 {
            return Err(Refused::UserVerified);
        }
        if flags & BACKED_UP != 0 && flags & BACKUP_ELIGIBLE == 0 {
            return Err(Refused::BackupState);
        }
        let attested = if flags & ATTESTED_CREDENTIAL == 0 {
            None
        } else {
            reader.take(AAGUID_BYTES)?;
            let length = usize::from(u16::from_be_bytes(reader.take_array()?));
            let credential_id = CredentialId::from_bytes(reader.take(length)?)
                .map_err(|_| Refused::CredentialId)?;
            let public_key = PublicKey::read(&mut reader)?;
            Some(Attested { credential_id, public_key })
        };
        if flags & EXTENSIONS != 0 {
            let count = reader.map_count()?;
            for _ in 0..count {
                reader.text()?;
                reader.skip(EXTENSION_VALUE_DEPTH)?;
            }
        }
        if !reader.finished() {
            return Err(Refused::Malformed);
        }
        Ok(AuthenticatorData { counter, attested })
    }
}

fn host(text: &str) -> bool {
    text.len() <= HOST_BYTES_MAX
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= LABEL_BYTES_MAX
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), Refused> {
    if slot.is_some() {
        return Err(Refused::Malformed);
    }
    *slot = Some(value);
    Ok(())
}

#[derive(serde::Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    ceremony: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin")]
    cross_origin: Option<bool>,
    #[serde(rename = "topOrigin")]
    top_origin: Option<String>,
}

struct AuthenticatorData {
    counter: u32,
    attested: Option<Attested>,
}

struct Attested {
    credential_id: CredentialId,
    public_key: PublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge([u8; CHALLENGE_BYTES]);

impl Challenge {
    pub fn generate() -> Result<Self, GenerateError> {
        let mut bytes = [0; CHALLENGE_BYTES];
        getrandom::fill(&mut bytes).map_err(GenerateError)?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NotAChallenge> {
        let bytes =
            <[u8; CHALLENGE_BYTES]>::try_from(bytes).map_err(|_| NotAChallenge(bytes.len()))?;
        Ok(Self(bytes))
    }

    #[must_use]
    pub const fn expose(&self) -> &[u8; CHALLENGE_BYTES] {
        &self.0
    }

    #[must_use]
    pub fn to_base64url(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotACredentialId(pub usize);

impl std::fmt::Display for NotACredentialId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "a credential id is 1 to {CREDENTIAL_ID_BYTES_MAX} bytes, where {} were given",
            self.0
        )
    }
}

impl std::error::Error for NotACredentialId {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialId(Box<[u8]>);

impl CredentialId {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NotACredentialId> {
        if (1..=CREDENTIAL_ID_BYTES_MAX).contains(&bytes.len()) {
            Ok(Self(bytes.into()))
        } else {
            Err(NotACredentialId(bytes.len()))
        }
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counter {
    Zero,
    At(std::num::NonZeroU32),
}

impl From<u32> for Counter {
    fn from(counter: u32) -> Self {
        match std::num::NonZeroU32::new(counter) {
            Some(counter) => Self::At(counter),
            None => Self::Zero,
        }
    }
}

impl From<Counter> for u32 {
    fn from(counter: Counter) -> Self {
        match counter {
            Counter::Zero => 0,
            Counter::At(counter) => counter.get(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signed {
    Counter(std::num::NonZeroU32),
    NoCounter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAPublicKey;

impl std::fmt::Display for NotAPublicKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a public key is an ES256 or Ed25519 COSE key and nothing after it")
    }
}

impl std::error::Error for NotAPublicKey {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Key {
    Es256(p256::ecdsa::VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    cose: Box<[u8]>,
    key: Key,
}

impl PublicKey {
    pub fn from_cose(cose: &[u8]) -> Result<Self, NotAPublicKey> {
        let mut reader = crate::cbor::Reader::new(cose);
        let public_key = Self::read(&mut reader).map_err(|_| NotAPublicKey)?;
        if !reader.finished() {
            return Err(NotAPublicKey);
        }
        Ok(public_key)
    }

    fn read(reader: &mut crate::cbor::Reader<'_>) -> Result<Self, Refused> {
        let start = reader.position();
        let count = reader.map_count()?;
        let mut key_type = None;
        let mut algorithm = None;
        let mut curve = None;
        let mut x = None;
        let mut y = None;
        for _ in 0..count {
            let label = reader.integer()?;
            match label {
                COSE_KEY_TYPE => once(&mut key_type, reader.integer()?),
                COSE_ALGORITHM => once(&mut algorithm, reader.integer()?),
                COSE_CURVE => once(&mut curve, reader.integer()?),
                COSE_X => once(&mut x, reader.bytes()?),
                COSE_Y => once(&mut y, reader.bytes()?),
                _ => return Err(Refused::PublicKey),
            }?;
        }
        let es256 = Algorithm::Es256.cose_identifier();
        let ed25519 = Algorithm::Ed25519.cose_identifier();
        let key = match (key_type, algorithm, curve, x, y) {
            (
                Some(COSE_KEY_TYPE_EC2),
                Some(identifier),
                Some(COSE_CURVE_P256),
                Some(x),
                Some(y),
            ) if identifier == es256 => {
                if x.len() != COORDINATE_BYTES || y.len() != COORDINATE_BYTES {
                    return Err(Refused::PublicKey);
                }
                let point = [&[SEC1_UNCOMPRESSED][..], x, y].concat();
                assert_eq!(point.len(), 1 + 2 * COORDINATE_BYTES);
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                    .map_err(|_| Refused::PublicKey)?;
                Key::Es256(key)
            },
            (
                Some(COSE_KEY_TYPE_OKP),
                Some(identifier),
                Some(COSE_CURVE_ED25519),
                Some(x),
                None,
            ) if identifier == ed25519 => {
                let bytes =
                    <&[u8; COORDINATE_BYTES]>::try_from(x).map_err(|_| Refused::PublicKey)?;
                let key = ed25519_dalek::VerifyingKey::from_bytes(bytes)
                    .map_err(|_| Refused::PublicKey)?;
                if key.is_weak() || key.to_edwards().compress().as_bytes() != bytes {
                    return Err(Refused::PublicKey);
                }
                Key::Ed25519(key)
            },
            _ => return Err(Refused::PublicKey),
        };
        Ok(Self { cose: reader.since(start).into(), key })
    }

    #[must_use]
    pub fn cose(&self) -> &[u8] {
        &self.cose
    }

    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        match self.key {
            Key::Es256(_) => Algorithm::Es256,
            Key::Ed25519(_) => Algorithm::Ed25519,
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Refused> {
        match &self.key {
            Key::Es256(key) => {
                let signature =
                    p256::ecdsa::Signature::from_der(signature).map_err(|_| Refused::Signature)?;
                key.verify(message, &signature).map_err(|_| Refused::Signature)
            },
            Key::Ed25519(key) => {
                let bytes = <&[u8; ED25519_SIGNATURE_BYTES]>::try_from(signature)
                    .map_err(|_| Refused::Signature)?;
                let signature = ed25519_dalek::Signature::from_bytes(bytes);
                key.verify_strict(message, &signature).map_err(|_| Refused::Signature)
            },
        }
    }
}

pub struct Registration<'response> {
    pub client_data_json: &'response [u8],
    pub attestation_object: &'response [u8],
}

pub struct Assertion<'response> {
    pub client_data_json: &'response [u8],
    pub authenticator_data: &'response [u8],
    pub signature: &'response [u8],
    pub user_handle: Option<&'response [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub id: CredentialId,
    pub public_key: PublicKey,
    pub counter: Counter,
}

#[cfg(test)]
mod tests {
    type Entry<'entry> = (&'entry str, &'entry dyn Fn(&mut Vec<u8>));

    const ID: &str = "example.com";
    const ORIGIN: &str = "https://admin.example.com";
    const USER: &[u8] = b"the user's handle";
    const BOTH: [crate::Algorithm; 2] = crate::ALGORITHMS;
    const VERIFIED: u8 = crate::USER_PRESENT | crate::USER_VERIFIED;
    const REGISTERING: u8 = VERIFIED | crate::ATTESTED_CREDENTIAL;

    fn relying_party() -> crate::RelyingParty {
        crate::RelyingParty::new(ID, ORIGIN).unwrap()
    }

    fn challenge() -> crate::Challenge {
        crate::Challenge::generate().unwrap()
    }

    fn authenticator(algorithm: crate::Algorithm) -> crate::testing::Authenticator {
        crate::testing::Authenticator::new(algorithm)
    }

    fn register(
        client_data_json: &[u8],
        attestation_object: &[u8],
        challenge: &crate::Challenge,
    ) -> Result<crate::Credential, crate::Refused> {
        let registration = crate::Registration { client_data_json, attestation_object };
        relying_party().verify_registration(challenge, &registration)
    }

    fn registered_with(
        authenticator: &crate::testing::Authenticator,
        flags: u8,
        counter: u32,
        tail: &[u8],
    ) -> Result<crate::Credential, crate::Refused> {
        let challenge = challenge();
        let cose = authenticator.cose_key();
        let mut data = crate::testing::authenticator_data(
            ID,
            flags,
            counter,
            Some((authenticator.credential_id(), &cose)),
        );
        data.extend_from_slice(tail);
        let client_data =
            crate::testing::client_data_json(crate::testing::CREATE, &challenge, ORIGIN);
        register(&client_data, &crate::testing::attestation_object("none", &data), &challenge)
    }

    fn credential(authenticator: &crate::testing::Authenticator) -> crate::Credential {
        let challenge = challenge();
        let response = authenticator.register(&relying_party(), &challenge);
        relying_party().verify_registration(&challenge, &response.registration()).unwrap()
    }

    fn counted(counter: u32) -> crate::Signed {
        crate::Signed::Counter(std::num::NonZeroU32::new(counter).unwrap())
    }

    fn asserted(
        authenticator: &crate::testing::Authenticator,
        credential: &crate::Credential,
        data: &[u8],
        client_data_json: &[u8],
        challenge: &crate::Challenge,
    ) -> Result<crate::Signed, crate::Refused> {
        let signature = authenticator.sign(data, client_data_json);
        let assertion = crate::Assertion {
            client_data_json,
            authenticator_data: data,
            signature: &signature,
            user_handle: None,
        };
        relying_party().verify_assertion(
            challenge,
            USER,
            &credential.public_key,
            credential.counter,
            &assertion,
        )
    }

    #[test]
    fn a_passkey_registers_and_then_signs_in_with_a_counter_that_grows() {
        for algorithm in BOTH {
            let mut authenticator = authenticator(algorithm);
            let challenge = challenge();
            let response = authenticator.register(&relying_party(), &challenge);

            let registered =
                relying_party().verify_registration(&challenge, &response.registration()).unwrap();

            assert_eq!(registered.id.expose(), authenticator.credential_id(), "{algorithm:?}");
            assert_eq!(registered.public_key.algorithm(), algorithm);
            assert_eq!(registered.public_key.cose(), authenticator.cose_key());
            assert_eq!(registered.counter, crate::Counter::Zero);
            let read = crate::PublicKey::from_cose(registered.public_key.cose()).unwrap();
            assert_eq!(read, registered.public_key);
            let mut counter = registered.counter;
            for expected in 1..=3 {
                let challenge = crate::Challenge::generate().unwrap();
                let response = authenticator.assert(&relying_party(), &challenge);
                assert_eq!(response.credential_id, authenticator.credential_id());

                let signed = relying_party().verify_assertion(
                    &challenge,
                    USER,
                    &registered.public_key,
                    counter,
                    &response.assertion(),
                );

                assert_eq!(signed, Ok(counted(expected)), "{algorithm:?}");
                assert_eq!(authenticator.counter(), expected);
                counter = crate::Counter::from(expected);
            }
        }
    }

    #[test]
    fn an_assertion_that_names_a_user_names_the_passkey_s_or_is_refused() {
        for algorithm in BOTH {
            let mut naming_none = authenticator(algorithm);
            let credential = credential(&naming_none);
            let mut naming_it = naming_none.clone().naming(USER);
            let mut naming_another = naming_none.clone().naming(b"another user's handle");
            let mut naming_nothing = naming_none.clone().naming(b"");
            let verify = |response: &crate::testing::AssertionResponse,
                          challenge: &crate::Challenge| {
                relying_party().verify_assertion(
                    challenge,
                    USER,
                    &credential.public_key,
                    crate::Counter::Zero,
                    &response.assertion(),
                )
            };
            let cases = [
                (&mut naming_none, true),
                (&mut naming_it, true),
                (&mut naming_another, false),
                (&mut naming_nothing, false),
            ];
            for (index, (authenticator, accepted)) in cases.into_iter().enumerate() {
                let challenge = challenge();
                let response = authenticator.assert(&relying_party(), &challenge);

                let verified = verify(&response, &challenge);

                if accepted {
                    assert!(verified.is_ok(), "{algorithm:?} {index}");
                } else {
                    assert_eq!(verified, Err(crate::Refused::UserHandle), "{algorithm:?} {index}");
                }
            }
        }
    }

    #[test]
    fn a_signature_or_user_handle_past_its_bound_is_too_long() {
        for algorithm in BOTH {
            let mut real = authenticator(algorithm).naming(USER);
            let credential = credential(&real);
            let challenge = challenge();
            let response = real.assert(&relying_party(), &challenge);
            let verify = |assertion: &crate::Assertion<'_>| {
                relying_party().verify_assertion(
                    &challenge,
                    USER,
                    &credential.public_key,
                    crate::Counter::Zero,
                    assertion,
                )
            };
            let at_most = [0; crate::SIGNATURE_BYTES_MAX];
            let past = [0; crate::SIGNATURE_BYTES_MAX + 1];
            let handle_at_most = [0; crate::USER_HANDLE_BYTES_MAX];
            let handle_past = [0; crate::USER_HANDLE_BYTES_MAX + 1];
            let cases: [(&[u8], &[u8], crate::Refused); 4] = [
                (&at_most, USER, crate::Refused::Signature),
                (&past, USER, crate::Refused::TooLong),
                (&response.signature, &handle_at_most, crate::Refused::UserHandle),
                (&response.signature, &handle_past, crate::Refused::TooLong),
            ];
            for (index, (signature, user_handle, refused)) in cases.into_iter().enumerate() {
                let assertion = crate::Assertion {
                    signature,
                    user_handle: Some(user_handle),
                    ..response.assertion()
                };

                assert_eq!(verify(&assertion), Err(refused), "{algorithm:?} {index}");
            }
        }
    }

    #[test]
    fn a_passkey_with_no_counter_signs_in_at_zero_each_time() {
        for algorithm in BOTH {
            let mut authenticator = crate::testing::Authenticator::without_counter(algorithm);
            let credential = credential(&authenticator);
            for _ in 0..2 {
                let challenge = challenge();
                let response = authenticator.assert(&relying_party(), &challenge);

                let counter = relying_party().verify_assertion(
                    &challenge,
                    USER,
                    &credential.public_key,
                    credential.counter,
                    &response.assertion(),
                );

                assert_eq!(counter, Ok(crate::Signed::NoCounter), "{algorithm:?}");
            }
        }
    }

    #[test]
    fn a_counter_that_does_not_grow_once_it_is_not_zero_is_refused() {
        for algorithm in BOTH {
            let mut authenticator = authenticator(algorithm);
            let credential = credential(&authenticator);
            let mut copy = authenticator.clone();
            let challenge = challenge();
            let response = authenticator.assert(&relying_party(), &challenge);
            let signed = relying_party().verify_assertion(
                &challenge,
                USER,
                &credential.public_key,
                credential.counter,
                &response.assertion(),
            );
            assert_eq!(signed, Ok(counted(1)), "{algorithm:?}");
            let counter = crate::Counter::from(1);
            let challenge = crate::Challenge::generate().unwrap();
            let cloned = copy.assert(&relying_party(), &challenge);

            let refused = relying_party().verify_assertion(
                &challenge,
                USER,
                &credential.public_key,
                counter,
                &cloned.assertion(),
            );

            assert_eq!(refused, Err(crate::Refused::Counter), "{algorithm:?}");
            let stored = crate::Credential { counter: crate::Counter::from(5), ..credential };
            let challenge = crate::Challenge::generate().unwrap();
            for (sent, expected) in [
                (0, Err(crate::Refused::Counter)),
                (4, Err(crate::Refused::Counter)),
                (5, Err(crate::Refused::Counter)),
                (6, Ok(counted(6))),
                (u32::MAX, Ok(counted(u32::MAX))),
            ] {
                let data = crate::testing::authenticator_data(ID, VERIFIED, sent, None);
                let client_data =
                    crate::testing::client_data_json(crate::testing::GET, &challenge, ORIGIN);

                let counter = asserted(&authenticator, &stored, &data, &client_data, &challenge);

                assert_eq!(counter, expected, "{algorithm:?} {sent}");
            }
        }
    }

    #[test]
    fn a_signature_of_another_key_or_over_other_bytes_is_refused() {
        for algorithm in BOTH {
            let mut authenticator = authenticator(algorithm);
            let credential = credential(&authenticator);
            let other = crate::testing::Authenticator::new(algorithm);
            let challenge = challenge();
            let response = authenticator.assert(&relying_party(), &challenge);
            let verify = |assertion: &crate::Assertion<'_>| {
                relying_party().verify_assertion(
                    &challenge,
                    USER,
                    &credential.public_key,
                    credential.counter,
                    assertion,
                )
            };
            let foreign = other.sign(&response.authenticator_data, &response.client_data_json);
            let mut flipped_data = response.authenticator_data.clone();
            flipped_data[36] ^= 0x01;
            let mut flipped_client = response.client_data_json.clone();
            let template = flipped_client.windows(8).position(|word| word == b"template").unwrap();
            flipped_client[template] ^= 0x01;
            let mut flipped_signature = response.signature.clone();
            let last = flipped_signature.len() - 1;
            flipped_signature[last] ^= 0x01;
            let cases: [(&[u8], &[u8], &[u8]); 6] = [
                (&response.client_data_json, &response.authenticator_data, &foreign),
                (&response.client_data_json, &flipped_data, &response.signature),
                (&flipped_client, &response.authenticator_data, &response.signature),
                (&response.client_data_json, &response.authenticator_data, &flipped_signature),
                (&response.client_data_json, &response.authenticator_data, &[]),
                (&response.client_data_json, &response.authenticator_data, &[0; 64]),
            ];
            for (index, (client_data_json, authenticator_data, signature)) in
                cases.into_iter().enumerate()
            {
                let assertion = crate::Assertion {
                    client_data_json,
                    authenticator_data,
                    signature,
                    user_handle: None,
                };

                assert_eq!(
                    verify(&assertion),
                    Err(crate::Refused::Signature),
                    "{algorithm:?} {index}"
                );
            }
            assert!(verify(&response.assertion()).is_ok(), "{algorithm:?}");
        }
    }

    #[test]
    fn an_es256_signature_reads_as_der_and_an_ed25519_one_is_64_bytes() {
        let es256 = authenticator(crate::Algorithm::Es256);
        let ed25519 = authenticator(crate::Algorithm::Ed25519);
        let es256_signature = es256.sign(b"data", b"client");
        let ed25519_signature = ed25519.sign(b"data", b"client");
        let es256_key = credential(&es256).public_key;
        let ed25519_key = credential(&ed25519).public_key;
        let mut message = b"data".to_vec();
        message.extend_from_slice(&<sha2::Sha256 as sha2::Digest>::digest(b"client"));

        assert_eq!(es256_signature[0], 0x30);
        assert_eq!(ed25519_signature.len(), 64);
        assert_eq!(es256_key.verify(&message, &es256_signature), Ok(()));
        assert_eq!(ed25519_key.verify(&message, &ed25519_signature), Ok(()));
        assert_eq!(es256_key.verify(&message, &ed25519_signature), Err(crate::Refused::Signature));
        assert_eq!(ed25519_key.verify(&message, &es256_signature), Err(crate::Refused::Signature));
        let mut longer = ed25519_signature.clone();
        longer.push(0);
        assert_eq!(ed25519_key.verify(&message, &longer), Err(crate::Refused::Signature));
        assert_eq!(
            ed25519_key.verify(&message, &ed25519_signature[..63]),
            Err(crate::Refused::Signature)
        );
    }

    #[test]
    fn the_client_data_names_its_ceremony_challenge_and_origin_and_no_other_frame() {
        let authenticator = authenticator(crate::Algorithm::Es256);
        let challenge = challenge();
        let response = authenticator.register(&relying_party(), &challenge);
        let attestation_object = &response.attestation_object;
        let encoded = challenge.to_base64url();
        let with = |changes: serde_json::Value| {
            let mut client_data = serde_json::json!({
                "type": "webauthn.create",
                "challenge": encoded,
                "origin": ORIGIN,
            });
            for (key, value) in changes.as_object().unwrap() {
                if value.is_null() {
                    client_data.as_object_mut().unwrap().remove(key);
                } else {
                    client_data[key] = value.clone();
                }
            }
            client_data.to_string().into_bytes()
        };
        let other = crate::Challenge::generate().unwrap().to_base64url();
        let field = format!(r#""challenge":"{encoded}""#);
        let duplicate =
            format!(r#"{{"type":"{}",{field},{field},"origin":"{ORIGIN}"}}"#, crate::CREATE);
        let cases = [
            (with(serde_json::json!({"type": "webauthn.get"})), crate::Refused::Ceremony),
            (with(serde_json::json!({"challenge": other})), crate::Refused::Challenge),
            (
                with(serde_json::json!({"challenge": format!("{encoded}=")})),
                crate::Refused::Challenge,
            ),
            (with(serde_json::json!({"origin": "https://example.com"})), crate::Refused::Origin),
            (with(serde_json::json!({"origin": format!("{ORIGIN}:443")})), crate::Refused::Origin),
            (
                with(serde_json::json!({"origin": "http://admin.example.com"})),
                crate::Refused::Origin,
            ),
            (with(serde_json::json!({"crossOrigin": true})), crate::Refused::CrossOrigin),
            (
                with(serde_json::json!({"topOrigin": "https://a.example"})),
                crate::Refused::CrossOrigin,
            ),
            (with(serde_json::json!({"origin": null})), crate::Refused::ClientData),
            (with(serde_json::json!({"challenge": null})), crate::Refused::ClientData),
            (with(serde_json::json!({"type": null})), crate::Refused::ClientData),
            (with(serde_json::json!({"crossOrigin": "no"})), crate::Refused::ClientData),
            (
                serde_json::json!([crate::CREATE, encoded, ORIGIN]).to_string().into_bytes(),
                crate::Refused::ClientData,
            ),
            (duplicate.into_bytes(), crate::Refused::ClientData),
            (b"\xff".to_vec(), crate::Refused::ClientData),
            (Vec::new(), crate::Refused::ClientData),
            (vec![b' '; crate::CLIENT_DATA_BYTES_MAX + 1], crate::Refused::TooLong),
        ];
        for (index, (client_data_json, expected)) in cases.into_iter().enumerate() {
            let refused = register(&client_data_json, attestation_object, &challenge).err();

            assert_eq!(
                refused,
                Some(expected),
                "{index}: {}",
                String::from_utf8_lossy(&client_data_json)
            );
        }
        let plain = with(serde_json::json!({}));
        assert!(register(&plain, attestation_object, &challenge).is_ok());
        let same_frame = with(serde_json::json!({"crossOrigin": false, "extra": [1, {"a": null}]}));
        assert!(register(&same_frame, attestation_object, &challenge).is_ok());
        let mut padded = plain.clone();
        padded.resize(crate::CLIENT_DATA_BYTES_MAX, b' ');
        assert!(register(&padded, attestation_object, &challenge).is_ok());
    }

    #[test]
    fn an_assertion_checks_its_client_data_as_a_registration_does() {
        let mut authenticator = authenticator(crate::Algorithm::Ed25519);
        let credential = credential(&authenticator);
        let challenge = challenge();
        let response = authenticator.assert(&relying_party(), &challenge);
        let data = &response.authenticator_data;
        let cases = [
            (
                crate::testing::client_data_json(crate::testing::CREATE, &challenge, ORIGIN),
                crate::Refused::Ceremony,
            ),
            (
                crate::testing::client_data_json(
                    crate::testing::GET,
                    &crate::Challenge::generate().unwrap(),
                    ORIGIN,
                ),
                crate::Refused::Challenge,
            ),
            (
                crate::testing::client_data_json(
                    crate::testing::GET,
                    &challenge,
                    "https://example.org",
                ),
                crate::Refused::Origin,
            ),
            (b"{}".to_vec(), crate::Refused::ClientData),
            (vec![b' '; crate::CLIENT_DATA_BYTES_MAX + 1], crate::Refused::TooLong),
        ];
        for (index, (client_data_json, expected)) in cases.into_iter().enumerate() {
            let refused =
                asserted(&authenticator, &credential, data, &client_data_json, &challenge);

            assert_eq!(refused, Err(expected), "{index}");
        }
    }

    #[test]
    fn the_authenticator_signs_for_this_relying_party_with_the_user_present_and_verified() {
        for algorithm in BOTH {
            let authenticator = authenticator(algorithm);
            let other_id = |flags| {
                let challenge = challenge();
                let cose = authenticator.cose_key();
                let data = crate::testing::authenticator_data(
                    "admin.example.com",
                    flags,
                    0,
                    Some((authenticator.credential_id(), &cose)),
                );
                let client_data =
                    crate::testing::client_data_json(crate::testing::CREATE, &challenge, ORIGIN);
                register(
                    &client_data,
                    &crate::testing::attestation_object("none", &data),
                    &challenge,
                )
            };
            let backup = crate::BACKUP_ELIGIBLE;
            let backed_up = crate::BACKED_UP;
            let registrations = [
                (REGISTERING, Ok(())),
                (REGISTERING | backup, Ok(())),
                (REGISTERING | backup | backed_up, Ok(())),
                (REGISTERING | 0x02 | 0x20, Ok(())),
                (REGISTERING & !crate::USER_PRESENT, Err(crate::Refused::UserPresent)),
                (REGISTERING & !crate::USER_VERIFIED, Err(crate::Refused::UserVerified)),
                (crate::ATTESTED_CREDENTIAL, Err(crate::Refused::UserPresent)),
                (REGISTERING | backed_up, Err(crate::Refused::BackupState)),
                (VERIFIED, Err(crate::Refused::Malformed)),
            ];
            for (flags, expected) in registrations {
                let registered = registered_with(&authenticator, flags, 0, &[]).map(drop);

                assert_eq!(registered, expected, "{algorithm:?} {flags:#04x}");
            }
            assert_eq!(other_id(REGISTERING).err(), Some(crate::Refused::RelyingPartyId));
            let assertions = [
                (VERIFIED, Ok(counted(1))),
                (VERIFIED | backup | backed_up, Ok(counted(1))),
                (crate::USER_VERIFIED, Err(crate::Refused::UserPresent)),
                (crate::USER_PRESENT, Err(crate::Refused::UserVerified)),
                (VERIFIED | backed_up, Err(crate::Refused::BackupState)),
                (REGISTERING, Err(crate::Refused::Malformed)),
            ];
            for (flags, expected) in assertions {
                let credential = credential(&authenticator);
                let challenge = challenge();
                let data = crate::testing::authenticator_data(ID, flags, 1, None);
                let client_data =
                    crate::testing::client_data_json(crate::testing::GET, &challenge, ORIGIN);
                let counter =
                    asserted(&authenticator, &credential, &data, &client_data, &challenge);

                assert_eq!(counter, expected, "{algorithm:?} {flags:#04x}");
            }
        }
    }

    #[test]
    fn a_registration_carries_a_credential_and_an_assertion_carries_none() {
        let authenticator = authenticator(crate::Algorithm::Es256);
        let challenge = challenge();
        let data = crate::testing::authenticator_data(ID, VERIFIED, 0, None);
        let client_data =
            crate::testing::client_data_json(crate::testing::CREATE, &challenge, ORIGIN);

        let registered =
            register(&client_data, &crate::testing::attestation_object("none", &data), &challenge);

        assert_eq!(registered.err(), Some(crate::Refused::AttestedCredential));
        let credential = credential(&authenticator);
        let cose = authenticator.cose_key();
        let data = crate::testing::authenticator_data(
            ID,
            REGISTERING,
            1,
            Some((authenticator.credential_id(), &cose)),
        );
        let client_data = crate::testing::client_data_json(crate::testing::GET, &challenge, ORIGIN);
        assert_eq!(
            asserted(&authenticator, &credential, &data, &client_data, &challenge),
            Err(crate::Refused::AttestedCredential)
        );
    }

    #[test]
    fn a_credential_id_is_1_to_1023_bytes() {
        let authenticator = authenticator(crate::Algorithm::Es256);
        let cose = authenticator.cose_key();
        let challenge = challenge();
        let client_data =
            crate::testing::client_data_json(crate::testing::CREATE, &challenge, ORIGIN);
        let with_id = |credential_id: &[u8]| {
            let data = crate::testing::authenticator_data(
                ID,
                REGISTERING,
                0,
                Some((credential_id, &cose)),
            );
            register(&client_data, &crate::testing::attestation_object("none", &data), &challenge)
        };

        for length in [1, 16, 1023] {
            let registered = with_id(&vec![7; length]).unwrap();

            assert_eq!(registered.id.expose(), vec![7; length]);
            assert_eq!(registered.id, crate::CredentialId::from_bytes(&vec![7; length]).unwrap());
        }
        for length in [0, 1024] {
            assert_eq!(with_id(&vec![7; length]).err(), Some(crate::Refused::CredentialId));
            assert_eq!(
                crate::CredentialId::from_bytes(&vec![7; length]),
                Err(crate::NotACredentialId(length))
            );
        }
        let mut data = crate::testing::authenticator_data(ID, REGISTERING, 0, None);
        data.extend_from_slice(&[0; crate::AAGUID_BYTES]);
        data.extend_from_slice(&5_u16.to_be_bytes());
        data.extend_from_slice(&[1, 2, 3]);
        let truncated =
            register(&client_data, &crate::testing::attestation_object("none", &data), &challenge);
        assert_eq!(truncated.err(), Some(crate::Refused::Malformed));
        assert_eq!(
            crate::NotACredentialId(0).to_string(),
            "a credential id is 1 to 1023 bytes, where 0 were given"
        );
    }

    #[test]
    fn extensions_after_the_key_are_one_map_of_names_and_nothing_follows_them() {
        let authenticator = authenticator(crate::Algorithm::Ed25519);
        let extensions = {
            let mut out = Vec::new();
            crate::testing::cbor::map(&mut out, 2);
            crate::testing::cbor::text(&mut out, "credProtect");
            crate::testing::cbor::integer(&mut out, 2);
            crate::testing::cbor::text(&mut out, "hmac-secret");
            crate::testing::cbor::head(&mut out, crate::cbor::SIMPLE, crate::cbor::TRUE);
            out
        };
        let with = |flags: u8, tail: &[u8]| {
            registered_with(&authenticator, flags, 0, tail).map(|credential| credential.public_key)
        };

        assert_eq!(
            with(REGISTERING | crate::EXTENSIONS, &extensions).map(|key| key.algorithm()),
            Ok(crate::Algorithm::Ed25519)
        );
        assert_eq!(
            with(REGISTERING | crate::EXTENSIONS, &extensions).map(|key| key.cose().to_vec()),
            Ok(authenticator.cose_key())
        );
        assert_eq!(with(REGISTERING, &extensions).err(), Some(crate::Refused::Malformed));
        assert_eq!(
            with(REGISTERING | crate::EXTENSIONS, &[]).err(),
            Some(crate::Refused::Malformed)
        );
        assert_eq!(with(REGISTERING, &[0]).err(), Some(crate::Refused::Malformed));
        let mut trailing = extensions.clone();
        trailing.push(0);
        assert_eq!(
            with(REGISTERING | crate::EXTENSIONS, &trailing).err(),
            Some(crate::Refused::Malformed)
        );
        let integer_name = {
            let mut out = Vec::new();
            crate::testing::cbor::map(&mut out, 1);
            crate::testing::cbor::integer(&mut out, 1);
            crate::testing::cbor::integer(&mut out, 2);
            out
        };
        assert_eq!(
            with(REGISTERING | crate::EXTENSIONS, &integer_name).err(),
            Some(crate::Refused::Malformed)
        );
        let mut data =
            crate::testing::authenticator_data(ID, VERIFIED | crate::EXTENSIONS, 1, None);
        data.extend_from_slice(&extensions);
        let credential = credential(&authenticator);
        let challenge = challenge();
        let client_data = crate::testing::client_data_json(crate::testing::GET, &challenge, ORIGIN);
        assert_eq!(
            asserted(&authenticator, &credential, &data, &client_data, &challenge),
            Ok(counted(1))
        );
    }

    #[test]
    fn authenticator_data_shorter_than_its_fixed_part_or_too_long_is_refused() {
        let authenticator = authenticator(crate::Algorithm::Es256);
        let credential = credential(&authenticator);
        let challenge = challenge();
        let client_data = crate::testing::client_data_json(crate::testing::GET, &challenge, ORIGIN);
        let full = crate::testing::authenticator_data(ID, VERIFIED, 1, None);
        for length in [0, 32, 33, 36] {
            let refused =
                asserted(&authenticator, &credential, &full[..length], &client_data, &challenge);

            assert_eq!(refused, Err(crate::Refused::Malformed), "{length}");
        }
        let mut long = full.clone();
        long.resize(crate::AUTHENTICATOR_DATA_BYTES_MAX + 1, 0);
        assert_eq!(
            asserted(&authenticator, &credential, &long, &client_data, &challenge),
            Err(crate::Refused::TooLong)
        );
        let mut longest = full.clone();
        longest.resize(crate::AUTHENTICATOR_DATA_BYTES_MAX, 0);
        assert_eq!(
            asserted(&authenticator, &credential, &longest, &client_data, &challenge),
            Err(crate::Refused::Malformed)
        );
    }

    #[test]
    fn the_attestation_is_none_with_an_empty_statement_in_one_map_of_three() {
        let authenticator = authenticator(crate::Algorithm::Es256);
        let challenge = challenge();
        let client_data =
            crate::testing::client_data_json(crate::testing::CREATE, &challenge, ORIGIN);
        let cose = authenticator.cose_key();
        let data = crate::testing::authenticator_data(
            ID,
            REGISTERING,
            0,
            Some((authenticator.credential_id(), &cose)),
        );
        let object = |entries: &[Entry<'_>], count: u64| {
            let mut out = Vec::new();
            crate::testing::cbor::map(&mut out, count);
            for (key, value) in entries {
                crate::testing::cbor::text(&mut out, key);
                value(&mut out);
            }
            out
        };
        let none = |out: &mut Vec<u8>| crate::testing::cbor::text(out, "none");
        let packed = |out: &mut Vec<u8>| crate::testing::cbor::text(out, "packed");
        let empty = |out: &mut Vec<u8>| crate::testing::cbor::map(out, 0);
        let signed = |out: &mut Vec<u8>| {
            crate::testing::cbor::map(out, 1);
            crate::testing::cbor::text(out, "alg");
            crate::testing::cbor::integer(out, -7);
        };
        let bytes = |out: &mut Vec<u8>| crate::testing::cbor::bytes(out, &data);
        let cases: [(Vec<u8>, Result<(), crate::Refused>); 10] = [
            (object(&[("fmt", &none), ("attStmt", &empty), ("authData", &bytes)], 3), Ok(())),
            (object(&[("authData", &bytes), ("fmt", &none), ("attStmt", &empty)], 3), Ok(())),
            (
                object(&[("fmt", &packed), ("attStmt", &empty), ("authData", &bytes)], 3),
                Err(crate::Refused::Attestation),
            ),
            (
                object(&[("fmt", &none), ("attStmt", &signed), ("authData", &bytes)], 3),
                Err(crate::Refused::Attestation),
            ),
            (
                object(&[("fmt", &none), ("fmt", &none), ("authData", &bytes)], 3),
                Err(crate::Refused::Malformed),
            ),
            (object(&[("fmt", &none), ("attStmt", &empty)], 2), Err(crate::Refused::Malformed)),
            (
                object(
                    &[("fmt", &none), ("attStmt", &empty), ("authData", &bytes), ("x", &none)],
                    4,
                ),
                Err(crate::Refused::Malformed),
            ),
            (
                object(&[("fmt", &none), ("attStmt", &empty), ("other", &bytes)], 3),
                Err(crate::Refused::Malformed),
            ),
            (
                object(&[("fmt", &bytes), ("attStmt", &empty), ("authData", &bytes)], 3),
                Err(crate::Refused::Malformed),
            ),
            (
                [object(&[("fmt", &none), ("attStmt", &empty), ("authData", &bytes)], 3), vec![0]]
                    .concat(),
                Err(crate::Refused::Malformed),
            ),
        ];
        for (index, (attestation_object, expected)) in cases.into_iter().enumerate() {
            let registered = register(&client_data, &attestation_object, &challenge).map(drop);

            assert_eq!(registered, expected, "{index}");
        }
        let longest = vec![0; crate::ATTESTATION_OBJECT_BYTES_MAX];
        assert_eq!(
            register(&client_data, &longest, &challenge).err(),
            Some(crate::Refused::Malformed)
        );
        let long = vec![0; crate::ATTESTATION_OBJECT_BYTES_MAX + 1];
        assert_eq!(register(&client_data, &long, &challenge).err(), Some(crate::Refused::TooLong));
    }

    #[test]
    fn a_public_key_is_an_es256_point_on_p256_or_a_strong_ed25519_key_and_nothing_else() {
        let es256 = authenticator(crate::Algorithm::Es256).cose_key();
        let ed25519 = authenticator(crate::Algorithm::Ed25519).cose_key();
        let point = crate::PublicKey::from_cose(&es256).unwrap();
        let crate::Key::Es256(key) = &point.key else { unreachable!() };
        let sec1 = key.to_sec1_point(false);
        let (x, y) = (sec1.x().unwrap().to_vec(), sec1.y().unwrap().to_vec());
        let edwards = crate::PublicKey::from_cose(&ed25519).unwrap();
        let crate::Key::Ed25519(key) = &edwards.key else { unreachable!() };
        let ed_x = key.as_bytes().to_vec();
        let mut off_curve = y.clone();
        off_curve[31] ^= 0x01;
        let mut identity = [0_u8; 32];
        identity[0] = 1;
        let with_extra = |cose: &[u8], count: u8| {
            let mut out = cose.to_vec();
            out[0] = 0xa0 | count;
            crate::testing::cbor::integer(&mut out, -4);
            crate::testing::cbor::bytes(&mut out, &[0; 32]);
            out
        };
        let without_last = |cose: &[u8], head: u8| {
            let mut out = cose[..cose.len() - 35].to_vec();
            out[0] = head;
            out
        };
        let duplicate = {
            let mut out = Vec::new();
            crate::testing::cbor::map(&mut out, 5);
            for (label, value) in [(1, 1), (3, -8), (-1, 6), (1, 1)] {
                crate::testing::cbor::integer(&mut out, label);
                crate::testing::cbor::integer(&mut out, value);
            }
            crate::testing::cbor::integer(&mut out, -2);
            crate::testing::cbor::bytes(&mut out, &ed_x);
            out
        };
        let refused = [
            (crate::testing::ec2_key(-257, 1, &x, &y), crate::Refused::PublicKey),
            (crate::testing::ec2_key(-8, 1, &x, &y), crate::Refused::PublicKey),
            (crate::testing::ec2_key(-7, 2, &x, &y), crate::Refused::PublicKey),
            (crate::testing::ec2_key(-7, 1, &x, &off_curve), crate::Refused::PublicKey),
            (crate::testing::ec2_key(-7, 1, &x[..31], &y), crate::Refused::PublicKey),
            (
                crate::testing::ec2_key(-7, 1, &x, &[y.clone(), vec![0]].concat()),
                crate::Refused::PublicKey,
            ),
            (crate::testing::okp_key(-7, 6, &ed_x), crate::Refused::PublicKey),
            (crate::testing::okp_key(-8, 1, &ed_x), crate::Refused::PublicKey),
            (crate::testing::okp_key(-19, 6, &ed_x), crate::Refused::PublicKey),
            (crate::testing::okp_key(-8, 6, &identity), crate::Refused::PublicKey),
            (crate::testing::okp_key(-8, 6, &[0xff; 32]), crate::Refused::PublicKey),
            (crate::testing::okp_key(-8, 6, &ed_x[..31]), crate::Refused::PublicKey),
            (with_extra(&ed25519, 5), crate::Refused::PublicKey),
            (with_extra(&es256, 6), crate::Refused::PublicKey),
            (without_last(&es256, 0xa4), crate::Refused::PublicKey),
            (without_last(&ed25519, 0xa3), crate::Refused::PublicKey),
            (duplicate, crate::Refused::Malformed),
            (es256[..es256.len() - 1].to_vec(), crate::Refused::Malformed),
            ([ed25519.clone(), vec![0]].concat(), crate::Refused::Malformed),
            (vec![0x80], crate::Refused::Malformed),
            (Vec::new(), crate::Refused::Malformed),
        ];
        let challenge = challenge();
        let client_data =
            crate::testing::client_data_json(crate::testing::CREATE, &challenge, ORIGIN);
        let registered = |cose: &[u8]| {
            let credential_id = [7_u8; 16];
            let data = crate::testing::authenticator_data(
                ID,
                REGISTERING,
                0,
                Some((&credential_id, cose)),
            );
            register(&client_data, &crate::testing::attestation_object("none", &data), &challenge)
        };
        for (index, (cose, expected)) in refused.into_iter().enumerate() {
            assert_eq!(crate::PublicKey::from_cose(&cose), Err(crate::NotAPublicKey), "{index}");
            assert_eq!(registered(&cose).err(), Some(expected), "{index}");
        }
        assert_eq!(registered(&es256).map(|credential| credential.public_key), Ok(point.clone()));
        let mut shuffled = Vec::new();
        crate::testing::cbor::map(&mut shuffled, 5);
        crate::testing::cbor::integer(&mut shuffled, -3);
        crate::testing::cbor::bytes(&mut shuffled, &y);
        crate::testing::cbor::integer(&mut shuffled, -2);
        crate::testing::cbor::bytes(&mut shuffled, &x);
        for (label, value) in [(-1, 1), (3, -7), (1, 2)] {
            crate::testing::cbor::integer(&mut shuffled, label);
            crate::testing::cbor::integer(&mut shuffled, value);
        }
        assert_eq!(crate::PublicKey::from_cose(&shuffled).map(|key| key.key), Ok(point.key));
        assert_eq!(edwards.algorithm(), crate::Algorithm::Ed25519);
    }

    #[test]
    fn a_relying_party_is_a_host_and_an_origin_on_it_or_under_it() {
        let longest_label_origin = format!("https://{}.example.com", "a".repeat(63));
        let accepted = [
            ("example.com", "https://example.com"),
            ("example.com", "https://admin.example.com"),
            ("example.com", "https://a.b.example.com:8443"),
            ("example.com", "https://example.com:1"),
            ("example.com", "https://example.com:65535"),
            ("localhost", "http://localhost:3000"),
            ("localhost", "https://localhost"),
            ("localhost", "https://localhost:80"),
            ("localhost", "http://localhost:443"),
            ("example.com", "https://example.com:80"),
            ("1.example.com", "https://1.example.com"),
            ("a-b.c1", "https://x.a-b.c1"),
            ("example.com", longest_label_origin.as_str()),
        ];
        for (id, origin) in accepted {
            let relying_party = crate::RelyingParty::new(id, origin).unwrap();

            assert_eq!(relying_party.id(), id);
            assert_eq!(relying_party.origin(), origin);
            assert_eq!(
                relying_party.id_hash,
                <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(id))
            );
        }
        let long_label = "a".repeat(64);
        let long_host = format!("{}.com", "a.".repeat(125));
        let longest_host = format!("{}com", "a.".repeat(125));
        assert_eq!(longest_host.len(), 253);
        assert!(
            crate::RelyingParty::new(&longest_host, &format!("https://{longest_host}:65535"))
                .is_ok()
        );
        let refused = [
            ("example.com", "https://notexample.com"),
            ("example.com", "https://example.com.evil"),
            ("example.com", "https://example.org"),
            ("admin.example.com", "https://example.com"),
            ("example.com", "http://example.com"),
            ("example.com", "example.com"),
            ("example.com", "https://example.com/"),
            ("example.com", "https://example.com:"),
            ("example.com", "https://example.com:0"),
            ("example.com", "https://example.com:08443"),
            ("example.com", "https://example.com:65536"),
            ("example.com", "https://example.com:123456"),
            ("example.com", "https://example.com:+443"),
            ("example.com", "https://example.com:443:443"),
            ("example.com", "https://user@example.com"),
            ("example.com", "https://Example.com"),
            ("example.com", "https://.example.com"),
            ("example.com", "https://a..example.com"),
            ("example.com", "https://-a.example.com"),
            ("example.com", "https://a-.example.com"),
            ("example.com", "https://a_b.example.com"),
            ("example.com", ""),
            ("Example.com", "https://Example.com"),
            ("", "https://example.com"),
            (".com", "https://a.com"),
            ("example.com.", "https://example.com."),
            ("ex ample.com", "https://ex ample.com"),
            ("exämple.com", "https://exämple.com"),
            ("localhost", "http://localhost.evil"),
            ("example.com", "https://example.com:443"),
            ("example.com", "https://admin.example.com:443"),
            ("localhost", "http://localhost:80"),
            ("com", "https://com"),
            ("internal", "https://admin.internal"),
            ("127.0.0.1", "https://127.0.0.1"),
            ("example.123", "https://example.123"),
            ("localhost", "ftp://localhost"),
            ("example.com", "http://localhost"),
            (&long_label, &format!("https://{long_label}")),
            (&long_host, &format!("https://{long_host}")),
            ("a.com", &format!("https://{longest_host}:65535x")),
        ];
        for (id, origin) in refused {
            assert_eq!(
                crate::RelyingParty::new(id, origin),
                Err(crate::NotARelyingParty),
                "{id} {origin}"
            );
        }
        assert_eq!(crate::ORIGIN_BYTES_MAX, "https://".len() + 253 + ":65535".len());
        assert!(
            crate::RelyingParty::new("a.com", &format!("https://{longest_host}:65535")).is_ok()
        );
    }

    #[test]
    fn a_challenge_is_32_random_bytes_sent_as_base64url_without_padding() {
        let first = crate::Challenge::generate().unwrap();
        let second = crate::Challenge::generate().unwrap();

        assert_ne!(first, second);
        assert_eq!(first.to_base64url().len(), 43);
        let known = crate::Challenge::from_bytes(&[0xfb; 32]).unwrap();
        assert_eq!(known.expose(), &[0xfb; 32]);
        assert_eq!(known.to_base64url(), format!("{}-_s", "-_v7".repeat(10)));
        for length in [0, 31, 33] {
            assert_eq!(
                crate::Challenge::from_bytes(&vec![0; length]),
                Err(crate::NotAChallenge(length))
            );
        }
        assert_eq!(
            crate::NotAChallenge(31).to_string(),
            "a challenge is 32 bytes, where 31 were given"
        );
    }

    #[test]
    fn a_counter_of_zero_is_zero_and_reads_back_and_the_algorithms_are_cose_s_es256_and_eddsa() {
        assert_eq!(u32::from(crate::Counter::from(7)), 7);
        assert_eq!(crate::Counter::from(0), crate::Counter::Zero);
        assert_eq!(u32::from(crate::Counter::Zero), 0);
        assert_eq!(crate::Algorithm::Es256.cose_identifier(), -7);
        assert_eq!(crate::Algorithm::Ed25519.cose_identifier(), -8);
        assert_eq!(crate::ALGORITHMS, [crate::Algorithm::Es256, crate::Algorithm::Ed25519]);
    }

    #[test]
    fn each_refusal_says_what_was_refused() {
        let messages = [
            (crate::Refused::TooLong, "a part of the response is longer than the crate reads"),
            (
                crate::Refused::Counter,
                "the signature counter didn't grow, so the passkey may be cloned",
            ),
            (crate::Refused::UserHandle, "the assertion names another user than the passkey's"),
            (
                crate::Refused::AttestedCredential,
                "the authenticator's data has no credential to register, or one to sign in",
            ),
        ];
        for (refused, message) in messages {
            assert_eq!(refused.to_string(), message);
        }
        assert!(crate::NotARelyingParty.to_string().starts_with("a relying party ID is"));
        assert_eq!(
            crate::NotAPublicKey.to_string(),
            "a public key is an ES256 or Ed25519 COSE key and nothing after it"
        );
    }
}
