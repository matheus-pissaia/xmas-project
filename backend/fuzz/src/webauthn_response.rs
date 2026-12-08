use ed25519_dalek::Signer as _;
use sha2::Digest as _;

pub const RELYING_PARTY_ID: &str = "example.com";
pub const ORIGIN: &str = "https://example.com";
pub const FLAGS_OFFSET: usize = 32;
pub const COUNTER_OFFSET: usize = 33;
pub const COUNTER_BYTES: usize = 4;
pub const HEADER_BYTES: usize = COUNTER_OFFSET + COUNTER_BYTES;
pub const AAGUID_BYTES: usize = 16;
pub const CREDENTIAL_ID_LENGTH_OFFSET: usize = HEADER_BYTES + AAGUID_BYTES;
pub const CREDENTIAL_ID_LENGTH_BYTES: usize = 2;
pub const CREDENTIAL_ID_OFFSET: usize = CREDENTIAL_ID_LENGTH_OFFSET + CREDENTIAL_ID_LENGTH_BYTES;
const SEED: [u8; 32] = [0x5a; 32];
const EXTENSIONS_MAX: usize = 20;

const _: () = assert!(HEADER_BYTES == 37);
const _: () = assert!(CREDENTIAL_ID_OFFSET == 55);
const _: () = assert!(EXTENSIONS_MAX == 20);
const _: () = assert!(webauthn::cbor::ITEMS_MAX < 20);
const _: () = assert!(webauthn::CREDENTIAL_ID_BYTES_MAX <= 65_535);

static RELYING_PARTY: std::sync::LazyLock<webauthn::RelyingParty> =
    std::sync::LazyLock::new(|| {
        webauthn::RelyingParty::new(RELYING_PARTY_ID, ORIGIN)
            .unwrap_or_else(|error| unreachable!("{RELYING_PARTY_ID} at {ORIGIN}: {error}"))
    });

static ES256_SIGNING_KEY: std::sync::LazyLock<p256::ecdsa::SigningKey> =
    std::sync::LazyLock::new(|| {
        p256::ecdsa::SigningKey::from_slice(&SEED)
            .unwrap_or_else(|error| unreachable!("the seed is a P-256 scalar: {error}"))
    });

static ED25519_SIGNING_KEY: std::sync::LazyLock<ed25519_dalek::SigningKey> =
    std::sync::LazyLock::new(|| ed25519_dalek::SigningKey::from_bytes(&SEED));

static ES256_COSE: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
    let point = ES256_SIGNING_KEY.verifying_key().to_sec1_point(false);
    let x = point.x().unwrap_or_else(|| unreachable!("an uncompressed point"));
    let y = point.y().unwrap_or_else(|| unreachable!("an uncompressed point"));
    webauthn::testing::ec2_key(webauthn::Algorithm::Es256.cose_identifier(), 1, x, y)
});

static ED25519_COSE: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
    webauthn::testing::okp_key(
        webauthn::Algorithm::Ed25519.cose_identifier(),
        6,
        ED25519_SIGNING_KEY.verifying_key().as_bytes(),
    )
});

static ES256_PUBLIC_KEY: std::sync::LazyLock<webauthn::PublicKey> =
    std::sync::LazyLock::new(|| {
        webauthn::PublicKey::from_cose(&ES256_COSE)
            .unwrap_or_else(|error| unreachable!("Es256: {error}"))
    });

static ED25519_PUBLIC_KEY: std::sync::LazyLock<webauthn::PublicKey> =
    std::sync::LazyLock::new(|| {
        webauthn::PublicKey::from_cose(&ED25519_COSE)
            .unwrap_or_else(|error| unreachable!("Ed25519: {error}"))
    });

pub fn relying_party() -> &'static webauthn::RelyingParty {
    &RELYING_PARTY
}

pub struct Encoded {
    pub bytes: Vec<u8>,
    pub valid: bool,
}

#[derive(Debug, arbitrary::Arbitrary)]
pub enum Ceremony<'text> {
    Create,
    Get,
    Other(&'text str),
}

#[derive(Debug, arbitrary::Arbitrary)]
pub enum ClientData<'bytes> {
    Built {
        ceremony: Ceremony<'bytes>,
        challenge: Option<[u8; webauthn::CHALLENGE_BYTES]>,
        origin: Option<&'bytes str>,
        cross_origin: Option<bool>,
        top_origin: Option<&'bytes str>,
    },
    Raw(&'bytes [u8]),
}

impl ClientData<'_> {
    pub fn encode(&self, expected: &str, challenge: &webauthn::Challenge) -> Encoded {
        match self {
            Self::Raw(bytes) => Encoded { bytes: bytes.to_vec(), valid: false },
            Self::Built { ceremony, challenge: other, origin, cross_origin, top_origin } => {
                let ceremony = match ceremony {
                    Ceremony::Create => webauthn::testing::CREATE,
                    Ceremony::Get => webauthn::testing::GET,
                    Ceremony::Other(text) => text,
                };
                let encoded_challenge = other.map_or_else(
                    || challenge.to_base64url(),
                    |bytes| {
                        webauthn::Challenge::from_bytes(&bytes)
                            .unwrap_or_else(|error| unreachable!("{error}"))
                            .to_base64url()
                    },
                );
                let mut fields = serde_json::Map::new();
                fields.insert("type".to_owned(), ceremony.into());
                fields.insert("challenge".to_owned(), encoded_challenge.into());
                fields.insert("origin".to_owned(), origin.unwrap_or(ORIGIN).into());
                if let Some(cross_origin) = cross_origin {
                    fields.insert("crossOrigin".to_owned(), (*cross_origin).into());
                }
                if let Some(top_origin) = top_origin {
                    fields.insert("topOrigin".to_owned(), (*top_origin).into());
                }
                let bytes = serde_json::Value::Object(fields).to_string().into_bytes();
                let valid = ceremony == expected
                    && other.is_none_or(|bytes| bytes == *challenge.expose())
                    && origin.is_none_or(|origin| origin == ORIGIN)
                    && *cross_origin != Some(true)
                    && top_origin.is_none()
                    && bytes.len() <= webauthn::CLIENT_DATA_BYTES_MAX;
                Encoded { bytes, valid }
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Algorithm(webauthn::Algorithm);

impl<'bytes> arbitrary::Arbitrary<'bytes> for Algorithm {
    fn arbitrary(unstructured: &mut arbitrary::Unstructured<'bytes>) -> arbitrary::Result<Self> {
        unstructured.choose(&webauthn::ALGORITHMS).copied().map(Self)
    }
}

impl Algorithm {
    pub fn cose(self) -> &'static [u8] {
        match self.0 {
            webauthn::Algorithm::Es256 => &ES256_COSE,
            webauthn::Algorithm::Ed25519 => &ED25519_COSE,
        }
    }

    pub fn public_key(self) -> &'static webauthn::PublicKey {
        match self.0 {
            webauthn::Algorithm::Es256 => &ES256_PUBLIC_KEY,
            webauthn::Algorithm::Ed25519 => &ED25519_PUBLIC_KEY,
        }
    }

    pub fn sign(self, authenticator_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
        let mut signed = authenticator_data.to_vec();
        signed.extend_from_slice(&sha2::Sha256::digest(client_data_json));
        let signature = match self.0 {
            webauthn::Algorithm::Es256 => {
                let signature: p256::ecdsa::Signature = ES256_SIGNING_KEY.sign(&signed);
                signature.to_der().as_bytes().to_vec()
            },
            webauthn::Algorithm::Ed25519 => {
                let bytes = ED25519_SIGNING_KEY.sign(&signed).to_bytes().to_vec();
                assert_eq!(bytes.len(), ed25519_dalek::SIGNATURE_LENGTH);
                bytes
            },
        };
        assert_ne!(signature, [0_u8; 0]);
        signature
    }
}

#[derive(Debug, arbitrary::Arbitrary)]
pub enum Key<'bytes> {
    Of(Algorithm),
    Ec2 { algorithm: i64, curve: i64, x: &'bytes [u8], y: &'bytes [u8] },
    Okp { algorithm: i64, curve: i64, x: &'bytes [u8] },
    Raw(&'bytes [u8]),
}

impl Key<'_> {
    fn cose(&self) -> Vec<u8> {
        match self {
            Self::Of(algorithm) => algorithm.cose().to_vec(),
            Self::Ec2 { algorithm, curve, x, y } => {
                webauthn::testing::ec2_key(*algorithm, *curve, x, y)
            },
            Self::Okp { algorithm, curve, x } => webauthn::testing::okp_key(*algorithm, *curve, x),
            Self::Raw(bytes) => bytes.to_vec(),
        }
    }
}

#[derive(Debug, arbitrary::Arbitrary)]
pub enum Attested<'bytes> {
    Framed {
        aaguid: [u8; AAGUID_BYTES],
        credential_id: &'bytes [u8],
        key: Key<'bytes>,
    },
    Misframed {
        aaguid: [u8; AAGUID_BYTES],
        length: u16,
        credential_id: &'bytes [u8],
        key: Key<'bytes>,
    },
}

impl Attested<'_> {
    pub fn valid(&self) -> bool {
        matches!(
            self,
            Self::Framed { credential_id, key: Key::Of(_), .. }
                if (1..=webauthn::CREDENTIAL_ID_BYTES_MAX).contains(&credential_id.len())
        )
    }
}

#[derive(Debug, arbitrary::Arbitrary)]
pub enum Extension<'bytes> {
    Integer(i64),
    Bool(bool),
    Bytes(&'bytes [u8]),
    Text(&'bytes str),
    Raw(&'bytes [u8]),
}

#[derive(Debug, arbitrary::Arbitrary)]
pub struct AuthenticatorData<'bytes> {
    other_relying_party: Option<&'bytes str>,
    pub flags: u8,
    pub counter: u32,
    pub attested: Option<Attested<'bytes>>,
    extensions: Option<Vec<(&'bytes str, Extension<'bytes>)>>,
    trailing: &'bytes [u8],
}

impl AuthenticatorData<'_> {
    pub fn encode(&self) -> Encoded {
        let mut bytes = webauthn::testing::authenticator_data(
            self.other_relying_party.unwrap_or(RELYING_PARTY_ID),
            self.flags,
            self.counter,
            None,
        );
        if let Some(attested) = &self.attested {
            let (aaguid, length, credential_id, key) = match attested {
                Attested::Framed { aaguid, credential_id, key } => {
                    let length = u16::try_from(credential_id.len()).unwrap_or(u16::MAX);
                    (aaguid, length, *credential_id, key)
                },
                Attested::Misframed { aaguid, length, credential_id, key } => {
                    (aaguid, *length, *credential_id, key)
                },
            };
            bytes.extend_from_slice(aaguid);
            bytes.extend_from_slice(&length.to_be_bytes());
            bytes.extend_from_slice(credential_id);
            bytes.extend_from_slice(&key.cose());
        }
        if let Some(extensions) = &self.extensions {
            let count = u64::try_from(extensions.len())
                .unwrap_or_else(|error| unreachable!("usize fits in u64: {error}"));
            webauthn::testing::cbor::map(&mut bytes, count);
            for (name, value) in extensions.iter().take(EXTENSIONS_MAX) {
                webauthn::testing::cbor::text(&mut bytes, name);
                match value {
                    Extension::Integer(integer) => {
                        webauthn::testing::cbor::integer(&mut bytes, *integer);
                    },
                    Extension::Bool(flag) => webauthn::testing::cbor::head(
                        &mut bytes,
                        webauthn::cbor::SIMPLE,
                        if *flag { webauthn::cbor::TRUE } else { webauthn::cbor::FALSE },
                    ),
                    Extension::Bytes(raw) => webauthn::testing::cbor::bytes(&mut bytes, raw),
                    Extension::Text(text) => webauthn::testing::cbor::text(&mut bytes, text),
                    Extension::Raw(raw) => bytes.extend_from_slice(raw),
                }
            }
        }
        bytes.extend_from_slice(self.trailing);
        assert!(bytes.len() >= HEADER_BYTES);
        let flags = self.flags;
        let present = flags & webauthn::testing::USER_PRESENT != 0;
        let verified = flags & webauthn::testing::USER_VERIFIED != 0;
        let backup = flags & webauthn::testing::BACKED_UP == 0
            || flags & webauthn::testing::BACKUP_ELIGIBLE != 0;
        let attested = (flags & webauthn::testing::ATTESTED_CREDENTIAL != 0)
            == self.attested.is_some()
            && self.attested.as_ref().is_none_or(Attested::valid);
        let extensions = (flags & webauthn::testing::EXTENSIONS != 0) == self.extensions.is_some()
            && self.extensions.as_ref().is_none_or(|extensions| {
                u64::try_from(extensions.len())
                    .is_ok_and(|count| count <= webauthn::cbor::ITEMS_MAX)
                    && extensions.iter().all(|(_, value)| !matches!(value, Extension::Raw(_)))
            });
        let valid = self.other_relying_party.is_none_or(|id| id == RELYING_PARTY_ID)
            && present
            && verified
            && backup
            && attested
            && extensions
            && self.trailing.is_empty()
            && bytes.len() <= webauthn::AUTHENTICATOR_DATA_BYTES_MAX;
        Encoded { bytes, valid }
    }
}

pub fn signs_client_data(json: &[u8], ceremony: &str, challenge: &webauthn::Challenge) -> bool {
    let Ok(serde_json::Value::Object(fields)) = serde_json::from_slice(json) else {
        return false;
    };
    let text = |name: &str| fields.get(name).and_then(serde_json::Value::as_str);
    json.len() <= webauthn::CLIENT_DATA_BYTES_MAX
        && text("type") == Some(ceremony)
        && text("challenge") == Some(challenge.to_base64url().as_str())
        && text("origin") == Some(ORIGIN)
        && fields.get("crossOrigin").is_none_or(|cross| {
            matches!(cross, serde_json::Value::Bool(false) | serde_json::Value::Null)
        })
        && fields.get("topOrigin").is_none_or(serde_json::Value::is_null)
}

pub fn signs_for_a_present_verified_user(authenticator_data: &[u8]) -> bool {
    let Some((hash, rest)) = authenticator_data.split_first_chunk::<32>() else {
        return false;
    };
    let Some(&flags) = rest.first() else {
        return false;
    };
    *hash == <[u8; 32]>::from(sha2::Sha256::digest(RELYING_PARTY_ID))
        && flags & webauthn::testing::USER_PRESENT != 0
        && flags & webauthn::testing::USER_VERIFIED != 0
        && (flags & webauthn::testing::BACKED_UP == 0
            || flags & webauthn::testing::BACKUP_ELIGIBLE != 0)
}
