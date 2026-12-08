use ed25519_dalek::Signer as _;
use sha2::Digest as _;

pub const USER_PRESENT: u8 = crate::USER_PRESENT;
pub const USER_VERIFIED: u8 = crate::USER_VERIFIED;
pub const BACKUP_ELIGIBLE: u8 = crate::BACKUP_ELIGIBLE;
pub const BACKED_UP: u8 = crate::BACKED_UP;
pub const ATTESTED_CREDENTIAL: u8 = crate::ATTESTED_CREDENTIAL;
pub const EXTENSIONS: u8 = crate::EXTENSIONS;
pub const SIGNED_IN: u8 = 0x05;
pub const REGISTERED: u8 = 0x45;
pub const CREATE: &str = crate::CREATE;
pub const GET: &str = crate::GET;

const CREDENTIAL_ID_BYTES: usize = 16;
const _: () = assert!(SIGNED_IN == USER_PRESENT | USER_VERIFIED);
const _: () = assert!(REGISTERED == SIGNED_IN | ATTESTED_CREDENTIAL);
const KEY_ATTEMPTS_MAX: usize = 8;

pub mod cbor {
    pub fn head(out: &mut Vec<u8>, major: u8, argument: u64) {
        assert!(major <= crate::cbor::SIMPLE, "{major}: a major type is 3 bits");
        let major = major << 5;
        if let Ok(inline) = u8::try_from(argument)
            && inline <= crate::cbor::INLINE_MAX
        {
            out.push(major + inline);
        } else if let Ok(byte) = u8::try_from(argument) {
            out.extend_from_slice(&[major + crate::cbor::ONE_BYTE, byte]);
        } else if let Ok(short) = u16::try_from(argument) {
            out.push(major + crate::cbor::TWO_BYTES);
            out.extend_from_slice(&short.to_be_bytes());
        } else if let Ok(word) = u32::try_from(argument) {
            out.push(major + crate::cbor::FOUR_BYTES);
            out.extend_from_slice(&word.to_be_bytes());
        } else {
            out.push(major + crate::cbor::EIGHT_BYTES);
            out.extend_from_slice(&argument.to_be_bytes());
        }
    }

    pub fn integer(out: &mut Vec<u8>, value: i64) {
        match u64::try_from(value) {
            Ok(unsigned) => head(out, crate::cbor::UNSIGNED, unsigned),
            Err(_) => head(out, crate::cbor::NEGATIVE, (-1 - value).unsigned_abs()),
        }
    }

    pub fn bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        head(
            out,
            crate::cbor::BYTES,
            u64::try_from(bytes.len()).unwrap_or_else(|_| unreachable!()),
        );
        out.extend_from_slice(bytes);
    }

    pub fn text(out: &mut Vec<u8>, text: &str) {
        head(out, crate::cbor::TEXT, u64::try_from(text.len()).unwrap_or_else(|_| unreachable!()));
        out.extend_from_slice(text.as_bytes());
    }

    pub fn map(out: &mut Vec<u8>, count: u64) {
        head(out, crate::cbor::MAP, count);
    }
}

#[must_use]
pub fn client_data_json(ceremony: &str, challenge: &crate::Challenge, origin: &str) -> Vec<u8> {
    serde_json::json!({
        "type": ceremony,
        "challenge": challenge.to_base64url(),
        "origin": origin,
        "crossOrigin": false,
        "other_keys_can_be_added_here": "do not compare clientDataJSON against a template",
    })
    .to_string()
    .into_bytes()
}

#[must_use]
pub fn authenticator_data(
    relying_party_id: &str,
    flags: u8,
    counter: u32,
    attested: Option<(&[u8], &[u8])>,
) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&sha2::Sha256::digest(relying_party_id.as_bytes()));
    data.push(flags);
    data.extend_from_slice(&counter.to_be_bytes());
    if let Some((credential_id, cose)) = attested {
        data.extend_from_slice(&[0; crate::AAGUID_BYTES]);
        let length = u16::try_from(credential_id.len()).unwrap_or_else(|_| unreachable!());
        data.extend_from_slice(&length.to_be_bytes());
        data.extend_from_slice(credential_id);
        data.extend_from_slice(cose);
    }
    data
}

#[must_use]
pub fn attestation_object(format: &str, authenticator_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor::map(&mut out, 3);
    cbor::text(&mut out, "fmt");
    cbor::text(&mut out, format);
    cbor::text(&mut out, "attStmt");
    cbor::map(&mut out, 0);
    cbor::text(&mut out, "authData");
    cbor::bytes(&mut out, authenticator_data);
    out
}

#[must_use]
pub fn ec2_key(algorithm: i64, curve: i64, x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor::map(&mut out, 5);
    cbor::integer(&mut out, crate::COSE_KEY_TYPE);
    cbor::integer(&mut out, crate::COSE_KEY_TYPE_EC2);
    cbor::integer(&mut out, crate::COSE_ALGORITHM);
    cbor::integer(&mut out, algorithm);
    cbor::integer(&mut out, crate::COSE_CURVE);
    cbor::integer(&mut out, curve);
    cbor::integer(&mut out, crate::COSE_X);
    cbor::bytes(&mut out, x);
    cbor::integer(&mut out, crate::COSE_Y);
    cbor::bytes(&mut out, y);
    out
}

#[must_use]
pub fn okp_key(algorithm: i64, curve: i64, x: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor::map(&mut out, 4);
    cbor::integer(&mut out, crate::COSE_KEY_TYPE);
    cbor::integer(&mut out, crate::COSE_KEY_TYPE_OKP);
    cbor::integer(&mut out, crate::COSE_ALGORITHM);
    cbor::integer(&mut out, algorithm);
    cbor::integer(&mut out, crate::COSE_CURVE);
    cbor::integer(&mut out, curve);
    cbor::integer(&mut out, crate::COSE_X);
    cbor::bytes(&mut out, x);
    out
}

#[derive(Clone)]
enum SigningKey {
    Es256(p256::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

#[derive(Clone)]
pub struct Authenticator {
    key: SigningKey,
    credential_id: Vec<u8>,
    counter: u32,
    has_counter: bool,
    user_handle: Option<Vec<u8>>,
}

pub struct RegistrationResponse {
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

impl RegistrationResponse {
    #[must_use]
    pub fn registration(&self) -> crate::Registration<'_> {
        crate::Registration {
            client_data_json: &self.client_data_json,
            attestation_object: &self.attestation_object,
        }
    }
}

pub struct AssertionResponse {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
}

impl AssertionResponse {
    #[must_use]
    pub fn assertion(&self) -> crate::Assertion<'_> {
        crate::Assertion {
            client_data_json: &self.client_data_json,
            authenticator_data: &self.authenticator_data,
            signature: &self.signature,
            user_handle: self.user_handle.as_deref(),
        }
    }
}

impl Authenticator {
    #[must_use]
    pub fn new(algorithm: crate::Algorithm) -> Self {
        let key = match algorithm {
            crate::Algorithm::Es256 => 'key: {
                for _ in 0..KEY_ATTEMPTS_MAX {
                    if let Ok(key) = p256::ecdsa::SigningKey::from_slice(&random::<32>()) {
                        break 'key SigningKey::Es256(key);
                    }
                }
                unreachable!("{KEY_ATTEMPTS_MAX} random scalars were all out of P-256's order")
            },
            crate::Algorithm::Ed25519 => {
                SigningKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&random()))
            },
        };
        let credential_id = random::<CREDENTIAL_ID_BYTES>().to_vec();
        Self { key, credential_id, counter: 0, has_counter: true, user_handle: None }
    }

    #[must_use]
    pub fn without_counter(algorithm: crate::Algorithm) -> Self {
        Self { has_counter: false, ..Self::new(algorithm) }
    }

    #[must_use]
    pub fn naming(self, user_handle: &[u8]) -> Self {
        Self { user_handle: Some(user_handle.to_vec()), ..self }
    }

    #[must_use]
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    #[must_use]
    pub const fn counter(&self) -> u32 {
        self.counter
    }

    #[must_use]
    pub fn cose_key(&self) -> Vec<u8> {
        match &self.key {
            SigningKey::Es256(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                let x = point.x().unwrap_or_else(|| unreachable!("an uncompressed point"));
                let y = point.y().unwrap_or_else(|| unreachable!("an uncompressed point"));
                ec2_key(crate::Algorithm::Es256.cose_identifier(), crate::COSE_CURVE_P256, x, y)
            },
            SigningKey::Ed25519(key) => okp_key(
                crate::Algorithm::Ed25519.cose_identifier(),
                crate::COSE_CURVE_ED25519,
                key.verifying_key().as_bytes(),
            ),
        }
    }

    #[must_use]
    pub fn sign(&self, authenticator_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
        let mut signed = authenticator_data.to_vec();
        signed.extend_from_slice(&sha2::Sha256::digest(client_data_json));
        match &self.key {
            SigningKey::Es256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(&signed);
                signature.to_der().as_bytes().to_vec()
            },
            SigningKey::Ed25519(key) => key.sign(&signed).to_bytes().to_vec(),
        }
    }

    #[must_use]
    pub fn register(
        &self,
        relying_party: &crate::RelyingParty,
        challenge: &crate::Challenge,
    ) -> RegistrationResponse {
        let cose = self.cose_key();
        let data = authenticator_data(
            relying_party.id(),
            REGISTERED,
            self.counter,
            Some((&self.credential_id, &cose)),
        );
        RegistrationResponse {
            client_data_json: client_data_json(CREATE, challenge, relying_party.origin()),
            attestation_object: attestation_object("none", &data),
        }
    }

    pub fn assert(
        &mut self,
        relying_party: &crate::RelyingParty,
        challenge: &crate::Challenge,
    ) -> AssertionResponse {
        if self.has_counter {
            self.counter =
                self.counter.checked_add(1).unwrap_or_else(|| unreachable!("a counter wraps"));
        }
        let data = authenticator_data(relying_party.id(), SIGNED_IN, self.counter, None);
        let client_data = client_data_json(GET, challenge, relying_party.origin());
        AssertionResponse {
            credential_id: self.credential_id.clone(),
            signature: self.sign(&data, &client_data),
            client_data_json: client_data,
            authenticator_data: data,
            user_handle: self.user_handle.clone(),
        }
    }
}

fn random<const LENGTH: usize>() -> [u8; LENGTH] {
    let mut bytes = [0; LENGTH];
    getrandom::fill(&mut bytes).unwrap_or_else(|error| unreachable!("{error}"));
    bytes
}
