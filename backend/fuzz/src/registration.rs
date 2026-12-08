const KEYS: [&str; 3] = ["fmt", "attStmt", "authData"];
const ATTESTATION_RECURSION_MAX: usize = webauthn::cbor::DEPTH_MAX + 4;

#[derive(Debug, arbitrary::Arbitrary)]
enum AttestationObject<'bytes> {
    Built {
        format: Option<&'bytes str>,
        statement_entries: u8,
        order: u8,
        authenticator_data: crate::webauthn_response::AuthenticatorData<'bytes>,
    },
    Raw(&'bytes [u8]),
}

impl AttestationObject<'_> {
    fn encode(&self) -> crate::webauthn_response::Encoded {
        let (format, statement_entries, order, authenticator_data) = match self {
            Self::Built { format, statement_entries, order, authenticator_data } => {
                (format, statement_entries, order, authenticator_data)
            },
            Self::Raw(bytes) => {
                return crate::webauthn_response::Encoded { bytes: bytes.to_vec(), valid: false };
            },
        };
        let mut keys = KEYS;
        keys.rotate_left(usize::from(order % 3));
        if order & 0x80 != 0 {
            keys.swap(0, 1);
        }
        let authenticator = authenticator_data.encode();
        let mut bytes = Vec::new();
        webauthn::testing::cbor::map(&mut bytes, 3);
        for key in keys {
            webauthn::testing::cbor::text(&mut bytes, key);
            match key {
                "fmt" => webauthn::testing::cbor::text(&mut bytes, format.unwrap_or("none")),
                "attStmt" => {
                    webauthn::testing::cbor::map(&mut bytes, u64::from(*statement_entries));
                },
                _ => webauthn::testing::cbor::bytes(&mut bytes, &authenticator.bytes),
            }
        }
        assert_eq!(bytes[0], 0xa3);
        let valid = format.is_none_or(|format| format == "none")
            && *statement_entries == 0
            && authenticator_data.attested.is_some()
            && authenticator.valid
            && bytes.len() <= webauthn::ATTESTATION_OBJECT_BYTES_MAX;
        crate::webauthn_response::Encoded { bytes, valid }
    }
}

#[derive(Debug, arbitrary::Arbitrary)]
struct Input<'bytes> {
    challenge: [u8; webauthn::CHALLENGE_BYTES],
    client_data: crate::webauthn_response::ClientData<'bytes>,
    attestation_object: AttestationObject<'bytes>,
}

pub fn run(data: &[u8]) {
    let Ok(input) = <Input<'_> as arbitrary::Arbitrary>::arbitrary_take_rest(
        arbitrary::Unstructured::new(data),
    ) else {
        return;
    };
    let challenge = webauthn::Challenge::from_bytes(&input.challenge)
        .unwrap_or_else(|error| unreachable!("{error}"));
    let client_data = input.client_data.encode(webauthn::testing::CREATE, &challenge);
    let attestation = input.attestation_object.encode();
    let registration = webauthn::Registration {
        client_data_json: &client_data.bytes,
        attestation_object: &attestation.bytes,
    };
    let verified =
        crate::webauthn_response::relying_party().verify_registration(&challenge, &registration);

    let valid = client_data.valid && attestation.valid;
    let credential = match verified {
        Ok(credential) => credential,
        Err(refused) => {
            assert!(!valid, "{refused:?}: a registration built to pass was refused");
            return;
        },
    };
    assert!(crate::webauthn_response::signs_client_data(
        &client_data.bytes,
        webauthn::testing::CREATE,
        &challenge,
    ));
    let authenticator_data = attested_authenticator_data(&attestation.bytes);
    assert!(crate::webauthn_response::signs_for_a_present_verified_user(&authenticator_data));
    assert!(authenticator_data.len() >= crate::webauthn_response::CREDENTIAL_ID_OFFSET);
    let flags = authenticator_data[crate::webauthn_response::FLAGS_OFFSET];
    assert_ne!(flags & webauthn::testing::ATTESTED_CREDENTIAL, 0);
    let counter_end =
        crate::webauthn_response::COUNTER_OFFSET + crate::webauthn_response::COUNTER_BYTES;
    let counter = <[u8; 4]>::try_from(
        &authenticator_data[crate::webauthn_response::COUNTER_OFFSET..counter_end],
    )
    .unwrap_or_else(|_| unreachable!("4 bytes"));
    assert_eq!(credential.counter, webauthn::Counter::from(u32::from_be_bytes(counter)));
    let id_length_offset = crate::webauthn_response::CREDENTIAL_ID_LENGTH_OFFSET;
    let credential_id_bytes = usize::from(u16::from_be_bytes([
        authenticator_data[id_length_offset],
        authenticator_data[id_length_offset + 1],
    ]));
    let credential_id_end = crate::webauthn_response::CREDENTIAL_ID_OFFSET + credential_id_bytes;
    assert!(authenticator_data.len() >= credential_id_end);
    let credential_id =
        &authenticator_data[crate::webauthn_response::CREDENTIAL_ID_OFFSET..credential_id_end];
    assert_eq!(credential.id.expose(), credential_id);
    let cose = &authenticator_data[credential_id_end..][..credential.public_key.cose().len()];
    assert_eq!(credential.public_key.cose(), cose);
    if let AttestationObject::Built { authenticator_data, .. } = &input.attestation_object
        && let Some(crate::webauthn_response::Attested::Framed {
            credential_id,
            key: crate::webauthn_response::Key::Of(algorithm),
            ..
        }) = &authenticator_data.attested
    {
        assert_eq!(credential.id.expose(), *credential_id);
        assert_eq!(&credential.public_key, algorithm.public_key());
    }
}

fn attested_authenticator_data(attestation_object: &[u8]) -> Vec<u8> {
    let value = ciborium::de::from_reader_with_recursion_limit::<ciborium::Value, _>(
        attestation_object,
        ATTESTATION_RECURSION_MAX,
    )
    .unwrap_or_else(|error| unreachable!("an accepted attestation is CBOR: {error}"));
    let ciborium::Value::Map(entries) = value else {
        unreachable!("an accepted attestation is a map");
    };
    let field = |name: &str| {
        entries
            .iter()
            .find_map(|(key, value)| (key.as_text() == Some(name)).then_some(value))
            .unwrap_or_else(|| unreachable!("an accepted attestation has {name}"))
    };
    assert_eq!(field("fmt").as_text(), Some("none"));
    assert_eq!(field("attStmt").as_map().map(Vec::len), Some(0));
    field("authData")
        .as_bytes()
        .unwrap_or_else(|| unreachable!("an accepted attestation's authData is bytes"))
        .clone()
}
