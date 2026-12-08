const USER_HANDLE_BYTES: usize = 16;

#[derive(Debug, arbitrary::Arbitrary)]
enum Signature<'bytes> {
    Signed,
    Flipped { index: usize, mask: std::num::NonZeroU8 },
    Raw(&'bytes [u8]),
}

#[derive(Debug, arbitrary::Arbitrary)]
enum AuthenticatorData<'bytes> {
    Built(crate::webauthn_response::AuthenticatorData<'bytes>),
    Raw(&'bytes [u8]),
}

#[derive(Debug, arbitrary::Arbitrary)]
struct Input<'bytes> {
    challenge: [u8; webauthn::CHALLENGE_BYTES],
    algorithm: crate::webauthn_response::Algorithm,
    stored_counter: u32,
    stored_user_handle: [u8; USER_HANDLE_BYTES],
    user_handle: Option<&'bytes [u8]>,
    client_data: Option<crate::webauthn_response::ClientData<'bytes>>,
    authenticator_data: Option<AuthenticatorData<'bytes>>,
    signature: Signature<'bytes>,
}

pub fn run(data: &[u8]) {
    let Ok(input) = <Input<'_> as arbitrary::Arbitrary>::arbitrary_take_rest(
        arbitrary::Unstructured::new(data),
    ) else {
        return;
    };
    let stored_user_handle = &input.stored_user_handle[..];
    let challenge = webauthn::Challenge::from_bytes(&input.challenge)
        .unwrap_or_else(|error| unreachable!("{error}"));
    let client_data = input.client_data.as_ref().map_or_else(
        || {
            let origin = crate::webauthn_response::ORIGIN;
            crate::webauthn_response::Encoded {
                bytes: webauthn::testing::client_data_json(
                    webauthn::testing::GET,
                    &challenge,
                    origin,
                ),
                valid: true,
            }
        },
        |client_data| client_data.encode(webauthn::testing::GET, &challenge),
    );
    let authenticator = match &input.authenticator_data {
        None => crate::webauthn_response::Encoded {
            bytes: webauthn::testing::authenticator_data(
                crate::webauthn_response::RELYING_PARTY_ID,
                webauthn::testing::SIGNED_IN,
                input.stored_counter.wrapping_add(1),
                None,
            ),
            valid: true,
        },
        Some(AuthenticatorData::Built(built)) => {
            let encoded = built.encode();
            crate::webauthn_response::Encoded {
                bytes: encoded.bytes,
                valid: built.attested.is_none() && encoded.valid,
            }
        },
        Some(AuthenticatorData::Raw(bytes)) => {
            crate::webauthn_response::Encoded { bytes: bytes.to_vec(), valid: false }
        },
    };
    let signed = input.algorithm.sign(&authenticator.bytes, &client_data.bytes);
    let signature = match input.signature {
        Signature::Signed => signed.clone(),
        Signature::Flipped { index, mask } => {
            let mut flipped = signed.clone();
            assert_ne!(flipped, [0_u8; 0]);
            let length = flipped.len();
            flipped[index % length] ^= mask.get();
            flipped
        },
        Signature::Raw(bytes) => bytes.to_vec(),
    };
    let stored_counter = webauthn::Counter::from(input.stored_counter);
    let assertion = webauthn::Assertion {
        client_data_json: &client_data.bytes,
        authenticator_data: &authenticator.bytes,
        signature: &signature,
        user_handle: input.user_handle,
    };
    let signed_in = crate::webauthn_response::relying_party().verify_assertion(
        &challenge,
        stored_user_handle,
        input.algorithm.public_key(),
        stored_counter,
        &assertion,
    );

    let counter_end =
        crate::webauthn_response::COUNTER_OFFSET + crate::webauthn_response::COUNTER_BYTES;
    let read_counter = authenticator
        .bytes
        .get(crate::webauthn_response::COUNTER_OFFSET..counter_end)
        .map(|counter| <[u8; 4]>::try_from(counter).unwrap_or_else(|_| unreachable!("4 bytes")))
        .map(|counter| webauthn::Counter::from(u32::from_be_bytes(counter)));
    let expected = read_counter.and_then(|read| match (stored_counter, read) {
        (webauthn::Counter::Zero, webauthn::Counter::Zero) => Some(webauthn::Signed::NoCounter),
        (webauthn::Counter::Zero, webauthn::Counter::At(read)) => {
            Some(webauthn::Signed::Counter(read))
        },
        (webauthn::Counter::At(stored), webauthn::Counter::At(read)) if read > stored => {
            Some(webauthn::Signed::Counter(read))
        },
        (webauthn::Counter::At(_), _) => None,
    });
    let valid = matches!(input.signature, Signature::Signed)
        && client_data.valid
        && input.user_handle.is_none_or(|given| given == stored_user_handle)
        && authenticator.valid
        && expected.is_some();
    let signed_in = match signed_in {
        Ok(signed_in) => signed_in,
        Err(refused) => {
            assert!(!valid, "{refused:?}: an assertion built to pass was refused");
            return;
        },
    };
    assert_eq!(Some(signed_in), expected);
    assert_eq!(signature, signed, "only the key's own signature signs in");
    assert!(crate::webauthn_response::signs_client_data(
        &client_data.bytes,
        webauthn::testing::GET,
        &challenge,
    ));
    assert!(crate::webauthn_response::signs_for_a_present_verified_user(&authenticator.bytes));
    assert_eq!(
        authenticator.bytes[crate::webauthn_response::FLAGS_OFFSET]
            & webauthn::testing::ATTESTED_CREDENTIAL,
        0
    );
    assert!(input.user_handle.is_none_or(|given| given == stored_user_handle));
}
