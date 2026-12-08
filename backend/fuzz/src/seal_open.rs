#[derive(Debug, Clone, Copy, PartialEq)]
struct Class(seal::KeyId);

impl<'bytes> arbitrary::Arbitrary<'bytes> for Class {
    fn arbitrary(unstructured: &mut arbitrary::Unstructured<'bytes>) -> arbitrary::Result<Self> {
        unstructured.choose(&seal::KeyId::ALL).copied().map(Self)
    }
}

#[derive(Debug, arbitrary::Arbitrary)]
enum Change<'bytes> {
    Kept,
    Flipped { index: usize, mask: std::num::NonZeroU8 },
    Cut(usize),
    Extended(&'bytes [u8]),
}

#[derive(Debug, arbitrary::Arbitrary)]
enum Input<'bytes> {
    Raw { bytes: &'bytes [u8], class: Class },
    Sealed { plaintext: &'bytes [u8], sealed_as: Class, change: Change<'bytes>, opened_as: Class },
}

fn open(cipher: &seal::Cipher, class: Class, bytes: &[u8]) -> Result<Vec<u8>, seal::OpenError> {
    match class.0 {
        seal::KeyId::Sensitive => seal::Open::open::<seal::Sensitive, Vec<u8>, [u8]>(cipher, bytes),
        seal::KeyId::Regular => seal::Open::open::<seal::Regular, Vec<u8>, [u8]>(cipher, bytes),
        seal::KeyId::Totp => seal::Open::open::<seal::Totp, Vec<u8>, [u8]>(cipher, bytes),
        seal::KeyId::AdminLog => seal::Open::open::<seal::AdminLog, Vec<u8>, [u8]>(cipher, bytes),
    }
}

fn sealed<C: seal::Class>(cipher: &seal::Cipher, plaintext: &[u8]) -> Option<Vec<u8>> {
    let sealed = seal::Seal::seal::<[u8], seal::Ciphertext<C>>(cipher, plaintext);
    match sealed {
        Ok(ciphertext) => Some(ciphertext.into_bytes()),
        Err(seal::SealError::Empty) => None,
        Err(error) => unreachable!("{} bytes: {error}", plaintext.len()),
    }
}

fn seal(cipher: &seal::Cipher, class: Class, plaintext: &[u8]) -> Option<Vec<u8>> {
    match class.0 {
        seal::KeyId::Sensitive => sealed::<seal::Sensitive>(cipher, plaintext),
        seal::KeyId::Regular => sealed::<seal::Regular>(cipher, plaintext),
        seal::KeyId::Totp => sealed::<seal::Totp>(cipher, plaintext),
        seal::KeyId::AdminLog => sealed::<seal::AdminLog>(cipher, plaintext),
    }
}

pub fn run(data: &[u8]) {
    let Ok(input) = <Input<'_> as arbitrary::Arbitrary>::arbitrary_take_rest(
        arbitrary::Unstructured::new(data),
    ) else {
        return;
    };
    let cipher = seal::testing::cipher();
    match input {
        Input::Raw { bytes, class } => {
            if let Ok(plaintext) = open(&cipher, class, bytes) {
                assert_ne!(plaintext, [0_u8; 0]);
                assert_eq!(plaintext.len() + seal::OVERHEAD_BYTES, bytes.len());
            }
        },
        Input::Sealed { plaintext, sealed_as, change, opened_as } => {
            let Some(sealed) = seal(&cipher, sealed_as, plaintext) else {
                assert_eq!(plaintext, [0_u8; 0]);
                return;
            };
            assert_eq!(sealed.len(), plaintext.len() + seal::OVERHEAD_BYTES);
            let mut changed = sealed.clone();
            match change {
                Change::Kept => {},
                Change::Flipped { index, mask } => changed[index % sealed.len()] ^= mask.get(),
                Change::Cut(length) => changed.truncate(length % sealed.len()),
                Change::Extended(bytes) => changed.extend_from_slice(bytes),
            }
            let opened = open(&cipher, opened_as, &changed);
            if changed == sealed && opened_as == sealed_as {
                assert_eq!(opened.as_deref(), Ok(plaintext));
            } else {
                assert!(opened.is_err(), "{changed:02x?} opened as {opened_as:?}");
            }
        },
    }
}
