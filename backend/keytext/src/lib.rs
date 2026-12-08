use base64::Engine as _;
#[derive(Debug, PartialEq)]
pub enum KeyError<const BYTES: usize> {
    NotBase64,
    Length(usize),
}

impl<const BYTES: usize> std::fmt::Display for KeyError<BYTES> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotBase64 => formatter.write_str("not base64 of the standard alphabet, padded"),
            Self::Length(bytes) => write!(formatter, "{bytes} bytes, where a key is {BYTES}"),
        }
    }
}

impl<const BYTES: usize> std::error::Error for KeyError<BYTES> {}

pub fn decode<const BYTES: usize>(
    text: &str,
) -> Result<Box<zeroize::Zeroizing<[u8; BYTES]>>, KeyError<BYTES>> {
    let mut bytes = zeroize::Zeroizing::new(vec![0; base64::decoded_len_estimate(text.len())]);
    let length = match base64::engine::general_purpose::STANDARD.decode_slice(text, &mut bytes) {
        Ok(length) => length,
        Err(base64::DecodeSliceError::DecodeError(_)) => return Err(KeyError::NotBase64),
        Err(base64::DecodeSliceError::OutputSliceTooSmall) => {
            unreachable!("{} bytes, under the estimate for {}", bytes.len(), text.len())
        },
    };
    if length != BYTES {
        return Err(KeyError::Length(length));
    }
    let mut key = Box::new(zeroize::Zeroizing::new([0; BYTES]));
    key.copy_from_slice(&bytes[..length]);
    Ok(key)
}

#[cfg(test)]
mod tests {
    #[test]
    fn takes_base64_of_exactly_its_bytes() {
        let key = crate::decode::<4>("AAECAw==").unwrap();
        assert_eq!(**key, [0, 1, 2, 3]);

        assert_eq!(crate::decode::<4>("AAEC"), Err(crate::KeyError::Length(3)));
        assert_eq!(crate::decode::<4>("AAECAwQ="), Err(crate::KeyError::Length(5)));
        assert_eq!(crate::decode::<4>(""), Err(crate::KeyError::Length(0)));
    }

    #[test]
    fn refuses_what_isnt_padded_standard_base64() {
        for text in ["AAECAw", "AAEC-w==", "AAEC_w==", "AAECAw=", "AAECAw===", " AAECAw==", "AAE"] {
            assert_eq!(crate::decode::<4>(text), Err(crate::KeyError::NotBase64), "{text:?}");
        }
    }

    #[test]
    fn says_why_without_the_text() {
        assert_eq!(
            crate::KeyError::<4>::NotBase64.to_string(),
            "not base64 of the standard alphabet, padded"
        );
        assert_eq!(crate::KeyError::<4>::Length(3).to_string(), "3 bytes, where a key is 4");
    }
}
