#[derive(Debug, arbitrary::Arbitrary)]
enum Input {
    Text(String),
    Bytea(Vec<u8>),
    Smallint(i32),
    Integer(i32),
    Bigint(i64),
    Tautology(bool),
    PageSize(u32),
    Uuid(String),
}

pub fn run(data: &[u8]) {
    let Ok(input) =
        <Input as arbitrary::Arbitrary>::arbitrary_take_rest(arbitrary::Unstructured::new(data))
    else {
        return;
    };
    match input {
        Input::Text(text) => {
            let parsed = database::types::NonEmptyText::try_from(text.clone());
            assert_eq!(parsed.is_ok(), !text.is_empty() && !text.contains('\0'));
            if let Ok(parsed) = parsed {
                assert_eq!(&*parsed, text);
            }
        },
        Input::Bytea(bytes) => {
            let parsed = database::types::NonEmptyBytea::try_from(bytes.clone());
            assert_eq!(parsed.is_ok(), !bytes.is_empty());
        },
        Input::Smallint(wire) => {
            let smallint = i16::try_from(wire).ok();
            let positive = smallint.map(database::types::PositiveSmallint::try_from);
            let non_negative = smallint.map(database::types::NonNegativeSmallint::try_from);
            assert_eq!(
                positive.is_some_and(|parsed| parsed.is_ok()),
                smallint.is_some_and(|value| value > 0)
            );
            assert_eq!(
                non_negative.is_some_and(|parsed| parsed.is_ok()),
                smallint.is_some_and(|value| value >= 0)
            );
        },
        Input::Integer(wire) => {
            assert_eq!(database::types::PositiveInteger::try_from(wire).is_ok(), wire > 0);
            assert_eq!(database::types::NonNegativeInteger::try_from(wire).is_ok(), wire >= 0);
        },
        Input::Bigint(wire) => {
            assert_eq!(database::types::PositiveBigint::try_from(wire).is_ok(), wire > 0);
            assert_eq!(database::types::NonNegativeBigint::try_from(wire).is_ok(), wire >= 0);
        },
        Input::Tautology(wire) => {
            assert_eq!(database::types::Tautology::try_from(wire).is_ok(), wire);
        },
        Input::PageSize(wire) => {
            let parsed = features::samples::PageSize::try_from(wire);
            assert_eq!(
                parsed.is_ok(),
                (1..=u32::from(features::samples::PageSize::MAX.get())).contains(&wire)
            );
        },
        Input::Uuid(wire) => {
            let parsed = wire.parse::<database::types::Uuidv7>();
            match postgres_reads(&wire) {
                None => {
                    assert_eq!(parsed, Err(database::types::Uuidv7TextError::NotUuid), "{wire:?}");
                },
                Some(uuid) => {
                    let v7 =
                        uuid.get_variant() == uuid::Variant::RFC4122 && uuid.get_version_num() == 7;
                    if v7 {
                        assert_eq!(parsed.map(|parsed| *parsed), Ok(uuid), "{wire:?}");
                    } else {
                        let not_v7 =
                            database::types::Uuidv7TextError::NotUuidv7(database::types::NotUuidv7);
                        assert_eq!(parsed, Err(not_v7), "{wire:?}");
                    }
                },
            }
        },
    }
}

const UUID_DIGITS: usize = 32;

fn postgres_reads(wire: &str) -> Option<uuid::Uuid> {
    let inner = match wire.strip_prefix('{') {
        Some(braced) => braced.strip_suffix('}')?,
        None => wire,
    };
    let mut digits = String::new();
    let mut hyphen_allowed = false;
    for character in inner.chars() {
        if character == '-' {
            if !hyphen_allowed {
                return None;
            }
            hyphen_allowed = false;
        } else if character.is_ascii_hexdigit() && digits.len() < UUID_DIGITS {
            digits.push(character);
            hyphen_allowed = digits.len() % 4 == 0 && digits.len() < UUID_DIGITS;
        } else {
            return None;
        }
    }
    if digits.len() != UUID_DIGITS {
        return None;
    }
    uuid::Uuid::try_parse(&digits).ok()
}
