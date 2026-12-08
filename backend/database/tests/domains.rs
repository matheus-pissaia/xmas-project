#![expect(clippy::disallowed_types, reason = "integration tests use database_runtime")]

use proptest::strategy::Strategy as _;

use database::Run as _;
use diesel::expression_methods::ExpressionMethods as _;
use diesel::query_dsl::QueryDsl as _;

const CONNECTION_WAIT_MAX: database::WaitTimeout =
    database::WaitTimeout::new(std::time::Duration::from_secs(10)).unwrap();

async fn setup()
-> Result<(database::testing::TestDatabase, tokio_postgres::Client), tokio_postgres::Error> {
    let test_database = database::testing::test_database().await;
    let (client, connection) =
        tokio_postgres::connect(test_database.url(), tokio_postgres::NoTls).await?;
    tokio::spawn(connection);
    Ok((test_database, client))
}

fn agrees<T: Clone + std::fmt::Debug, P: tokio_postgres::types::ToSql + Sync>(
    strategy: &impl proptest::strategy::Strategy<Value = T>,
    select: &str,
    param: impl Fn(&T) -> P,
    takes: impl Fn(T) -> bool,
    kind: impl Fn(&T) -> &'static str,
    kinds: &[&'static str],
) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Runtime::new()?;
    let (_test_database, client) = runtime.block_on(setup())?;
    let isolation = "SET default_transaction_isolation = 'read committed'";
    runtime.block_on(client.batch_execute(isolation))?;

    let config = proptest::test_runner::Config {
        cases: 2 * proptest::test_runner::Config::default().cases,
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let seen = std::cell::RefCell::new(std::collections::BTreeMap::<&str, u32>::new());
    runner
        .run(strategy, |value| {
            *seen.borrow_mut().entry(kind(&value)).or_default() += 1;

            let param = param(&value);
            let stored = runtime.block_on(async {
                match client.query_one(select, &[&param]).await {
                    Ok(_) => Ok(true),
                    Err(error) => match error.code() {
                        Some(
                            &tokio_postgres::error::SqlState::CHECK_VIOLATION
                            | &tokio_postgres::error::SqlState::CHARACTER_NOT_IN_REPERTOIRE,
                        ) => Ok(false),
                        _ => Err(error),
                    },
                }
            });
            let stored = stored
                .map_err(|error| proptest::test_runner::TestCaseError::fail(error.to_string()))?;
            proptest::prop_assert_eq!(takes(value), stored);
            Ok(())
        })
        .map_err(|error| error.to_string())?;

    let seen = seen.into_inner();
    let missing: Vec<_> = kinds.iter().filter(|kind| !seen.contains_key(*kind)).collect();
    if !missing.is_empty() {
        return Err(format!("never made {missing:?}, only {seen:?}").into());
    }
    Ok(())
}

#[test]
fn non_empty_text_takes_a_text_exactly_when_the_domain_does() {
    agrees(
        &proptest::collection::vec(proptest::arbitrary::any::<char>(), 0..8)
            .prop_map(String::from_iter),
        "SELECT $1::text::non_empty_text",
        Clone::clone,
        |text| database::types::NonEmptyText::try_from(text).is_ok(),
        |text| match (text.is_empty(), text.contains('\0')) {
            (true, _) => "empty",
            (false, true) => "with a NUL",
            (false, false) => "neither",
        },
        &["empty", "with a NUL", "neither"],
    )
    .unwrap();
}

#[test]
fn non_empty_bytea_takes_bytes_exactly_when_the_domain_does() {
    agrees(
        &proptest::collection::vec(proptest::arbitrary::any::<u8>(), 0..8),
        "SELECT $1::bytea::non_empty_bytea",
        Clone::clone,
        |bytes| database::types::NonEmptyBytea::try_from(bytes).is_ok(),
        |bytes| match (bytes.is_empty(), bytes.contains(&0)) {
            (true, _) => "empty",
            (false, true) => "with a NUL",
            (false, false) => "neither",
        },
        &["empty", "with a NUL", "neither"],
    )
    .unwrap();
}

fn sealed_takes_bytes_exactly_when_its_domain_does<C: seal::Class>(
    domain: &str,
) -> Result<(), Box<dyn std::error::Error>>
where
    database::types::SealedBytea<C>: TryFrom<Vec<u8>>,
{
    let least = seal::OVERHEAD_BYTES + 1;
    let ours = C::ID.to_bytes();
    let length = proptest::prop_oneof![
        proptest::strategy::Just(0),
        proptest::strategy::Just(least - 1),
        proptest::strategy::Just(least),
        0..least + 8
    ];
    let id = proptest::prop_oneof![
        2 => proptest::strategy::Just(ours),
        1 => (1..=3_u8).prop_map(|id| [0, id]).prop_filter("another id", move |id| *id != ours),
        1 => proptest::arbitrary::any::<[u8; 2]>(),
    ];
    let strategy = (length, id).prop_flat_map(|(length, id)| {
        proptest::collection::vec(proptest::arbitrary::any::<u8>(), length).prop_map(
            move |mut bytes| {
                for (byte, id) in bytes.iter_mut().zip(id) {
                    *byte = id;
                }
                bytes
            },
        )
    });

    agrees(
        &strategy,
        &format!("SELECT $1::bytea::{domain}"),
        Clone::clone,
        |bytes| database::types::SealedBytea::<C>::try_from(bytes).is_ok(),
        |bytes| match (bytes.len(), bytes.first()) {
            (0, _) => "empty",
            (length, _) if length < least => "short",
            _ if bytes[..2] == ours => "long enough, its class's id first",
            (_, Some(0)) => "long enough, another id first",
            _ => "long enough, another byte first",
        },
        &[
            "empty",
            "short",
            "long enough, its class's id first",
            "long enough, another id first",
            "long enough, another byte first",
        ],
    )
}

#[test]
fn sealed_bytea_takes_bytes_exactly_when_the_domain_of_each_class_does() {
    sealed_takes_bytes_exactly_when_its_domain_does::<seal::Sensitive>("sealed_sensitive").unwrap();
    sealed_takes_bytes_exactly_when_its_domain_does::<seal::Regular>("sealed_regular").unwrap();
    sealed_takes_bytes_exactly_when_its_domain_does::<seal::Totp>("sealed_totp").unwrap();
    sealed_takes_bytes_exactly_when_its_domain_does::<seal::AdminLog>("sealed_admin_log").unwrap();
}

fn blind_index_agrees(
    domain: &str,
    expected_id: Option<[u8; blind_index::ID_BYTES]>,
) -> Result<(), Box<dyn std::error::Error>> {
    let tag = blind_index::TAG_BYTES;
    let length = proptest::prop_oneof![
        proptest::strategy::Just(0),
        proptest::strategy::Just(tag - 1),
        proptest::strategy::Just(tag),
        proptest::strategy::Just(tag + 1),
        0..tag + 8
    ];
    let id = match expected_id {
        Some(ours) => proptest::prop_oneof![
            2 => proptest::strategy::Just(ours),
            1 => (1..=4_u8)
                .prop_map(|id| [0, id])
                .prop_filter("another id", move |id| *id != ours),
            1 => proptest::arbitrary::any::<[u8; 2]>(),
        ]
        .boxed(),
        None => proptest::prop_oneof![
            2 => (1..=4_u8).prop_map(|id| [0, id]),
            2 => proptest::arbitrary::any::<[u8; 2]>(),
        ]
        .boxed(),
    };
    let strategy = (length, id).prop_flat_map(|(length, id)| {
        proptest::collection::vec(proptest::arbitrary::any::<u8>(), length).prop_map(
            move |mut bytes| {
                for (byte, id) in bytes.iter_mut().zip(id) {
                    *byte = id;
                }
                bytes
            },
        )
    });

    match expected_id {
        Some(ours) => agrees(
            &strategy,
            &format!("SELECT $1::bytea::{domain}"),
            Clone::clone,
            |bytes| bytes.len() == tag && bytes[..2] == ours,
            |bytes| match (bytes.len(), bytes.first()) {
                (0, _) => "empty",
                (length, _) if length < tag => "short",
                (length, _) if length > tag => "long",
                _ if bytes[..2] == ours => "a tag's length, its kind's id first",
                (_, Some(0)) => "a tag's length, another id first",
                _ => "a tag's length, another byte first",
            },
            &[
                "empty",
                "short",
                "long",
                "a tag's length, its kind's id first",
                "a tag's length, another id first",
                "a tag's length, another byte first",
            ],
        ),
        None => agrees(
            &strategy,
            &format!("SELECT $1::bytea::{domain}"),
            Clone::clone,
            |bytes| bytes.len() == tag && bytes[0] == 0,
            |bytes| match (bytes.len(), bytes.first()) {
                (0, _) => "empty",
                (length, _) if length < tag => "short",
                (length, _) if length > tag => "long",
                (_, Some(0)) => "a tag's length, leading zero",
                _ => "a tag's length, another byte first",
            },
            &[
                "empty",
                "short",
                "long",
                "a tag's length, leading zero",
                "a tag's length, another byte first",
            ],
        ),
    }
}

#[test]
fn blind_index_takes_bytes_exactly_when_the_domain_does() {
    for (domain, id) in [
        ("blind_index", None),
        ("sample_secret_lower_blind_index", Some(blind_index::TagId::SampleSecret.to_bytes())),
        ("key_check_blind_index", Some(blind_index::TagId::KeyCheck.to_bytes())),
        ("admin_email_lower_blind_index", Some(blind_index::TagId::AdminEmail.to_bytes())),
        ("admin_recovery_code_blind_index", Some(blind_index::TagId::AdminRecoveryCode.to_bytes())),
    ] {
        blind_index_agrees(domain, id).unwrap();
    }
}

trait Width:
    proptest::arbitrary::Arbitrary
    + Copy
    + std::fmt::Debug
    + Into<i64>
    + TryFrom<i64>
    + tokio_postgres::types::ToSql
    + Sync
    + 'static
{
    const MIN: Self;
    const MAX: Self;
}

impl Width for i16 {
    const MIN: Self = Self::MIN;
    const MAX: Self = Self::MAX;
}

impl Width for i32 {
    const MIN: Self = Self::MIN;
    const MAX: Self = Self::MAX;
}

impl Width for i64 {
    const MIN: Self = Self::MIN;
    const MAX: Self = Self::MAX;
}

fn integer_agrees<T: Width>(
    base: &str,
    domain: &str,
    least: i64,
    takes: impl Fn(T) -> bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let edge = |value: i64| T::try_from(value).map_err(|_| format!("{value} isn't a {base}"));
    let strategy = proptest::prop_oneof![
        proptest::strategy::Just(T::MIN),
        proptest::strategy::Just(T::MAX),
        proptest::strategy::Just(edge(least - 1)?),
        proptest::strategy::Just(edge(least)?),
        proptest::strategy::Just(edge(least + 1)?),
        proptest::arbitrary::any::<T>(),
    ];
    let kind = move |value: &T| {
        let value: i64 = (*value).into();
        match value {
            _ if value == T::MIN.into() => "the width's least",
            _ if value == T::MAX.into() => "the width's most",
            _ if value < least - 1 => "below",
            _ if value == least - 1 => "just below",
            _ if value == least => "the least taken",
            _ => "above",
        }
    };

    agrees(
        &strategy,
        &format!("SELECT $1::{base}::{domain}"),
        |value| *value,
        takes,
        kind,
        &[
            "the width's least",
            "the width's most",
            "below",
            "just below",
            "the least taken",
            "above",
        ],
    )
}

#[test]
fn positive_smallint_takes_a_smallint_exactly_when_the_domain_does() {
    integer_agrees("smallint", "positive_smallint", 1, |value: i16| {
        database::types::PositiveSmallint::try_from(value).is_ok()
    })
    .unwrap();
}

#[test]
fn positive_integer_takes_an_integer_exactly_when_the_domain_does() {
    integer_agrees("integer", "positive_integer", 1, |value: i32| {
        database::types::PositiveInteger::try_from(value).is_ok()
    })
    .unwrap();
}

#[test]
fn positive_bigint_takes_a_bigint_exactly_when_the_domain_does() {
    integer_agrees("bigint", "positive_bigint", 1, |value: i64| {
        database::types::PositiveBigint::try_from(value).is_ok()
    })
    .unwrap();
}

#[test]
fn non_negative_smallint_takes_a_smallint_exactly_when_the_domain_does() {
    integer_agrees("smallint", "non_negative_smallint", 0, |value: i16| {
        database::types::NonNegativeSmallint::try_from(value).is_ok()
    })
    .unwrap();
}

#[test]
fn non_negative_integer_takes_an_integer_exactly_when_the_domain_does() {
    integer_agrees("integer", "non_negative_integer", 0, |value: i32| {
        database::types::NonNegativeInteger::try_from(value).is_ok()
    })
    .unwrap();
}

#[test]
fn non_negative_bigint_takes_a_bigint_exactly_when_the_domain_does() {
    integer_agrees("bigint", "non_negative_bigint", 0, |value: i64| {
        database::types::NonNegativeBigint::try_from(value).is_ok()
    })
    .unwrap();
}

#[test]
fn tautology_takes_a_bool_exactly_when_the_domain_does() {
    agrees(
        &proptest::arbitrary::any::<bool>(),
        "SELECT $1::boolean::tautology",
        |value| *value,
        |value| database::types::Tautology::try_from(value).is_ok(),
        |value| if *value { "true" } else { "false" },
        &["true", "false"],
    )
    .unwrap();
}

fn mostly_version_7() -> impl proptest::strategy::Strategy<Value = uuid::Uuid> {
    let version = proptest::prop_oneof![3 => proptest::strategy::Just(7_u8), 1 => 0_u8..16];
    let variant = proptest::prop_oneof![3 => proptest::strategy::Just(0b10_u8), 1 => 0_u8..4];
    (proptest::arbitrary::any::<[u8; 16]>(), version, variant).prop_map(
        |(mut bytes, version, variant)| {
            bytes[6] = (bytes[6] & 0x0f) | (version << 4);
            bytes[8] = (bytes[8] & 0x3f) | (variant << 6);
            uuid::Uuid::from_bytes(bytes)
        },
    )
}

#[test]
fn uuidv7_takes_a_uuid_exactly_when_the_domain_does() {
    agrees(
        &mostly_version_7(),
        "SELECT $1::text::uuid::uuidv7",
        uuid::Uuid::to_string,
        |uuid| database::types::Uuidv7::try_from(uuid).is_ok(),
        |uuid| match (uuid.get_version_num() == 7, uuid.get_variant() == uuid::Variant::RFC4122) {
            (true, true) => "version 7 of RFC 9562's variant",
            (false, true) => "another version",
            (true, false) => "version 7 of another variant",
            (false, false) => "neither",
        },
        &[
            "version 7 of RFC 9562's variant",
            "another version",
            "version 7 of another variant",
            "neither",
        ],
    )
    .unwrap();
}

#[derive(Debug, Clone, Copy)]
enum Braces {
    Neither,
    Both,
    OpeningOnly,
    ClosingOnly,
}

#[derive(Debug, Clone, Copy)]
enum Damage {
    Intact,
    DigitDropped,
    DigitAdded,
    HyphenAdded(usize),
    UrnPrefix,
    SpacePrefix,
    LetterPastF(usize),
}

const UUID_DIGITS: usize = 32;

const GAPS: usize = 7;

const STANDARD_GAPS: [bool; GAPS] = [false, true, true, true, true, false, false];

#[derive(Debug, Clone)]
struct UuidText {
    uuid: uuid::Uuid,
    capitals: u32,
    gaps: [bool; GAPS],
    braces: Braces,
    damage: Damage,
}

impl UuidText {
    fn text(&self) -> String {
        let digits = self.uuid.simple().to_string();
        assert_eq!(digits.len(), UUID_DIGITS);
        let mut text = String::new();
        for (index, digit) in digits.chars().enumerate() {
            let position = index + 1;
            if let Damage::LetterPastF(at) = self.damage
                && at == index
            {
                text.push('g');
            } else if self.capitals & (1 << index) == 0 {
                text.push(digit);
            } else {
                text.push(digit.to_ascii_uppercase());
            }
            if let Damage::HyphenAdded(after) = self.damage
                && after == position
            {
                text.push('-');
            }
            if position % 4 == 0 && position < UUID_DIGITS && self.gaps[position / 4 - 1] {
                text.push('-');
            }
        }
        match self.damage {
            Damage::DigitDropped => {
                assert!(text.pop().is_some_and(|digit| digit.is_ascii_hexdigit()), "{text}");
            },
            Damage::DigitAdded => text.push('0'),
            Damage::HyphenAdded(0) => text.insert(0, '-'),
            Damage::Intact
            | Damage::HyphenAdded(_)
            | Damage::UrnPrefix
            | Damage::SpacePrefix
            | Damage::LetterPastF(_) => {},
        }
        match self.braces {
            Braces::Neither => {},
            Braces::Both => text = format!("{{{text}}}"),
            Braces::OpeningOnly => text.insert(0, '{'),
            Braces::ClosingOnly => text.push('}'),
        }
        match self.damage {
            Damage::UrnPrefix => text.insert_str(0, "urn:uuid:"),
            Damage::SpacePrefix => text.insert(0, ' '),
            Damage::Intact
            | Damage::DigitDropped
            | Damage::DigitAdded
            | Damage::HyphenAdded(_)
            | Damage::LetterPastF(_) => {},
        }
        text
    }

    fn kind(&self) -> &'static str {
        match (self.damage, self.braces) {
            (Damage::Intact, Braces::Neither) if self.gaps == STANDARD_GAPS => "standard hyphens",
            (Damage::Intact, Braces::Neither) if self.gaps == [false; GAPS] => "no hyphens",
            (Damage::Intact, Braces::Neither) => "hyphens elsewhere",
            (Damage::Intact, Braces::Both) => "braced",
            (Damage::Intact, Braces::OpeningOnly | Braces::ClosingOnly) => "one brace",
            (Damage::DigitDropped, _) => "a digit dropped",
            (Damage::DigitAdded, _) => "a digit added",
            (Damage::HyphenAdded(_), _) => "a hyphen added",
            (Damage::UrnPrefix, _) => "a urn",
            (Damage::SpacePrefix, _) => "a space",
            (Damage::LetterPastF(_), _) => "a letter past f",
        }
    }
}

fn uuid_texts() -> impl proptest::strategy::Strategy<Value = UuidText> {
    let capitals = proptest::prop_oneof![
        proptest::strategy::Just(0_u32),
        proptest::strategy::Just(u32::MAX),
        proptest::arbitrary::any::<u32>(),
    ];
    let gaps = proptest::prop_oneof![
        3 => proptest::strategy::Just(STANDARD_GAPS),
        2 => proptest::strategy::Just([false; GAPS]),
        1 => proptest::strategy::Just([true; GAPS]),
        2 => proptest::arbitrary::any::<[bool; GAPS]>(),
    ];
    let braces = proptest::prop_oneof![
        6 => proptest::strategy::Just(Braces::Neither),
        2 => proptest::strategy::Just(Braces::Both),
        1 => proptest::strategy::Just(Braces::OpeningOnly),
        1 => proptest::strategy::Just(Braces::ClosingOnly),
    ];
    let damage = proptest::prop_oneof![
        8 => proptest::strategy::Just(Damage::Intact),
        1 => proptest::strategy::Just(Damage::DigitDropped),
        1 => proptest::strategy::Just(Damage::DigitAdded),
        1 => (0..=UUID_DIGITS).prop_map(Damage::HyphenAdded),
        1 => proptest::strategy::Just(Damage::UrnPrefix),
        1 => proptest::strategy::Just(Damage::SpacePrefix),
        1 => (0..UUID_DIGITS).prop_map(Damage::LetterPastF),
    ];
    (mostly_version_7(), capitals, gaps, braces, damage).prop_map(
        |(uuid, capitals, gaps, braces, damage)| UuidText { uuid, capitals, gaps, braces, damage },
    )
}

#[derive(Debug, PartialEq)]
enum Read {
    Uuidv7(String),
    NotUuid,
    NotUuidv7,
}

impl Read {
    const fn kind(&self) -> &'static str {
        match self {
            Self::Uuidv7(_) => "a uuidv7",
            Self::NotUuid => "not a uuid",
            Self::NotUuidv7 => "a uuid of another version",
        }
    }
}

#[test]
fn uuidv7_reads_a_text_exactly_as_postgres_reads_one() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_test_database, client) = runtime.block_on(setup()).unwrap();

    let config = proptest::test_runner::Config {
        cases: 2 * proptest::test_runner::Config::default().cases,
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
    runner
        .run(&uuid_texts(), |uuid_text| {
            let text = uuid_text.text();
            let select = "SELECT $1::text::uuid::uuidv7::text";
            let postgres = match runtime.block_on(client.query_one(select, &[&text])) {
                Ok(row) => Read::Uuidv7(row.get(0)),
                Err(error)
                    if error.code()
                        == Some(&tokio_postgres::error::SqlState::INVALID_TEXT_REPRESENTATION) =>
                {
                    Read::NotUuid
                },
                Err(error)
                    if error.code() == Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION) =>
                {
                    Read::NotUuidv7
                },
                Err(error) => {
                    return Err(proptest::test_runner::TestCaseError::fail(error.to_string()));
                },
            };

            let ours = match text.parse::<database::types::Uuidv7>() {
                Ok(uuidv7) => Read::Uuidv7(uuidv7.hyphenated().to_string()),
                Err(database::types::Uuidv7TextError::NotUuid) => Read::NotUuid,
                Err(database::types::Uuidv7TextError::NotUuidv7(_)) => Read::NotUuidv7,
            };

            seen.borrow_mut().insert(uuid_text.kind());
            seen.borrow_mut().insert(ours.kind());
            proptest::prop_assert_eq!(&ours, &postgres, "{:?} as {:?}", text, uuid_text);
            if let Read::Uuidv7(read) = ours {
                proptest::prop_assert_eq!(read, uuid_text.uuid.hyphenated().to_string());
            }
            Ok(())
        })
        .unwrap();

    let kinds = [
        "standard hyphens",
        "no hyphens",
        "hyphens elsewhere",
        "braced",
        "one brace",
        "a digit dropped",
        "a digit added",
        "a hyphen added",
        "a urn",
        "a space",
        "a letter past f",
        "a uuidv7",
        "not a uuid",
        "a uuid of another version",
    ];
    assert_eq!(seen.into_inner(), kinds.into_iter().collect());
}

const BROKEN_ROW: &str = "
    ALTER DOMAIN non_empty_text DROP CONSTRAINT non_empty_text_not_empty;
    ALTER DOMAIN non_empty_bytea DROP CONSTRAINT non_empty_bytea_not_empty;
    ALTER DOMAIN positive_smallint DROP CONSTRAINT positive_smallint_positive;
    ALTER DOMAIN positive_integer DROP CONSTRAINT positive_integer_positive;
    ALTER DOMAIN positive_bigint DROP CONSTRAINT positive_bigint_positive;
    ALTER DOMAIN non_negative_smallint DROP CONSTRAINT non_negative_smallint_not_negative;
    ALTER DOMAIN non_negative_integer DROP CONSTRAINT non_negative_integer_not_negative;
    ALTER DOMAIN non_negative_bigint DROP CONSTRAINT non_negative_bigint_not_negative;
    ALTER DOMAIN tautology DROP CONSTRAINT tautology_true;
    ALTER DOMAIN uuidv7 DROP CONSTRAINT uuidv7_version_7;
    ALTER DOMAIN sealed_bytea DROP CONSTRAINT sealed_bytea_sealed;
    ALTER DOMAIN sealed_sensitive DROP CONSTRAINT sealed_sensitive_class;
    ALTER DOMAIN sealed_regular DROP CONSTRAINT sealed_regular_class;
    ALTER DOMAIN blind_index DROP CONSTRAINT blind_index_34_bytes;
    ALTER DOMAIN sample_secret_lower_blind_index
      DROP CONSTRAINT sample_secret_lower_blind_index_kind;
    INSERT INTO samples (
      public_id, created_at, non_empty_text, non_empty_bytea, positive_smallint, positive_integer,
      positive_bigint, non_negative_smallint, non_negative_integer, non_negative_bigint, tautology,
      uuidv7, secret, secret_blind_index, note
    ) VALUES (
      '0190a1b2-c3d4-4e5f-8a6b-7c8d9e0f1a2b', '2026-11-08 12:00:00+00', '', '', 0, 0, 0, -1, -1,
      -1, FALSE, '0190a1b2-c3d4-4e5f-8a6b-7c8d9e0f1a2b', '\\x01', '\\x01',
      decode(rpad('0001', 62, '0'), 'hex')
    )";

fn decode_failure<T: std::fmt::Debug>(
    read: Result<T, database::Error>,
) -> Result<(Option<String>, String), String> {
    let Err(database::Error::Query(diesel::result::Error::DeserializationError(error))) = read
    else {
        return Err(format!("{read:?}"));
    };
    let field = error.downcast_ref::<diesel::result::DeserializeFieldError>();
    let field = field.ok_or_else(|| format!("no field named in {error}"))?;
    Ok((field.field_name.clone(), field.error.to_string()))
}

#[tokio::test]
async fn a_stored_row_that_breaks_each_rule_is_an_error_on_read() {
    let (test_database, client) = setup().await.unwrap();
    client.batch_execute(BROKEN_ROW).await.unwrap();
    let (database, _close) = database_runtime::Database::build_with_budgeting(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
        database::Budgeting::WhenScoped,
    );

    macro_rules! read {
        ($column:ident as $type:ty) => {
            decode_failure(
                database
                    .read(async |connection| {
                        database::schema::samples::table
                            .select(database::schema::samples::$column)
                            .load_one::<$type>(connection)
                            .await
                    })
                    .await,
            )
            .unwrap()
        };
    }
    let failures = [
        read!(non_empty_text as database::types::NonEmptyText),
        read!(non_empty_bytea as database::types::NonEmptyBytea),
        read!(positive_smallint as database::types::PositiveSmallint),
        read!(positive_integer as database::types::PositiveInteger),
        read!(positive_bigint as database::types::PositiveBigint),
        read!(non_negative_smallint as database::types::NonNegativeSmallint),
        read!(non_negative_integer as database::types::NonNegativeInteger),
        read!(non_negative_bigint as database::types::NonNegativeBigint),
        read!(tautology as database::types::Tautology),
        read!(uuidv7 as database::types::Uuidv7),
        read!(secret as database::types::SealedBytea<database::queries::samples::SecretClass>),
        read!(
            secret_blind_index
                as database::types::BlindIndex<blind_index::SampleSecretLowerBlindIndex>
        ),
        read!(note as Option<database::types::SealedBytea<database::queries::samples::NoteClass>>),
    ];

    let expected = [
        ("non_empty_text", "a non_empty_text that is empty"),
        ("non_empty_bytea", "a non_empty_bytea that is empty"),
        ("positive_smallint", "a positive_smallint that is not positive"),
        ("positive_integer", "a positive_integer that is not positive"),
        ("positive_bigint", "a positive_bigint that is not positive"),
        ("non_negative_smallint", "a non_negative_smallint that is negative"),
        ("non_negative_integer", "a non_negative_integer that is negative"),
        ("non_negative_bigint", "a non_negative_bigint that is negative"),
        ("tautology", "a tautology that is not true"),
        ("uuidv7", "a uuidv7 that is not a version 7 uuid"),
        ("secret", "a sealed_sensitive that is 1 bytes, where a ciphertext is more than 30"),
        (
            "secret_blind_index",
            "a sample_secret_lower_blind_index that is 1 bytes, where a tag is 34",
        ),
        ("note", "a sealed_regular that is of key id 1, where its class is Regular"),
    ];
    let expected = expected.map(|(field, error)| (Some(field.to_owned()), error.to_owned()));
    assert_eq!(failures, expected);
}

const THIRD_ROW_BROKEN: &str = r"
    ALTER DOMAIN positive_integer DROP CONSTRAINT positive_integer_positive;
    INSERT INTO samples (
      public_id, created_at, non_empty_text, non_empty_bytea, positive_smallint, positive_integer,
      positive_bigint, non_negative_smallint, non_negative_integer, non_negative_bigint, tautology,
      uuidv7, secret, secret_blind_index
    ) VALUES
      ('01a1bb07-9a00-7e5f-8a6b-000000000001', '2026-11-08 12:00:00+00', 'a', '\x00', 1, 1, 1, 0,
       0, 0, TRUE, '0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2b', decode(rpad('0001', 62, '0'), 'hex'),
       decode('0001' || repeat('01', 32), 'hex')),
      ('01a1bb07-9a00-7e5f-8a6b-000000000002', '2026-11-08 12:00:00+00', 'a', '\x00', 1, 2, 1, 0,
       0, 0, TRUE, '0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2b', decode(rpad('0001', 62, '0'), 'hex'),
       decode('0001' || repeat('02', 32), 'hex')),
      ('01a1bb07-9a00-7e5f-8a6b-000000000003', '2026-11-08 12:00:00+00', 'a', '\x00', 1, 0, 1, 0,
       0, 0, TRUE, '0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2b', decode(rpad('0001', 62, '0'), 'hex'),
       decode('0001' || repeat('03', 32), 'hex'))";

#[tokio::test]
async fn each_get_with_a_count_reads_no_row_past_the_one_after_it() {
    let (test_database, client) = setup().await.unwrap();
    client.batch_execute(THIRD_ROW_BROKEN).await.unwrap();
    let (database, _close) = database_runtime::Database::build_with_budgeting(
        test_database.database_url(),
        database_runtime::PoolOptions::new("test", std::num::NonZeroU16::MIN, CONNECTION_WAIT_MAX),
        database::Budgeting::WhenScoped,
    );
    let seven = database::types::NonNegativeInteger::try_from(7).unwrap();

    let reads = std::cell::Cell::new(None);
    let written = database
        .write(async |connection| {
            let update = || {
                let update = diesel::update(database::schema::samples::table)
                    .set(database::schema::samples::non_negative_integer.eq(seven));
                update.returning(database::schema::samples::positive_integer)
            };
            let one =
                update().get_one::<database::types::PositiveInteger>(connection).await.map(|_| ());
            let at_most_one = update()
                .get_at_most_one::<database::types::PositiveInteger>(connection)
                .await
                .map(|_| ());
            let exact = update()
                .get_exact::<database::types::PositiveInteger>(connection, 1)
                .await
                .map(|_| ());
            let at_most = update()
                .get_at_most::<database::types::PositiveInteger>(connection, 1)
                .await
                .map(|_| ());
            let third = update()
                .get_at_most::<database::types::PositiveInteger>(connection, 2)
                .await
                .map(|_| ());
            reads.set(Some((one, at_most_one, exact, at_most, third)));
            Ok(())
        })
        .await;
    let (one, at_most_one, exact, at_most, third) = reads.into_inner().unwrap();

    for read in [one, at_most_one, exact, at_most] {
        let past =
            matches!(read, Err(database::Error::RowCount { found: database::Found::PastMax, .. }));
        assert!(past, "{read:?}");
    }
    let (field, error) = decode_failure(third).unwrap();
    assert_eq!(
        (field.as_deref(), error.as_str()),
        (Some("positive_integer"), "a positive_integer that is not positive")
    );
    let first =
        matches!(written, Err(database::Error::RowCount { found: database::Found::PastMax, .. }));
    assert!(first, "{written:?}");
    let updated = "SELECT count(*) FROM samples WHERE non_negative_integer = 7";
    let updated: i64 = client.query_one(updated, &[]).await.unwrap().get(0);
    assert_eq!(updated, 0);
}

#[test]
fn a_method_is_one_of_the_admin_service_exactly_when_the_domain_takes_its_path() {
    let max = database::queries::admin_logs::METHOD_NAME_BYTES_MAX;
    let character = proptest::prop_oneof![
        4 => proptest::char::range('A', 'Z'),
        4 => proptest::char::range('a', 'z'),
        2 => proptest::char::range('0', '9'),
        1 => proptest::sample::select(vec!['.', '/', ' ', '\n', 'É', 'ß', '_']),
    ];
    let length = proptest::prop_oneof![
        proptest::strategy::Just(0),
        proptest::strategy::Just(max),
        proptest::strategy::Just(max + 1),
        0..max + 4
    ];
    let names = length.prop_flat_map(move |length| {
        proptest::collection::vec(character.clone(), length).prop_map(String::from_iter)
    });
    agrees(
        &names,
        "SELECT $1::text::admin_method",
        |name| format!("/{}/{name}", database::queries::admin_logs::SERVICE),
        |name| {
            database::queries::admin_logs::Method::check(
                database::queries::admin_logs::SERVICE,
                &name,
            )
            .is_ok()
        },
        |name| match name.chars().next() {
            None => "empty",
            Some(_) if name.len() > max => "long",
            Some(first) if !first.is_ascii_uppercase() => "not a capital first",
            Some(_) if name.chars().all(|character| character.is_ascii_alphanumeric()) => "a name",
            Some(_) => "with another character",
        },
        &["empty", "long", "not a capital first", "a name", "with another character"],
    )
    .unwrap();
}

#[test]
fn a_method_of_another_service_is_refused() {
    let method_in = |service: &str| database::queries::admin_logs::Method::new(service, "WhoAmI");

    assert_eq!(method_in("scaffold.admin.v1.AdminService").unwrap().name(), "WhoAmI");
    for service in ["scaffold.v1.ScaffoldService", "", "scaffold.admin.v1.AdminServic"] {
        assert_eq!(
            method_in(service),
            Err(database::queries::admin_logs::NotAMethod::OtherService)
        );
    }
}

#[test]
fn a_commit_is_40_lowercase_hex_digits_exactly_when_the_domain_takes_it() {
    let digits = database::queries::admin_logs::COMMIT_DIGITS;
    let hex = proptest::sample::select("0123456789abcdef".chars().collect::<Vec<_>>());
    let character = proptest::prop_oneof![
        8 => hex.clone(),
        1 => proptest::sample::select(vec!['A', 'F', 'g', 'z', ' ', 'é']),
    ];
    let length = proptest::prop_oneof![
        proptest::strategy::Just(digits - 1),
        proptest::strategy::Just(digits),
        proptest::strategy::Just(digits + 1),
        0..digits + 2
    ];
    let strings = |character: proptest::strategy::BoxedStrategy<char>| {
        length.clone().prop_flat_map(move |length| {
            proptest::collection::vec(character.clone(), length).prop_map(String::from_iter)
        })
    };
    agrees(
        &proptest::prop_oneof![strings(hex.boxed()), strings(character.boxed())],
        "SELECT $1::text::git_commit",
        Clone::clone,
        |text| database::queries::admin_logs::Commit::new(&text).is_ok(),
        |text| {
            let hex = text.chars().all(|character| matches!(character, '0'..='9' | 'a'..='f'));
            match (text.chars().count() == digits, hex) {
                (true, true) => "a commit",
                (true, false) => "of another character",
                (false, _) => "of another length",
            }
        },
        &["a commit", "of another character", "of another length"],
    )
    .unwrap();
}

#[test]
fn a_trace_id_is_16_bytes_not_all_zero_exactly_when_the_domain_takes_it() {
    let bytes = database::queries::admin_logs::TRACE_ID_BYTES;
    let length = proptest::prop_oneof![
        3 => proptest::strategy::Just(bytes),
        1 => bytes - 2..bytes + 2
    ];
    let held = proptest::prop_oneof![
        1 => proptest::strategy::Just(vec![0; bytes]),
        4 => length.prop_flat_map(|length| {
            proptest::collection::vec(proptest::arbitrary::any::<u8>(), length)
        }),
    ];
    agrees(
        &held,
        "SELECT $1::bytea::trace_id",
        Clone::clone,
        |held| {
            <[u8; 16]>::try_from(held)
                .ok()
                .and_then(database::queries::admin_logs::TraceId::new)
                .is_some()
        },
        |held| match (held.len() == bytes, held.iter().all(|byte| *byte == 0)) {
            (true, true) => "all zero",
            (true, false) => "a trace id",
            (false, _) => "of another length",
        },
        &["all zero", "a trace id", "of another length"],
    )
    .unwrap();
}

#[test]
fn a_code_is_one_of_grpc_s_exactly_when_the_domain_takes_it() {
    let written = [
        database::queries::admin_logs::Code::Ok,
        database::queries::admin_logs::Code::Cancelled,
        database::queries::admin_logs::Code::Unknown,
        database::queries::admin_logs::Code::InvalidArgument,
        database::queries::admin_logs::Code::DeadlineExceeded,
        database::queries::admin_logs::Code::NotFound,
        database::queries::admin_logs::Code::AlreadyExists,
        database::queries::admin_logs::Code::PermissionDenied,
        database::queries::admin_logs::Code::ResourceExhausted,
        database::queries::admin_logs::Code::FailedPrecondition,
        database::queries::admin_logs::Code::Aborted,
        database::queries::admin_logs::Code::OutOfRange,
        database::queries::admin_logs::Code::Unimplemented,
        database::queries::admin_logs::Code::Internal,
        database::queries::admin_logs::Code::Unavailable,
        database::queries::admin_logs::Code::DataLoss,
        database::queries::admin_logs::Code::Unauthenticated,
    ]
    .map(i16::from);
    let last = written.iter().copied().max().unwrap();
    agrees(
        &(-3_i16..last + 4),
        "SELECT $1::int2::grpc_code",
        |code| *code,
        |code| written.contains(&code),
        |code| match *code {
            code if code < 0 => "negative",
            code if code > last => "past the last",
            _ => "a code",
        },
        &["negative", "past the last", "a code"],
    )
    .unwrap();
}

#[test]
fn a_passkey_s_name_is_one_exactly_when_the_domain_takes_it() {
    let max = database::queries::admin_user_passkeys::NAME_CHARACTERS_MAX;
    let character = proptest::prop_oneof![
        8 => proptest::char::range('a', 'z'),
        1 => proptest::sample::select(vec![' ', '\n', 'é', '鍵', '\0']),
    ];
    let length = proptest::prop_oneof![
        proptest::strategy::Just(0),
        proptest::strategy::Just(max),
        proptest::strategy::Just(max + 1),
        0..max + 4
    ];
    agrees(
        &length.prop_flat_map(move |length| {
            proptest::collection::vec(character.clone(), length).prop_map(String::from_iter)
        }),
        "SELECT $1::text::admin_passkey_name",
        Clone::clone,
        |name| database::queries::admin_user_passkeys::Name::try_from(name).is_ok(),
        |name| match name.chars().count() {
            0 => "empty",
            _ if name.contains('\0') => "with a NUL",
            characters if characters > max => "long",
            _ => "a name",
        },
        &["empty", "with a NUL", "long", "a name"],
    )
    .unwrap();
}

#[test]
fn a_credential_id_is_one_exactly_when_the_domain_takes_it() {
    let max = webauthn::CREDENTIAL_ID_BYTES_MAX;
    let length = proptest::prop_oneof![
        proptest::strategy::Just(0),
        proptest::strategy::Just(1),
        proptest::strategy::Just(max),
        proptest::strategy::Just(max + 1),
        0..max + 4
    ];
    agrees(
        &length.prop_flat_map(|length| {
            proptest::collection::vec(proptest::arbitrary::any::<u8>(), length)
        }),
        "SELECT $1::bytea::webauthn_credential_id",
        Clone::clone,
        |bytes| webauthn::CredentialId::from_bytes(&bytes).is_ok(),
        |bytes| match bytes.len() {
            0 => "empty",
            length if length > max => "long",
            _ => "an id",
        },
        &["empty", "long", "an id"],
    )
    .unwrap();
}
