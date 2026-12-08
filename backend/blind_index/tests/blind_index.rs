use blind_index::Tag as _;

const TESTING_KEY: &str =
    "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQg==";

const KNOWN: [u8; blind_index::TAG_BYTES] = [
    0x00, 0x01, 0xee, 0x6f, 0x8b, 0x68, 0x62, 0xa0, 0x13, 0x23, 0x75, 0xfd, 0x54, 0x19, 0xa9, 0xd9,
    0xda, 0x73, 0x45, 0xe6, 0xd8, 0x68, 0x22, 0x53, 0x28, 0xde, 0xb4, 0xfd, 0x9d, 0xd0, 0x81, 0xa1,
    0x4a, 0xe7,
];

fn tag(indexes: &blind_index::Indexes, secret: &str) -> [u8; blind_index::TAG_BYTES] {
    *blind_index::SampleSecretLowerBlindIndex::generate(indexes, secret).as_bytes()
}

#[test]
fn a_known_value_gives_a_known_tag_in_any_case() {
    let indexes = blind_index::testing::indexes();

    for spelling in ["são paulo", "São Paulo", "SÃO PAULO", "sÃo pAULO"] {
        assert_eq!(tag(&indexes, spelling), KNOWN, "{spelling}");
    }
}

#[test]
fn the_key_check_is_a_known_tag_under_its_key_alone() {
    const CHECK: [u8; blind_index::TAG_BYTES] = [
        0x00, 0x02, 0xd3, 0x49, 0x98, 0x97, 0x69, 0x02, 0xe1, 0x0c, 0x79, 0x4f, 0xee, 0x34, 0x6f,
        0xbc, 0x5c, 0xa5, 0xfd, 0xdb, 0x82, 0x78, 0x00, 0x59, 0xd6, 0x50, 0x3a, 0x4a, 0xdf, 0xe6,
        0xbd, 0xb2, 0xd3, 0x09,
    ];
    assert_eq!(
        *blind_index::KeyCheckBlindIndex::generate(&blind_index::testing::indexes()).as_bytes(),
        CHECK
    );

    let other: blind_index::Key = TESTING_KEY.replace('Q', "R").parse().unwrap();
    assert_ne!(
        *blind_index::KeyCheckBlindIndex::generate(&blind_index::Indexes::new(&other)).as_bytes(),
        CHECK
    );
}

#[test]
fn an_admin_s_email_is_a_known_tag_in_any_case_and_not_a_secret_s() {
    const EMAIL: [u8; blind_index::TAG_BYTES] = [
        0x00, 0x03, 0x7f, 0xe7, 0xb0, 0x83, 0xd7, 0x6b, 0x87, 0x42, 0x4b, 0x15, 0xf4, 0x8d, 0xa1,
        0x15, 0x61, 0x63, 0x6f, 0x34, 0xf8, 0x4a, 0xdd, 0xc2, 0x2b, 0x35, 0x17, 0xdd, 0x69, 0xee,
        0xf1, 0xc3, 0x68, 0x9a,
    ];
    let indexes = blind_index::testing::indexes();
    let email =
        |email: &str| *blind_index::AdminEmailLowerBlindIndex::generate(&indexes, email).as_bytes();

    for spelling in ["admin@example.com", "Admin@Example.com", "ADMIN@EXAMPLE.COM"] {
        assert_eq!(email(spelling), EMAIL, "{spelling}");
    }
    for other in ["admin@example.com ", "admin+1@example.com", "admin@example.org"] {
        assert_ne!(email(other), EMAIL, "{other:?}");
    }
    assert_ne!(email("admin@example.com"), tag(&indexes, "admin@example.com"));
}

#[test]
fn a_recovery_code_is_a_known_tag_of_its_bytes_and_not_an_email_s() {
    const CODE: [u8; blind_index::TAG_BYTES] = [
        0x00, 0x04, 0x8e, 0x28, 0x7f, 0x7f, 0x2c, 0xb4, 0x23, 0x8e, 0x36, 0xc8, 0xd7, 0xaa, 0x16,
        0xd3, 0x1e, 0xb4, 0x9d, 0x01, 0x76, 0x9b, 0xa4, 0x3b, 0x2d, 0x3f, 0x92, 0x68, 0x18, 0x7d,
        0x64, 0x45, 0xd9, 0xeb,
    ];
    let indexes = blind_index::testing::indexes();
    let code = |code: &[u8; blind_index::AdminRecoveryCodeBlindIndex::CODE_BYTES]| {
        *blind_index::AdminRecoveryCodeBlindIndex::generate(&indexes, code).as_bytes()
    };

    assert_eq!(code(b"foobafooba"), CODE);
    for other in [b"foobafoobb", b"FOOBAFOOBA", b"\0foobafoob"] {
        assert_ne!(code(other), CODE, "{other:?}");
    }
    let email = blind_index::AdminEmailLowerBlindIndex::generate(&indexes, "foobafooba");
    assert_ne!(code(b"foobafooba"), *email.as_bytes());
}

#[test]
fn tags_are_lowercased_with_the_unicode_version_they_were_made_with() {
    assert_eq!(char::UNICODE_VERSION, (18, 0, 0));
}

#[test]
fn another_value_or_another_key_gives_another_tag() {
    let indexes = blind_index::testing::indexes();
    for other in ["são paulo ", " são paulo", "sao paulo", "sa\u{303}o paulo", "são paulo, 1"] {
        assert_ne!(tag(&indexes, other), KNOWN, "{other:?}");
    }

    let other: blind_index::Key = TESTING_KEY.replace('Q', "R").parse().unwrap();
    assert_ne!(tag(&blind_index::Indexes::new(&other), "são paulo"), KNOWN);
}

#[test]
fn a_key_is_read_from_base64() {
    let read: blind_index::Key = TESTING_KEY.parse().unwrap();
    assert_eq!(tag(&blind_index::Indexes::new(&read), "são paulo"), KNOWN);
}

#[test]
fn a_key_that_isnt_base64_of_64_bytes_is_refused() {
    let refused = |text: &str| text.parse::<blind_index::Key>().err();

    let unpadded = TESTING_KEY.trim_end_matches('=');
    let url_safe = format!("-_{}", &TESTING_KEY[2..]);
    for text in ["hunter2", unpadded, &url_safe, &format!(" {TESTING_KEY}")] {
        assert_eq!(refused(text), Some(blind_index::KeyError::NotBase64), "{text}");
    }
    let short = format!("{}hunter2", "A".repeat(77));
    let long = format!("{}hunter2A", "A".repeat(84));
    for (text, bytes) in [("", 0), (short.as_str(), 63), (&long, 69), ("QkJC", 3)] {
        assert_eq!(refused(text), Some(blind_index::KeyError::Length(bytes)), "{text}");
    }

    let not_base64 = blind_index::KeyError::NotBase64.to_string();
    assert_eq!(not_base64, "not base64 of the standard alphabet, padded");
    assert_eq!(blind_index::KeyError::Length(63).to_string(), "63 bytes, where a key is 64");
}

fn runner() -> proptest::test_runner::TestRunner {
    proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    })
}

fn texts() -> impl proptest::strategy::Strategy<Value = String> {
    use proptest::strategy::Strategy as _;

    let ascii = ['a', 'z', 'A', 'Z', ' ', '@', '.'];
    let cased = ['a', 'Z', 'é', 'É', 'Σ', 'σ', 'ς', 'İ', 'ß', 'ẞ', 'ǅ', 'Ω', ' ', '@', '.'];
    let character = proptest::prop_oneof![
        3 => proptest::sample::select(cased.to_vec()),
        1 => proptest::arbitrary::any::<char>(),
    ];
    proptest::prop_oneof![
        1 => proptest::collection::vec(proptest::sample::select(ascii.to_vec()), 0..10)
            .prop_map(String::from_iter),
        3 => proptest::collection::vec(character, 0..10).prop_map(String::from_iter),
    ]
}

#[test]
fn a_secret_and_an_email_each_give_the_tag_of_their_lowercase_in_any_case() {
    let indexes = blind_index::testing::indexes();
    let email =
        |email: &str| *blind_index::AdminEmailLowerBlindIndex::generate(&indexes, email).as_bytes();
    let flips = (texts(), proptest::arbitrary::any::<u16>());
    let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
    runner()
        .run(&flips, |(text, flipped)| {
            let lower = text.to_lowercase();
            let respelled: String = text
                .chars()
                .enumerate()
                .map(|(index, character)| {
                    let flip = (flipped >> (index % 16)) & 1 == 1;
                    if !flip {
                        return character;
                    }
                    if !character.is_ascii_alphabetic() {
                        return character;
                    }
                    char::from(u8::try_from(character).unwrap() ^ 0x20)
                })
                .collect();
            seen.borrow_mut().insert(if lower == text {
                "lowercase already"
            } else if text.is_ascii() {
                "cased in ASCII"
            } else {
                "cased beyond ASCII"
            });

            for value in [lower.as_str(), respelled.as_str()] {
                proptest::prop_assert_eq!(
                    tag(&indexes, value),
                    tag(&indexes, &text),
                    "{:?}",
                    value
                );
                proptest::prop_assert_eq!(email(value), email(&text), "{:?}", value);
            }
            Ok(())
        })
        .unwrap();

    let kinds = ["cased beyond ASCII", "cased in ASCII", "lowercase already"];
    assert_eq!(seen.into_inner(), kinds.into_iter().collect());
}

#[test]
fn values_whose_lowercase_differs_give_tags_that_differ() {
    let indexes = blind_index::testing::indexes();
    let edits = (texts(), proptest::arbitrary::any::<proptest::sample::Index>(), texts());
    let checked = std::cell::Cell::new(0_u32);
    let mut runner = runner();
    let cases = runner.config().cases;
    runner
        .run(&edits, |(text, at, inserted)| {
            let characters: Vec<char> = text.chars().collect();
            let at = at.index(characters.len() + 1);
            let edited: String = characters[..at]
                .iter()
                .copied()
                .chain(inserted.chars())
                .chain(characters[at..].iter().copied())
                .collect();
            if edited.to_lowercase() == text.to_lowercase() {
                return Ok(());
            }
            checked.set(checked.get() + 1);

            proptest::prop_assert_ne!(tag(&indexes, &edited), tag(&indexes, &text));
            let email = |email: &str| {
                *blind_index::AdminEmailLowerBlindIndex::generate(&indexes, email).as_bytes()
            };
            proptest::prop_assert_ne!(email(&edited), email(&text));
            Ok(())
        })
        .unwrap();

    let checked = checked.into_inner();
    assert!(2 * checked >= cases, "{checked} of {cases} cases had lowercases that differ");
}

#[test]
fn a_tag_of_one_kind_is_never_the_tag_of_another_kind() {
    let indexes = blind_index::testing::indexes();
    let labels = [
        "",
        "\0admin email\0",
        "\0admin recovery code\0",
        "\0admin passkey sign-in challenge\0",
        "\0key check",
        "\0sample secret\0",
    ];
    let values = (
        (texts(), proptest::sample::select(labels.to_vec())),
        proptest::arbitrary::any::<[u8; blind_index::AdminRecoveryCodeBlindIndex::CODE_BYTES]>(),
        proptest::arbitrary::any::<[u8; blind_index::AdminPasskeySignInChallengeTag::STAMP_BYTES]>(
        ),
    );
    let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
    runner()
        .run(&values, |((email, label), code, stamp)| {
            seen.borrow_mut().insert(label);
            let email_tag = blind_index::AdminEmailLowerBlindIndex::generate(&indexes, &email);
            let code_tag = blind_index::AdminRecoveryCodeBlindIndex::generate(&indexes, &code);
            let tags = [
                (
                    "secret of a label and the email's text",
                    tag(&indexes, &format!("{label}{email}")),
                ),
                ("email", *email_tag.as_bytes()),
                ("recovery code", *code_tag.as_bytes()),
                ("key check", *blind_index::KeyCheckBlindIndex::generate(&indexes).as_bytes()),
            ];
            let challenge = blind_index::AdminPasskeySignInChallengeTag::generate(&indexes, &stamp);
            for (index, (kind, first)) in tags.iter().enumerate() {
                let mac = &first[blind_index::ID_BYTES..];
                let truncated = &mac[..blind_index::AdminPasskeySignInChallengeTag::BYTES];
                proptest::prop_assert_ne!(truncated, challenge.as_bytes(), "{}", kind);
                for (other, second) in &tags[index + 1..] {
                    let other_mac = &second[blind_index::ID_BYTES..];
                    proptest::prop_assert_ne!(mac, other_mac, "{} and {}", kind, other);
                }
            }
            Ok(())
        })
        .unwrap();

    assert_eq!(seen.into_inner(), labels.into_iter().collect());
}
