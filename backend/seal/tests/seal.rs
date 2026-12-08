use seal::Class as _;
use seal::Open as _;
use seal::Seal as _;
macro_rules! for_each_class {
    ($test:ident) => {
        $test::<seal::Sensitive>();
        $test::<seal::Regular>();
        $test::<seal::Totp>();
        $test::<seal::AdminLog>();
    };
}

fn sensitive(cipher: &impl seal::Seal, plaintext: &[u8]) -> Result<Vec<u8>, seal::SealError> {
    let sealed: seal::Ciphertext<seal::Sensitive> = cipher.seal(plaintext)?;
    Ok(sealed.into_bytes())
}

const CLASSES: [seal::KeyId; 4] =
    [seal::Sensitive::ID, seal::Regular::ID, seal::Totp::ID, seal::AdminLog::ID];

#[test]
fn each_class_is_a_type_of_its_id() {
    assert_eq!(CLASSES, seal::KeyId::ALL);
    assert_eq!(
        (seal::Sensitive::ID, seal::Regular::ID, seal::Totp::ID, seal::AdminLog::ID),
        (seal::KeyId::Sensitive, seal::KeyId::Regular, seal::KeyId::Totp, seal::KeyId::AdminLog)
    );
}

fn pinned(id: seal::KeyId) -> [u8; 2] {
    match id {
        seal::KeyId::Sensitive => [0x00, 0x01],
        seal::KeyId::Regular => [0x00, 0x02],
        seal::KeyId::Totp => [0x00, 0x03],
        seal::KeyId::AdminLog => [0x00, 0x04],
    }
}

#[test]
fn each_key_id_is_two_pinned_bytes_at_the_start_of_its_ciphertexts() {
    fn pinned_at_the_start<C: seal::Class>() {
        let sealed: seal::Ciphertext<C> = seal::testing::cipher().seal(b"a value").unwrap();
        assert_eq!(sealed.as_bytes()[..2], pinned(C::ID), "{:?}", C::ID);
        assert_eq!(sealed.as_bytes().len(), seal::OVERHEAD_BYTES + b"a value".len());
    }

    assert_eq!(
        seal::KeyId::ALL,
        [seal::KeyId::Sensitive, seal::KeyId::Regular, seal::KeyId::Totp, seal::KeyId::AdminLog]
    );
    for id in seal::KeyId::ALL {
        assert_eq!(id.to_bytes(), pinned(id), "{id:?}");
    }
    for_each_class!(pinned_at_the_start);
    assert_eq!(seal::OVERHEAD_BYTES, 30);
}

#[test]
fn two_seals_of_one_value_differ_and_both_open_to_it() {
    fn differ_and_open<C: seal::Class>() {
        let cipher = seal::testing::cipher();
        let first: seal::Ciphertext<C> = cipher.seal(b"123.456.789-09").unwrap();
        let second: seal::Ciphertext<C> = cipher.seal(b"123.456.789-09").unwrap();

        assert_ne!(first, second, "{:?}", C::ID);
        assert_ne!(first.as_bytes()[2..14], second.as_bytes()[2..14], "{:?}: the nonce", C::ID);
        for sealed in [first, second] {
            let (bytes, text): (Vec<u8>, String) = cipher.open(&(&sealed, &sealed)).unwrap();
            assert_eq!((&*bytes, &*text), (&b"123.456.789-09"[..], "123.456.789-09"));
            let raw: Vec<u8> = cipher.open::<C, _, _>(sealed.as_bytes()).unwrap();
            assert_eq!(raw, bytes);
        }
    }

    for_each_class!(differ_and_open);
}

#[test]
fn a_ciphertext_is_equal_to_its_clone_and_debugs_as_its_class_and_bytes() {
    let sealed: seal::Ciphertext<seal::Sensitive> =
        seal::testing::cipher().seal(b"a value").unwrap();

    assert_eq!(sealed.clone(), sealed);
    let debugged = format!("Ciphertext(Sensitive, {:?})", sealed.as_bytes());
    assert_eq!(format!("{sealed:?}"), debugged);
}

#[test]
fn the_ciphertext_holds_no_plaintext() {
    let cipher = seal::testing::cipher();
    let plaintext = b"123.456.789-09";
    let sealed: seal::Ciphertext<seal::Sensitive> = cipher.seal(plaintext).unwrap();
    let sealed = sealed.into_bytes();

    assert!(!sealed.windows(plaintext.len()).any(|window| window == plaintext));
}

#[test]
fn an_empty_plaintext_is_refused() {
    fn refused<C: seal::Class>() {
        let refused = seal::testing::cipher().seal::<_, seal::Ciphertext<C>>(&[0_u8; 0]);
        assert_eq!(refused, Err(seal::SealError::Empty), "{:?}", C::ID);
    }

    for_each_class!(refused);
}

#[test]
fn a_ciphertext_shorter_than_an_id_a_nonce_and_a_tag_is_refused() {
    let cipher = seal::testing::cipher();
    let sealed = sensitive(&cipher, b"a").unwrap();
    for length in 0..seal::OVERHEAD_BYTES {
        for bytes in [&sealed[..length], &vec![0xff; length][..]] {
            let refused = cipher.open::<seal::Sensitive, Vec<u8>, _>(bytes);
            assert_eq!(refused, Err(seal::OpenError::TooShort(length)), "{length}");
        }
    }
}

#[test]
fn an_unknown_key_id_is_refused_and_named() {
    let cipher = seal::testing::cipher();
    let sealed = sensitive(&cipher, b"a value").unwrap();
    for (bytes, id) in [([0x00, 0x00], 0), ([0x00, 0x05], 5), ([0xff, 0xff], u16::MAX)] {
        let mut changed = sealed.clone();
        changed[..2].copy_from_slice(&bytes);

        let refused = cipher.open::<seal::Sensitive, Vec<u8>, _>(changed.as_slice());
        assert_eq!(refused, Err(seal::OpenError::UnknownKey(id)), "{bytes:?}");
    }
}

#[test]
fn a_ciphertext_of_another_class_is_refused_and_named() {
    let cipher = seal::testing::cipher();
    let (sensitive, regular): (seal::Ciphertext<seal::Sensitive>, seal::Ciphertext<seal::Regular>) =
        cipher.seal(&(b"a value", b"a value")).unwrap();

    let refused = cipher.open::<seal::Regular, Vec<u8>, _>(sensitive.as_bytes());
    let expected = seal::OpenError::OtherClass {
        found: seal::KeyId::Sensitive,
        expected: seal::KeyId::Regular,
    };
    assert_eq!(refused, Err(expected));
    let refused = cipher.open::<seal::Sensitive, String, _>(regular.as_bytes());
    let expected = seal::OpenError::OtherClass {
        found: seal::KeyId::Regular,
        expected: seal::KeyId::Sensitive,
    };
    assert_eq!(refused, Err(expected));
    assert_eq!(expected.to_string(), "a ciphertext of Regular, where Sensitive was asked for");
}

#[test]
fn a_flipped_bit_anywhere_is_refused() {
    fn refused<C: seal::Class>() {
        let cipher = seal::testing::cipher();
        let id = C::ID;
        let sealed: seal::Ciphertext<C> = cipher.seal(b"a value").unwrap();
        let sealed = sealed.into_bytes();
        for bit in 0..sealed.len() * 8 {
            let mut flipped = sealed.clone();
            flipped[bit / 8] ^= 1 << (bit % 8);

            let error = cipher.open::<C, Vec<u8>, _>(flipped.as_slice()).unwrap_err();
            if bit < 16 {
                let flipped_id = [flipped[0], flipped[1]];
                let known =
                    seal::KeyId::ALL.into_iter().find(|known| known.to_bytes() == flipped_id);
                let expected = known
                    .map_or(seal::OpenError::UnknownKey(u16::from_be_bytes(flipped_id)), |found| {
                        seal::OpenError::OtherClass { found, expected: id }
                    });
                assert_eq!(error, expected, "{id:?} {bit}");
            } else {
                assert_eq!(error, seal::OpenError::TagMismatch, "{id:?} {bit}");
            }
        }
    }

    for_each_class!(refused);
}

#[test]
fn only_the_key_that_sealed_a_ciphertext_opens_it() {
    let cipher = seal::testing::cipher();
    let sealed = sensitive(&cipher, b"a value").unwrap();

    let mut relabelled = sealed.clone();
    relabelled[..2].copy_from_slice(&pinned(seal::KeyId::Regular));
    let refused = cipher.open::<seal::Regular, Vec<u8>, _>(relabelled.as_slice());
    assert_eq!(refused, Err(seal::OpenError::TagMismatch));

    let key = |text: &str| text.parse::<seal::Key>().unwrap();
    let other = seal::Cipher::new(seal::Keys {
        sensitive: key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        regular: key("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="),
        totp: key("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="),
        admin_log: key("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="),
    })
    .unwrap();
    let refused = other.open::<seal::Sensitive, Vec<u8>, _>(sealed.as_slice());
    assert_eq!(refused, Err(seal::OpenError::TagMismatch));
    let theirs: seal::Ciphertext<seal::Regular> = other.seal(b"a value").unwrap();
    assert_eq!(cipher.open::<_, Vec<u8>, _>(&theirs), Err(seal::OpenError::TagMismatch));
}

#[test]
fn text_is_refused_where_the_bytes_arent_utf_8() {
    let cipher = seal::testing::cipher();
    let bytes: Vec<u8> = (0..=u8::MAX).collect();
    let sealed: seal::Ciphertext<seal::Regular> = cipher.seal(&bytes).unwrap();

    assert_eq!(cipher.open::<_, Vec<u8>, _>(&sealed).unwrap(), bytes);
    assert_eq!(cipher.open::<_, String, _>(&sealed), Err(seal::OpenError::NotUtf8));

    let text: seal::Ciphertext<seal::Regular> = cipher.seal("São Paulo").unwrap();
    assert_eq!(cipher.open::<_, String, _>(&text).unwrap(), "São Paulo");
    let refused = cipher.open::<seal::Regular, String, _>(&[0; seal::OVERHEAD_BYTES - 1][..]);
    assert_eq!(refused, Err(seal::OpenError::TooShort(seal::OVERHEAD_BYTES - 1)));
}

#[test]
fn a_key_is_base64_of_32_bytes() {
    let parse = |text: &str| text.parse::<seal::Key>().map(|_| ());

    for refused in ["not base64!", "AAAA AAAA", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
        assert_eq!(parse(refused), Err(seal::KeyError::NotBase64), "{refused:?}");
    }
    assert_eq!(
        parse("-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_8="),
        Err(seal::KeyError::NotBase64)
    );
    assert_eq!(parse("+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/+/8="), Ok(()));
    assert_eq!(parse(""), Err(seal::KeyError::Length(0)));
    assert_eq!(parse(&format!("{}AA==", "A".repeat(40))), Err(seal::KeyError::Length(31)));
    assert_eq!(parse(&"A".repeat(44)), Err(seal::KeyError::Length(33)));

    let (sensitive, regular, totp, admin_log) = (
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        "HxwdHB0bGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgE=",
        "VFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFQ=",
        "TExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEw=",
    );
    let cipher = || {
        seal::Cipher::new(seal::Keys {
            sensitive: sensitive.parse().unwrap(),
            regular: regular.parse().unwrap(),
            totp: totp.parse().unwrap(),
            admin_log: admin_log.parse().unwrap(),
        })
        .unwrap()
    };
    let sealed: seal::Ciphertext<seal::Sensitive> = cipher().seal(b"a value").unwrap();
    assert_eq!(cipher().open::<_, Vec<u8>, _>(&sealed).unwrap(), b"a value");
}

#[test]
fn two_classes_with_one_key_are_refused() {
    const KEYS: [&str; 4] = [
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
        "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
    ];
    let key = |index: usize| KEYS[index].parse::<seal::Key>().unwrap();
    let same = [
        ([0, 0, 1, 2], seal::KeyId::Sensitive, seal::KeyId::Regular, "Sensitive and Regular"),
        ([0, 1, 0, 2], seal::KeyId::Sensitive, seal::KeyId::Totp, "Sensitive and Totp"),
        ([0, 1, 2, 0], seal::KeyId::Sensitive, seal::KeyId::AdminLog, "Sensitive and AdminLog"),
        ([1, 0, 0, 2], seal::KeyId::Regular, seal::KeyId::Totp, "Regular and Totp"),
        ([1, 0, 2, 0], seal::KeyId::Regular, seal::KeyId::AdminLog, "Regular and AdminLog"),
        ([1, 2, 0, 0], seal::KeyId::Totp, seal::KeyId::AdminLog, "Totp and AdminLog"),
        ([0, 0, 0, 0], seal::KeyId::Sensitive, seal::KeyId::Regular, "Sensitive and Regular"),
    ];
    for ([sensitive, regular, totp, admin_log], first, second, named) in same {
        let refused = seal::Cipher::new(seal::Keys {
            sensitive: key(sensitive),
            regular: key(regular),
            totp: key(totp),
            admin_log: key(admin_log),
        });

        let error = refused.err().unwrap();
        assert_eq!(error, seal::SameKeys(first, second), "{named}");
        let message = format!("one key for {named}, where each class has its own");
        assert_eq!(error.to_string(), message);
    }
    let differ = seal::Keys { sensitive: key(0), regular: key(1), totp: key(2), admin_log: key(3) };
    assert!(seal::Cipher::new(differ).is_ok());
}

fn runner() -> proptest::test_runner::TestRunner {
    proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    })
}

fn plaintexts() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
    use proptest::strategy::Strategy as _;

    proptest::prop_oneof![
        proptest::collection::vec(proptest::arbitrary::any::<char>(), 1..16)
            .prop_map(|characters| String::from_iter(characters).into_bytes()),
        proptest::collection::vec(proptest::arbitrary::any::<u8>(), 1..64),
        proptest::collection::vec(proptest::arbitrary::any::<u8>(), 1000..1100),
    ]
}

#[test]
fn every_value_of_each_class_opens_back_as_its_bytes_and_as_text_where_it_is_utf_8() {
    fn round_trip<C: seal::Class>() {
        let cipher = seal::testing::cipher();
        let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
        runner()
            .run(&plaintexts(), |plaintext| {
                let sealed: seal::Ciphertext<C> = cipher.seal(&plaintext).unwrap();

                let bytes = sealed.as_bytes();
                proptest::prop_assert_eq!(bytes.len(), seal::OVERHEAD_BYTES + plaintext.len());
                proptest::prop_assert_eq!(&bytes[..2], &C::ID.to_bytes());
                let opened: Vec<u8> = cipher.open(&sealed).unwrap();
                proptest::prop_assert_eq!(&opened, &plaintext);
                let text: Result<String, _> = cipher.open(&sealed);
                if let Ok(expected) = std::str::from_utf8(&plaintext) {
                    seen.borrow_mut().insert("text");
                    proptest::prop_assert_eq!(text.as_deref(), Ok(expected));
                } else {
                    seen.borrow_mut().insert("not UTF-8");
                    proptest::prop_assert_eq!(text, Err(seal::OpenError::NotUtf8));
                }
                let as_each = [
                    (seal::Sensitive::ID, cipher.open::<seal::Sensitive, Vec<u8>, _>(bytes)),
                    (seal::Regular::ID, cipher.open::<seal::Regular, Vec<u8>, _>(bytes)),
                    (seal::Totp::ID, cipher.open::<seal::Totp, Vec<u8>, _>(bytes)),
                    (seal::AdminLog::ID, cipher.open::<seal::AdminLog, Vec<u8>, _>(bytes)),
                ];
                for (expected, opened) in as_each {
                    if expected == C::ID {
                        proptest::prop_assert_eq!(opened.as_ref(), Ok(&plaintext));
                    } else {
                        let other = seal::OpenError::OtherClass { found: C::ID, expected };
                        proptest::prop_assert_eq!(opened, Err(other));
                    }
                }
                Ok(())
            })
            .unwrap();

        let kinds = ["not UTF-8", "text"];
        assert_eq!(seen.into_inner(), kinds.into_iter().collect(), "{:?}", C::ID);
    }

    for_each_class!(round_trip);
}

const ID_BYTES: usize = 2;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const _: () = assert!(ID_BYTES + NONCE_BYTES + TAG_BYTES == seal::OVERHEAD_BYTES);

#[test]
fn a_flipped_bit_in_a_ciphertext_of_any_length_is_refused_as_what_it_hit() {
    fn refused<C: seal::Class>() {
        let cipher = seal::testing::cipher();
        let regions = ["id", "nonce", "sealed value", "tag"];
        let flips = (
            plaintexts(),
            proptest::sample::select(regions.to_vec()),
            proptest::arbitrary::any::<proptest::sample::Index>(),
        );
        let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
        runner()
            .run(&flips, |(plaintext, region, at)| {
                seen.borrow_mut().insert(region);
                let sealed: seal::Ciphertext<C> = cipher.seal(&plaintext).unwrap();
                let mut flipped = sealed.into_bytes();
                let value_start = ID_BYTES + NONCE_BYTES;
                let value_end = flipped.len() - TAG_BYTES;
                let byte_range = match region {
                    "id" => 0..ID_BYTES,
                    "nonce" => ID_BYTES..value_start,
                    "sealed value" => value_start..value_end,
                    "tag" => value_end..flipped.len(),
                    other => unreachable!("{other} is no region of a ciphertext"),
                };
                let bit_index = byte_range.start * 8 + at.index(byte_range.len() * 8);
                let byte_index = bit_index.div_euclid(8);
                flipped[byte_index] ^= 1 << (bit_index % 8);

                let error = cipher.open::<C, Vec<u8>, _>(flipped.as_slice()).unwrap_err();

                let id = [flipped[0], flipped[1]];
                let expected = if region == "id" {
                    let known = seal::KeyId::ALL.into_iter().find(|known| known.to_bytes() == id);
                    known.map_or(seal::OpenError::UnknownKey(u16::from_be_bytes(id)), |found| {
                        seal::OpenError::OtherClass { found, expected: C::ID }
                    })
                } else {
                    seal::OpenError::TagMismatch
                };
                proptest::prop_assert_eq!(error, expected, "bit {}", bit_index);
                Ok(())
            })
            .unwrap();

        assert_eq!(seen.into_inner(), regions.into_iter().collect(), "{:?}", C::ID);
    }

    for_each_class!(refused);
}

#[test]
fn a_ciphertext_cut_short_anywhere_is_refused_as_too_short_or_by_its_tag() {
    fn refused<C: seal::Class>() {
        let cipher = seal::testing::cipher();
        let cuts = (plaintexts(), proptest::arbitrary::any::<proptest::sample::Index>());
        let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
        runner()
            .run(&cuts, |(plaintext, at)| {
                let sealed: seal::Ciphertext<C> = cipher.seal(&plaintext).unwrap();
                let bytes = sealed.as_bytes();
                let length = at.index(bytes.len());

                let error = cipher.open::<C, Vec<u8>, _>(&bytes[..length]).unwrap_err();

                if length < seal::OVERHEAD_BYTES {
                    seen.borrow_mut().insert("too short");
                    proptest::prop_assert_eq!(error, seal::OpenError::TooShort(length));
                } else {
                    seen.borrow_mut().insert("by its tag");
                    proptest::prop_assert_eq!(error, seal::OpenError::TagMismatch);
                }
                Ok(())
            })
            .unwrap();

        let kinds = ["by its tag", "too short"];
        assert_eq!(seen.into_inner(), kinds.into_iter().collect(), "{:?}", C::ID);
    }

    for_each_class!(refused);
}
