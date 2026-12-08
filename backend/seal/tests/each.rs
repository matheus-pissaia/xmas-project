use seal::Open as _;
use seal::Seal as _;
type Pair = (seal::Ciphertext<seal::Sensitive>, seal::Ciphertext<seal::Sensitive>);
type Three = (
    seal::Ciphertext<seal::Regular>,
    seal::Ciphertext<seal::Sensitive>,
    seal::Ciphertext<seal::Regular>,
);
type Four<T> = (T, T, T, T);

type Nested = (
    seal::Ciphertext<seal::Sensitive>,
    Option<(seal::Ciphertext<seal::Regular>, [seal::Ciphertext<seal::Sensitive>; 2])>,
    Option<seal::Ciphertext<seal::Regular>>,
    Vec<seal::Ciphertext<seal::Regular>>,
);
type NestedOpened = (String, Option<(String, [String; 2])>, Option<String>, Vec<String>);

type NestedClasses =
    (seal::Sensitive, (seal::Regular, seal::Sensitive), seal::Regular, seal::Regular);

fn nonce<C: seal::Class>(sealed: &seal::Ciphertext<C>) -> &[u8] {
    &sealed.as_bytes()[2..14]
}

#[test]
fn one_value_an_option_an_array_a_list_and_a_tuple_each_seal_in_one_call_and_open_back() {
    let cipher = seal::testing::cipher();

    let sealed: seal::Ciphertext<seal::Sensitive> = cipher.seal("a value").unwrap();
    let opened: String = cipher.open(&sealed).unwrap();
    assert_eq!(opened, "a value");
    let opened: Vec<u8> = cipher.open::<seal::Sensitive, _, _>(sealed.as_bytes()).unwrap();
    assert_eq!(opened, b"a value");

    let sealed: Option<seal::Ciphertext<seal::Sensitive>> = cipher.seal(&Some("a value")).unwrap();
    let opened: Option<String> = cipher.open(&sealed).unwrap();
    assert_eq!(opened.as_deref(), Some("a value"));

    let sealed: [seal::Ciphertext<seal::Regular>; 3] = cipher.seal(&["a", "bc", "def"]).unwrap();
    let lengths = sealed.each_ref().map(|sealed| sealed.as_bytes().len() - seal::OVERHEAD_BYTES);
    assert_eq!(lengths, [1, 2, 3]);
    let opened: [String; 3] = cipher.open(&sealed).unwrap();
    assert_eq!(opened, ["a", "bc", "def"]);
    let bytes = Vec::from(sealed.each_ref().map(seal::Ciphertext::as_bytes));
    let opened: Vec<String> = cipher.open::<seal::Regular, _, _>(&bytes).unwrap();
    assert_eq!(opened, ["a", "bc", "def"]);

    let list = vec!["a".to_owned(), "bc".to_owned()];
    let sealed: Vec<seal::Ciphertext<seal::Regular>> = cipher.seal(&list).unwrap();
    let from_slice: Vec<seal::Ciphertext<seal::Regular>> = cipher.seal(&list[..1]).unwrap();
    let (opened, one): (Vec<String>, Vec<String>) = cipher.open(&(&sealed, &from_slice)).unwrap();
    assert_eq!((opened, one), (list, vec!["a".to_owned()]));

    let plaintext: (&str, &[u8]) = ("123.456.789-09", &[0, 255]);
    let sealed: (seal::Ciphertext<seal::Sensitive>, seal::Ciphertext<seal::Regular>) =
        cipher.seal(&plaintext).unwrap();
    let (secret, note) = (sealed.0.as_bytes(), sealed.1.as_bytes());
    assert_eq!((&secret[..2], &note[..2]), (&[0, 1][..], &[0, 2][..]));
    let opened: (String, Vec<u8>) = cipher.open(&sealed).unwrap();
    assert_eq!(opened, ("123.456.789-09".to_owned(), vec![0, 255]));
    let opened =
        cipher.open::<(seal::Sensitive, seal::Regular), (String, Vec<u8>), _>(&(secret, note));
    assert_eq!(opened.unwrap(), ("123.456.789-09".to_owned(), vec![0, 255]));
}

#[test]
fn a_tuple_of_each_arity_opens_each_value_in_its_place() {
    let cipher = seal::testing::cipher();

    let three: Three = cipher.seal(&("a", "b", "c")).unwrap();
    let opened: (String, String, String) = cipher.open(&three).unwrap();
    assert_eq!(opened, ("a".to_owned(), "b".to_owned(), "c".to_owned()));

    let lists = (vec!["a", "b"], vec![&b"c"[..]]);
    let sealed: (Vec<seal::Ciphertext<seal::Sensitive>>, Vec<seal::Ciphertext<seal::Regular>>) =
        cipher.seal(&lists).unwrap();
    let (texts, bytes): (Vec<String>, Vec<Vec<u8>>) = cipher.open(&sealed).unwrap();
    assert_eq!((texts, bytes), (vec!["a".to_owned(), "b".to_owned()], vec![b"c".to_vec()]));

    let nested = ("a", Some(("b", ["c", "d"])), None::<&str>, vec!["e", "f"]);
    let sealed: Nested = cipher.seal(&nested).unwrap();
    let (first, Some((second, [third, fourth])), None, rest) = &sealed else {
        panic!("{sealed:?}");
    };
    assert_eq!(rest.len(), 2);
    let bytes = (
        first.as_bytes(),
        Some((second.as_bytes(), [third.as_bytes(), fourth.as_bytes()])),
        None::<&[u8]>,
        rest.iter().map(seal::Ciphertext::as_bytes).collect::<Vec<_>>(),
    );
    let from_bytes: NestedOpened = cipher.open::<NestedClasses, _, _>(&bytes).unwrap();
    let opened: NestedOpened = cipher.open(&sealed).unwrap();
    let expected = (
        nested.0.to_owned(),
        nested.1.map(|(second, pair)| (second.to_owned(), pair.map(str::to_owned))),
        None,
        nested.3.into_iter().map(str::to_owned).collect(),
    );
    assert_eq!((&opened, &from_bytes), (&expected, &expected));
}

#[test]
fn none_seals_to_none_and_opens_from_none() {
    let cipher = seal::testing::cipher();

    let sealed: (seal::Ciphertext<seal::Sensitive>, Option<seal::Ciphertext<seal::Regular>>) =
        cipher.seal(&("a value", None::<&str>)).unwrap();
    assert!(sealed.1.is_none(), "{sealed:?}");
    let opened: (String, Option<String>) = cipher.open(&sealed).unwrap();
    assert_eq!(opened, ("a value".to_owned(), None));
    let none: Option<Vec<u8>> = cipher.open::<seal::Regular, _, _>(&None::<&[u8]>).unwrap();
    assert_eq!(none, None);

    let empty: Vec<seal::Ciphertext<seal::Regular>> = cipher.seal(&Vec::<&str>::new()).unwrap();
    assert_eq!(empty, []);
    assert_eq!(cipher.open::<_, Vec<String>, _>(&empty), Ok(Vec::new()));
}

#[test]
fn a_vec_and_a_vec_of_options_seal_and_open_back_each_in_its_place() {
    let cipher = seal::testing::cipher();

    let values = vec!["a".to_owned(), "bc".to_owned(), "def".to_owned()];
    let sealed: Vec<seal::Ciphertext<seal::Sensitive>> = cipher.seal(&values).unwrap();
    assert_eq!(sealed.len(), 3);
    let opened: Vec<String> = cipher.open(&sealed).unwrap();
    assert_eq!(opened, values);

    let optional = vec![Some("a"), None, Some("c"), None];
    let sealed: Vec<Option<seal::Ciphertext<seal::Regular>>> = cipher.seal(&optional).unwrap();
    let present = sealed.iter().map(Option::is_some).collect::<Vec<_>>();
    assert_eq!(present, [true, false, true, false]);
    let opened: Vec<Option<String>> = cipher.open(&sealed).unwrap();
    assert_eq!(opened, optional.iter().map(|value| value.map(str::to_owned)).collect::<Vec<_>>());
    let bytes: Vec<Option<&[u8]>> =
        sealed.iter().map(|each| each.as_ref().map(seal::Ciphertext::as_bytes)).collect();
    let opened: Vec<Option<Vec<u8>>> = cipher.open::<seal::Regular, _, _>(&bytes).unwrap();
    assert_eq!(opened, [Some(b"a".to_vec()), None, Some(b"c".to_vec()), None]);

    let empty =
        cipher.seal::<_, Vec<Option<seal::Ciphertext<seal::Regular>>>>(&vec![None, Some("")]);
    assert_eq!(empty, Err(seal::SealError::Empty));
    let (secret, _): (seal::Ciphertext<seal::Sensitive>, Option<seal::Ciphertext<seal::Regular>>) =
        cipher.seal(&("a", None::<&str>)).unwrap();
    let other =
        cipher.open::<seal::Regular, Vec<Option<String>>, _>(&vec![None, Some(secret.as_bytes())]);
    let expected = seal::OpenError::OtherClass {
        found: seal::KeyId::Sensitive,
        expected: seal::KeyId::Regular,
    };
    assert_eq!(other, Err(expected));
}

#[test]
fn each_value_gets_a_nonce_of_its_own() {
    let cipher = seal::testing::cipher();

    let [first, second]: [seal::Ciphertext<seal::Sensitive>; 2] =
        cipher.seal(&["same"; 2]).unwrap();
    assert_ne!(first, second);
    assert_ne!(nonce(&first), nonce(&second));
    let (third, fourth): Pair = cipher.seal(&("same", "same")).unwrap();
    assert_ne!(nonce(&third), nonce(&fourth));
    let listed: Vec<seal::Ciphertext<seal::Sensitive>> = cipher.seal(&vec!["same"; 2]).unwrap();
    assert_ne!(nonce(&listed[0]), nonce(&listed[1]));
    let all = [vec![first, second, third, fourth], listed].concat();
    let opened: Vec<String> = cipher.open(&all).unwrap();
    assert_eq!(opened, ["same"; 6]);
}

#[test]
fn a_value_of_one_class_is_refused_as_another() {
    let cipher = seal::testing::cipher();
    let (secret, note): (seal::Ciphertext<seal::Sensitive>, seal::Ciphertext<seal::Regular>) =
        cipher.seal(&("a", "b")).unwrap();
    let (secret, note) = (secret.as_bytes(), note.as_bytes());
    let regular_as_sensitive = seal::OpenError::OtherClass {
        found: seal::KeyId::Regular,
        expected: seal::KeyId::Sensitive,
    };
    let sensitive_as_regular = seal::OpenError::OtherClass {
        found: seal::KeyId::Sensitive,
        expected: seal::KeyId::Regular,
    };

    let swapped =
        cipher.open::<(seal::Regular, seal::Sensitive), (String, String), _>(&(secret, note));
    assert_eq!(swapped, Err(sensitive_as_regular));
    let second =
        cipher.open::<(seal::Sensitive, seal::Sensitive), (String, String), _>(&(secret, note));
    assert_eq!(second, Err(regular_as_sensitive));
    let optional = cipher.open::<seal::Regular, Option<String>, _>(&Some(secret));
    assert_eq!(optional, Err(sensitive_as_regular));
    let array = cipher.open::<seal::Sensitive, [String; 2], _>(&[secret, note]);
    assert_eq!(array, Err(regular_as_sensitive));
    let list = cipher.open::<seal::Sensitive, Vec<String>, _>(&vec![secret, note]);
    assert_eq!(list, Err(regular_as_sensitive));
}

#[test]
fn a_failure_in_one_value_fails_the_whole_call_and_says_which_kind() {
    let cipher = seal::testing::cipher();

    assert_eq!(cipher.seal::<_, Pair>(&("a", "")), Err(seal::SealError::Empty));
    assert_eq!(cipher.seal::<_, Pair>(&("", "a")), Err(seal::SealError::Empty));
    let some_empty = cipher.seal::<_, Option<seal::Ciphertext<seal::Regular>>>(&Some(""));
    assert_eq!(some_empty, Err(seal::SealError::Empty));
    let one_empty = cipher.seal::<_, [seal::Ciphertext<seal::Regular>; 3]>(&["a", "", "c"]);
    assert_eq!(one_empty, Err(seal::SealError::Empty));
    let listed_empty = cipher.seal::<_, Vec<seal::Ciphertext<seal::Regular>>>(&vec!["a", ""]);
    assert_eq!(listed_empty, Err(seal::SealError::Empty));

    let good: seal::Ciphertext<seal::Sensitive> = cipher.seal(b"a").unwrap();
    let good = good.as_bytes();
    let mut flipped = good.to_vec();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    let bytes: seal::Ciphertext<seal::Sensitive> = cipher.seal(&[0xff_u8]).unwrap();
    let short: &[u8] = &[0; 3];
    let cases: [(&[u8], seal::OpenError); 3] = [
        (short, seal::OpenError::TooShort(3)),
        (&flipped, seal::OpenError::TagMismatch),
        (bytes.as_bytes(), seal::OpenError::NotUtf8),
    ];
    for (bad, error) in cases {
        let last =
            cipher.open::<(seal::Sensitive, seal::Sensitive), (String, String), _>(&(good, bad));
        assert_eq!(last, Err(error), "{error:?}");
        let first =
            cipher.open::<(seal::Sensitive, seal::Sensitive), (String, String), _>(&(bad, good));
        assert_eq!(first, Err(error), "{error:?}");
        let array = cipher.open::<seal::Sensitive, [String; 3], _>(&[good, bad, good]);
        assert_eq!(array, Err(error), "{error:?}");
        let listed = cipher.open::<seal::Sensitive, Vec<String>, _>(&vec![good, good, bad]);
        assert_eq!(listed, Err(error), "{error:?}");
    }
}

#[derive(Debug)]
struct Wiped<'count>(&'count std::cell::Cell<u32>);

impl zeroize::Zeroize for Wiped<'_> {
    fn zeroize(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

struct Probe<'count>(Option<&'count std::cell::Cell<u32>>);

impl<'count> seal::Opens<seal::Sensitive, Wiped<'count>> for Probe<'count> {
    fn open_with(&self, _: &(impl seal::Open + ?Sized)) -> Result<Wiped<'count>, seal::OpenError> {
        self.0.map(Wiped).ok_or(seal::OpenError::TagMismatch)
    }
}

#[test]
fn what_opened_before_a_failure_is_wiped() {
    let cipher = seal::testing::cipher();
    let count = std::cell::Cell::new(0);
    let (opens, fails) = (|| Probe(Some(&count)), || Probe(None));

    let pair =
        cipher.open::<(seal::Sensitive, seal::Sensitive), (Wiped, Wiped), _>(&(opens(), fails()));
    assert_eq!(pair.unwrap_err(), seal::OpenError::TagMismatch);
    assert_eq!(count.get(), 1);
    let four = (opens(), opens(), opens(), fails());
    let four = cipher.open::<Four<seal::Sensitive>, Four<Wiped>, _>(&four);
    assert_eq!(four.unwrap_err(), seal::OpenError::TagMismatch);
    assert_eq!(count.get(), 4);
    let array = cipher.open::<seal::Sensitive, [Wiped; 3], _>(&[opens(), opens(), fails()]);
    assert_eq!(array.unwrap_err(), seal::OpenError::TagMismatch);
    assert_eq!(count.get(), 6);
    let list = cipher.open::<seal::Sensitive, Vec<Wiped>, _>(&vec![opens(), fails()]);
    assert_eq!(list.unwrap_err(), seal::OpenError::TagMismatch);
    assert_eq!(count.get(), 7);
    let optional = vec![Some(opens()), None, Some(opens()), Some(fails())];
    let optional = cipher.open::<seal::Sensitive, Vec<Option<Wiped>>, _>(&optional);
    assert_eq!(optional.unwrap_err(), seal::OpenError::TagMismatch);
    assert_eq!(count.get(), 9);

    let given =
        cipher.open::<(seal::Sensitive, seal::Sensitive), (Wiped, Wiped), _>(&(opens(), opens()));
    let array = cipher.open::<seal::Sensitive, [Wiped; 2], _>(&[opens(), opens()]);
    let list = cipher.open::<seal::Sensitive, Vec<Wiped>, _>(&vec![opens(), opens()]);
    let (given, array, list) = (given.unwrap(), array.unwrap(), list.unwrap());
    assert_eq!(count.get(), 9, "{given:?} {array:?} {list:?}");
}

type Shaped = (
    seal::Ciphertext<seal::Sensitive>,
    Option<seal::Ciphertext<seal::Regular>>,
    [seal::Ciphertext<seal::Sensitive>; 2],
    Vec<Option<seal::Ciphertext<seal::Regular>>>,
);
type ShapedOpened = (String, Option<Vec<u8>>, [String; 2], Vec<Option<String>>);

#[test]
fn values_of_any_shape_seal_in_one_call_and_open_back_each_in_its_place_unless_one_is_empty() {
    use proptest::strategy::Strategy as _;

    let text = proptest::prop_oneof![
        9 => proptest::collection::vec(proptest::arbitrary::any::<char>(), 1..6)
            .prop_map(String::from_iter),
        1 => proptest::strategy::Just(String::new()),
    ];
    let bytes = proptest::prop_oneof![
        9 => proptest::collection::vec(proptest::arbitrary::any::<u8>(), 1..6),
        1 => proptest::strategy::Just(Vec::new()),
    ];
    let shapes = (
        text.clone(),
        proptest::option::of(bytes),
        [text.clone(), text.clone()],
        proptest::collection::vec(proptest::option::of(text), 0..4),
    );
    let config = proptest::test_runner::Config {
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    };
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let cipher = seal::testing::cipher();
    let seen = std::cell::RefCell::new(std::collections::BTreeSet::new());
    runner
        .run(&shapes, |plaintext| {
            let (text, bytes, pair, listed) = &plaintext;
            let empty = text.is_empty()
                || bytes.as_ref().is_some_and(Vec::is_empty)
                || pair.iter().any(String::is_empty)
                || listed.iter().flatten().any(String::is_empty);

            let sealed = cipher.seal::<_, Shaped>(&plaintext);

            let Ok(sealed) = sealed else {
                seen.borrow_mut().insert("refused");
                proptest::prop_assert!(empty, "{:?}", plaintext);
                proptest::prop_assert_eq!(sealed, Err(seal::SealError::Empty));
                return Ok(());
            };
            seen.borrow_mut().insert(if bytes.is_none() {
                "sealed, with a None"
            } else {
                "sealed"
            });
            proptest::prop_assert!(!empty, "{:?}", plaintext);
            let opened: ShapedOpened = cipher.open(&sealed).unwrap();
            proptest::prop_assert_eq!(&opened, &plaintext);
            let (first, maybe, two, list) = &sealed;
            let mut nonces = vec![nonce(first), nonce(&two[0]), nonce(&two[1])];
            nonces.extend(maybe.iter().map(nonce));
            nonces.extend(list.iter().flatten().map(nonce));
            let distinct: std::collections::BTreeSet<_> = nonces.iter().collect();
            proptest::prop_assert_eq!(distinct.len(), nonces.len());
            Ok(())
        })
        .unwrap();

    let kinds = ["refused", "sealed", "sealed, with a None"];
    assert_eq!(seen.into_inner(), kinds.into_iter().collect());
}
