use proptest::strategy::Strategy as _;

pub(crate) fn taken_text() -> impl proptest::strategy::Strategy<Value = String> {
    let character = proptest::arbitrary::any::<char>()
        .prop_filter("a NUL is a case of its own", |character| *character != '\0');
    proptest::collection::vec(character, 1..4).prop_map(String::from_iter)
}

pub(crate) fn text() -> impl proptest::strategy::Strategy<Value = String> {
    proptest::prop_oneof![
        8 => taken_text(),
        1 => proptest::strategy::Just(String::new()),
        1 => proptest::strategy::Just("a\0b".to_owned()),
    ]
}

pub(crate) fn v7() -> impl proptest::strategy::Strategy<Value = uuid::Uuid> {
    proptest::arbitrary::any::<[u8; 16]>().prop_map(|mut bytes| {
        bytes[6] = (bytes[6] & 0x0f) | 0x70;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        uuid::Uuid::from_bytes(bytes)
    })
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Form {
    Hyphenated,
    Simple,
    Braced,
    Capitals,
    BracedSimple,
    EveryFourDigits,
    Urn,
}

impl Form {
    pub(crate) fn format(self, uuid: uuid::Uuid) -> String {
        match self {
            Self::Hyphenated => uuid.hyphenated().to_string(),
            Self::Simple => uuid.simple().to_string(),
            Self::Braced => uuid.braced().to_string(),
            Self::Capitals => uuid.hyphenated().to_string().to_uppercase(),
            Self::BracedSimple => format!("{{{}}}", uuid.simple()),
            Self::EveryFourDigits => {
                let digits: Vec<char> = uuid.simple().to_string().chars().collect();
                let groups: Vec<String> = digits.chunks(4).map(String::from_iter).collect();
                assert_eq!(groups.len(), 8, "{uuid}");
                groups.join("-")
            },
            Self::Urn => uuid.urn().to_string(),
        }
    }
}

pub(crate) fn taken_form() -> impl proptest::strategy::Strategy<Value = Form> {
    proptest::prop_oneof![
        proptest::strategy::Just(Form::Hyphenated),
        proptest::strategy::Just(Form::Simple),
        proptest::strategy::Just(Form::Braced),
        proptest::strategy::Just(Form::Capitals),
        proptest::strategy::Just(Form::BracedSimple),
        proptest::strategy::Just(Form::EveryFourDigits),
    ]
}

pub(crate) fn form() -> impl proptest::strategy::Strategy<Value = Form> {
    proptest::prop_oneof![6 => taken_form(), 1 => proptest::strategy::Just(Form::Urn)]
}

#[derive(Debug, Clone)]
pub(crate) enum Sent {
    Created(usize, Form),
    Drawn(uuid::Uuid, Form),
    NoUuid(&'static str),
}

pub(crate) fn sent(
    samples: usize,
    no_uuids: Vec<&'static str>,
) -> impl proptest::strategy::Strategy<Value = Sent> {
    assert!(samples > 0);
    proptest::prop_oneof![
        4 => (0..samples, form()).prop_map(|(sample, form)| Sent::Created(sample, form)),
        2 => (v7(), form()).prop_map(|(uuid, form)| Sent::Drawn(uuid, form)),
        2 => (proptest::arbitrary::any::<u128>(), form())
            .prop_map(|(bits, form)| Sent::Drawn(uuid::Uuid::from_u128(bits), form)),
        1 => proptest::sample::select(no_uuids).prop_map(Sent::NoUuid),
    ]
}
