const STEPS_MAX: usize = 64;
const SKIP_DEPTH_MODULUS: u8 = 8;
const HEAD_LENGTHS: [usize; 5] = [1, 2, 3, 5, 9];

#[derive(Debug, arbitrary::Arbitrary)]
enum Step {
    Integer,
    Bytes,
    Text,
    MapCount,
    Skip(u8),
    Take(u16),
    TakeOne,
    TakeFour,
    Since(u16),
}

pub fn run(data: &[u8]) {
    let mut unstructured = arbitrary::Unstructured::new(data);
    let Ok(steps) = <Vec<Step> as arbitrary::Arbitrary>::arbitrary(&mut unstructured) else {
        return;
    };
    let bytes = unstructured.take_rest();
    let mut reader = webauthn::cbor::Reader::new(bytes);
    for step in steps.iter().take(STEPS_MAX) {
        let before = reader.position();
        match step {
            Step::Integer => {
                if reader.integer().is_ok() {
                    assert!(HEAD_LENGTHS.contains(&(reader.position() - before)));
                }
            },
            Step::Bytes => {
                if let Ok(read) = reader.bytes() {
                    assert_eq!(read, &bytes[reader.position() - read.len()..reader.position()]);
                }
            },
            Step::Text => {
                if let Ok(read) = reader.text() {
                    assert_eq!(
                        read.as_bytes(),
                        &bytes[reader.position() - read.len()..reader.position()]
                    );
                }
            },
            Step::MapCount => {
                if let Ok(count) = reader.map_count() {
                    assert!(count <= webauthn::cbor::ITEMS_MAX, "{count} entries");
                    assert!(HEAD_LENGTHS.contains(&(reader.position() - before)));
                }
            },
            Step::Skip(depth) => match reader.skip(usize::from(*depth % SKIP_DEPTH_MODULUS)) {
                Ok(()) | Err(webauthn::cbor::Malformed) => {},
            },
            Step::Take(length) => match reader.take(usize::from(*length)) {
                Ok(read) => assert_eq!(read, &bytes[before..reader.position()]),
                Err(webauthn::cbor::Malformed) => {
                    assert_eq!(reader.position(), before, "a refused take moves nothing");
                },
            },
            Step::TakeOne => match reader.take_array::<1>() {
                Ok(read) => assert_eq!(read, bytes[before..][..1]),
                Err(webauthn::cbor::Malformed) => {
                    assert_eq!(reader.position(), before, "a refused take_array moves nothing");
                },
            },
            Step::TakeFour => match reader.take_array::<4>() {
                Ok(read) => assert_eq!(read, bytes[before..][..4]),
                Err(webauthn::cbor::Malformed) => {
                    assert_eq!(reader.position(), before, "a refused take_array moves nothing");
                },
            },
            Step::Since(start) => {
                let start = usize::from(*start) % (reader.position() + 1);
                assert_eq!(reader.since(start), &bytes[start..reader.position()]);
            },
        }
        assert!(reader.position() >= before, "a reader reads forward");
        assert!(reader.position() <= bytes.len(), "a reader reads inside its bytes");
        assert_eq!(reader.finished(), reader.position() == bytes.len());
    }
}
