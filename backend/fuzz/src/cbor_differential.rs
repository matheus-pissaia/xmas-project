const CIBORIUM_RECURSION_MAX: usize = webauthn::cbor::DEPTH_MAX + 4;
const STACK_MAX: usize = 1 + 2 * 16 * 4;

const _: () = assert!(webauthn::cbor::DEPTH_MAX == 4);
const _: () = assert!(webauthn::cbor::ITEMS_MAX == 16);

pub fn run(data: &[u8]) {
    let mut reader = webauthn::cbor::Reader::new(data);
    let ours = reader.skip(0).map(|()| reader.position()).ok();
    assert_eq!(ours, reference(data), "{data:02x?}");
}

fn reference(data: &[u8]) -> Option<usize> {
    let mut rest = data;
    let value = ciborium::de::from_reader_with_recursion_limit::<ciborium::Value, _>(
        &mut rest,
        CIBORIUM_RECURSION_MAX,
    )
    .ok()?;
    assert!(rest.len() <= data.len());
    let length = data.len() - rest.len();
    if !read_by_webauthn(&value, length) {
        return None;
    }
    let mut encoded = Vec::with_capacity(length);
    ciborium::ser::into_writer(&value, &mut encoded)
        .unwrap_or_else(|error| unreachable!("a decoded value encodes: {error}"));
    (encoded == data[..length]).then_some(length)
}

fn items_within(count: usize, depth: usize) -> bool {
    assert!(depth <= webauthn::cbor::DEPTH_MAX);
    if count == 0 {
        return true;
    }
    if depth >= webauthn::cbor::DEPTH_MAX {
        return false;
    }
    u64::try_from(count).is_ok_and(|count| count <= webauthn::cbor::ITEMS_MAX)
}

fn read_by_webauthn(root: &ciborium::Value, length: usize) -> bool {
    assert!(length > 0);
    let mut stack = Vec::with_capacity(STACK_MAX);
    stack.push((root, 0_usize));
    for _ in 0..length {
        let Some((value, depth)) = stack.pop() else {
            return true;
        };
        assert!(depth <= webauthn::cbor::DEPTH_MAX);
        match value {
            ciborium::Value::Integer(integer) => {
                if i64::try_from(*integer).is_err() {
                    return false;
                }
            },
            ciborium::Value::Bytes(_) | ciborium::Value::Text(_) | ciborium::Value::Bool(_) => {},
            ciborium::Value::Array(items) => {
                if !items_within(items.len(), depth) {
                    return false;
                }
                for item in items {
                    stack.push((item, depth + 1));
                }
                assert!(stack.len() <= STACK_MAX);
            },
            ciborium::Value::Map(entries) => {
                if !items_within(entries.len(), depth) {
                    return false;
                }
                for (key, entry) in entries {
                    stack.push((key, depth + 1));
                    stack.push((entry, depth + 1));
                }
                assert!(stack.len() <= STACK_MAX);
            },
            _ => return false,
        }
    }
    assert!(stack.is_empty(), "every CBOR value takes a byte at least");
    true
}
