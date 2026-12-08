let key: blind_index::Key = format!("{}==", "A".repeat(86)).parse().unwrap();
let _ = std::hint::black_box(key);
