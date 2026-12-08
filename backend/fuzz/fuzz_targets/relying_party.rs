#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz::relying_party::run(data));
