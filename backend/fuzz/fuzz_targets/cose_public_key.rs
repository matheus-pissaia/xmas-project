#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz::cose_public_key::run(data));
