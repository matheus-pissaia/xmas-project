#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz::cipher_keys::run(data));
