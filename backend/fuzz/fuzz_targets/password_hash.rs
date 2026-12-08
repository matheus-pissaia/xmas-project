#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz::password_hash::run(data));
