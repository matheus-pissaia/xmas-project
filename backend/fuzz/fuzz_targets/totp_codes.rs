#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz::totp_codes::run(data));
