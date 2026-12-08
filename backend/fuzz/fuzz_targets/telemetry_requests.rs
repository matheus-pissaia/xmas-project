#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| fuzz::telemetry_requests::run(data));
