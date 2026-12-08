let code = totp::Code::from_text("123456").unwrap();
let secret = totp::Secret::from_bytes(&[1; totp::SECRET_BYTES]).unwrap();
assert_eq!(secret.matched(&code, totp::Step::new(1)), None);
