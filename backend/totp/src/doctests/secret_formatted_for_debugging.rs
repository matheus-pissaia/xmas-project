let secret = totp::Secret::generate().unwrap();
drop(format!("{secret:?}"));
