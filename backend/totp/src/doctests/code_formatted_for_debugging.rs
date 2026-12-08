let code = totp::Code::from_text("123456").unwrap();
drop(format!("{code:?}"));
