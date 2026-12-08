let [code, ..] = totp::RecoveryCode::generate_all().unwrap();
drop(format!("{code:?}"));
