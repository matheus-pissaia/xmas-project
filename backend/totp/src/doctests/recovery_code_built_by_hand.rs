let _ = totp::RecoveryCode(Box::new(zeroize::Zeroizing::new([0; 10])));
