let _ = totp::Secret(Box::new(zeroize::Zeroizing::new([0; 20])));
