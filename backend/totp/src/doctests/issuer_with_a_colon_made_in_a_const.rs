const ISSUER: totp::Issuer<'static> = totp::Issuer::new_or_panic("scaffold:admin");

let _ = ISSUER;
