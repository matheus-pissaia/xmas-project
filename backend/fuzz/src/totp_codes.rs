#[derive(Debug, arbitrary::Arbitrary)]
enum Input<'bytes> {
    Code(&'bytes str),
    RecoveryCode(&'bytes str),
    Secret {
        bytes: &'bytes [u8],
        issuer: &'bytes str,
        account: &'bytes str,
        code: &'bytes str,
        step: u64,
    },
}

pub fn run(data: &[u8]) {
    let Ok(input) = <Input<'_> as arbitrary::Arbitrary>::arbitrary_take_rest(
        arbitrary::Unstructured::new(data),
    ) else {
        return;
    };
    match input {
        Input::Code(text) => {
            let valid =
                text.len() == totp::DIGITS && text.bytes().all(|byte| byte.is_ascii_digit());
            assert_eq!(totp::Code::from_text(text).is_ok(), valid, "{text}");
        },
        Input::RecoveryCode(text) => {
            if let Ok(code) = totp::RecoveryCode::from_text(text) {
                let written = code.to_text();
                assert_eq!(written.len(), totp::RECOVERY_CODE_TEXT_BYTES);
                let read = totp::RecoveryCode::from_text(&written)
                    .unwrap_or_else(|error| unreachable!("{}: {error}", *written));
                assert_eq!(read.expose(), code.expose());
                let unsplit = |text: &str| text.replace('-', "").to_ascii_uppercase();
                assert_eq!(unsplit(&written), unsplit(text));
            }
        },
        Input::Secret { bytes, issuer, account, code, step } => {
            let Ok(secret) = totp::Secret::from_bytes(bytes) else {
                assert_ne!(bytes.len(), totp::SECRET_BYTES);
                return;
            };
            assert_eq!(secret.expose(), bytes);
            let made_issuer = totp::Issuer::new(issuer);
            let valid_issuer = !issuer.is_empty()
                && issuer.len() <= totp::ISSUER_BYTES_MAX
                && !issuer.contains(':');
            assert_eq!(made_issuer.is_ok(), valid_issuer, "{issuer}");
            let made_account = totp::Account::new(account);
            let valid_account = !account.is_empty() && account.len() <= totp::ACCOUNT_BYTES_MAX;
            assert_eq!(made_account.is_ok(), valid_account, "{account}");
            if let (Ok(issuer), Ok(account)) = (made_issuer, made_account) {
                let uri = secret.uri(issuer, account);
                assert!(uri.starts_with("otpauth://totp/"), "{}", *uri);
                assert!(uri.is_ascii(), "{}", *uri);
            }
            if let Ok(code) = totp::Code::from_text(code)
                && (1..u64::MAX).contains(&step)
                && let Some(matched) = secret.matched(&code, totp::Step::new(step))
            {
                assert!(matched.get().abs_diff(step) <= 1, "{matched:?} for {step}");
            }
        },
    }
}
