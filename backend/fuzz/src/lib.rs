#![cfg(feature = "targets")]

pub mod assertion;
pub mod cbor_differential;
pub mod cbor_reader;
pub mod cipher_keys;
pub mod cose_public_key;
pub mod forwarded;
pub mod handler_fields;
pub mod password_hash;
pub mod registration;
pub mod relying_party;
pub mod seal_open;
pub mod telemetry_requests;
pub mod totp_codes;
mod webauthn_response;

pub type Target = fn(&[u8]);

pub const TARGETS: [(&str, Target); 13] = [
    ("assertion", crate::assertion::run),
    ("cbor_differential", crate::cbor_differential::run),
    ("cbor_reader", crate::cbor_reader::run),
    ("cipher_keys", crate::cipher_keys::run),
    ("cose_public_key", crate::cose_public_key::run),
    ("forwarded", crate::forwarded::run),
    ("handler_fields", crate::handler_fields::run),
    ("password_hash", crate::password_hash::run),
    ("registration", crate::registration::run),
    ("relying_party", crate::relying_party::run),
    ("seal_open", crate::seal_open::run),
    ("telemetry_requests", crate::telemetry_requests::run),
    ("totp_codes", crate::totp_codes::run),
];
