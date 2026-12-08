pub const SERVICE_NAME: &str = "scaffold";

pub mod admin_logs;
pub mod admin_passkey_sign_in;
pub mod admin_passkeys;
pub mod admin_permissions;
pub mod admin_sessions;
pub mod admin_step_up;
pub mod admin_totp;
pub mod admins;
pub mod cron;
pub mod crons;
pub mod forwarded;
pub mod outbox;
pub mod ping;
pub mod samples;
pub mod watch;

#[cfg(doctest)]
mod doctests;
