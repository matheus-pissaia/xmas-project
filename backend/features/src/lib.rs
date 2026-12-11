pub const SERVICE_NAME: &str = "scaffold";

pub mod forwarded;
pub mod login;
pub mod outbox;
pub mod samples;

#[cfg(doctest)]
mod doctests;
