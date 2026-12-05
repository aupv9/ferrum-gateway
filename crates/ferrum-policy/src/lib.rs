//! Request policies: JWT authentication (FR-12) and local rate limiting (FR-13).
//!
//! This crate is a pure library. The proxy compiles a [`JwtVerifier`] and a
//! [`RateLimiter`] per route at config-compile time, shares them through `Arc`,
//! and maps rejections to HTTP with [`PolicyOutcome`].

mod jwks;
mod jwt;
mod outcome;
mod ratelimit;

#[cfg(test)]
mod test_util;

pub use jwks::{AddressGuard, JwksError, JwksStore, KeySet, jwks_url_host};
pub use jwt::{AuthError, BuildError, Claims, JwtVerifier};
pub use outcome::PolicyOutcome;
pub use ratelimit::{Clock, Decision, ManualClock, MonotonicClock, RateLimiter};
