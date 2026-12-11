//! Client for the Ferrum admin API and the `ferrum admin` command (ADR-008, `docs/config-tooling-design.md`).
//!
//! - [`transport`]: HTTP/1.1 over TCP, TLS (optionally mutual) or a Unix socket, bounded in time and size.
//! - [`client`]: typed calls; every write carries `If-Match` with a revision the caller read.
//! - [`render`]: canonical YAML of configurations and slices, so that equal documents print equally.
//! - [`diff`]: line diff and unified output.
//! - [`cli`]: the command line.

pub mod cli;
pub mod client;
pub mod diff;
pub mod error;
pub mod render;
pub mod transport;

pub use client::{Client, Document, Revisioned};
pub use error::{ApiError, ClientError};
pub use transport::{Target, TlsSettings, Transport};
