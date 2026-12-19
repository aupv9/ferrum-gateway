//! Minimal RESP2 client over `tokio-openssl` (design sections 4.1, 5 and 11).
//!
//! **Owner: RL-03.** Empty boundary predeclared by RL-01. RL-03 implements
//! [`super::DistributedStore`] here: one command in flight per connection, `AUTH` once, then only
//! `EVALSHA` (plus `SCRIPT LOAD` after `NOSCRIPT`), no replay, a connection with an ambiguous
//! reply is destroyed, all sockets owned by one background runtime.
