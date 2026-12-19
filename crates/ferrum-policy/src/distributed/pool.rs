//! Bounded connection pool and owner shares (design section 5, "Capacity").
//!
//! **Owner: RL-03.** Empty boundary predeclared by RL-01: `maxConnections` sockets, at most
//! `32 x maxConnections` waiters, tenant share and platform reserve by [`super::OwnerClass`],
//! at most two concurrent connects with backoff.
