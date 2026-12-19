//! Process-wide breaker of the backend client (design section 5, "Breaker").
//!
//! **Owner: RL-03.** Empty boundary predeclared by RL-01: `breaker.failures` consecutive
//! failures open it for `breaker.openMs`; half-open admits exactly one probe. Separate from
//! `ferrum-upstream`'s `CircuitBreaker`.
