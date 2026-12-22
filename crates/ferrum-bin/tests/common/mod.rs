//! Shared by the tests that run the real `ferrum` binary.

use std::{
    net::TcpListener,
    sync::{
        OnceLock,
        atomic::{AtomicU16, Ordering},
    },
};

/// A port that nothing listens on and that is handed out once. It lies below the default
/// ephemeral range (32768 and up): a released `bind(0)` port could be given to a parallel
/// test's server or client before the gateway binds it. Each process claims a block of ports by
/// listening on the first one until it exits.
pub fn free_port() -> u16 {
    static CLAIM: OnceLock<(TcpListener, u16)> = OnceLock::new();
    static NEXT: AtomicU16 = AtomicU16::new(1);
    const BLOCK: u16 = 100;
    let (_, base) = CLAIM.get_or_init(|| {
        (20_000..32_000)
            .step_by(BLOCK.into())
            .find_map(|base| Some((TcpListener::bind(("127.0.0.1", base)).ok()?, base)))
            .expect("a free block of test ports")
    });
    loop {
        let offset = NEXT.fetch_add(1, Ordering::SeqCst);
        assert!(offset < BLOCK, "test port block exhausted");
        if TcpListener::bind(("127.0.0.1", base + offset)).is_ok() {
            return base + offset;
        }
    }
}
