//! FR-19 distributed rate limiting: shared types and module boundaries
//! (design docs/distributed-rate-limiting-design.md, sections 4, 5 and 13).
//!
//! | File | Owner | Content |
//! |---|---|---|
//! | `mod.rs` | RL-01 | [`BucketIdentity`] and its key, check request/outcome/error types, the [`DistributedStore`] trait, the counting [`FakeStore`] |
//! | `bucket.rs`, `bucket.lua` | RL-02 | atomic script, `ARGV` encoder, reply decoder, reference model |
//! | `client.rs`, `pool.rs`, `breaker.rs` | RL-03 | RESP2/TLS client implementing [`DistributedStore`], bounded pool, breaker |
//!
//! Nothing in this module opens a socket or spawns a task by itself. Without
//! `rateLimitBackend` no client exists (ADR-002: the default request path has no Redis).

pub mod breaker;
pub mod bucket;
pub mod client;
pub mod pool;

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use ferrum_model::{DISTRIBUTED_PLATFORM_OWNER, DistributedRateLimit, RateLimitBackend};

pub use ferrum_model::{DistributedKind, FailureMode};

use crate::{Decision, PolicyOutcome};

/// Prefix of every bucket key; the realm follows.
pub const KEY_PREFIX: &str = "ferrum:rl:v1:";
/// Domain separator at the start of the hashed identity encoding.
const ENCODING_DOMAIN: &[u8] = b"ferrum-rl-v1\0";
const MAX_REALM_BYTES: usize = 32;

/// Why a [`BucketIdentity`] could not be built. Validated configuration never produces one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityError {
    /// The named part is empty.
    Empty(&'static str),
    /// The named part does not fit its length prefix (or the realm rule).
    Invalid(&'static str),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty(part) => write!(f, "bucket identity {part} is empty"),
            Self::Invalid(part) => write!(f, "bucket identity {part} is invalid"),
        }
    }
}

impl std::error::Error for IdentityError {}

/// `(realm, gateway, owner, kind, id)`: what one shared bucket protects (design section 4.2).
/// Built from compiled configuration only; no request value ever enters it. Generation, rate
/// and burst are not part of it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct BucketIdentity {
    realm: String,
    gateway: String,
    owner: String,
    kind: DistributedKind,
    id: String,
}

impl BucketIdentity {
    /// `realm` must be 1..=32 bytes of `[a-z0-9-]`; the other parts 1..=65535 bytes.
    pub fn new(
        realm: impl Into<String>,
        gateway: impl Into<String>,
        owner: impl Into<String>,
        kind: DistributedKind,
        id: impl Into<String>,
    ) -> Result<Self, IdentityError> {
        let identity = Self {
            realm: realm.into(),
            gateway: gateway.into(),
            owner: owner.into(),
            kind,
            id: id.into(),
        };
        if identity.realm.is_empty() {
            return Err(IdentityError::Empty("realm"));
        }
        if identity.realm.len() > MAX_REALM_BYTES
            || !identity
                .realm
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(IdentityError::Invalid("realm"));
        }
        for (part, value) in [
            ("gateway", &identity.gateway),
            ("owner", &identity.owner),
            ("id", &identity.id),
        ] {
            if value.is_empty() {
                return Err(IdentityError::Empty(part));
            }
            if u16::try_from(value.len()).is_err() {
                return Err(IdentityError::Invalid(part));
            }
        }
        Ok(identity)
    }

    /// The compiled identity of `limit` served through `backend`: gateway `standalone` when
    /// absent, owner `platform` when absent.
    pub fn from_config(
        backend: &RateLimitBackend,
        limit: &DistributedRateLimit,
    ) -> Result<Self, IdentityError> {
        Self::new(
            backend.realm.as_str(),
            backend.gateway_name(),
            limit.owner_name(),
            limit.kind,
            limit.id.as_str(),
        )
    }

    pub fn realm(&self) -> &str {
        &self.realm
    }

    pub fn gateway(&self) -> &str {
        &self.gateway
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn kind(&self) -> DistributedKind {
        self.kind
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// Pool accounting class of the owner.
    pub fn owner_class(&self) -> OwnerClass {
        OwnerClass::from_owner(&self.owner)
    }

    /// `"ferrum-rl-v1" 0x00 || field(gateway) || field(owner) || field(kind) || field(id)`, where
    /// `field(s)` is the big-endian `u16` byte length of `s` followed by its UTF-8 bytes.
    pub fn encoding(&self) -> Vec<u8> {
        let kind = self.kind.as_str();
        let mut out = Vec::with_capacity(
            ENCODING_DOMAIN.len()
                + 8
                + self.gateway.len()
                + self.owner.len()
                + kind.len()
                + self.id.len(),
        );
        out.extend_from_slice(ENCODING_DOMAIN);
        for part in [
            self.gateway.as_str(),
            self.owner.as_str(),
            kind,
            self.id.as_str(),
        ] {
            // `new` bounds every part to u16::MAX bytes.
            let len = u16::try_from(part.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(part.as_bytes());
        }
        out
    }

    /// `"ferrum:rl:v1:" + realm + ":" + lowerhex(SHA-256(encoding))[0..32]`. The raw names never
    /// appear in the keyspace.
    pub fn key(&self) -> String {
        let digest = openssl::sha::sha256(&self.encoding());
        let mut key = String::with_capacity(KEY_PREFIX.len() + self.realm.len() + 33);
        key.push_str(KEY_PREFIX);
        key.push_str(&self.realm);
        key.push(':');
        for byte in &digest[..16] {
            key.push_str(&format!("{byte:02x}"));
        }
        key
    }
}

/// Bucket parameters sent with every check (`ARGV[2..=4]`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CheckArgs {
    /// Tokens per second, 1..=1000000.
    pub rate: u32,
    /// Bucket capacity, 1..=1000000.
    pub burst: u32,
    /// 1..=4294967295.
    pub generation: u32,
}

impl CheckArgs {
    pub fn from_config(limit: &DistributedRateLimit) -> Self {
        Self {
            rate: limit.requests_per_second,
            burst: limit.burst,
            generation: limit.generation,
        }
    }
}

/// `code` of a script reply (design section 4.3).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ReplyCode {
    /// Decision under the request's (or adopted) parameters.
    Ok = 0,
    /// Request generation lower than stored; the stored parameters decided.
    Stale = 1,
    /// Same generation, different rate or burst; no decision.
    Conflict = 2,
    /// Stored state unparsable or of the wrong type; no decision.
    Malformed = 3,
    /// Arguments rejected by the script; no decision.
    BadArgs = 4,
}

impl ReplyCode {
    /// `None` for a code outside 0..=4 (a client-side `reply` failure).
    pub fn from_code(code: i64) -> Option<Self> {
        Some(match code {
            0 => Self::Ok,
            1 => Self::Stale,
            2 => Self::Conflict,
            3 => Self::Malformed,
            4 => Self::BadArgs,
            _ => return None,
        })
    }

    pub fn code(self) -> i64 {
        self as i64
    }
}

/// A decision reached by the store.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CheckOutcome {
    /// One token was spent. `stale`: decided under newer stored parameters.
    Allowed { stale: bool },
    /// No token; `retry_after` until one is available.
    Denied { retry_after: Duration, stale: bool },
}

impl CheckOutcome {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    pub fn is_stale(&self) -> bool {
        match self {
            Self::Allowed { stale } | Self::Denied { stale, .. } => *stale,
        }
    }

    /// Allow, or 429 with `Retry-After` rounded up to whole seconds (minimum 1), the same rounding
    /// as the local limiter's [`Decision::outcome`].
    pub fn policy_outcome(&self) -> PolicyOutcome {
        match self {
            Self::Allowed { .. } => PolicyOutcome::Allow,
            Self::Denied { retry_after, .. } => Decision {
                allowed: false,
                retry_after: *retry_after,
            }
            .outcome(),
        }
    }
}

/// A check that reached no decision (design section 5). Never carries driver or server text,
/// key, endpoint or credential.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum CheckError {
    /// The check budget ended while waiting for the reply (the connection is destroyed).
    Timeout,
    /// No connection or queue slot (pool, waiter cap or owner share exhausted); nothing sent.
    Busy,
    /// TCP connect or name resolution failed.
    Connect,
    /// TLS handshake or verification failed.
    Tls,
    /// `AUTH` refused or `NOPERM`.
    Auth,
    /// Reply of the wrong shape or size, an error reply, or `bad_args`.
    Reply,
    /// Connection lost after the command was sent (EOF, reset).
    Io,
    /// The breaker is open (or half-open with the probe taken); nothing sent.
    BreakerOpen { retry_after: Duration },
    /// `conflict` reply: same generation, different parameters.
    Conflict,
    /// `malformed` reply: stored state unusable.
    Malformed,
}

impl CheckError {
    /// The `reason` label value of design section 6.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Busy => "busy",
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::Auth => "auth",
            Self::Reply => "reply",
            Self::Io => "io",
            Self::BreakerOpen { .. } => "breaker_open",
            Self::Conflict => "conflict",
            Self::Malformed => "malformed",
        }
    }
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "distributed rate limit check failed: {}", self.reason())
    }
}

impl std::error::Error for CheckError {}

/// Pool accounting class of a check (tenant share and platform reserve, design section 5).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum OwnerClass {
    Platform,
    Tenant(Arc<str>),
}

impl OwnerClass {
    /// `platform` (or empty) is the platform; anything else a tenant.
    pub fn from_owner(owner: &str) -> Self {
        if owner.is_empty() || owner == DISTRIBUTED_PLATFORM_OWNER {
            Self::Platform
        } else {
            Self::Tenant(Arc::from(owner))
        }
    }
}

/// One check: debit one token from the bucket at `key`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckRequest {
    /// [`BucketIdentity::key`], computed once per binding.
    pub key: Arc<str>,
    pub args: CheckArgs,
    pub owner: OwnerClass,
    /// Whole budget: waiting for a connection, sending and reading the reply
    /// (`min(timeoutMs, remaining route deadline)`).
    pub budget: Duration,
}

/// The shared store as the data plane sees it.
///
/// Contract for implementations (RL-03): at most one command send per call, never a replay
/// after a send (the `NOSCRIPT` reload is the only resend); finish within `request.budget`;
/// dropping the returned future is safe (no leaked permit, no stale reply on a reused
/// connection).
#[async_trait]
pub trait DistributedStore: Send + Sync {
    async fn check(&self, request: CheckRequest) -> Result<CheckOutcome, CheckError>;
}

/// Test double for [`DistributedStore`]: counts calls, records requests, answers from a queue
/// and then a fixed answer, optionally after a delay. Never constructed by production paths.
pub struct FakeStore {
    calls: AtomicUsize,
    delay: Option<Duration>,
    state: Mutex<FakeState>,
}

struct FakeState {
    queued: VecDeque<Result<CheckOutcome, CheckError>>,
    fallback: Result<CheckOutcome, CheckError>,
    requests: Vec<CheckRequest>,
}

impl FakeStore {
    /// Answers `answer` to every call not served from the queue.
    pub fn answering(answer: Result<CheckOutcome, CheckError>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            delay: None,
            state: Mutex::new(FakeState {
                queued: VecDeque::new(),
                fallback: answer,
                requests: Vec::new(),
            }),
        }
    }

    /// Allows every call.
    pub fn allowing() -> Self {
        Self::answering(Ok(CheckOutcome::Allowed { stale: false }))
    }

    /// Wait `delay` (Tokio time) before answering; the call is counted when it starts.
    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = Some(delay);
        self
    }

    /// Queue one answer; queued answers are used first, in order.
    pub fn push(&self, answer: Result<CheckOutcome, CheckError>) {
        self.lock().queued.push_back(answer);
    }

    /// Calls started so far (including cancelled ones).
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// Requests received so far, in order.
    pub fn requests(&self) -> Vec<CheckRequest> {
        self.lock().requests.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait]
impl DistributedStore for FakeStore {
    async fn check(&self, request: CheckRequest) -> Result<CheckOutcome, CheckError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let answer = {
            let mut state = self.lock();
            state.requests.push(request);
            state.queued.pop_front().unwrap_or(state.fallback)
        };
        if let Some(delay) = self.delay {
            tokio::time::sleep(delay).await;
        }
        answer
    }
}

#[cfg(test)]
mod tests;
