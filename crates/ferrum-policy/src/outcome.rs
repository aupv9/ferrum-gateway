//! Policy outcome the proxy turns into an HTTP response.

/// Result of evaluating a policy for one request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyOutcome {
    /// Continue to the next stage.
    Allow,
    /// Respond 401 with this `WWW-Authenticate` header value.
    Unauthorized { www_authenticate: String },
    /// Respond 403 (authentic token that is not acceptable for this route).
    Forbidden,
    /// Respond 429 with `Retry-After: retry_after_secs` (always >= 1).
    TooManyRequests { retry_after_secs: u64 },
}

impl PolicyOutcome {
    /// HTTP status code for the outcome (200 for `Allow`, meaning "continue").
    pub fn status(&self) -> u16 {
        match self {
            Self::Allow => 200,
            Self::Unauthorized { .. } => 401,
            Self::Forbidden => 403,
            Self::TooManyRequests { .. } => 429,
        }
    }

    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }
}
