//! Errors of the admin client and how they map to `ferrum admin` exit codes.

use std::fmt;

use serde_json::Value;

/// Exit codes of `ferrum admin` (design section 3.5).
pub mod exit {
    /// Success; `diff` found no difference.
    pub const OK: u8 = 0;
    /// Connection, authentication, server rejection, invalid file.
    pub const FAILURE: u8 = 1;
    /// Usage error.
    pub const USAGE: u8 = 2;
    /// `diff` or `apply --dry-run` found differences.
    pub const DIFFERENCES: u8 = 3;
    /// The revision changed since it was read (HTTP 412); safe to re-run.
    pub const CONFLICT: u8 = 4;
}

/// Something the client could not do.
#[derive(Debug)]
pub enum ClientError {
    /// Wrong flags, URL or combination of options.
    Usage(String),
    /// The server could not be reached, or did not answer HTTP in time.
    Connect(String),
    /// The server answered with an error.
    Api(Box<ApiError>),
    /// A local file or a server answer could not be read or decoded.
    Invalid(String),
}

impl ClientError {
    /// The process exit code for this error.
    pub fn exit_code(&self) -> u8 {
        match self {
            ClientError::Usage(_) => exit::USAGE,
            ClientError::Api(api) if api.status == 412 => exit::CONFLICT,
            _ => exit::FAILURE,
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Usage(message)
            | ClientError::Connect(message)
            | ClientError::Invalid(message) => f.write_str(message),
            ClientError::Api(api) => api.fmt(f),
        }
    }
}

impl std::error::Error for ClientError {}

/// An error answer of the admin API: `{code, message, field, requestId}`, plus `violations` on tenant 422s.
#[derive(Debug, Clone, PartialEq)]
pub struct ApiError {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub field: Option<String>,
    pub request_id: Option<String>,
    pub violations: Vec<Value>,
    /// Seconds to wait, from `Retry-After` on a 429.
    pub retry_after: Option<String>,
}

impl ApiError {
    /// Decodes an error answer; a body that is not the API's envelope still yields the status.
    pub fn from_response(status: u16, body: &[u8], retry_after: Option<String>) -> ApiError {
        let value: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned);
        ApiError {
            status,
            code: text("code").unwrap_or_else(|| format!("http_{status}")),
            message: text("message").unwrap_or_else(|| {
                String::from_utf8_lossy(body)
                    .trim()
                    .chars()
                    .take(512)
                    .collect()
            }),
            field: text("field"),
            request_id: text("requestId"),
            violations: value
                .get("violations")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            retry_after,
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)?;
        let mut details = Vec::new();
        if let Some(field) = &self.field {
            details.push(format!("field {field}"));
        }
        if let Some(id) = &self.request_id {
            details.push(format!("request {id}"));
        }
        if !details.is_empty() {
            write!(f, " ({})", details.join(", "))?;
        }
        for violation in &self.violations {
            let field = violation.get("field").and_then(Value::as_str).unwrap_or("");
            let message = violation
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("");
            let kind = violation
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("violation");
            write!(f, "\n  - {kind}: {field}: {message}")?;
        }
        if let Some(seconds) = &self.retry_after {
            write!(f, "\n  retry after {seconds} s")?;
        }
        if self.status == 412 {
            write!(
                f,
                "\n  the configuration changed since it was read; run the command again"
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_the_envelope_and_formats_it() {
        let body = br#"{"code":"invalid_config","message":"unknown upstream","field":"routes[0].upstream","requestId":"r-1"}"#;
        let error = ApiError::from_response(422, body, None);
        assert_eq!(
            error.to_string(),
            "invalid_config: unknown upstream (field routes[0].upstream, request r-1)"
        );
        assert_eq!(ClientError::Api(Box::new(error)).exit_code(), exit::FAILURE);
    }

    #[test]
    fn conflict_maps_to_its_own_exit_code() {
        let body = br#"{"code":"revision_conflict","message":"expected revision 3, active revision is 4"}"#;
        let error = ClientError::Api(Box::new(ApiError::from_response(412, body, None)));
        assert_eq!(error.exit_code(), exit::CONFLICT);
        assert!(error.to_string().contains("run the command again"));
    }

    #[test]
    fn violations_and_retry_after_are_listed() {
        let body = br#"{"code":"invalid_slice","message":"2 violations","violations":[{"kind":"budget","field":"routes","message":"too many routes"}]}"#;
        let error = ApiError::from_response(422, body, Some("3".into()));
        let text = error.to_string();
        assert!(text.contains("- budget: routes: too many routes"), "{text}");
        assert!(text.contains("retry after 3 s"), "{text}");
    }

    #[test]
    fn a_body_that_is_not_the_envelope_keeps_the_status() {
        let error = ApiError::from_response(502, b"bad gateway", None);
        assert_eq!(error.code, "http_502");
        assert_eq!(error.message, "bad gateway");
    }
}
