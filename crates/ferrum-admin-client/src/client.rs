//! Typed calls of the admin API (`docs/admin-api.md`). Every write sends `If-Match` with a revision the caller
//! read; nothing here retries a write.

use std::path::Path;

use bytes::Bytes;
use serde_json::{Value, json};

use crate::error::{ApiError, ClientError};
use crate::transport::{Response, Transport};

/// A document read together with the revision to send back in `If-Match`.
#[derive(Clone, Debug, PartialEq)]
pub struct Revisioned {
    /// From the `ETag` (in tenancy mode, the platform revision for `GET /v1/config`).
    pub revision: u64,
    /// The whole answer (`{revision, config, ...}`).
    pub body: Value,
}

impl Revisioned {
    /// The document itself (`config`).
    pub fn document(&self) -> &Value {
        &self.body["config"]
    }
}

/// A body to send, with its media type.
#[derive(Clone, Debug)]
pub struct Document {
    pub bytes: Bytes,
    pub content_type: &'static str,
}

impl Document {
    /// A file's bytes, sent unchanged so the server parses exactly what the author wrote. The media type comes from
    /// the extension, or from the first character when there is none.
    pub fn from_file(path: &Path, bytes: Vec<u8>) -> Document {
        let by_extension = match path.extension().and_then(|ext| ext.to_str()) {
            Some("json") => Some("application/json"),
            Some("yaml" | "yml") => Some("application/yaml"),
            _ => None,
        };
        let content_type = by_extension.unwrap_or_else(|| {
            match bytes.iter().find(|byte| !byte.is_ascii_whitespace()) {
                Some(b'{') => "application/json",
                _ => "application/yaml",
            }
        });
        Document {
            bytes: Bytes::from(bytes),
            content_type,
        }
    }
}

/// An admin API client bound to one server and one credential.
pub struct Client {
    transport: Transport,
    authorization: Option<String>,
}

impl Client {
    /// A client that authenticates with `token`. A token is never sent unencrypted off the host: plain `http://`
    /// is allowed only to a loopback address (the admin server itself requires mTLS on any other address).
    pub fn new(transport: Transport, token: Option<String>) -> Result<Client, ClientError> {
        let target = transport.target();
        if token.is_some() && !target.is_tls() && !target.is_local() {
            return Err(ClientError::Usage(
                "refusing to send the admin token over plain HTTP to a host that is not loopback; use https:// or a \
                 unix:// socket"
                    .into(),
            ));
        }
        Ok(Client {
            transport,
            authorization: token.map(|token| format!("Bearer {token}")),
        })
    }

    async fn call(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: Bytes,
    ) -> Result<Response, ClientError> {
        let mut all: Vec<(&str, String)> = headers.to_vec();
        if let Some(authorization) = &self.authorization {
            all.push(("authorization", authorization.clone()));
        }
        let response = self.transport.send(method, path, &all, body).await?;
        if response.status >= 400 {
            let retry_after = response.header("retry-after");
            return Err(ClientError::Api(Box::new(ApiError::from_response(
                response.status,
                &response.body,
                retry_after,
            ))));
        }
        Ok(response)
    }

    async fn get_json(&self, path: &str) -> Result<Value, ClientError> {
        json_body(&self.call("GET", path, &[], Bytes::new()).await?)
    }

    async fn get_revisioned(&self, path: &str) -> Result<Revisioned, ClientError> {
        let response = self.call("GET", path, &[], Bytes::new()).await?;
        let body = json_body(&response)?;
        let revision = response
            .header("etag")
            .as_deref()
            .and_then(parse_etag)
            .or_else(|| body.get("revision").and_then(Value::as_u64))
            .ok_or_else(|| ClientError::Invalid(format!("{path}: the answer has no revision")))?;
        Ok(Revisioned { revision, body })
    }

    async fn send_document(
        &self,
        method: &str,
        path: &str,
        document: &Document,
        if_match: Option<u64>,
    ) -> Result<Value, ClientError> {
        let mut headers = vec![("content-type", document.content_type.to_owned())];
        if let Some(revision) = if_match {
            headers.push(("if-match", format!("\"{revision}\"")));
        }
        json_body(
            &self
                .call(method, path, &headers, document.bytes.clone())
                .await?,
        )
    }

    async fn rollback_at(
        &self,
        path: &str,
        target: u64,
        if_match: u64,
    ) -> Result<Value, ClientError> {
        let headers = [
            ("content-type", "application/json".to_owned()),
            ("if-match", format!("\"{if_match}\"")),
        ];
        let body = Bytes::from(json!({ "targetRevision": target }).to_string());
        json_body(&self.call("POST", path, &headers, body).await?)
    }

    /// `GET /readyz`: whether the gateway is ready (503 is an answer, not an error).
    pub async fn ready(&self) -> Result<bool, ClientError> {
        let response = self
            .transport
            .send("GET", "/readyz", &[], Bytes::new())
            .await?;
        match response.status {
            200 => Ok(true),
            503 => Ok(false),
            status => Err(ClientError::Api(Box::new(ApiError::from_response(
                status,
                &response.body,
                None,
            )))),
        }
    }

    /// `GET /v1/status`.
    pub async fn status(&self) -> Result<Value, ClientError> {
        self.get_json("/v1/status").await
    }

    /// `GET /v1/config`, or the composed view in tenancy mode.
    pub async fn config(&self, composed: bool) -> Result<Revisioned, ClientError> {
        if composed {
            let body = self.get_json("/v1/config?view=composed").await?;
            let revision = body
                .get("revision")
                .and_then(Value::as_u64)
                .unwrap_or_default();
            return Ok(Revisioned { revision, body });
        }
        self.get_revisioned("/v1/config").await
    }

    /// `POST /v1/config:validate`.
    pub async fn validate(&self, document: &Document) -> Result<Value, ClientError> {
        self.send_document("POST", "/v1/config:validate", document, None)
            .await
    }

    /// `PUT /v1/config` with `If-Match: if_match`.
    pub async fn put_config(
        &self,
        document: &Document,
        if_match: u64,
    ) -> Result<Value, ClientError> {
        self.send_document("PUT", "/v1/config", document, Some(if_match))
            .await
    }

    /// `POST /v1/config:rollback`.
    pub async fn rollback(&self, target: u64, if_match: u64) -> Result<Value, ClientError> {
        self.rollback_at("/v1/config:rollback", target, if_match)
            .await
    }

    /// `GET /metrics`, or a tenant's metrics.
    pub async fn metrics(&self, tenant: Option<&str>) -> Result<String, ClientError> {
        let path = match tenant {
            Some(tenant) => format!("{}/metrics", tenant_path(tenant)?),
            None => "/metrics".to_owned(),
        };
        let response = self.call("GET", &path, &[], Bytes::new()).await?;
        Ok(String::from_utf8_lossy(&response.body).into_owned())
    }

    /// `GET /v1/tenants`.
    pub async fn tenants(&self) -> Result<Value, ClientError> {
        self.get_json("/v1/tenants").await
    }

    /// `GET /v1/tenants/{tenant}/status`.
    pub async fn tenant_status(&self, tenant: &str) -> Result<Value, ClientError> {
        self.get_json(&format!("{}/status", tenant_path(tenant)?))
            .await
    }

    /// `GET /v1/tenants/{tenant}/config`.
    pub async fn tenant_config(&self, tenant: &str) -> Result<Revisioned, ClientError> {
        self.get_revisioned(&format!("{}/config", tenant_path(tenant)?))
            .await
    }

    /// `POST /v1/tenants/{tenant}/config:validate` (spends the tenant's write budget).
    pub async fn tenant_validate(
        &self,
        tenant: &str,
        document: &Document,
    ) -> Result<Value, ClientError> {
        let path = format!("{}/config:validate", tenant_path(tenant)?);
        self.send_document("POST", &path, document, None).await
    }

    /// `PUT /v1/tenants/{tenant}/config` with `If-Match: if_match`.
    pub async fn put_tenant_config(
        &self,
        tenant: &str,
        document: &Document,
        if_match: u64,
    ) -> Result<Value, ClientError> {
        let path = format!("{}/config", tenant_path(tenant)?);
        self.send_document("PUT", &path, document, Some(if_match))
            .await
    }

    /// `POST /v1/tenants/{tenant}/config:rollback`.
    pub async fn tenant_rollback(
        &self,
        tenant: &str,
        target: u64,
        if_match: u64,
    ) -> Result<Value, ClientError> {
        self.rollback_at(
            &format!("{}/config:rollback", tenant_path(tenant)?),
            target,
            if_match,
        )
        .await
    }

    /// `GET /v1/tenants/{tenant}/audit?limit=N`.
    pub async fn tenant_audit(
        &self,
        tenant: &str,
        limit: Option<u32>,
    ) -> Result<Value, ClientError> {
        let mut path = format!("{}/audit", tenant_path(tenant)?);
        if let Some(limit) = limit {
            path.push_str(&format!("?limit={limit}"));
        }
        self.get_json(&path).await
    }

    /// `GET /v1/tenants/{tenant}/assets`.
    pub async fn tenant_assets(&self, tenant: &str) -> Result<Value, ClientError> {
        self.get_json(&format!("{}/assets", tenant_path(tenant)?))
            .await
    }

    /// `PUT /v1/tenants/{tenant}/assets/{name}` with a PEM body.
    pub async fn put_tenant_asset(
        &self,
        tenant: &str,
        name: &str,
        pem: Vec<u8>,
    ) -> Result<Value, ClientError> {
        let path = format!("{}/assets/{}", tenant_path(tenant)?, asset_name(name)?);
        let headers = [("content-type", "application/x-pem-file".to_owned())];
        json_body(&self.call("PUT", &path, &headers, Bytes::from(pem)).await?)
    }

    /// `DELETE /v1/tenants/{tenant}/assets/{name}`.
    pub async fn delete_tenant_asset(
        &self,
        tenant: &str,
        name: &str,
    ) -> Result<Value, ClientError> {
        let path = format!("{}/assets/{}", tenant_path(tenant)?, asset_name(name)?);
        json_body(&self.call("DELETE", &path, &[], Bytes::new()).await?)
    }
}

fn json_body(response: &Response) -> Result<Value, ClientError> {
    serde_json::from_slice(&response.body)
        .map_err(|e| ClientError::Invalid(format!("the server's answer is not JSON: {e}")))
}

/// `3`, `"3"` and `W/"3"`, as the server accepts them.
pub fn parse_etag(value: &str) -> Option<u64> {
    value
        .trim()
        .trim_start_matches("W/")
        .trim_matches('"')
        .parse()
        .ok()
}

/// A tenant id goes into the path, so it is checked against the id grammar first.
fn tenant_path(tenant: &str) -> Result<String, ClientError> {
    let valid = !tenant.is_empty()
        && tenant.len() <= 32
        && tenant
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid {
        return Err(ClientError::Usage(format!(
            "--tenant {tenant:?}: expected 1 to 32 characters of a-z, 0-9 and -"
        )));
    }
    Ok(format!("/v1/tenants/{tenant}"))
}

fn asset_name(name: &str) -> Result<&str, ClientError> {
    let valid = !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid {
        Ok(name)
    } else {
        Err(ClientError::Usage(format!(
            "asset name {name:?}: expected letters, digits, '.', '_' and '-'"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etags() {
        assert_eq!(parse_etag("\"3\""), Some(3));
        assert_eq!(parse_etag("W/\"12\""), Some(12));
        assert_eq!(parse_etag("7"), Some(7));
        assert_eq!(parse_etag("*"), None);
    }

    #[test]
    fn media_type_from_extension_or_content() {
        assert_eq!(
            Document::from_file(Path::new("a.json"), b"apiVersion: x".to_vec()).content_type,
            "application/json"
        );
        assert_eq!(
            Document::from_file(Path::new("a.yml"), b"{}".to_vec()).content_type,
            "application/yaml"
        );
        assert_eq!(
            Document::from_file(Path::new("-"), b"  {\"a\":1}".to_vec()).content_type,
            "application/json"
        );
        assert_eq!(
            Document::from_file(Path::new("conf"), b"a: 1".to_vec()).content_type,
            "application/yaml"
        );
    }

    #[test]
    fn path_segments_are_checked() {
        assert_eq!(tenant_path("acme-1").unwrap(), "/v1/tenants/acme-1");
        for bad in ["", "Acme", "a/b", "../x", "a?b", &"a".repeat(33)] {
            assert!(tenant_path(bad).is_err(), "{bad}");
        }
        assert!(asset_name("web.pem").is_ok());
        for bad in ["", ".", "..", "a/b", "a b", "%2e"] {
            assert!(asset_name(bad).is_err(), "{bad}");
        }
    }
}
