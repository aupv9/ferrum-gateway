//! In-memory `KubeApi` for tests: resourceVersion preconditions, 404/409, call log.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::{Value, json};

use crate::api::{ApiError, BoxFut, Kind, KubeApi};
use crate::util::{Clock, merge_patch};

type Key = (Kind, String, String);

#[derive(Default)]
struct Inner {
    objs: BTreeMap<Key, Value>,
    rv: u64,
    calls: Vec<(&'static str, Kind, String)>,
    /// Remaining forced failures per op name.
    fail: BTreeMap<&'static str, (u32, ApiError)>,
}

#[derive(Default)]
pub struct FakeApi {
    inner: Mutex<Inner>,
    /// Latency of every write, in milliseconds (paused-clock tests).
    delay_ms: std::sync::atomic::AtomicU64,
}

pub struct FixedClock(pub &'static str);

impl Clock for FixedClock {
    fn now_rfc3339(&self) -> String {
        self.0.to_string()
    }
    fn now_micro(&self) -> String {
        self.0.replace('Z', ".000000Z")
    }
}

fn err(code: u16, reason: &str, msg: &str) -> ApiError {
    ApiError {
        code,
        reason: reason.into(),
        message: msg.into(),
    }
}

impl FakeApi {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every write sleeps this long (tokio clock) before it takes effect.
    pub fn set_delay(&self, d: std::time::Duration) {
        self.delay_ms
            .store(d.as_millis() as u64, std::sync::atomic::Ordering::SeqCst);
    }

    async fn latency(&self) {
        let ms = self.delay_ms.load(std::sync::atomic::Ordering::SeqCst);
        if ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn key(kind: Kind, ns: Option<&str>, name: &str) -> Key {
        (kind, ns.unwrap_or("").to_string(), name.to_string())
    }

    /// Seeds or overwrites an object (assigns a fresh resourceVersion).
    pub fn put(&self, kind: Kind, ns: Option<&str>, name: &str, mut v: Value) {
        let mut g = self.lock();
        g.rv += 1;
        let rv = g.rv.to_string();
        v["metadata"]["resourceVersion"] = json!(rv);
        v["metadata"]["name"] = json!(name);
        g.objs.insert(Self::key(kind, ns, name), v);
    }

    pub fn peek(&self, kind: Kind, ns: Option<&str>, name: &str) -> Option<Value> {
        self.lock().objs.get(&Self::key(kind, ns, name)).cloned()
    }

    pub fn calls(&self) -> Vec<(&'static str, Kind, String)> {
        self.lock().calls.clone()
    }

    pub fn count(&self, op: &str, kind: Kind) -> usize {
        self.lock()
            .calls
            .iter()
            .filter(|(o, k, _)| *o == op && *k == kind)
            .count()
    }

    pub fn clear_calls(&self) {
        self.lock().calls.clear();
    }

    /// The next `n` calls of `op` fail with `e`.
    pub fn fail_next(&self, op: &'static str, n: u32, e: ApiError) {
        self.lock().fail.insert(op, (n, e));
    }

    fn check_fail(g: &mut Inner, op: &'static str) -> Result<(), ApiError> {
        if let Some((n, e)) = g.fail.get_mut(op)
            && *n > 0
        {
            *n -= 1;
            return Err(e.clone());
        }
        Ok(())
    }

    fn do_get(&self, kind: Kind, ns: Option<&str>, name: &str) -> Result<Option<Value>, ApiError> {
        let mut g = self.lock();
        g.calls.push(("get", kind, name.to_string()));
        Self::check_fail(&mut g, "get")?;
        Ok(g.objs.get(&Self::key(kind, ns, name)).cloned())
    }

    fn do_create(&self, kind: Kind, ns: Option<&str>, body: &Value) -> Result<Value, ApiError> {
        let name = body["metadata"]["name"].as_str().unwrap_or("").to_string();
        let mut g = self.lock();
        g.calls.push(("create", kind, name.clone()));
        Self::check_fail(&mut g, "create")?;
        let key = Self::key(kind, ns, &name);
        if g.objs.contains_key(&key) {
            return Err(err(409, "AlreadyExists", "exists"));
        }
        g.rv += 1;
        let rv = g.rv;
        let mut v = body.clone();
        v["metadata"]["resourceVersion"] = json!(rv.to_string());
        v["metadata"]["uid"] = json!(format!("uid-{rv}"));
        g.objs.insert(key, v.clone());
        Ok(v)
    }

    fn do_replace(
        &self,
        kind: Kind,
        ns: Option<&str>,
        name: &str,
        body: &Value,
    ) -> Result<Value, ApiError> {
        let mut g = self.lock();
        g.calls.push(("replace", kind, name.to_string()));
        Self::check_fail(&mut g, "replace")?;
        let key = Self::key(kind, ns, name);
        let Some(cur) = g.objs.get(&key).cloned() else {
            return Err(err(404, "NotFound", "missing"));
        };
        if let Some(rv) = body["metadata"]["resourceVersion"].as_str()
            && cur["metadata"]["resourceVersion"].as_str() != Some(rv)
        {
            return Err(err(409, "Conflict", "resourceVersion mismatch"));
        }
        g.rv += 1;
        let rv = g.rv;
        let mut v = body.clone();
        v["metadata"]["resourceVersion"] = json!(rv.to_string());
        v["metadata"]["uid"] = cur["metadata"]["uid"].clone();
        g.objs.insert(key, v.clone());
        Ok(v)
    }

    fn do_apply(
        &self,
        kind: Kind,
        ns: Option<&str>,
        name: &str,
        body: &Value,
    ) -> Result<Value, ApiError> {
        let mut g = self.lock();
        g.calls.push(("apply", kind, name.to_string()));
        Self::check_fail(&mut g, "apply")?;
        let key = Self::key(kind, ns, name);
        let mut v = g.objs.get(&key).cloned().unwrap_or_else(|| json!({}));
        let before = v.clone();
        merge_patch(&mut v, body);
        // Server-assigned fields are not part of the comparison.
        let mut cmp_before = before.clone();
        let mut cmp_after = v.clone();
        for c in [&mut cmp_before, &mut cmp_after] {
            if let Some(m) = c["metadata"].as_object_mut() {
                m.remove("resourceVersion");
                m.remove("uid");
            }
        }
        if before.is_object() && before != json!({}) && cmp_before == cmp_after {
            return Ok(before);
        }
        g.rv += 1;
        let rv = g.rv;
        v["metadata"]["resourceVersion"] = json!(rv.to_string());
        if before["metadata"]["uid"].is_null() {
            v["metadata"]["uid"] = json!(format!("uid-{rv}"));
        }
        if kind == Kind::Service && v["spec"]["clusterIP"].is_null() {
            v["spec"]["clusterIP"] = json!(format!("10.0.0.{}", rv % 250));
        }
        g.objs.insert(key, v.clone());
        Ok(v)
    }

    fn do_merge_patch(
        &self,
        kind: Kind,
        ns: Option<&str>,
        name: &str,
        patch: &Value,
    ) -> Result<Value, ApiError> {
        let mut g = self.lock();
        g.calls.push(("merge_patch", kind, name.to_string()));
        Self::check_fail(&mut g, "merge_patch")?;
        let key = Self::key(kind, ns, name);
        let Some(mut cur) = g.objs.get(&key).cloned() else {
            return Err(err(404, "NotFound", "missing"));
        };
        if let Some(rv) = patch["metadata"]["resourceVersion"].as_str()
            && cur["metadata"]["resourceVersion"].as_str() != Some(rv)
        {
            return Err(err(409, "Conflict", "resourceVersion mismatch"));
        }
        let mut p = patch.clone();
        if let Some(m) = p["metadata"].as_object_mut() {
            m.remove("resourceVersion");
        }
        merge_patch(&mut cur, &p);
        g.rv += 1;
        cur["metadata"]["resourceVersion"] = json!(g.rv.to_string());
        g.objs.insert(key, cur.clone());
        Ok(cur)
    }

    fn do_delete(&self, kind: Kind, ns: Option<&str>, name: &str) -> Result<(), ApiError> {
        let mut g = self.lock();
        g.calls.push(("delete", kind, name.to_string()));
        Self::check_fail(&mut g, "delete")?;
        g.objs.remove(&Self::key(kind, ns, name));
        Ok(())
    }
}

impl KubeApi for FakeApi {
    fn get<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
    ) -> BoxFut<'a, Result<Option<Value>, ApiError>> {
        Box::pin(async move { self.do_get(kind, ns, name) })
    }
    fn create<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        body: &'a Value,
    ) -> BoxFut<'a, Result<Value, ApiError>> {
        Box::pin(async move {
            self.latency().await;
            self.do_create(kind, ns, body)
        })
    }
    fn replace<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
        body: &'a Value,
    ) -> BoxFut<'a, Result<Value, ApiError>> {
        Box::pin(async move {
            self.latency().await;
            self.do_replace(kind, ns, name, body)
        })
    }
    fn apply<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
        body: &'a Value,
    ) -> BoxFut<'a, Result<Value, ApiError>> {
        Box::pin(async move {
            self.latency().await;
            self.do_apply(kind, ns, name, body)
        })
    }
    fn merge_patch<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
        _status: bool,
        patch: &'a Value,
    ) -> BoxFut<'a, Result<Value, ApiError>> {
        Box::pin(async move {
            self.latency().await;
            self.do_merge_patch(kind, ns, name, patch)
        })
    }
    fn delete<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
    ) -> BoxFut<'a, Result<(), ApiError>> {
        Box::pin(async move {
            self.latency().await;
            self.do_delete(kind, ns, name)
        })
    }
}
