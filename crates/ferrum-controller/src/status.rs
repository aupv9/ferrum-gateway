//! Status construction and writing (design section 8, "Status writing").
//!
//! Statuses are built as JSON from the translator's neutral types, merged with what is already
//! there so that foreign controllers' entries survive, and written with a merge patch on
//! `/status` guarded by the object's `resourceVersion`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ferrum_gwapi::{ClassOutcome, Condition, GatewayStatusOut, ObjectKey, ParentStatusOut};
use serde_json::{Map, Value, json};

use crate::api::{ApiError, Kind, KubeApi};
use crate::health::Metrics;
use crate::util::Clock;

const GATEWAY_GROUP: &str = "gateway.networking.k8s.io";

pub fn cond_json(c: &Condition, generation: i64, ltt: &str) -> Value {
    json!({
        "type": c.type_,
        "status": if c.status { "True" } else { "False" },
        "observedGeneration": generation,
        "lastTransitionTime": ltt,
        "reason": c.reason,
        "message": c.message,
    })
}

fn status_str(v: &Value) -> &str {
    v["status"].as_str().unwrap_or("")
}

/// Replaces our condition types, keeps foreign ones when `keep_foreign`, and keeps
/// `lastTransitionTime` unless the status flipped.
pub fn merge_conditions(
    existing: &[Value],
    ours: &[Condition],
    generation: i64,
    now: &str,
    keep_foreign: bool,
) -> Vec<Value> {
    let build = |c: &Condition| {
        let want = if c.status { "True" } else { "False" };
        let ltt = existing
            .iter()
            .find(|e| e["type"].as_str() == Some(c.type_.as_str()) && status_str(e) == want)
            .and_then(|e| e["lastTransitionTime"].as_str())
            .unwrap_or(now);
        cond_json(c, generation, ltt)
    };
    let mut out = Vec::with_capacity(existing.len().max(ours.len()));
    let mut used = vec![false; ours.len()];
    for e in existing {
        let ty = e["type"].as_str().unwrap_or("");
        match ours.iter().position(|c| c.type_ == ty) {
            Some(i) if !used[i] => {
                used[i] = true;
                out.push(build(&ours[i]));
            }
            Some(_) => {}
            None if keep_foreign => out.push(e.clone()),
            None => {}
        }
    }
    for (i, c) in ours.iter().enumerate() {
        if !used[i] {
            out.push(build(c));
        }
    }
    out
}

fn array_of(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}

/// New `status` for a Gateway. `programmed` replaces the translator's placeholder.
pub fn gateway_status(
    existing: &Value,
    out: &GatewayStatusOut,
    programmed: &Condition,
    address: Option<&str>,
    now: &str,
) -> Value {
    let mut ours: Vec<Condition> = Vec::with_capacity(out.conditions.len() + 1);
    let mut replaced = false;
    for c in &out.conditions {
        if c.type_ == "Programmed" {
            ours.push(programmed.clone());
            replaced = true;
        } else {
            ours.push(c.clone());
        }
    }
    if !replaced {
        ours.push(programmed.clone());
    }
    let conditions = merge_conditions(
        array_of(&existing["conditions"]),
        &ours,
        out.generation,
        now,
        true,
    );
    let listeners: Vec<Value> = out
        .listeners
        .iter()
        .map(|l| {
            let prev = array_of(&existing["listeners"])
                .iter()
                .find(|e| e["name"].as_str() == Some(l.name.as_str()));
            let prev_conds = prev.map(|p| array_of(&p["conditions"])).unwrap_or(&[]);
            let kinds: Vec<Value> = l
                .supported_kinds
                .iter()
                .map(|(g, k)| {
                    if g.is_empty() {
                        json!({"kind": k})
                    } else {
                        json!({"group": g, "kind": k})
                    }
                })
                .collect();
            json!({
                "name": l.name,
                "supportedKinds": kinds,
                "attachedRoutes": l.attached_routes,
                "conditions": merge_conditions(prev_conds, &l.conditions, out.generation, now, true),
            })
        })
        .collect();
    let mut st = if existing.is_object() {
        existing.clone()
    } else {
        json!({})
    };
    st["conditions"] = Value::Array(conditions);
    st["listeners"] = Value::Array(listeners);
    match address {
        Some(ip) => st["addresses"] = json!([{"type": "IPAddress", "value": ip}]),
        None => {
            if let Some(m) = st.as_object_mut() {
                m.remove("addresses");
            }
        }
    }
    st
}

/// New `status` for a GatewayClass.
pub fn class_status(existing: &Value, out: &ClassOutcome, now: &str) -> Value {
    let mut st = if existing.is_object() {
        existing.clone()
    } else {
        json!({})
    };
    st["conditions"] = Value::Array(merge_conditions(
        array_of(&existing["conditions"]),
        std::slice::from_ref(&out.accepted),
        out.generation,
        now,
        true,
    ));
    st["supportedFeatures"] = Value::Array(
        out.supported_features
            .iter()
            .map(|n| json!({"name": n}))
            .collect(),
    );
    st
}

type ParentId = (String, String, String, String, String, String);

fn parent_id(v: &Value, route_ns: &str) -> ParentId {
    let s = |k: &str, d: &str| v[k].as_str().unwrap_or(d).to_string();
    (
        s("group", GATEWAY_GROUP),
        s("kind", "Gateway"),
        s("namespace", route_ns),
        s("name", ""),
        s("sectionName", ""),
        v["port"]
            .as_i64()
            .map(|p| p.to_string())
            .unwrap_or_default(),
    )
}

/// Does this parentRef name `gw` (Gateway kind, default group, namespace defaulting to the route's)?
pub fn parent_names_gateway(parent_ref: &Value, route_ns: &str, gw: &ObjectKey) -> bool {
    let id = parent_id(parent_ref, route_ns);
    id.0 == GATEWAY_GROUP && id.1 == "Gateway" && id.2 == gw.namespace && id.3 == gw.name
}

/// Does the route `status` hold an entry of `controller` for `gw` with `Accepted=True`? Durable
/// evidence that the route was admitted (published) on that Gateway: routes left out are written
/// with `Accepted=False` (see `reconcile::mark_invalid_routes`).
pub fn status_admits(status: &Value, route_ns: &str, gw: &ObjectKey, controller: &str) -> bool {
    array_of(&status["parents"]).iter().any(|p| {
        p["controllerName"].as_str() == Some(controller)
            && parent_names_gateway(&p["parentRef"], route_ns, gw)
            && array_of(&p["conditions"])
                .iter()
                .any(|c| c["type"] == "Accepted" && c["status"] == "True")
    })
}

/// New `status.parents` of a route: our entries for `gw` are replaced (stale ones dropped), entries
/// of other Gateways and of other controllers are kept verbatim.
pub fn route_parents(
    existing: &[Value],
    route_ns: &str,
    gw: &ObjectKey,
    ours: &[ParentStatusOut],
    generation: i64,
    controller: &str,
    now: &str,
) -> Vec<Value> {
    let is_ours = |e: &Value| {
        e["controllerName"].as_str() == Some(controller)
            && parent_names_gateway(&e["parentRef"], route_ns, gw)
    };
    let mut consumed = vec![false; ours.len()];
    let mut out = Vec::with_capacity(existing.len() + ours.len());
    for e in existing {
        if !is_ours(e) {
            out.push(e.clone());
            continue;
        }
        let id = parent_id(&e["parentRef"], route_ns);
        let hit = ours
            .iter()
            .enumerate()
            .find(|(i, p)| !consumed[*i] && parent_id(&p.parent_ref, route_ns) == id);
        if let Some((i, p)) = hit {
            consumed[i] = true;
            out.push(parent_entry(
                p,
                array_of(&e["conditions"]),
                generation,
                controller,
                now,
            ));
        }
        // else: stale entry of ours, dropped
    }
    for (i, p) in ours.iter().enumerate() {
        if !consumed[i] {
            out.push(parent_entry(p, &[], generation, controller, now));
        }
    }
    out
}

fn parent_entry(
    p: &ParentStatusOut,
    prev: &[Value],
    generation: i64,
    controller: &str,
    now: &str,
) -> Value {
    json!({
        "parentRef": p.parent_ref,
        "controllerName": controller,
        "conditions": merge_conditions(prev, &p.conditions, generation, now, false),
    })
}

/// New `status` for a route (only `parents` is ours).
pub fn route_status(
    existing: &Value,
    route_ns: &str,
    gw: &ObjectKey,
    ours: &[ParentStatusOut],
    generation: i64,
    controller: &str,
    now: &str,
) -> Value {
    let mut st = if existing.is_object() {
        existing.clone()
    } else {
        json!({})
    };
    let parents = route_parents(
        array_of(&existing["parents"]),
        route_ns,
        gw,
        ours,
        generation,
        controller,
        now,
    );
    st["parents"] = Value::Array(parents);
    st
}

/// Merge-patch body for `status`: the new object, with `null` for top-level keys that vanished.
pub fn status_diff(old: &Value, new: &Value) -> Value {
    let mut out: Map<String, Value> = new.as_object().cloned().unwrap_or_default();
    if let Some(o) = old.as_object() {
        for k in o.keys() {
            if !out.contains_key(k) {
                out.insert(k.clone(), Value::Null);
            }
        }
    }
    Value::Object(out)
}

#[derive(Debug)]
pub enum StatusError {
    Conflict,
    Api(ApiError),
}

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StatusError::Conflict => f.write_str("status write conflict (resourceVersion)"),
            StatusError::Api(e) => e.fmt(f),
        }
    }
}

type ObjectLock = Arc<tokio::sync::Mutex<()>>;

/// What [`StatusWriter::write`] reads back from a cached own write: `metadata.resourceVersion` and `status`.
/// Keeping the whole API response (spec, managedFields, annotations) for up to 4096 objects held tens of MiB
/// (docs/benchmarks/memory.md).
fn slim_response(resp: &Value) -> Value {
    json!({
        "metadata": {"resourceVersion": resp["metadata"]["resourceVersion"].clone()},
        "status": resp["status"].clone(),
    })
}

/// Read-modify-merge-patch writer with a per-object lock and a short-lived cache of our own writes
/// (so the next write does not conflict with an informer that has not caught up yet).
pub struct StatusWriter {
    api: Arc<dyn KubeApi>,
    clock: Arc<dyn Clock>,
    metrics: Arc<Metrics>,
    pub controller: String,
    cache: Mutex<HashMap<(Kind, ObjectKey), (String, Value)>>,
    locks: Mutex<HashMap<(Kind, ObjectKey), ObjectLock>>,
}

impl StatusWriter {
    pub fn new(
        api: Arc<dyn KubeApi>,
        clock: Arc<dyn Clock>,
        metrics: Arc<Metrics>,
        controller: String,
    ) -> Self {
        Self {
            api,
            clock,
            metrics,
            controller,
            cache: Mutex::new(HashMap::new()),
            locks: Mutex::new(HashMap::new()),
        }
    }

    fn lock_for(&self, kind: Kind, key: &ObjectKey) -> ObjectLock {
        let mut g = self.locks.lock().unwrap_or_else(|p| p.into_inner());
        if g.len() > 1024 {
            g.retain(|_, l| Arc::strong_count(l) > 1);
        }
        g.entry((kind, key.clone())).or_default().clone()
    }

    /// `live` is the object as the informer store has it. Returns whether a write happened.
    pub async fn write<F>(
        &self,
        kind: Kind,
        key: &ObjectKey,
        live: Value,
        build: F,
    ) -> Result<bool, StatusError>
    where
        F: FnOnce(&Value, &str) -> Value,
    {
        let lock = self.lock_for(kind, key);
        let _held = lock.lock().await;
        let live_rv = live["metadata"]["resourceVersion"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let cached = {
            let c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            c.get(&(kind, key.clone()))
                .filter(|(rv, _)| *rv == live_rv)
                .map(|(_, v)| v.clone())
        };
        let eff = cached.unwrap_or(live);
        let rv = eff["metadata"]["resourceVersion"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let old = if eff["status"].is_object() {
            eff["status"].clone()
        } else {
            json!({})
        };
        let now = self.clock.now_rfc3339();
        let new = build(&old, &now);
        if new == old {
            return Ok(false);
        }
        let patch = json!({
            "metadata": {"resourceVersion": rv},
            "status": status_diff(&old, &new),
        });
        let ns = (!key.namespace.is_empty()).then_some(key.namespace.as_str());
        match self
            .api
            .merge_patch(kind, ns, &key.name, true, &patch)
            .await
        {
            Ok(resp) => {
                let mut c = self.cache.lock().unwrap_or_else(|p| p.into_inner());
                if c.len() > 4096 {
                    c.clear();
                }
                c.insert((kind, key.clone()), (rv, slim_response(&resp)));
                self.metrics.inc_status_write();
                Ok(true)
            }
            Err(e) if e.is_conflict() => {
                self.metrics.inc_conflict();
                self.cache
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&(kind, key.clone()));
                Err(StatusError::Conflict)
            }
            Err(e) => Err(StatusError::Api(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{FakeApi, FixedClock};

    fn cond(t: &str, s: bool, r: &str) -> Condition {
        Condition {
            type_: t.into(),
            status: s,
            reason: r.into(),
            message: String::new(),
        }
    }

    fn gw_key() -> ObjectKey {
        ObjectKey {
            namespace: "ns".into(),
            name: "gw".into(),
        }
    }

    fn parent(section: Option<&str>) -> ParentStatusOut {
        let mut r = json!({"name": "gw"});
        if let Some(s) = section {
            r["sectionName"] = json!(s);
        }
        ParentStatusOut {
            parent_ref: r,
            conditions: vec![
                cond("Accepted", true, "Accepted"),
                cond("ResolvedRefs", true, "ResolvedRefs"),
            ],
        }
    }

    #[test]
    fn fr16_conditions_keep_transition_time_until_status_flips() {
        let first = merge_conditions(&[], &[cond("Accepted", true, "Accepted")], 1, "T1", true);
        assert_eq!(first[0]["lastTransitionTime"], "T1");
        let same = merge_conditions(&first, &[cond("Accepted", true, "Accepted")], 2, "T2", true);
        assert_eq!(same[0]["lastTransitionTime"], "T1");
        assert_eq!(same[0]["observedGeneration"], 2);
        let flipped = merge_conditions(&same, &[cond("Accepted", false, "Invalid")], 2, "T3", true);
        assert_eq!(flipped[0]["lastTransitionTime"], "T3");
    }

    #[test]
    fn fr16_gateway_preserve_foreign_conditions() {
        let foreign = json!({"type":"example.com/Mine","status":"True","reason":"X","message":"","lastTransitionTime":"T0","observedGeneration":1});
        let existing = json!({"conditions":[foreign.clone()]});
        let out = GatewayStatusOut {
            generation: 3,
            conditions: vec![
                cond("Accepted", true, "Accepted"),
                cond("Programmed", false, "Pending"),
            ],
            listeners: vec![],
        };
        let st = gateway_status(
            &existing,
            &out,
            &cond("Programmed", true, "Programmed"),
            Some("10.0.0.1"),
            "T1",
        );
        let conds = st["conditions"].as_array().cloned().unwrap_or_default();
        assert_eq!(conds[0], foreign);
        assert!(
            conds
                .iter()
                .any(|c| c["type"] == "Programmed" && c["status"] == "True")
        );
        assert_eq!(st["addresses"][0]["value"], "10.0.0.1");
        // Programmed in the translator output was replaced, not duplicated
        assert_eq!(
            conds.iter().filter(|c| c["type"] == "Programmed").count(),
            1
        );
    }

    #[test]
    fn fr16_route_parents_preserve_foreign_and_replace_ours() {
        let foreign = json!({"parentRef":{"name":"other"},"controllerName":"example.com/other","conditions":[]});
        let other_gw_ours = json!({"parentRef":{"name":"gw2"},"controllerName":"ferrum.io/gateway-controller","conditions":[]});
        let stale = json!({"parentRef":{"name":"gw","sectionName":"gone"},"controllerName":"ferrum.io/gateway-controller","conditions":[]});
        let existing = vec![foreign.clone(), stale, other_gw_ours.clone()];
        let out = route_parents(
            &existing,
            "ns",
            &gw_key(),
            &[parent(Some("http"))],
            4,
            "ferrum.io/gateway-controller",
            "T1",
        );
        assert_eq!(out.len(), 3);
        assert_eq!(out[0], foreign);
        assert_eq!(out[1], other_gw_ours);
        assert_eq!(out[2]["parentRef"]["sectionName"], "http");
        assert_eq!(out[2]["controllerName"], "ferrum.io/gateway-controller");
        // removing every parentRef of ours deletes our entries only
        let out2 = route_parents(
            &out,
            "ns",
            &gw_key(),
            &[],
            5,
            "ferrum.io/gateway-controller",
            "T2",
        );
        assert_eq!(out2, vec![foreign, other_gw_ours]);
    }

    #[test]
    fn fr16_route_parent_defaults_resolve_namespace() {
        let r = json!({"name":"gw","namespace":"ns"});
        assert!(parent_names_gateway(&r, "elsewhere", &gw_key()));
        assert!(parent_names_gateway(&json!({"name":"gw"}), "ns", &gw_key()));
        assert!(!parent_names_gateway(
            &json!({"name":"gw"}),
            "other",
            &gw_key()
        ));
        assert!(!parent_names_gateway(
            &json!({"name":"gw","kind":"Service"}),
            "ns",
            &gw_key()
        ));
    }

    #[test]
    fn f036_status_admits_needs_our_accepted_true_entry_for_the_gateway() {
        let entry = |ctrl: &str, gw: &str, accepted: &str| {
            json!({"parentRef": {"name": gw}, "controllerName": ctrl,
                   "conditions": [{"type": "Accepted", "status": accepted}]})
        };
        let c = "ferrum.io/gateway-controller";
        let st = |e: Value| json!({"parents": [e]});
        assert!(status_admits(
            &st(entry(c, "gw", "True")),
            "ns",
            &gw_key(),
            c
        ));
        assert!(!status_admits(
            &st(entry(c, "gw", "False")),
            "ns",
            &gw_key(),
            c
        ));
        assert!(!status_admits(
            &st(entry("other/ctrl", "gw", "True")),
            "ns",
            &gw_key(),
            c
        ));
        assert!(!status_admits(
            &st(entry(c, "elsewhere", "True")),
            "ns",
            &gw_key(),
            c
        ));
        assert!(!status_admits(&Value::Null, "ns", &gw_key(), c));
    }

    #[test]
    fn fr16_status_diff_nulls_vanished_keys() {
        let d = status_diff(&json!({"a":1,"b":2}), &json!({"a":3}));
        assert_eq!(d, json!({"a":3,"b":null}));
    }

    fn writer(api: &Arc<FakeApi>) -> StatusWriter {
        StatusWriter::new(
            api.clone(),
            Arc::new(FixedClock("2026-12-04T10:00:00Z")),
            Arc::new(Metrics::default()),
            "ferrum.io/gateway-controller".into(),
        )
    }

    fn seed_route(api: &FakeApi) -> Value {
        api.put(
            Kind::HttpRoute,
            Some("ns"),
            "r",
            json!({"metadata":{"generation":1},"spec":{},"status":{"parents":[]}}),
        );
        api.peek(Kind::HttpRoute, Some("ns"), "r")
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn fr16_writer_skips_equal_status_and_writes_changes() {
        let api = Arc::new(FakeApi::new());
        let w = writer(&api);
        let key = ObjectKey {
            namespace: "ns".into(),
            name: "r".into(),
        };
        let live = seed_route(&api);
        let build = |old: &Value, now: &str| {
            route_status(
                old,
                "ns",
                &gw_key(),
                &[parent(None)],
                1,
                "ferrum.io/gateway-controller",
                now,
            )
        };
        assert!(matches!(
            w.write(Kind::HttpRoute, &key, live, build).await,
            Ok(true)
        ));
        // informer shows the old object: the cached response is used, so this is a no-op
        let live_now = api
            .peek(Kind::HttpRoute, Some("ns"), "r")
            .unwrap_or_default();
        assert!(matches!(
            w.write(Kind::HttpRoute, &key, live_now, build).await,
            Ok(false)
        ));
        assert_eq!(api.count("merge_patch", Kind::HttpRoute), 1);
    }

    #[tokio::test]
    async fn fr16_writer_uses_cache_while_informer_lags() {
        let api = Arc::new(FakeApi::new());
        let w = writer(&api);
        let key = ObjectKey {
            namespace: "ns".into(),
            name: "r".into(),
        };
        let live = seed_route(&api);
        let b1 = |old: &Value, now: &str| {
            route_status(
                old,
                "ns",
                &gw_key(),
                &[parent(None)],
                1,
                "ferrum.io/gateway-controller",
                now,
            )
        };
        assert!(matches!(
            w.write(Kind::HttpRoute, &key, live.clone(), b1).await,
            Ok(true)
        ));
        // Informer has not seen our write: it still hands us the original object (same rv).
        let b2 = |old: &Value, now: &str| {
            route_status(
                old,
                "ns",
                &gw_key(),
                &[parent(Some("x"))],
                1,
                "ferrum.io/gateway-controller",
                now,
            )
        };
        assert!(matches!(
            w.write(Kind::HttpRoute, &key, live, b2).await,
            Ok(true)
        ));
        let stored = api
            .peek(Kind::HttpRoute, Some("ns"), "r")
            .unwrap_or_default();
        assert_eq!(
            stored["status"]["parents"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(
            stored["status"]["parents"][0]["parentRef"]["sectionName"],
            "x"
        );
    }

    #[test]
    fn f033_slim_response_keeps_only_resource_version_and_status() {
        let resp = json!({
            "metadata": {"resourceVersion": "42", "managedFields": [{"manager": "x"}], "annotations": {"a": "b"}},
            "spec": {"rules": [{"backendRefs": [{"name": "be"}]}]},
            "status": {"parents": []},
        });
        let slim = slim_response(&resp);
        assert_eq!(
            slim,
            json!({"metadata": {"resourceVersion": "42"}, "status": {"parents": []}})
        );
        // an object without status (never written yet) stays well-formed
        assert_eq!(
            slim_response(&json!({"metadata": {"resourceVersion": "7"}})),
            json!({"metadata": {"resourceVersion": "7"}, "status": null})
        );
    }

    #[tokio::test]
    async fn f033_writer_cache_holds_no_spec_or_managed_fields() {
        let api = Arc::new(FakeApi::new());
        let w = writer(&api);
        let key = ObjectKey {
            namespace: "ns".into(),
            name: "r".into(),
        };
        let mut live = seed_route(&api);
        live["metadata"]["managedFields"] = json!([{"manager": "kubectl"}]);
        let build = |old: &Value, now: &str| {
            route_status(
                old,
                "ns",
                &gw_key(),
                &[parent(None)],
                1,
                "ferrum.io/gateway-controller",
                now,
            )
        };
        assert!(matches!(
            w.write(Kind::HttpRoute, &key, live, build).await,
            Ok(true)
        ));
        let c = w.cache.lock().unwrap_or_else(|p| p.into_inner());
        let (_, cached) = c
            .get(&(Kind::HttpRoute, key.clone()))
            .expect("cached write");
        assert!(cached.get("spec").is_none(), "cache must not keep the spec");
        assert!(cached["metadata"].get("managedFields").is_none());
        assert!(cached["status"]["parents"].is_array());
    }

    #[tokio::test]
    async fn fr16_writer_reports_conflict_on_stale_resource_version() {
        let api = Arc::new(FakeApi::new());
        let w = writer(&api);
        let key = ObjectKey {
            namespace: "ns".into(),
            name: "r".into(),
        };
        let stale = seed_route(&api);
        // someone else modifies the route
        let mut cur = stale.clone();
        cur["status"]["parents"] =
            json!([{"parentRef":{"name":"x"},"controllerName":"other","conditions":[]}]);
        api.put(Kind::HttpRoute, Some("ns"), "r", cur);
        let build = |old: &Value, now: &str| {
            route_status(
                old,
                "ns",
                &gw_key(),
                &[parent(None)],
                1,
                "ferrum.io/gateway-controller",
                now,
            )
        };
        assert!(matches!(
            w.write(Kind::HttpRoute, &key, stale, build).await,
            Err(StatusError::Conflict)
        ));
        // retry with the fresh object preserves the foreign entry
        let fresh = api
            .peek(Kind::HttpRoute, Some("ns"), "r")
            .unwrap_or_default();
        assert!(matches!(
            w.write(Kind::HttpRoute, &key, fresh, build).await,
            Ok(true)
        ));
        let stored = api
            .peek(Kind::HttpRoute, Some("ns"), "r")
            .unwrap_or_default();
        assert_eq!(
            stored["status"]["parents"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(stored["status"]["parents"][0]["controllerName"], "other");
    }
}
