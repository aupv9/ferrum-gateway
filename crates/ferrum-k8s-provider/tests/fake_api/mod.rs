//! In-test fake Kubernetes API server: one Secret (get, list, watch with replay) and one
//! ConfigMap (merge patch). Only what the provider uses.
#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    convert::Infallible,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Frame, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::mpsc};

type Body = BoxBody<Bytes, Infallible>;

pub const NS: &str = "gw";
pub const SECRET: &str = "fg-test-config";
pub const STATUS: &str = "fg-test-status";

#[derive(Default)]
struct St {
    rv: u64,
    secret: Option<Value>,
    events: Vec<(u64, &'static str, Value)>,
    watchers: Vec<mpsc::UnboundedSender<Bytes>>,
    configmap: Option<Value>,
    acks: Vec<(String, Value)>,
    patch_keys: Vec<Vec<String>>,
    gone_next_watch: bool,
    watch_requests: usize,
    list_requests: usize,
    fail_patches: usize,
}

#[derive(Clone)]
pub struct FakeApi {
    pub addr: SocketAddr,
    st: Arc<Mutex<St>>,
}

pub fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn secret_json(data: &BTreeMap<String, Vec<u8>>, rv: u64) -> Value {
    let data: serde_json::Map<String, Value> = data
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(b64(v))))
        .collect();
    json!({
        "apiVersion": "v1", "kind": "Secret",
        "metadata": {"name": SECRET, "namespace": NS, "resourceVersion": rv.to_string(), "uid": "u-1"},
        "type": "Opaque",
        "data": data,
    })
}

fn full(status: StatusCode, body: Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())).boxed())
        .unwrap()
}

fn not_found() -> Response<Body> {
    full(
        StatusCode::NOT_FOUND,
        json!({"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,"message":"not found"}),
    )
}

impl FakeApi {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st = Arc::new(Mutex::new(St::default()));
        let shared = st.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let st = shared.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req| {
                        let st = st.clone();
                        async move { Ok::<_, Infallible>(handle(st, req).await) }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Self { addr, st }
    }

    pub fn client(&self) -> kube::Client {
        let config = kube::Config::new(format!("http://{}", self.addr).parse().unwrap());
        kube::Client::try_from(config).unwrap()
    }

    pub fn create_configmap(&self) {
        self.st.lock().unwrap().configmap = Some(json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": STATUS, "namespace": NS}, "data": {}
        }));
    }

    pub fn set_secret(&self, data: &BTreeMap<String, Vec<u8>>) {
        let mut st = self.st.lock().unwrap();
        st.rv += 1;
        let rv = st.rv;
        let kind = if st.secret.is_some() {
            "MODIFIED"
        } else {
            "ADDED"
        };
        let obj = secret_json(data, rv);
        st.secret = Some(obj.clone());
        st.push_event(rv, kind, obj);
    }

    pub fn delete_secret(&self) {
        let mut st = self.st.lock().unwrap();
        st.rv += 1;
        let rv = st.rv;
        if let Some(obj) = st.secret.take() {
            st.push_event(rv, "DELETED", obj);
        }
    }

    /// Closes every open watch stream (connection loss); clients must re-watch.
    pub fn drop_watchers(&self) {
        self.st.lock().unwrap().watchers.clear();
    }

    /// Next watch answers 410 Gone, forcing the client to list again.
    pub fn expire_history(&self) {
        self.st.lock().unwrap().gone_next_watch = true;
    }

    pub fn fail_next_patches(&self, n: usize) {
        self.st.lock().unwrap().fail_patches = n;
    }

    pub fn ack(&self, pod: &str) -> Option<Value> {
        let st = self.st.lock().unwrap();
        st.acks
            .iter()
            .rev()
            .find(|(p, _)| p == pod)
            .map(|(_, v)| v.clone())
    }

    pub fn ack_count(&self, pod: &str) -> usize {
        let st = self.st.lock().unwrap();
        st.acks.iter().filter(|(p, _)| p == pod).count()
    }

    pub fn patch_key_sets(&self) -> Vec<Vec<String>> {
        self.st.lock().unwrap().patch_keys.clone()
    }

    pub fn watch_requests(&self) -> usize {
        self.st.lock().unwrap().watch_requests
    }

    pub fn list_requests(&self) -> usize {
        self.st.lock().unwrap().list_requests
    }
}

impl St {
    fn push_event(&mut self, rv: u64, kind: &'static str, obj: Value) {
        self.events.push((rv, kind, obj.clone()));
        let line = Bytes::from(format!("{}\n", json!({"type": kind, "object": obj})));
        self.watchers.retain(|tx| tx.send(line.clone()).is_ok());
    }
}

async fn handle(st: Arc<Mutex<St>>, req: Request<Incoming>) -> Response<Body> {
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or_default().to_owned();
    let param = |key: &str| {
        query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.to_owned())
    };
    let secrets = format!("/api/v1/namespaces/{NS}/secrets");
    let cm = format!("/api/v1/namespaces/{NS}/configmaps/{STATUS}");
    match (req.method().clone(), path.as_str()) {
        (Method::GET, p) if p == format!("{secrets}/{SECRET}") => {
            match st.lock().unwrap().secret.clone() {
                Some(s) => full(StatusCode::OK, s),
                None => not_found(),
            }
        }
        (Method::GET, p)
            if p == secrets && param("watch").is_some_and(|w| w == "true" || w == "1") =>
        {
            let (tx, mut rx) = mpsc::unbounded_channel::<Bytes>();
            {
                let mut s = st.lock().unwrap();
                s.watch_requests += 1;
                if std::mem::take(&mut s.gone_next_watch) {
                    let line = json!({"type":"ERROR","object":{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Expired","code":410,"message":"too old resource version"}});
                    return Response::builder()
                        .status(200)
                        .body(Full::new(Bytes::from(format!("{line}\n"))).boxed())
                        .unwrap();
                }
                let since: u64 = param("resourceVersion")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                for (rv, kind, obj) in &s.events {
                    if *rv > since {
                        let _ = tx.send(Bytes::from(format!(
                            "{}\n",
                            json!({"type": kind, "object": obj})
                        )));
                    }
                }
                s.watchers.push(tx);
            }
            let stream = futures::stream::poll_fn(move |cx| {
                rx.poll_recv(cx)
                    .map(|o| o.map(|b| Ok::<_, Infallible>(Frame::data(b))))
            });
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(StreamBody::new(stream).boxed())
                .unwrap()
        }
        (Method::GET, p) if p == secrets => {
            let mut s = st.lock().unwrap();
            s.list_requests += 1;
            let items: Vec<Value> = s.secret.iter().cloned().collect();
            full(
                StatusCode::OK,
                json!({"apiVersion":"v1","kind":"SecretList","metadata":{"resourceVersion": s.rv.to_string()},"items": items}),
            )
        }
        (Method::PATCH, p) if p == cm => {
            let body = req
                .into_body()
                .collect()
                .await
                .map(|b| b.to_bytes())
                .unwrap_or_default();
            let patch: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let mut s = st.lock().unwrap();
            if s.fail_patches > 0 {
                s.fail_patches -= 1;
                return full(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"kind":"Status","apiVersion":"v1","status":"Failure","code":500,"message":"boom"}),
                );
            }
            let Some(mut cmap) = s.configmap.take() else {
                return not_found();
            };
            let mut keys = Vec::new();
            if let Some(data) = patch.get("data").and_then(Value::as_object) {
                for (k, v) in data {
                    keys.push(k.clone());
                    if let Some(record) = v.as_str().and_then(|t| serde_json::from_str(t).ok()) {
                        s.acks.push((k.clone(), record));
                    }
                    cmap["data"][k] = v.clone();
                }
            }
            s.patch_keys.push(keys);
            s.configmap = Some(cmap.clone());
            full(StatusCode::OK, cmap)
        }
        _ => not_found(),
    }
}
