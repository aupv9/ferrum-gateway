//! FR-16 (F-024..F-028): `ferrum run --kubernetes-secret` through the real binary.
//!
//! The usage-error tests run in every build; the boot/apply/NACK test needs the `kubernetes`
//! feature and talks to a small in-test fake Kubernetes API (std only, no extra dependencies).

use std::process::Command;

fn ferrum() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ferrum"));
    for key in [
        "KUBECONFIG",
        "FERRUM_POD_NAME",
        "FERRUM_POD_NAMESPACE",
        "FERRUM_POD_UID",
        "FERRUM_METRICS_ADDR",
    ] {
        cmd.env_remove(key);
    }
    cmd
}

fn exit_code(args: &[&str]) -> (i32, String) {
    let out = ferrum().args(args).output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn fr16_run_without_target_or_with_both_is_a_usage_error() {
    assert_eq!(exit_code(&["run", "--kubernetes-status", "a/b"]).0, 2);
    assert_eq!(exit_code(&["run", "--bogus"]).0, 2);
    assert_eq!(
        exit_code(&["run", "--kubernetes-secret", "a/b", "cfg.yaml"]).0,
        2
    );
    assert_eq!(
        exit_code(&["run", "cfg.yaml", "--kubernetes-secret", "a/b"]).0,
        2
    );
}

#[cfg(not(feature = "kubernetes"))]
#[test]
fn fr16_build_without_feature_rejects_kubernetes_flags() {
    let (code, stderr) = exit_code(&["run", "--kubernetes-secret", "ns/name"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("kubernetes"), "{stderr}");
}

#[cfg(feature = "kubernetes")]
#[test]
fn fr16_malformed_object_refs_are_usage_errors() {
    assert_eq!(exit_code(&["run", "--kubernetes-secret", "noslash"]).0, 2);
    assert_eq!(
        exit_code(&[
            "run",
            "--kubernetes-secret",
            "a/b",
            "--kubernetes-status",
            "a/"
        ])
        .0,
        2
    );
    // Status without pod identity cannot report: usage error before touching the network.
    assert_eq!(
        exit_code(&[
            "run",
            "--kubernetes-secret",
            "a/b",
            "--kubernetes-status",
            "a/c"
        ])
        .0,
        2
    );
}

#[cfg(feature = "kubernetes")]
mod live {
    use super::*;
    use ferrum_k8s_provider::contract::{
        Asset, FORMAT, SecretMeta, digest, encode_secret, listener_hash,
    };
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex},
    };
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn b64(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = (u32::from(chunk[0]) << 16)
                | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
                | u32::from(*chunk.get(2).unwrap_or(&0));
            for i in 0..4 {
                out.push(if i <= chunk.len() {
                    T[(n >> (18 - 6 * i) & 63) as usize] as char
                } else {
                    '='
                });
            }
        }
        out
    }

    #[derive(Default)]
    struct St {
        rv: u64,
        secret: Option<serde_json::Value>,
        events: Vec<(u64, serde_json::Value)>,
        ack: Option<serde_json::Value>,
        secret_gets: u32,
    }

    type Shared = Arc<Mutex<St>>;

    fn secret_json(data: &BTreeMap<String, Vec<u8>>, rv: u64) -> serde_json::Value {
        let data: serde_json::Map<String, serde_json::Value> = data
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(b64(v))))
            .collect();
        serde_json::json!({"apiVersion":"v1","kind":"Secret",
            "metadata":{"name":"cfg","namespace":"gw","resourceVersion":rv.to_string()},"data":data})
    }

    fn set_secret(st: &Shared, data: &BTreeMap<String, Vec<u8>>) {
        let mut s = st.lock().unwrap();
        s.rv += 1;
        let obj = secret_json(data, s.rv);
        s.secret = Some(obj.clone());
        let rv = s.rv;
        s.events
            .push((rv, serde_json::json!({"type":"MODIFIED","object":obj})));
    }

    fn respond(stream: &mut TcpStream, status: &str, body: &str) -> std::io::Result<()> {
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn read_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).ok()? == 0 {
                return None;
            }
            buf.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&buf).into_owned();
        let mut lines = head.lines();
        let mut first = lines.next()?.split_whitespace();
        let method = first.next()?.to_owned();
        let target = first.next()?.to_owned();
        let len = lines
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).ok()?;
        Some((method, target, body))
    }

    fn serve_conn(mut stream: TcpStream, st: Shared) {
        while let Some((method, target, body)) = read_request(&mut stream) {
            let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
            let watch = query.contains("watch=true") || query.contains("watch=1");
            let since: u64 = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("resourceVersion="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let ok = match (method.as_str(), path) {
                ("GET", "/api/v1/namespaces/gw/secrets/cfg") => {
                    let mut s = st.lock().unwrap();
                    s.secret_gets += 1;
                    match &s.secret {
                        Some(obj) => respond(&mut stream, "200 OK", &obj.to_string()),
                        None => respond(
                            &mut stream,
                            "404 Not Found",
                            r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#,
                        ),
                    }
                }
                ("GET", "/api/v1/namespaces/gw/secrets") if watch => {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
                    );
                    let mut sent = since;
                    loop {
                        let pending: Vec<(u64, serde_json::Value)> = st
                            .lock()
                            .unwrap()
                            .events
                            .iter()
                            .filter(|(rv, _)| *rv > sent)
                            .cloned()
                            .collect();
                        for (rv, ev) in pending {
                            let line = format!("{ev}\n");
                            if write!(stream, "{:x}\r\n{line}\r\n", line.len()).is_err() {
                                return;
                            }
                            sent = rv;
                        }
                        let _ = stream.flush();
                        thread::sleep(Duration::from_millis(50));
                        // Detect client hang-up by a failed zero-length probe write.
                        if stream.write_all(b"").is_err() {
                            return;
                        }
                    }
                }
                ("GET", "/api/v1/namespaces/gw/secrets") => {
                    let s = st.lock().unwrap();
                    let items: Vec<_> = s.secret.iter().collect();
                    let body = serde_json::json!({"apiVersion":"v1","kind":"SecretList",
                        "metadata":{"resourceVersion": s.rv.to_string()},"items":items});
                    respond(&mut stream, "200 OK", &body.to_string())
                }
                ("PATCH", "/api/v1/namespaces/gw/configmaps/status") => {
                    let patch: serde_json::Value =
                        serde_json::from_slice(&body).unwrap_or_default();
                    if let Some(data) = patch["data"].as_object() {
                        for (_, v) in data {
                            if let Some(rec) = v.as_str().and_then(|t| serde_json::from_str(t).ok())
                            {
                                st.lock().unwrap().ack = Some(rec);
                            }
                        }
                    }
                    respond(
                        &mut stream,
                        "200 OK",
                        r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"status","namespace":"gw"}}"#,
                    )
                }
                _ => respond(
                    &mut stream,
                    "404 Not Found",
                    r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#,
                ),
            };
            if ok.is_err() {
                return;
            }
        }
    }

    fn start_fake() -> (u16, Shared) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let st: Shared = Arc::default();
        let shared = st.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let st = shared.clone();
                thread::spawn(move || serve_conn(stream, st));
            }
        });
        (port, st)
    }

    fn spawn_backend(body: &'static str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        port
    }

    fn config(gateway: u16, backend: u16) -> ferrum_model::Config {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "ferrum.io/v1alpha1",
            "listeners": [{"name": "http", "bind": format!("127.0.0.1:{gateway}"), "protocol": "http"}],
            "routes": [{"id": "r", "listener": "http", "host": "example.com", "pathPrefix": "/", "upstream": "u"}],
            "upstreams": [{"id": "u", "endpoints": [{"address": format!("127.0.0.1:{backend}"), "weight": 1}]}],
        }))
        .unwrap()
    }

    fn secret_for(cfg: &ferrum_model::Config, revision: u64) -> BTreeMap<String, Vec<u8>> {
        secret_with(cfg, revision, &[])
    }

    fn secret_with(
        cfg: &ferrum_model::Config,
        revision: u64,
        assets: &[Asset],
    ) -> BTreeMap<String, Vec<u8>> {
        let meta = SecretMeta {
            format: FORMAT,
            revision,
            digest: digest(&serde_json::to_vec(cfg).unwrap(), assets),
            listener_hash: listener_hash(cfg),
            generation: 1,
        };
        encode_secret(&meta, cfg, assets).unwrap()
    }

    fn get(port: u16) -> Option<String> {
        let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
        s.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .ok()?;
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out.rsplit("\r\n\r\n").next().map(str::to_owned)
    }

    fn wait<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(v) = f() {
                return v;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(100));
        }
    }

    struct Guard(std::process::Child);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn spawn(api_port: u16, dir: &std::path::Path, metrics: u16) -> Guard {
        let kubeconfig = dir.join("kubeconfig");
        std::fs::write(
            &kubeconfig,
            format!(
                "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: http://127.0.0.1:{api_port}\nusers:\n- name: u\n  user:\n    token: t\ncontexts:\n- name: x\n  context:\n    cluster: c\n    user: u\ncurrent-context: x\n"
            ),
        )
        .unwrap();
        let child = ferrum()
            .args([
                "run",
                "--kubernetes-secret",
                "gw/cfg",
                "--kubernetes-status",
                "gw/status",
            ])
            .env("KUBECONFIG", &kubeconfig)
            .env("FERRUM_K8S_RUN_DIR", dir.join("run"))
            .env("FERRUM_POD_NAME", "pod-a")
            .env("FERRUM_POD_NAMESPACE", "gw")
            .env("FERRUM_POD_UID", "uid-a")
            .env("FERRUM_METRICS_ADDR", format!("127.0.0.1:{metrics}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Guard(child)
    }

    #[test]
    fn fr16_boot_apply_nack_keeps_last_good() {
        let (api, st) = start_fake();
        let (a, b) = (spawn_backend("backend-a"), spawn_backend("backend-b"));
        let gw = free_port();
        set_secret(&st, &secret_for(&config(gw, a), 1));
        let dir = tempfile::tempdir().unwrap();
        let mut proc = spawn(api, dir.path(), free_port());

        wait("gateway serving revision 1", || {
            assert!(proc.0.try_wait().unwrap().is_none(), "ferrum exited");
            get(gw).filter(|body| body == "backend-a")
        });
        let ack = wait("boot ack", || st.lock().unwrap().ack.clone());
        assert_eq!(ack["result"], "applied");
        assert_eq!(ack["appliedRevision"], 1);
        assert_eq!(ack["podUid"], "uid-a");
        // Materialised privately under the configured run dir.
        let run = dir.path().join("run/rev-1");
        assert!(run.join("ferrum.json").is_file());

        // Revision 2 swaps the upstream without a restart.
        set_secret(&st, &secret_for(&config(gw, b), 2));
        wait("gateway serving revision 2", || {
            get(gw).filter(|body| body == "backend-b")
        });
        wait("ack for revision 2", || {
            st.lock()
                .unwrap()
                .ack
                .clone()
                .filter(|a| a["appliedRevision"] == 2)
        });

        // A changed listener needs a restart: NACK, last good keeps serving.
        set_secret(&st, &secret_for(&config(free_port(), b), 3));
        let nack = wait("restart-required nack", || {
            st.lock()
                .unwrap()
                .ack
                .clone()
                .filter(|a| a["result"] == "rejected")
        });
        assert_eq!(nack["reason"], "restart-required");
        assert_eq!(nack["appliedRevision"], 2);
        assert_eq!(get(gw).as_deref(), Some("backend-b"));
        assert!(proc.0.try_wait().unwrap().is_none());
    }

    fn url64(data: &[u8]) -> String {
        let text = b64(data).replace('+', "-").replace('/', "_");
        text.trim_end_matches('=').to_owned()
    }

    struct Signer(openssl::pkey::PKey<openssl::pkey::Private>, &'static str);

    impl Signer {
        fn new(kid: &'static str) -> Self {
            Self(openssl::pkey::PKey::generate_ed25519().unwrap(), kid)
        }

        fn jwks(&self) -> Asset {
            let x = url64(&self.0.raw_public_key().unwrap());
            let key = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": x, "kid": self.1});
            Asset::new(serde_json::to_vec(&serde_json::json!({"keys": [key]})).unwrap())
        }

        fn token(&self, audience: &str) -> String {
            let header = serde_json::json!({"alg": "EdDSA", "kid": self.1});
            let claims =
                serde_json::json!({"iss": "idp", "aud": audience, "exp": 4_102_444_800u64});
            let input = format!(
                "{}.{}",
                url64(header.to_string().as_bytes()),
                url64(claims.to_string().as_bytes())
            );
            let mut signer = openssl::sign::Signer::new_without_digest(&self.0).unwrap();
            let sig = signer.sign_oneshot_to_vec(input.as_bytes()).unwrap();
            format!("{input}.{}", url64(&sig))
        }
    }

    fn status(port: u16, token: Option<&str>) -> Option<u16> {
        let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
        let auth = token.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
        write!(
            s,
            "GET / HTTP/1.1\r\nHost: example.com\r\n{auth}Connection: close\r\n\r\n"
        )
        .ok()?;
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out.split(' ').nth(1)?.parse().ok()
    }

    // ADR 0009: the shape the controller publishes (inline keys as an asset). A policy and a key
    // rotation take effect by revision, without a restart; a revision whose keys are missing is
    // NACKed and the policy stays in force.
    #[test]
    fn fr12_published_jwt_policy_is_enforced_and_keys_rotate_by_revision() {
        let (api, st) = start_fake();
        let gw = free_port();
        let open = config(gw, spawn_backend("ok"));
        let protected = |keys: &Asset| {
            let mut cfg = open.clone();
            let auth = serde_json::json!({"jwt": {"issuers": ["idp"], "audiences": ["shop"],
                "algorithms": ["EdDSA"], "jwks": {"file": format!("assets/{}", keys.id)}}});
            cfg.routes[0].auth = Some(serde_json::from_value(auth).unwrap());
            cfg
        };
        let (old, new) = (Signer::new("k1"), Signer::new("k2"));
        set_secret(&st, &secret_for(&open, 1));
        let dir = tempfile::tempdir().unwrap();
        let mut proc = spawn(api, dir.path(), free_port());
        wait("open route", || {
            assert!(proc.0.try_wait().unwrap().is_none(), "ferrum exited");
            status(gw, None).filter(|s| *s == 200)
        });

        let keys = old.jwks();
        set_secret(
            &st,
            &secret_with(&protected(&keys), 2, std::slice::from_ref(&keys)),
        );
        wait("policy in force", || status(gw, None).filter(|s| *s == 401));
        assert_eq!(status(gw, Some(&old.token("shop"))), Some(200));
        assert_eq!(status(gw, Some(&old.token("other"))), Some(403));
        assert_eq!(status(gw, Some(&new.token("shop"))), Some(401));

        let keys = new.jwks();
        set_secret(
            &st,
            &secret_with(&protected(&keys), 3, std::slice::from_ref(&keys)),
        );
        wait("rotated keys", || {
            status(gw, Some(&new.token("shop"))).filter(|s| *s == 200)
        });
        assert_eq!(status(gw, Some(&old.token("shop"))), Some(401));

        set_secret(&st, &secret_with(&protected(&old.jwks()), 4, &[]));
        let nack = wait("nack", || {
            let ack = st.lock().unwrap().ack.clone();
            ack.filter(|a| a["result"] == "rejected")
        });
        assert_eq!(nack["appliedRevision"], 3);
        assert_eq!(status(gw, None), Some(401));
        assert_eq!(status(gw, Some(&new.token("shop"))), Some(200));
        assert!(proc.0.try_wait().unwrap().is_none());
    }

    #[test]
    fn fr16_boot_failure_reports_rejected_and_exits_1() {
        let (api, st) = start_fake();
        let gw = free_port();
        let mut data = secret_for(&config(gw, 1), 1);
        data.get_mut("config.json.gz").unwrap().truncate(4);
        set_secret(&st, &data);
        let dir = tempfile::tempdir().unwrap();
        let mut proc = spawn(api, dir.path(), free_port());
        let status = wait("exit", || proc.0.try_wait().unwrap());
        assert_eq!(status.code(), Some(1));
        let ack = st.lock().unwrap().ack.clone().expect("rejected ack");
        assert_eq!(ack["result"], "rejected");
        assert_eq!(ack["appliedRevision"], 0);
        assert_eq!(ack["reason"], "invalid-config");
    }
}
