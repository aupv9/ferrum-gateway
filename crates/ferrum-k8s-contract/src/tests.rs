use super::*;

fn cfg() -> ferrum_model::Config {
    let json = r#"{"apiVersion":"ferrum.io/v1alpha1","listeners":[{"name":"p80","bind":"0.0.0.0:80","protocol":"http"},{"name":"a","bind":"0.0.0.0:81","protocol":"http"}],"routes":[],"upstreams":[]}"#;
    serde_json::from_str(json).expect("config")
}

fn meta_for(c: &ferrum_model::Config, assets: &[Asset], rev: u64) -> SecretMeta {
    SecretMeta {
        format: FORMAT,
        revision: rev,
        digest: digest(&serde_json::to_vec(c).unwrap(), assets),
        listener_hash: listener_hash(c),
        generation: 3,
    }
}

#[test]
fn fr16_round_trip() {
    let c = cfg();
    let assets = vec![Asset::new(b"cert".to_vec()), Asset::new(b"key".to_vec())];
    let meta = meta_for(&c, &assets, 7);
    let data = encode_secret(&meta, &c, &assets).unwrap();
    assert!(data.contains_key(KEY_META) && data.contains_key(KEY_CONFIG));
    let d = decode_secret(&data).unwrap();
    assert_eq!(d.meta, meta);
    assert_eq!(d.config_json, serde_json::to_vec(&c).unwrap());
    assert_eq!(d.assets.len(), 2);
    let back: ferrum_model::Config = serde_json::from_slice(&d.config_json).unwrap();
    assert_eq!(serde_json::to_vec(&back).unwrap(), d.config_json);
}

#[test]
fn fr16_digest_stable_and_order_independent() {
    let a = Asset::new(b"a".to_vec());
    let b = Asset::new(b"b".to_vec());
    let d1 = digest(b"{}", &[a.clone(), b.clone()]);
    let d2 = digest(b"{}", &[b.clone(), a.clone()]);
    assert_eq!(d1, d2);
    assert_ne!(d1, digest(b"{} ", &[a.clone(), b.clone()]));
    assert_ne!(d1, digest(b"{}", &[a]));
    assert_eq!(d1.len(), 64);
    // known vector for sha256("abc")
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn fr16_asset_id_is_32_hex_of_sha256() {
    let a = Asset::new(b"abc".to_vec());
    assert_eq!(a.id, "ba7816bf8f01cfea414140de5dae2223");
}

#[test]
fn fr16_listener_hash_ignores_order_and_routes_but_sees_ports() {
    let c = cfg();
    let mut r = c.clone();
    r.listeners.reverse();
    assert_eq!(listener_hash(&c), listener_hash(&r));
    let mut p = c.clone();
    p.listeners[0].bind = "0.0.0.0:8080".parse().unwrap();
    assert_ne!(listener_hash(&c), listener_hash(&p));
    let mut l = c.clone();
    l.limits.max_connections += 1;
    assert_ne!(listener_hash(&c), listener_hash(&l));
}

#[test]
fn fr16_encode_rejects_bad_inputs() {
    let c = cfg();
    let mut m = meta_for(&c, &[], 1);
    m.digest = "00".into();
    assert!(matches!(
        encode_secret(&m, &c, &[]),
        Err(ContractError::DigestMismatch)
    ));
    let mut m = meta_for(&c, &[], 0);
    assert!(matches!(
        encode_secret(&m, &c, &[]),
        Err(ContractError::BadRevision)
    ));
    m.revision = 1;
    m.format = 2;
    assert!(matches!(
        encode_secret(&m, &c, &[]),
        Err(ContractError::UnsupportedFormat(2))
    ));
    // asset with wrong id
    let bad = Asset {
        id: "0".repeat(32),
        bytes: b"x".to_vec(),
    };
    let m = meta_for(&c, std::slice::from_ref(&bad), 1);
    assert!(matches!(
        encode_secret(&m, &c, &[bad]),
        Err(ContractError::BadAsset(_))
    ));
}

#[test]
fn fr16_secret_size_cap() {
    let c = cfg();
    // incompressible-irrelevant: assets are stored raw
    let big = Asset::new(vec![7u8; MAX_SECRET_BYTES]);
    let assets = vec![big];
    let m = meta_for(&c, &assets, 1);
    assert!(matches!(
        encode_secret(&m, &c, &assets),
        Err(ContractError::TooLarge { what: "secret", .. })
    ));
}

#[test]
fn fr16_decode_rejects_corruption() {
    let c = cfg();
    let assets = vec![Asset::new(b"cert".to_vec())];
    let data = encode_secret(&meta_for(&c, &assets, 1), &c, &assets).unwrap();

    let mut d = data.clone();
    d.remove(KEY_META);
    assert!(matches!(
        decode_secret(&d),
        Err(ContractError::MissingKey(_))
    ));

    let mut d = data.clone();
    d.remove(KEY_CONFIG);
    assert!(matches!(
        decode_secret(&d),
        Err(ContractError::MissingKey(_))
    ));

    let mut d = data.clone();
    d.insert(KEY_META.into(), b"not json".to_vec());
    assert!(matches!(decode_secret(&d), Err(ContractError::BadMeta(_))));

    let mut d = data.clone();
    d.insert(
        KEY_META.into(),
        br#"{"format":1,"revision":1,"digest":"","listenerHash":"","generation":0,"x":1}"#.to_vec(),
    );
    assert!(matches!(decode_secret(&d), Err(ContractError::BadMeta(_))));

    let mut d = data.clone();
    d.insert(KEY_CONFIG.into(), b"garbage".to_vec());
    assert!(matches!(decode_secret(&d), Err(ContractError::Gzip(_))));

    // tampered asset content under a valid-looking id
    let mut d = data.clone();
    let k = d
        .keys()
        .find(|k| k.starts_with(KEY_ASSET_PREFIX))
        .unwrap()
        .clone();
    d.insert(k, b"other".to_vec());
    assert!(matches!(decode_secret(&d), Err(ContractError::BadAsset(_))));

    // extra asset -> digest mismatch
    let mut d = data.clone();
    let extra = Asset::new(b"extra".to_vec());
    d.insert(format!("{KEY_ASSET_PREFIX}{}", extra.id), extra.bytes);
    assert!(matches!(
        decode_secret(&d),
        Err(ContractError::DigestMismatch)
    ));

    // wrong format / revision
    let mut d = data.clone();
    d.insert(
        KEY_META.into(),
        br#"{"format":9,"revision":1,"digest":"","listenerHash":"","generation":0}"#.to_vec(),
    );
    assert!(matches!(
        decode_secret(&d),
        Err(ContractError::UnsupportedFormat(9))
    ));
    let mut d = data;
    d.insert(
        KEY_META.into(),
        br#"{"format":1,"revision":0,"digest":"","listenerHash":"","generation":0}"#.to_vec(),
    );
    assert!(matches!(decode_secret(&d), Err(ContractError::BadRevision)));
}

#[test]
fn fr16_gunzip_bomb_is_capped() {
    let c = cfg();
    let assets: Vec<Asset> = vec![];
    let mut data = encode_secret(&meta_for(&c, &assets, 1), &c, &assets).unwrap();
    // 9 MiB of zeros compresses to a few KB and must exceed the decompressed cap.
    let gz = super::gzip(&vec![0u8; MAX_CONFIG_BYTES + 1024 * 1024]).unwrap();
    assert!(gz.len() < MAX_SECRET_BYTES);
    data.insert(KEY_CONFIG.into(), gz);
    assert!(matches!(
        decode_secret(&data),
        Err(ContractError::TooLarge {
            what: "config (decompressed)",
            ..
        })
    ));
}

#[test]
fn fr16_secret_total_cap_on_decode() {
    let c = cfg();
    let mut data = encode_secret(&meta_for(&c, &[], 1), &c, &[]).unwrap();
    data.insert("junk".into(), vec![0; MAX_SECRET_BYTES]);
    assert!(matches!(
        decode_secret(&data),
        Err(ContractError::TooLarge { what: "secret", .. })
    ));
}

#[test]
fn fr16_debug_never_prints_bytes() {
    let a = Asset::new(b"SUPERSECRETKEY".to_vec());
    let s = format!("{a:?}");
    assert!(!s.contains("SUPERSECRET"), "{s}");
}

#[test]
fn fr16_ack_round_trip_and_unknown_fields() {
    let r = AckRecord {
        format: FORMAT,
        pod_uid: "u".into(),
        desired_revision: 2,
        applied_revision: 1,
        result: AckResult::Rejected,
        digest: "d".into(),
        listener_hash: "h".into(),
        reason: Some("invalid-config".into()),
        message: "m".into(),
        observed_at: "2026-12-04T00:00:00Z".into(),
        ferrum_version: "0.3.0".into(),
    };
    let j = serde_json::to_string(&r).unwrap();
    assert!(j.contains("\"podUid\"") && j.contains("\"rejected\""));
    assert_eq!(serde_json::from_str::<AckRecord>(&j).unwrap(), r);
    let bad = j.replace("\"format\":1", "\"format\":1,\"zzz\":0");
    assert!(serde_json::from_str::<AckRecord>(&bad).is_err());
}

#[test]
fn fr16_names_are_dns1123_and_bounded() {
    let cases = [
        ("default", "gw"),
        ("ns", "My_Gateway.Name"),
        ("ns", &"a".repeat(253)),
        ("ns", "---"),
        ("ns", "名前"),
        ("ns", &format!("{}-{}", "a".repeat(39), "b".repeat(50))),
    ];
    for (ns, name) in cases {
        let n = ResourceNames::for_gateway(ns, name);
        for s in [
            &n.base,
            &n.deployment,
            &n.service,
            &n.config_secret,
            &n.status_configmap,
            &n.service_account,
            &n.role,
            &n.role_binding,
            &n.pdb,
        ] {
            assert!(s.len() <= 63, "{s}");
            assert!(
                s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{s}"
            );
            assert!(s.starts_with("fg-"));
            assert!(!s.starts_with('-') && !s.ends_with('-'), "{s}");
            assert!(!s.contains("--"), "{s}");
        }
        assert_eq!(n.config_secret, format!("{}-config", n.base));
        assert_eq!(n.status_configmap, format!("{}-status", n.base));
        assert_eq!(n, ResourceNames::for_gateway(ns, name));
    }
    assert_eq!(gateway_hash("a", "b").len(), 8);
    // different namespaces, same name -> different names
    assert_ne!(
        ResourceNames::for_gateway("a", "gw").base,
        ResourceNames::for_gateway("b", "gw").base
    );
    assert!(
        ResourceNames::for_gateway("default", "My_Gateway")
            .base
            .starts_with("fg-my-gateway-")
    );
}

/// FR-19 (RL-07): the distributed rate limit fields travel through the config Secret unchanged,
/// the listener hash ignores them (a policy-only change never restarts pods), a config without
/// them keeps its old bytes and digest, and the size caps still apply.
#[test]
fn fr19_distributed_fields_round_trip_without_moving_the_listener_hash() {
    let plain = cfg();
    let json = r#"{"apiVersion":"ferrum.io/v1alpha1","listeners":[{"name":"p80","bind":"0.0.0.0:80","protocol":"http"},{"name":"a","bind":"0.0.0.0:81","protocol":"http"}],"routes":[],"upstreams":[],
        "rateLimitBackend":{"realm":"prod-eu1","gateway":"apps/web","endpoint":"redis.example:6380",
            "caFile":"/etc/ferrum/ratelimit-backend/ca.crt","usernameFile":"/etc/ferrum/ratelimit-backend/username",
            "passwordFile":"/etc/ferrum/ratelimit-backend/password"},
        "distributedRateLimits":[{"id":"orders/httproute/apps/orders","routes":["apps/orders/r0m0/p80/x.example.com"],
            "requestsPerSecond":100,"burst":200,"generation":1,"failureMode":"closed"}]}"#;
    let with: ferrum_model::Config = serde_json::from_str(json).expect("config");
    assert_eq!(listener_hash(&with), listener_hash(&plain));
    let meta = meta_for(&with, &[], 9);
    assert_ne!(meta.digest, meta_for(&plain, &[], 9).digest);
    let data = encode_secret(&meta, &with, &[]).expect("encode");
    let d = decode_secret(&data).expect("decode");
    assert_eq!(d.meta, meta);
    let back: ferrum_model::Config = serde_json::from_slice(&d.config_json).expect("config");
    assert_eq!(back.distributed_rate_limits.len(), 1);
    assert_eq!(
        back.rate_limit_backend
            .as_ref()
            .and_then(|b| b.gateway.as_deref()),
        Some("apps/web")
    );
    assert_eq!(serde_json::to_vec(&back).expect("json"), d.config_json);
    // only file paths travel: no credential field exists in the contract
    let text = String::from_utf8(d.config_json.clone()).expect("utf8");
    assert!(!text.contains("password\":") && text.contains("passwordFile"));
    // a config without the fields serializes exactly as before (no new keys, same digest)
    let old = serde_json::to_vec(&plain).expect("json");
    assert!(!String::from_utf8_lossy(&old).contains("rateLimit"));
    assert!(!String::from_utf8_lossy(&old).contains("distributed"));
    // the Secret size cap applies to the entries too
    let mut big = with.clone();
    let entry = big.distributed_rate_limits[0].clone();
    big.distributed_rate_limits[0].routes = (0..40_000)
        .map(|i: u32| format!("{}-{}", entry.routes[0], sha256_hex(&i.to_be_bytes())))
        .collect();
    let m = meta_for(&big, &[], 10);
    assert!(matches!(
        encode_secret(&m, &big, &[]),
        Err(ContractError::TooLarge { .. })
    ));
}
