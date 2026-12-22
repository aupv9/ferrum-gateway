use std::sync::Arc;
use std::time::Duration;

use super::*;

fn identity(realm: &str, gateway: &str, owner: &str, kind: DistributedKind, id: &str) -> String {
    BucketIdentity::new(realm, gateway, owner, kind, id)
        .unwrap()
        .key()
}

/// Design section 4.2, every fixed vector.
#[test]
fn fr19_key_vectors_match_the_design() {
    use DistributedKind::{Route, Tenant};
    let vectors = [
        (
            "prod-eu1",
            "standalone",
            "platform",
            Route,
            "orders",
            "ferrum:rl:v1:prod-eu1:9c5355850ed6d9b973c5e67b1add53ae",
        ),
        (
            "prod-eu1",
            "standalone",
            "acme",
            Route,
            "orders",
            "ferrum:rl:v1:prod-eu1:5d824dc048fd1c6f2dafa18ffbf9b0d0",
        ),
        (
            "prod-eu1",
            "standalone",
            "globex",
            Route,
            "orders",
            "ferrum:rl:v1:prod-eu1:b05299e59c0e3626e82d330d82bceb97",
        ),
        (
            "prod-eu1",
            "standalone",
            "acme",
            Tenant,
            "acme-total",
            "ferrum:rl:v1:prod-eu1:6085c842c697d1c4bc3be6c00e21768b",
        ),
        (
            "prod-eu1",
            "infra/public",
            "platform",
            Route,
            "orders/httproute/shop/orders",
            "ferrum:rl:v1:prod-eu1:cc966e85c988e4a3e4f5f0f8fc220dcf",
        ),
        (
            "prod-eu1",
            "infra/public",
            "platform",
            Route,
            "orders/grpcroute/shop/orders",
            "ferrum:rl:v1:prod-eu1:bfaf12b656908eb4bbd2da184f3e8133",
        ),
        (
            "prod-eu1",
            "infra/internal",
            "platform",
            Route,
            "orders/httproute/shop/orders",
            "ferrum:rl:v1:prod-eu1:3159430ada4d3cef2bb6a3074d1a32b7",
        ),
        (
            "staging",
            "infra/public",
            "platform",
            Route,
            "orders/httproute/shop/orders",
            "ferrum:rl:v1:staging:cc966e85c988e4a3e4f5f0f8fc220dcf",
        ),
    ];
    for (realm, gateway, owner, kind, id, key) in vectors {
        assert_eq!(
            identity(realm, gateway, owner, kind, id),
            key,
            "{gateway} {owner} {id}"
        );
    }
}

#[test]
fn fr19_encoding_matches_the_design_hex() {
    let id = BucketIdentity::new(
        "prod-eu1",
        "standalone",
        "platform",
        DistributedKind::Route,
        "orders",
    )
    .unwrap();
    let hex: String = id.encoding().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "66657272756d2d726c2d763100000a7374616e64616c6f6e650008706c6174666f726d0005726f75746500066f7264657273"
    );
}

#[test]
fn fr19_identity_from_config_uses_compiled_defaults() {
    let backend: RateLimitBackend = serde_json::from_str(
        r#"{"realm":"prod-eu1","endpoint":"r:6380","caFile":"c","usernameFile":"u","passwordFile":"p"}"#,
    )
    .unwrap();
    let limit: DistributedRateLimit = serde_json::from_str(
        r#"{"id":"orders","routes":["orders"],"requestsPerSecond":3,"burst":8,"generation":2,"failureMode":"closed"}"#,
    )
    .unwrap();
    let id = BucketIdentity::from_config(&backend, &limit).unwrap();
    assert_eq!(id.gateway(), "standalone");
    assert_eq!(id.owner(), "platform");
    assert_eq!(id.owner_class(), OwnerClass::Platform);
    assert_eq!(
        id.key(),
        "ferrum:rl:v1:prod-eu1:9c5355850ed6d9b973c5e67b1add53ae"
    );
    assert_eq!(
        CheckArgs::from_config(&limit),
        CheckArgs {
            rate: 3,
            burst: 8,
            generation: 2
        }
    );
    // Generation, rate and burst are not part of the identity.
    let mut other = limit.clone();
    other.generation = 9;
    other.requests_per_second = 1;
    assert_eq!(BucketIdentity::from_config(&backend, &other).unwrap(), id);
    // Owner, kind, gateway and realm are.
    let mut owned = limit.clone();
    owned.owner = Some("acme".into());
    let owned = BucketIdentity::from_config(&backend, &owned).unwrap();
    assert_ne!(owned.key(), id.key());
    assert_eq!(owned.owner_class(), OwnerClass::Tenant(Arc::from("acme")));
}

#[test]
fn fr19_identity_rejects_unencodable_parts() {
    use DistributedKind::Route;
    assert_eq!(
        BucketIdentity::new("", "g", "o", Route, "i"),
        Err(IdentityError::Empty("realm"))
    );
    for realm in ["Prod", "a:b", "a*", &"a".repeat(33)] {
        assert_eq!(
            BucketIdentity::new(realm, "g", "o", Route, "i"),
            Err(IdentityError::Invalid("realm")),
            "{realm}"
        );
    }
    assert_eq!(
        BucketIdentity::new("r", "", "o", Route, "i"),
        Err(IdentityError::Empty("gateway"))
    );
    assert_eq!(
        BucketIdentity::new("r", "g", "o", Route, "x".repeat(65_536)),
        Err(IdentityError::Invalid("id"))
    );
    assert!(BucketIdentity::new("r", "g", "o", Route, "x".repeat(65_535)).is_ok());
}

#[test]
fn fr19_reply_codes_and_reasons() {
    for code in 0..=4 {
        assert_eq!(ReplyCode::from_code(code).unwrap().code(), code);
    }
    assert_eq!(ReplyCode::from_code(5), None);
    assert_eq!(ReplyCode::from_code(-1), None);
    let reasons: Vec<&str> = [
        CheckError::Timeout,
        CheckError::Busy,
        CheckError::Connect,
        CheckError::Tls,
        CheckError::Auth,
        CheckError::Reply,
        CheckError::Io,
        CheckError::BreakerOpen {
            retry_after: Duration::from_secs(1),
        },
        CheckError::Conflict,
        CheckError::Malformed,
    ]
    .iter()
    .map(CheckError::reason)
    .collect();
    assert_eq!(
        reasons,
        [
            "timeout",
            "busy",
            "connect",
            "tls",
            "auth",
            "reply",
            "io",
            "breaker_open",
            "conflict",
            "malformed"
        ]
    );
    assert_eq!(
        CheckError::Tls.to_string(),
        "distributed rate limit check failed: tls"
    );
}

#[test]
fn fr19_denial_rounds_retry_after_like_the_local_limiter() {
    let denied = |retry_after| CheckOutcome::Denied {
        retry_after,
        stale: false,
    };
    assert_eq!(
        CheckOutcome::Allowed { stale: true }.policy_outcome(),
        PolicyOutcome::Allow
    );
    for (retry_after, secs) in [
        (Duration::ZERO, 1),
        (Duration::from_micros(1), 1),
        (Duration::from_secs(1), 1),
        (Duration::from_micros(1_000_001), 2),
    ] {
        assert_eq!(
            denied(retry_after).policy_outcome(),
            PolicyOutcome::TooManyRequests {
                retry_after_secs: secs
            }
        );
    }
    assert!(CheckOutcome::Allowed { stale: true }.is_stale());
    assert!(!denied(Duration::ZERO).is_allowed());
}

#[test]
fn fr19_owner_class() {
    assert_eq!(OwnerClass::from_owner("platform"), OwnerClass::Platform);
    assert_eq!(
        OwnerClass::from_owner("acme"),
        OwnerClass::Tenant(Arc::from("acme"))
    );
}

fn request(key: &str) -> CheckRequest {
    CheckRequest {
        key: Arc::from(key),
        args: CheckArgs {
            rate: 1,
            burst: 8,
            generation: 1,
        },
        owner: OwnerClass::Platform,
        budget: Duration::from_millis(50),
    }
}

#[tokio::test]
async fn fr19_fake_store_counts_calls_and_answers_in_order() {
    let fake = Arc::new(FakeStore::allowing());
    let store: Arc<dyn DistributedStore> = fake.clone();
    assert_eq!(fake.calls(), 0);
    fake.push(Err(CheckError::Busy));
    fake.push(Ok(CheckOutcome::Denied {
        retry_after: Duration::from_secs(2),
        stale: true,
    }));
    assert_eq!(store.check(request("a")).await, Err(CheckError::Busy));
    assert_eq!(
        store.check(request("b")).await,
        Ok(CheckOutcome::Denied {
            retry_after: Duration::from_secs(2),
            stale: true
        })
    );
    assert_eq!(
        store.check(request("c")).await,
        Ok(CheckOutcome::Allowed { stale: false })
    );
    assert_eq!(fake.calls(), 3);
    let keys: Vec<String> = fake.requests().iter().map(|r| r.key.to_string()).collect();
    assert_eq!(keys, ["a", "b", "c"]);

    let failing = FakeStore::answering(Err(CheckError::Timeout));
    assert_eq!(failing.check(request("x")).await, Err(CheckError::Timeout));
    assert_eq!(failing.calls(), 1);
}

#[tokio::test]
async fn fr19_fake_store_counts_a_cancelled_call_once() {
    let fake = FakeStore::allowing().with_delay(Duration::from_millis(200));
    let outcome = tokio::time::timeout(Duration::from_millis(10), fake.check(request("k"))).await;
    assert!(outcome.is_err(), "the delayed call is cancelled");
    assert_eq!(fake.calls(), 1);
    assert_eq!(
        fake.check(request("k")).await,
        Ok(CheckOutcome::Allowed { stale: false })
    );
    assert_eq!(fake.calls(), 2);
}

/// RL-02 replaced the RL-01 placeholder; the script itself is tested in `bucket/tests.rs`.
#[test]
fn fr19_bucket_protocol_constants() {
    assert_eq!(bucket::PROTOCOL, 1);
    assert_eq!(bucket::REPLY_LEN, 6);
    assert!(bucket::SCRIPT.contains("redis.call('TIME')"));
}
