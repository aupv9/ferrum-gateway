//! FR-17 / F-029 / F-030: composition, ownership matrix, destination policy, budgets, strict vs
//! lenient, determinism and publish-time verification. Every row of the design section 5.1
//! matrix has a deny assertion and a positive control.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use ferrum_config::tenancy::{
    ComposeContext, ComposeError, Composed, compose, parse_slice, reject_tenant_objects,
    slice_canonical_bytes, split_tenant_objects, strip_tenant_objects, validate_tenancy,
    verify_composed,
};
use ferrum_config::{
    collect_assets, load, load_with_assets, load_with_assets_limited, parse, validate,
    validate_assets, validate_distributed, validate_platform, validate_upstream_fragment,
};
use ferrum_model::{Config, Grant, GrantKind, PortRange, TenantSlice, Upstream};
use ferrum_tenancy::{Exclusion, ExclusionReason as R, ObjectKind};
use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    pkey::PKey,
    rsa::Rsa,
    x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
};
use tempfile::TempDir;

const API: &str = "apiVersion: ferrum.io/v1alpha1\n";

struct Fx {
    dir: TempDir,
    base: Config,
}

fn write_cert(dir: &Path, stem: &str, sans: &[&str]) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "ignored.invalid").unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    if !sans.is_empty() {
        let mut san = SubjectAlternativeName::new();
        for n in sans {
            san.dns(n);
        }
        let san = san.build(&b.x509v3_context(None, None)).unwrap();
        b.append_extension(san).unwrap();
    }
    b.sign(&key, MessageDigest::sha256()).unwrap();
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(format!("{stem}.pem")), b.build().to_pem().unwrap()).unwrap();
    fs::write(
        dir.join(format!("{stem}.key")),
        key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
}

fn write_secret(path: &Path, content: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

impl Fx {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        write_cert(
            &dir.path().join("platform"),
            "platform",
            &["platform.example.com"],
        );
        let p = dir.path().join("platform");
        let yaml = format!(
            r#"apiVersion: ferrum.io/v1alpha1
listeners:
  - {{name: web, bind: '127.0.0.1:18080', protocol: http}}
  - {{name: secure, bind: '127.0.0.1:18443', protocol: https, tls: {{certFile: {c}, keyFile: {k}}}}}
tenancy:
  tenants:
    - id: acme
      hosts: ['acme.example.com', '*.acme.example.com']
      listeners: [web, secure]
      destinations: {{allowNetworks: ['10.20.0.0/16']}}
    - id: globex
      hosts: ['globex.example.com']
      listeners: [web]
      destinations: {{allowNetworks: ['10.30.0.0/16']}}
    - id: initech
      hosts: ['initech.example.com']
      listeners: [web]
upstreams:
  - {{id: shared, endpoints: [{{address: '10.0.9.1:8080', weight: 1}}]}}
routes:
  - {{id: platform-health, listener: web, host: platform.example.com, pathPrefix: /healthz, upstream: shared}}
"#,
            c = p.join("platform.pem").display(),
            k = p.join("platform.key").display()
        );
        let base = parse(yaml.as_bytes()).expect("fixture base parses");
        Self { dir, base }
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("tenants")
    }

    fn tdir(&self, tenant: &str) -> PathBuf {
        self.root().join(tenant)
    }

    fn ctx<'a>(&'a self, root: &'a Path, strict: Option<&'a str>) -> ComposeContext<'a> {
        ComposeContext {
            asset_root: root,
            reserved: &[],
            strict_tenant: strict,
        }
    }

    fn compose(&self, slices: &BTreeMap<String, TenantSlice>) -> Composed {
        let root = self.root();
        compose(&self.base, slices, &self.ctx(&root, None)).expect("compose")
    }

    fn try_compose(
        &self,
        slices: &BTreeMap<String, TenantSlice>,
        strict: Option<&str>,
    ) -> Result<Composed, ComposeError> {
        let root = self.root();
        compose(&self.base, slices, &self.ctx(&root, strict))
    }

    fn tenancy(&mut self) -> &mut ferrum_model::TenancyConfig {
        self.base.tenancy.as_mut().unwrap()
    }

    fn tenant_mut(&mut self, id: &str) -> &mut ferrum_model::Tenant {
        self.tenancy()
            .tenants
            .iter_mut()
            .find(|t| t.id == id)
            .unwrap()
    }
}

fn slice(body: &str) -> TenantSlice {
    parse_slice(format!("{API}{body}").as_bytes()).expect("slice parses")
}

fn one(tenant: &str, body: &str) -> BTreeMap<String, TenantSlice> {
    BTreeMap::from([(tenant.to_owned(), slice(body))])
}

fn excluded<'a>(c: &'a Composed, tenant: &str) -> &'a [Exclusion] {
    &c.statuses[tenant].excluded
}

fn reasons(c: &Composed, tenant: &str) -> Vec<(ObjectKind, String, R)> {
    excluded(c, tenant)
        .iter()
        .map(|e| (e.kind, e.id.clone(), e.reason))
        .collect()
}

fn route_ids(c: &Composed) -> Vec<String> {
    c.config.routes.iter().map(|r| r.id.clone()).collect()
}

const ACME_UP: &str = "  - {id: api, endpoints: [{address: '10.20.1.1:8080', weight: 1}]}\n";

fn acme_basic(routes: &str) -> BTreeMap<String, TenantSlice> {
    let routes = if routes.is_empty() {
        "routes: []\n".to_owned()
    } else {
        format!("routes:\n{routes}")
    };
    one("acme", &format!("upstreams:\n{ACME_UP}{routes}"))
}

// ---------------------------------------------------------------------------------------------
// 5.1 route -> listener
// ---------------------------------------------------------------------------------------------

#[test]
fn fr17_route_listener_must_be_permitted() {
    let fx = Fx::new();
    let ok = fx.compose(&acme_basic(
        "  - {id: r, listener: web, host: acme.example.com, pathPrefix: /, upstream: api}\n",
    ));
    assert!(excluded(&ok, "acme").is_empty());
    assert_eq!(route_ids(&ok), ["platform-health", "acme/r"]);

    // globex may only use `web`; `secure` exists but is not permitted.
    let slices = one(
        "globex",
        "upstreams:\n  - {id: u, endpoints: [{address: '10.30.1.1:8080', weight: 1}]}\nroutes:\n  - {id: r, listener: secure, host: globex.example.com, pathPrefix: /, upstream: u}\n  - {id: s, listener: nowhere, host: globex.example.com, pathPrefix: /s, upstream: u}\n",
    );
    let c = fx.compose(&slices);
    assert_eq!(
        reasons(&c, "globex"),
        [
            (ObjectKind::Route, "r".into(), R::ListenerNotPermitted),
            (ObjectKind::Route, "s".into(), R::UnknownListener)
        ]
    );
    assert_eq!(route_ids(&c), ["platform-health"]);
}

// ---------------------------------------------------------------------------------------------
// 5.1 route -> host, claims
// ---------------------------------------------------------------------------------------------

#[test]
fn fr17_route_host_must_be_covered_by_a_claim() {
    let fx = Fx::new();
    let routes =
        "  - {id: exact, listener: web, host: acme.example.com, pathPrefix: /a, upstream: api}
  - {id: sub, listener: web, host: 'api.acme.example.com', pathPrefix: /b, upstream: api}
  - {id: wild, listener: web, host: '*.acme.example.com', pathPrefix: /c, upstream: api}
  - {id: hijack, listener: web, host: globex.example.com, pathPrefix: /d, upstream: api}
  - {id: star, listener: web, host: '*', pathPrefix: /e, upstream: api}
  - {id: parent, listener: web, host: '*.example.com', pathPrefix: /f, upstream: api}
  - {id: ip, listener: web, host: '[::1]', pathPrefix: /g, upstream: api}
";
    let c = fx.compose(&acme_basic(routes));
    assert_eq!(
        route_ids(&c),
        ["platform-health", "acme/exact", "acme/sub", "acme/wild"]
    );
    let denied: Vec<_> = excluded(&c, "acme")
        .iter()
        .map(|e| (e.id.as_str(), e.reason))
        .collect();
    assert_eq!(
        denied,
        [
            ("hijack", R::HostNotOwned),
            ("star", R::HostNotOwned),
            ("parent", R::HostNotOwned),
            ("ip", R::HostNotOwned)
        ]
    );
    // No message names another tenant.
    assert!(
        excluded(&c, "acme")
            .iter()
            .all(|e| !e.message.contains("globex"))
    );
}

#[test]
fn fr17_overlapping_claims_are_rejected_in_platform_config() {
    let mut fx = Fx::new();
    assert!(validate_tenancy(&fx.base).is_ok());
    fx.tenant_mut("globex").hosts = vec!["x.acme.example.com".into()];
    let error = validate_tenancy(&fx.base).unwrap_err();
    assert_eq!(error.field(), "tenancy.tenants[1].hosts[0]");

    // Wildcard against wildcard, `*` against anything, case and trailing dot normalised.
    for (a, b) in [
        ("*.example.com", "*.acme.example.com"),
        ("*", "globex.example.com"),
        ("A.Example.com.", "a.example.com"),
        ("*.example.com", "a.example.com"),
    ] {
        let mut fx = Fx::new();
        fx.tenant_mut("acme").hosts = vec![a.into()];
        fx.tenant_mut("globex").hosts = vec![b.into()];
        fx.tenant_mut("initech").hosts = vec!["initech.other.test".into()];
        assert!(validate_tenancy(&fx.base).is_err(), "{a} vs {b}");
    }
    // Positive control: siblings do not overlap.
    let mut fx = Fx::new();
    fx.tenant_mut("acme").hosts = vec!["*.a.example.com".into()];
    fx.tenant_mut("globex").hosts = vec!["*.b.example.com".into(), "a.example.com".into()];
    assert!(validate_tenancy(&fx.base).is_ok());
}

#[test]
fn fr17_claim_index_agrees_with_claims_overlap() {
    let universe = [
        "*",
        "example.com",
        "a.example.com",
        "b.example.com",
        "*.example.com",
        "*.a.example.com",
        "x.a.example.com",
        "*.b.example.com",
        "other.test",
        "*.test",
    ];
    for a in universe {
        for b in universe {
            let mut fx = Fx::new();
            fx.base.routes.clear();
            fx.tenant_mut("acme").hosts = vec![a.into()];
            fx.tenant_mut("globex").hosts = vec![b.into()];
            fx.tenant_mut("initech").hosts = vec!["initech.zzz".into()];
            // Keep initech disjoint from everything in the universe except "*".
            let expected = ferrum_tenancy::claims_overlap(a, b) || a == "*" || b == "*";
            let got = validate_tenancy(&fx.base).is_err();
            assert_eq!(got, expected, "{a} vs {b}");
        }
    }
}

#[test]
fn fr17_platform_routes_cannot_sit_inside_a_claim_or_use_a_tenant_prefix() {
    let mut fx = Fx::new();
    // A platform wildcard that merely contains claims is fine; an exact name inside is not.
    let mut route = fx.base.routes[0].clone();
    route.id = "wide".into();
    route.host = "*".into();
    route.path_prefix = Some("/wide".into());
    fx.base.routes.push(route.clone());
    assert!(validate_tenancy(&fx.base).is_ok());
    route.id = "inside".into();
    route.host = "api.acme.example.com".into();
    route.path_prefix = Some("/inside".into());
    fx.base.routes.push(route);
    let error = validate_tenancy(&fx.base).unwrap_err();
    assert_eq!(error.field(), "routes[2].host");
    fx.base.routes.pop();
    fx.base.routes[0].id = "acme/health".into();
    assert_eq!(
        validate_tenancy(&fx.base).unwrap_err().field(),
        "routes[0].id"
    );
    fx.base.routes[0].id = "platform-health".into();
    fx.base.upstreams[0].id = "globex/shared".into();
    fx.base.routes[0].upstream = "globex/shared".into();
    assert_eq!(
        validate_tenancy(&fx.base).unwrap_err().field(),
        "upstreams[0].id"
    );
}

// ---------------------------------------------------------------------------------------------
// 5.1 route -> upstream (own, cross-tenant, platform)
// ---------------------------------------------------------------------------------------------

#[test]
fn fr17_route_upstream_must_exist_in_the_slice() {
    let fx = Fx::new();
    let c = fx.compose(&acme_basic(
        "  - {id: ok, listener: web, host: acme.example.com, pathPrefix: /a, upstream: api}
  - {id: missing, listener: web, host: acme.example.com, pathPrefix: /b, upstream: nope}
  - {id: split, listener: web, host: acme.example.com, pathPrefix: /c, backends: [{upstream: api, weight: 1}, {upstream: ghost, weight: 1}]}
",
    ));
    assert_eq!(route_ids(&c), ["platform-health", "acme/ok"]);
    assert_eq!(c.config.routes[1].upstream, "acme/api");
    assert_eq!(
        reasons(&c, "acme"),
        [
            (ObjectKind::Route, "missing".into(), R::RefNotFound),
            (ObjectKind::Route, "split".into(), R::RefNotFound)
        ]
    );
}

fn globex_slice_using(reference: &str) -> BTreeMap<String, TenantSlice> {
    one(
        "globex",
        &format!(
            "routes:\n  - {{id: r, listener: web, host: globex.example.com, pathPrefix: /, upstream: '{reference}'}}\n"
        ),
    )
}

fn acme_and_globex(reference: &str) -> BTreeMap<String, TenantSlice> {
    let mut slices = acme_basic("");
    slices.extend(globex_slice_using(reference));
    slices
}

#[test]
fn fr17_cross_tenant_upstream_needs_a_grant() {
    let mut fx = Fx::new();
    // Denied: no grant.
    let c = fx.compose(&acme_and_globex("acme/api"));
    assert_eq!(
        reasons(&c, "globex"),
        [(ObjectKind::Route, "r".into(), R::RefNotPermitted)]
    );
    assert!(!route_ids(&c).contains(&"globex/r".to_owned()));
    // The owner's own objects are untouched.
    assert!(c.config.upstreams.iter().any(|u| u.id == "acme/api"));

    // Positive control: exact-name grant, then wildcard grant.
    for name in ["api", "*"] {
        fx.tenancy().grants = vec![Grant {
            owner: "acme".into(),
            kind: GrantKind::Upstream,
            name: name.into(),
            to: "globex".into(),
        }];
        let c = fx.compose(&acme_and_globex("acme/api"));
        assert!(excluded(&c, "globex").is_empty(), "{name}");
        let route = c.config.routes.iter().find(|r| r.id == "globex/r").unwrap();
        assert_eq!(route.upstream, "acme/api");
        assert_eq!(route.tenant.as_deref(), Some("globex"));
    }

    // A grant to someone else does not help; a grant for a missing target gives RefNotFound.
    fx.tenancy().grants = vec![Grant {
        owner: "acme".into(),
        kind: GrantKind::Upstream,
        name: "api".into(),
        to: "initech".into(),
    }];
    let c = fx.compose(&acme_and_globex("acme/api"));
    assert_eq!(
        reasons(&c, "globex"),
        [(ObjectKind::Route, "r".into(), R::RefNotPermitted)]
    );
    fx.tenancy().grants = vec![Grant {
        owner: "acme".into(),
        kind: GrantKind::Upstream,
        name: "*".into(),
        to: "globex".into(),
    }];
    let c = fx.compose(&acme_and_globex("acme/absent"));
    assert_eq!(
        reasons(&c, "globex"),
        [(ObjectKind::Route, "r".into(), R::RefNotFound)]
    );
}

#[test]
fn fr17_platform_upstream_needs_a_platform_grant() {
    let mut fx = Fx::new();
    let slices = globex_slice_using("platform/shared");
    let c = fx.compose(&slices);
    assert_eq!(
        reasons(&c, "globex"),
        [(ObjectKind::Route, "r".into(), R::RefNotPermitted)]
    );
    fx.tenancy().grants = vec![Grant {
        owner: "platform".into(),
        kind: GrantKind::Upstream,
        name: "shared".into(),
        to: "globex".into(),
    }];
    let c = fx.compose(&slices);
    assert!(excluded(&c, "globex").is_empty());
    // The composed reference is the platform's plain id.
    assert_eq!(c.config.routes.last().unwrap().upstream, "shared");
    // An unqualified reference never reaches the platform object.
    let c = fx.compose(&globex_slice_using("shared"));
    assert_eq!(
        reasons(&c, "globex"),
        [(ObjectKind::Route, "r".into(), R::RefNotFound)]
    );
}

#[test]
fn fr17_grants_are_validated_and_certificates_are_never_shareable() {
    let mut fx = Fx::new();
    let ok = Grant {
        owner: "acme".into(),
        kind: GrantKind::Upstream,
        name: "api".into(),
        to: "globex".into(),
    };
    fx.tenancy().grants = vec![ok.clone()];
    assert!(validate_tenancy(&fx.base).is_ok());
    for (grant, field) in [
        (
            Grant {
                owner: "ghost".into(),
                ..ok.clone()
            },
            "tenancy.grants[0].owner",
        ),
        (
            Grant {
                to: "ghost".into(),
                ..ok.clone()
            },
            "tenancy.grants[0].to",
        ),
        (
            Grant {
                to: "acme".into(),
                ..ok.clone()
            },
            "tenancy.grants[0].to",
        ),
        (
            Grant {
                name: "a/b".into(),
                ..ok.clone()
            },
            "tenancy.grants[0].name",
        ),
    ] {
        fx.tenancy().grants = vec![grant];
        assert_eq!(validate_tenancy(&fx.base).unwrap_err().field(), field);
    }
    // There is no grant kind for certificates: the YAML form is rejected structurally.
    let yaml = "{owner: acme, kind: certificate, name: '*', to: globex}";
    assert!(
        serde_json::from_str::<Grant>(
            &serde_json::to_string(
                &serde_json::json!({"owner":"acme","kind":"certificate","name":"*","to":"globex"})
            )
            .unwrap()
        )
        .is_err(),
        "{yaml}"
    );
}

// ---------------------------------------------------------------------------------------------
// 5.1 files confined to the tenant asset directory
// ---------------------------------------------------------------------------------------------

fn hmac_route(file: &str) -> BTreeMap<String, TenantSlice> {
    one(
        "acme",
        &format!(
            "upstreams:\n{ACME_UP}routes:\n  - {{id: r, listener: web, host: acme.example.com, pathPrefix: /, upstream: api, auth: {{jwt: {{issuers: [i], audiences: [a], algorithms: [HS256], hmacSecretFile: '{file}'}}}}}}\n"
        ),
    )
}

#[test]
fn fr17_file_references_are_confined_to_the_asset_dir() {
    let fx = Fx::new();
    write_secret(&fx.tdir("acme").join("secret.key"), &"s".repeat(40), 0o600);
    write_secret(&fx.dir.path().join("outside.key"), &"o".repeat(40), 0o600);

    // Positive control: a relative name inside the dir is accepted and made absolute.
    let c = fx.compose(&hmac_route("secret.key"));
    assert!(excluded(&c, "acme").is_empty());
    let file = c.config.routes[1]
        .auth
        .as_ref()
        .unwrap()
        .jwt
        .as_ref()
        .unwrap()
        .hmac_secret_file
        .clone()
        .unwrap();
    assert!(file.is_absolute());
    assert!(file.ends_with("acme/secret.key"));

    for bad in ["../outside.key", "/etc/passwd", "sub/../../outside.key"] {
        let c = fx.compose(&hmac_route(bad));
        assert_eq!(
            reasons(&c, "acme"),
            [(ObjectKind::Route, "r".into(), R::PathNotConfined)],
            "{bad}"
        );
    }
    // Missing file: the object is excluded, not the publish.
    let c = fx.compose(&hmac_route("absent.key"));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Route, "r".into(), R::AssetUnavailable)]
    );
    assert_eq!(route_ids(&c), ["platform-health"]);
}

#[cfg(unix)]
#[test]
fn fr17_symlink_escape_is_refused() {
    let fx = Fx::new();
    write_secret(&fx.dir.path().join("outside.key"), &"o".repeat(40), 0o600);
    fs::create_dir_all(fx.tdir("acme")).unwrap();
    std::os::unix::fs::symlink(
        fx.dir.path().join("outside.key"),
        fx.tdir("acme").join("link.key"),
    )
    .unwrap();
    let c = fx.compose(&hmac_route("link.key"));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Route, "r".into(), R::PathNotConfined)]
    );
}

#[test]
fn fr17_upstream_ca_file_is_confined() {
    let fx = Fx::new();
    write_cert(&fx.tdir("acme"), "ca", &["ca.example.com"]);
    let body = |file: &str| {
        one(
            "acme",
            &format!(
                "upstreams:\n  - {{id: tls, tls: true, tlsName: a.example.com, caFile: '{file}', endpoints: [{{address: '10.20.1.1:8443', weight: 1}}]}}\n"
            ),
        )
    };
    let c = fx.compose(&body("ca.pem"));
    assert!(excluded(&c, "acme").is_empty());
    assert!(
        c.config
            .upstreams
            .last()
            .unwrap()
            .ca_file
            .as_ref()
            .unwrap()
            .is_absolute()
    );
    let c = fx.compose(&body("../../platform/platform.pem"));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Upstream, "tls".into(), R::PathNotConfined)]
    );
}

// ---------------------------------------------------------------------------------------------
// 5.1 certificates
// ---------------------------------------------------------------------------------------------

fn cert_slice(tenant: &str, listeners: &str, hosts: &str) -> BTreeMap<String, TenantSlice> {
    one(
        tenant,
        &format!(
            "certificates:\n  - {{id: web, certFile: web.pem, keyFile: web.key, listeners: {listeners}, hosts: {hosts}}}\n"
        ),
    )
}

#[test]
fn fr17_certificates_obey_listener_and_host_rules() {
    let fx = Fx::new();
    write_cert(
        &fx.tdir("acme"),
        "web",
        &["www.acme.example.com", "*.acme.example.com"],
    );
    write_cert(&fx.tdir("globex"), "web", &["globex.example.com"]);

    // Positive control: default hosts are the leaf SANs, all covered by the claims.
    let c = fx.compose(&cert_slice("acme", "[secure]", "[]"));
    assert!(
        excluded(&c, "acme").is_empty(),
        "{:?}",
        excluded(&c, "acme")
    );
    let tls = c.config.listeners[1].tls.as_ref().unwrap();
    assert_eq!(tls.certificates.len(), 1);
    let cert = &tls.certificates[0];
    assert_eq!(cert.tenant.as_deref(), Some("acme"));
    assert!(!cert.default);
    assert_eq!(cert.hosts, ["www.acme.example.com", "*.acme.example.com"]);
    assert!(
        tls.cert_file.is_some(),
        "platform legacy pair stays first and default"
    );
    verify_composed(&c.config, &[]).unwrap();

    // globex may not use `secure`.
    let c = fx.compose(&cert_slice("globex", "[secure]", "[]"));
    assert_eq!(
        reasons(&c, "globex"),
        [(
            ObjectKind::Certificate,
            "web".into(),
            R::ListenerNotPermitted
        )]
    );
    // http listener and unknown listener are refused for certificates.
    for listeners in ["[web]", "[nowhere]"] {
        let c = fx.compose(&cert_slice("acme", listeners, "[]"));
        assert_eq!(excluded(&c, "acme").len(), 1, "{listeners}");
    }
    // A host outside the claims (explicit, even if the SAN lists it) is refused.
    write_cert(
        &fx.tdir("acme"),
        "web",
        &["www.acme.example.com", "globex.example.com"],
    );
    let c = fx.compose(&cert_slice("acme", "[secure]", "[]"));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Certificate, "web".into(), R::HostNotOwned)]
    );
    let c = fx.compose(&cert_slice("acme", "[secure]", "[globex.example.com]"));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Certificate, "web".into(), R::HostNotOwned)]
    );
    let c = fx.compose(&cert_slice("acme", "[secure]", "[www.acme.example.com]"));
    assert!(excluded(&c, "acme").is_empty());
}

#[test]
fn fr17_tenant_certificate_cannot_displace_a_platform_certificate() {
    let fx = Fx::new();
    // Platform cert serves platform.example.com; a tenant cert for the same name would be excluded
    // by the claim check long before validate sees a conflict. Conflict between two tenant certs
    // is caught by validate and attributed to the later one only.
    write_cert(&fx.tdir("acme"), "web", &["www.acme.example.com"]);
    write_cert(&fx.tdir("acme"), "dup", &["www.acme.example.com"]);
    let slices = one(
        "acme",
        "certificates:\n  - {id: web, certFile: web.pem, keyFile: web.key, listeners: [secure]}\n  - {id: dup, certFile: dup.pem, keyFile: dup.key, listeners: [secure]}\n",
    );
    let c = fx.compose(&slices);
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Certificate, "dup".into(), R::InvalidSlice)]
    );
    assert_eq!(
        c.config.listeners[1]
            .tls
            .as_ref()
            .unwrap()
            .certificates
            .len(),
        1
    );
}

// ---------------------------------------------------------------------------------------------
// 6: destination policy
// ---------------------------------------------------------------------------------------------

fn upstream_at(address: &str) -> BTreeMap<String, TenantSlice> {
    one(
        "acme",
        &format!("upstreams:\n  - {{id: u, endpoints: [{{address: '{address}', weight: 1}}]}}\n"),
    )
}

#[test]
fn fr17_destination_policy_denies_internal_addresses() {
    let mut fx = Fx::new();
    // Even an allow list that contains them does not help (built-in deny list).
    fx.tenant_mut("acme").destinations.allow_networks = vec![
        "10.20.0.0/16".into(),
        "127.0.0.0/8".into(),
        "169.254.0.0/16".into(),
        "::/0".into(),
    ];
    for bad in [
        "169.254.169.254:80",
        "127.0.0.1:8080",
        "[::1]:8080",
        "[fd00:ec2::254]:80",
        "[::ffff:169.254.169.254]:80",
        "[::ffff:127.0.0.1]:8080",
        "[64:ff9b::a9fe:a9fe]:80",
        "100.100.100.200:80",
        "10.99.0.1:8080",
        "10.20.1.1:22",
    ] {
        let c = fx.compose(&upstream_at(bad));
        let expected = if bad.starts_with("10.99") || bad.ends_with(":22") {
            // outside the allow list handled below (the allow list also contains ::/0).
            continue;
        } else {
            R::DestinationDenied
        };
        assert_eq!(
            reasons(&c, "acme"),
            [(ObjectKind::Upstream, "u".into(), expected)],
            "{bad}"
        );
        assert!(
            c.config.upstreams.iter().all(|u| u.tenant.is_none()),
            "{bad}"
        );
    }
    // Positive control and the port rule.
    fx.tenant_mut("acme").destinations.allow_networks = vec!["10.20.0.0/16".into()];
    let c = fx.compose(&upstream_at("10.20.1.1:8080"));
    assert!(excluded(&c, "acme").is_empty());
    for bad in ["10.99.0.1:8080", "10.20.1.1:22", "10.20.1.1:81"] {
        let c = fx.compose(&upstream_at(bad));
        assert_eq!(
            reasons(&c, "acme"),
            [(ObjectKind::Upstream, "u".into(), R::DestinationDenied)],
            "{bad}"
        );
    }
    fx.tenant_mut("acme").destinations.allow_ports = vec![PortRange { from: 22, to: 22 }];
    assert!(excluded(&fx.compose(&upstream_at("10.20.1.1:22")), "acme").is_empty());
    assert!(!excluded(&fx.compose(&upstream_at("10.20.1.1:8080")), "acme").is_empty());
}

#[test]
fn fr17_tenant_without_allowed_networks_cannot_define_endpoints() {
    let fx = Fx::new();
    let slices = one(
        "initech",
        "upstreams:\n  - {id: u, endpoints: [{address: '10.20.1.1:8080', weight: 1}]}\n",
    );
    let c = fx.compose(&slices);
    assert_eq!(
        reasons(&c, "initech"),
        [(ObjectKind::Upstream, "u".into(), R::DestinationDenied)]
    );
}

#[test]
fn fr17_opt_out_is_narrow_and_explicit() {
    let mut fx = Fx::new();
    fx.tenant_mut("acme").destinations.allow_networks = vec!["127.0.0.0/8".into()];
    assert!(!excluded(&fx.compose(&upstream_at("127.0.0.1:9000")), "acme").is_empty());
    fx.tenant_mut("acme").destinations.allow_denied_networks = vec!["127.0.0.1/32".into()];
    assert!(excluded(&fx.compose(&upstream_at("127.0.0.1:9000")), "acme").is_empty());
    // Too wide an opt-out is a platform configuration error.
    fx.tenant_mut("acme").destinations.allow_denied_networks = vec!["127.0.0.0/8".into()];
    let error = validate_tenancy(&fx.base).unwrap_err();
    assert_eq!(error.field(), "tenancy.tenants[0].destinations");
}

#[test]
fn fr17_platform_deny_networks_have_no_opt_out() {
    let mut fx = Fx::new();
    fx.tenancy().platform.deny_networks = vec!["10.20.5.0/24".into()];
    fx.tenant_mut("acme").destinations.allow_denied_networks = vec!["10.20.5.0/24".into()];
    assert!(!excluded(&fx.compose(&upstream_at("10.20.5.9:8080")), "acme").is_empty());
    assert!(excluded(&fx.compose(&upstream_at("10.20.6.9:8080")), "acme").is_empty());
}

#[test]
fn fr17_reserved_own_addresses_are_denied() {
    let mut fx = Fx::new();
    fx.tenant_mut("acme").destinations.allow_networks = vec!["10.20.0.0/16".into()];
    let reserved = ["10.20.0.5:18080".parse().unwrap()];
    let root = fx.root();
    let ctx = ComposeContext {
        asset_root: &root,
        reserved: &reserved,
        strict_tenant: None,
    };
    let c = compose(&fx.base, &upstream_at("10.20.0.5:18080"), &ctx).unwrap();
    assert_eq!(c.statuses["acme"].excluded.len(), 1);
    let c = compose(&fx.base, &upstream_at("10.20.0.5:18081"), &ctx).unwrap();
    assert!(c.statuses["acme"].excluded.is_empty());
}

// ---------------------------------------------------------------------------------------------
// jwks.url, dynamic, scope
// ---------------------------------------------------------------------------------------------

fn jwks_route(url: &str) -> BTreeMap<String, TenantSlice> {
    one(
        "acme",
        &format!(
            "upstreams:\n{ACME_UP}routes:\n  - {{id: r, listener: web, host: acme.example.com, pathPrefix: /, upstream: api, auth: {{jwt: {{issuers: [i], audiences: [a], algorithms: [RS256], jwks: {{url: '{url}'}}}}}}}}\n"
        ),
    )
}

#[test]
fn fr17_jwks_url_needs_budget_and_listed_host() {
    let mut fx = Fx::new();
    let url = "https://keys.acme.example.com/jwks.json";
    let c = fx.compose(&jwks_route(url));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Route, "r".into(), R::FeatureNotPermitted)]
    );

    fx.tenant_mut("acme").budgets.max_jwks_urls = 1;
    let c = fx.compose(&jwks_route(url));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Route, "r".into(), R::FeatureNotPermitted)],
        "host not listed"
    );

    fx.tenant_mut("acme").destinations.jwks_hosts = vec!["keys.acme.example.com".into()];
    let c = fx.compose(&jwks_route(url));
    assert!(excluded(&c, "acme").is_empty());
    assert_eq!(c.statuses["acme"].usage.jwks_urls, 1);
    // IP literal in the list still passes through the network policy.
    fx.tenant_mut("acme").destinations.jwks_hosts = vec!["169.254.169.254".into()];
    let c = fx.compose(&jwks_route("https://169.254.169.254/jwks.json"));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Route, "r".into(), R::DestinationDenied)]
    );
}

#[test]
fn fr17_dynamic_upstreams_and_listener_scope_are_not_for_tenants() {
    let fx = Fx::new();
    let mut slices = acme_basic("");
    slices.get_mut("acme").unwrap().upstreams.push(Upstream {
        id: "dyn".into(),
        dynamic: true,
        ..Upstream::default()
    });
    let c = fx.compose(&slices);
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Upstream, "dyn".into(), R::FeatureNotPermitted)]
    );
    let c = fx.compose(&acme_basic(
        "  - {id: s, listener: web, host: acme.example.com, pathPrefix: /, upstream: api, scope: acme.example.com}\n",
    ));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Route, "s".into(), R::FeatureNotPermitted)]
    );
}

// ---------------------------------------------------------------------------------------------
// 7: budgets
// ---------------------------------------------------------------------------------------------

fn routes_n(n: usize) -> String {
    (1..=n)
        .map(|i| format!("  - {{id: r{i}, listener: web, host: acme.example.com, pathPrefix: /p{i}, upstream: api}}\n"))
        .collect()
}

#[test]
fn f029_route_budget_excludes_in_document_order() {
    let mut fx = Fx::new();
    fx.tenant_mut("acme").budgets.max_routes = 2;
    let c = fx.compose(&acme_basic(&routes_n(4)));
    assert_eq!(route_ids(&c), ["platform-health", "acme/r1", "acme/r2"]);
    assert_eq!(
        reasons(&c, "acme"),
        [
            (ObjectKind::Route, "r3".into(), R::QuotaExceeded),
            (ObjectKind::Route, "r4".into(), R::QuotaExceeded)
        ]
    );
    assert_eq!(c.statuses["acme"].usage.routes, 2);
    // Positive control: within budget nothing is excluded.
    fx.tenant_mut("acme").budgets.max_routes = 4;
    assert!(excluded(&fx.compose(&acme_basic(&routes_n(4))), "acme").is_empty());
}

#[test]
fn f029_oversubscribed_platform_route_pool_is_rejected() {
    // Review fix R1 (F-030): the sum of tenant maxRoutes must fit the platform pool.
    let mut fx = Fx::new();
    fx.tenancy().platform.max_tenant_routes = Some(3);
    fx.tenancy().tenants[0].budgets.max_routes = 2;
    fx.tenancy().tenants[1].budgets.max_routes = 2;
    fx.tenancy().tenants[2].budgets.max_routes = 1;
    let e = validate(&fx.base).unwrap_err();
    assert_eq!(e.field(), "tenancy.tenants");
    assert!(e.message().contains("route pool"), "{}", e.message());
    // Positive control: shares that fit are accepted.
    fx.tenancy().tenants[0].budgets.max_routes = 1;
    fx.tenancy().tenants[1].budgets.max_routes = 1;
    validate(&fx.base).unwrap();
}

#[test]
fn f030_a_tenant_growing_to_its_budget_never_evicts_another_tenants_routes() {
    // Review fix R1: reproduces the reviewer's aaa/zzz scenario. Shares fit the pool, so
    // alphabetically-earlier growth cannot displace a later tenant's accepted routes.
    let mut fx = Fx::new();
    fx.tenancy().platform.max_tenant_routes = Some(4);
    fx.tenancy().tenants[0].budgets.max_routes = 2; // acme
    fx.tenancy().tenants[1].budgets.max_routes = 2; // globex
    fx.tenancy().tenants[2].budgets.max_routes = 1; // initech
    fx.tenancy().platform.max_tenant_routes = Some(5);
    let globex = |n: usize| {
        let mut y = String::from(
            "upstreams:\n  - {id: u, endpoints: [{address: '10.30.1.1:8080', weight: 1}]}\nroutes:\n",
        );
        for i in 0..n {
            y.push_str(&format!(
                "  - {{id: g{i}, listener: web, host: globex.example.com, pathPrefix: /{i}, upstream: u}}\n"
            ));
        }
        slice(&y)
    };
    let mut slices = acme_basic(&routes_n(1));
    slices.insert("globex".into(), globex(2));
    let before = fx.compose(&slices);
    assert!(excluded(&before, "globex").is_empty());
    // acme grows to its full budget; globex's routes must all survive.
    let mut slices = acme_basic(&routes_n(2));
    slices.insert("globex".into(), globex(2));
    let after = fx.compose(&slices);
    assert!(excluded(&after, "globex").is_empty());
    assert!(route_ids(&after).contains(&"globex/g0".to_string()));
    assert!(route_ids(&after).contains(&"globex/g1".to_string()));
    // Growing past its own budget only excludes acme's surplus.
    let mut slices = acme_basic(&routes_n(4));
    slices.insert("globex".into(), globex(2));
    let over = fx.compose(&slices);
    assert!(excluded(&over, "globex").is_empty());
    assert_eq!(excluded(&over, "acme").len(), 2);
}

#[test]
fn f029_oversubscribed_listener_certificate_cap_is_rejected() {
    // Review fix R1 for MAX_LISTENER_CERTIFICATES: tenants sharing a listener cannot together
    // be promised more certificate slots than the listener holds.
    let mut fx = Fx::new();
    fx.tenancy().tenants[0].budgets.max_certificates = 60; // acme: web + secure
    fx.tenancy().tenants[1].budgets.max_certificates = 60; // globex: also on secure
    fx.tenancy().tenants[1].listeners.push("secure".into());
    let e = validate(&fx.base).unwrap_err();
    assert_eq!(e.field(), "tenancy.tenants");
    assert!(e.message().contains("maxCertificates"), "{}", e.message());
    fx.tenancy().tenants[1].budgets.max_certificates = 2;
    fx.tenancy().tenants[2].budgets.max_certificates = 0;
    validate(&fx.base).unwrap();
}

#[test]
fn fr17_tenant_asset_dirs_must_be_disjoint() {
    // Review fix R5: equal or nested asset roots would share confinement.
    let mut fx = Fx::new();
    fx.tenancy().tenants[0].asset_dir = Some("/srv/ferrum/assets/acme".into());
    fx.tenancy().tenants[1].asset_dir = Some("/srv/ferrum/assets/globex".into());
    validate(&fx.base).unwrap();
    fx.tenancy().tenants[1].asset_dir = Some("/srv/ferrum/assets/acme".into());
    assert_eq!(
        validate(&fx.base).unwrap_err().field(),
        "tenancy.tenants[1].assetDir"
    );
    fx.tenancy().tenants[1].asset_dir = Some("/srv/ferrum/assets/acme/nested".into());
    assert_eq!(
        validate(&fx.base).unwrap_err().field(),
        "tenancy.tenants[1].assetDir"
    );
}

#[test]
fn f029_upstream_endpoint_certificate_and_byte_budgets() {
    let mut fx = Fx::new();
    fx.tenant_mut("acme").budgets.max_upstreams = 1;
    let two = one(
        "acme",
        "upstreams:\n  - {id: a, endpoints: [{address: '10.20.1.1:8080', weight: 1}]}\n  - {id: b, endpoints: [{address: '10.20.1.2:8080', weight: 1}]}\n",
    );
    assert_eq!(
        reasons(&fx.compose(&two), "acme"),
        [(ObjectKind::Upstream, "b".into(), R::QuotaExceeded)]
    );

    let mut fx = Fx::new();
    fx.tenant_mut("acme").budgets.max_endpoints = 2;
    let many = one(
        "acme",
        "upstreams:\n  - {id: a, endpoints: [{address: '10.20.1.1:8080', weight: 1}, {address: '10.20.1.2:8080', weight: 1}]}\n  - {id: b, endpoints: [{address: '10.20.1.3:8080', weight: 1}]}\n",
    );
    let c = fx.compose(&many);
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Upstream, "b".into(), R::QuotaExceeded)]
    );
    assert_eq!(c.statuses["acme"].usage.endpoints, 2);

    let mut fx = Fx::new();
    write_cert(&fx.tdir("acme"), "web", &["www.acme.example.com"]);
    write_cert(&fx.tdir("acme"), "web2", &["api.acme.example.com"]);
    fx.tenant_mut("acme").budgets.max_certificates = 1;
    let certs = one(
        "acme",
        "certificates:\n  - {id: one, certFile: web.pem, keyFile: web.key, listeners: [secure]}\n  - {id: two, certFile: web2.pem, keyFile: web2.key, listeners: [secure]}\n",
    );
    assert_eq!(
        reasons(&fx.compose(&certs), "acme"),
        [(ObjectKind::Certificate, "two".into(), R::QuotaExceeded)]
    );

    let mut fx = Fx::new();
    fx.tenant_mut("acme").budgets.max_config_bytes = 64;
    let c = fx.compose(&acme_basic(&routes_n(3)));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Slice, "slice".into(), R::QuotaExceeded)]
    );
    assert_eq!(
        route_ids(&c),
        ["platform-health"],
        "an oversized slice contributes nothing"
    );
    assert!(c.statuses["acme"].usage.config_bytes > 64);
}

// F-046: `timeoutMs: 0` would remove a tenant route's deadline: refused whatever the budget.
#[test]
fn f046_tenant_route_cannot_disable_its_deadline() {
    let mut fx = Fx::new();
    fx.tenant_mut("acme").budgets.max_timeout_ms = 3_600_000;
    let routes = "  - {id: forever, listener: web, host: acme.example.com, pathPrefix: /f, upstream: api, timeoutMs: 0}\n";
    let c = fx.compose(&acme_basic(routes));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Route, "forever".into(), R::QuotaExceeded)]
    );
}

#[test]
fn f029_timeout_websocket_and_rate_limit_key_budgets() {
    let mut fx = Fx::new();
    fx.tenant_mut("acme").budgets.max_timeout_ms = 40_000;
    let routes = "  - {id: slow, listener: web, host: acme.example.com, pathPrefix: /slow, upstream: api, timeoutMs: 50000}
  - {id: fast, listener: web, host: acme.example.com, pathPrefix: /fast, upstream: api, timeoutMs: 40000}
";
    let c = fx.compose(&acme_basic(routes));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Route, "slow".into(), R::QuotaExceeded)]
    );
    assert_eq!(route_ids(&c), ["platform-health", "acme/fast"]);

    let ws = "  - {id: ws, listener: web, host: acme.example.com, pathPrefix: /ws, upstream: api, websocket: true}\n";
    let mut fx = Fx::new();
    fx.tenant_mut("acme").budgets.max_websocket_connections = 0;
    assert_eq!(
        reasons(&fx.compose(&acme_basic(ws)), "acme"),
        [(ObjectKind::Route, "ws".into(), R::FeatureNotPermitted)]
    );
    fx.tenant_mut("acme").budgets.max_websocket_connections = 4;
    assert!(excluded(&fx.compose(&acme_basic(ws)), "acme").is_empty());

    let mut fx = Fx::new();
    fx.tenant_mut("acme").budgets.max_rate_limit_keys = 150;
    let rl = "  - {id: a, listener: web, host: acme.example.com, pathPrefix: /a, upstream: api, rateLimit: {requestsPerSecond: 1, burst: 1, maxKeys: 100, key: clientIp}}
  - {id: b, listener: web, host: acme.example.com, pathPrefix: /b, upstream: api, rateLimit: {requestsPerSecond: 1, burst: 1, maxKeys: 100, key: clientIp}}
";
    let c = fx.compose(&acme_basic(rl));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Route, "b".into(), R::QuotaExceeded)]
    );
    assert_eq!(c.statuses["acme"].usage.rate_limit_keys, 100);
}

#[test]
fn f029_budget_hard_limits_and_reserve_are_validated() {
    let mut fx = Fx::new();
    assert!(validate_tenancy(&fx.base).is_ok());
    type Mutate = fn(&mut ferrum_model::TenantBudgets);
    let cases: [(&str, Mutate); 8] = [
        ("tenancy.tenants[0].budgets.maxRoutes", |b| b.max_routes = 0),
        ("tenancy.tenants[0].budgets.maxRoutes", |b| {
            b.max_routes = 10_001
        }),
        ("tenancy.tenants[0].budgets.maxConfigBytes", |b| {
            b.max_config_bytes = 2 * 1024 * 1024
        }),
        ("tenancy.tenants[0].budgets.maxCertificates", |b| {
            b.max_certificates = 65
        }),
        ("tenancy.tenants[0].budgets.maxTimeoutMs", |b| {
            b.max_timeout_ms = 1_000
        }),
        ("tenancy.tenants[0].budgets.maxWritesPerMinute", |b| {
            b.max_writes_per_minute = 0
        }),
        ("tenancy.tenants[0].budgets.maxInFlight", |b| {
            b.max_in_flight = 9_500
        }),
        ("tenancy.tenants[0].budgets.rate", |b| {
            b.rate = Some(ferrum_model::TenantRate {
                requests_per_second: 0,
                burst: 1,
            })
        }),
    ];
    for (field, mutate) in cases {
        let before = fx.base.clone();
        mutate(&mut fx.tenant_mut("acme").budgets);
        assert_eq!(validate_tenancy(&fx.base).unwrap_err().field(), field);
        fx.base = before;
    }
    fx.tenancy().platform.reserve_in_flight = Some(10_000);
    assert_eq!(
        validate_tenancy(&fx.base).unwrap_err().field(),
        "tenancy.platform.reserveInFlight"
    );
    fx.tenancy().platform.reserve_in_flight = Some(9_000);
    fx.tenant_mut("acme").budgets.max_in_flight = 1_000;
    assert!(validate_tenancy(&fx.base).is_ok());
    fx.tenant_mut("acme").budgets.max_in_flight = 1_001;
    assert_eq!(
        validate_tenancy(&fx.base).unwrap_err().field(),
        "tenancy.tenants[0].budgets.maxInFlight"
    );
}

// ---------------------------------------------------------------------------------------------
// F-030: isolation of failures, strict vs lenient, determinism
// ---------------------------------------------------------------------------------------------

#[test]
fn f030_one_tenants_bad_objects_never_block_another_or_the_platform() {
    let fx = Fx::new();
    let mut slices = acme_basic(
        "  - {id: bad, listener: web, host: globex.example.com, pathPrefix: /, upstream: api}
  - {id: bad2, listener: web, host: acme.example.com, pathPrefix: /x, upstream: ghost}
",
    );
    slices.insert(
        "globex".into(),
        slice(
            "upstreams:\n  - {id: u, endpoints: [{address: '10.30.1.1:8080', weight: 1}]}\nroutes:\n  - {id: r, listener: web, host: globex.example.com, pathPrefix: /, upstream: u}\n",
        ),
    );
    let c = fx.compose(&slices);
    assert_eq!(excluded(&c, "acme").len(), 2);
    assert!(excluded(&c, "globex").is_empty());
    assert_eq!(route_ids(&c), ["platform-health", "globex/r"]);
    validate(&c.config).unwrap();
    // An excluded upstream takes down only the routes that use it (fixed point), nothing else.
    let mut slices = acme_basic(
        "  - {id: r, listener: web, host: acme.example.com, pathPrefix: /, upstream: api}\n",
    );
    slices.get_mut("acme").unwrap().upstreams[0].endpoints[0].address =
        "169.254.169.254:80".parse().unwrap();
    let c = fx.compose(&slices);
    assert_eq!(
        reasons(&c, "acme"),
        [
            (ObjectKind::Upstream, "api".into(), R::DestinationDenied),
            (ObjectKind::Route, "r".into(), R::RefNotFound)
        ]
    );
    assert_eq!(route_ids(&c), ["platform-health"]);
}

#[test]
fn f030_invalid_slice_version_excludes_only_that_slice() {
    let fx = Fx::new();
    let mut slices = acme_basic(
        "  - {id: r, listener: web, host: acme.example.com, pathPrefix: /, upstream: api}\n",
    );
    slices.get_mut("acme").unwrap().api_version = "ferrum.io/v9".into();
    let c = fx.compose(&slices);
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Slice, "slice".into(), R::InvalidSlice)]
    );
    assert_eq!(route_ids(&c), ["platform-health"]);
}

#[test]
fn f030_strict_mode_errors_only_for_the_submitting_tenant() {
    let fx = Fx::new();
    let mut slices = acme_basic(&routes_n(1));
    slices.insert(
        "globex".into(),
        slice("routes:\n  - {id: bad, listener: web, host: acme.example.com, pathPrefix: /, upstream: x}\n"),
    );
    // Lenient: both compose, globex's violation is just an exclusion.
    assert!(fx.try_compose(&slices, None).is_ok());
    // Strict for acme: acme is clean, globex's violation does not block it.
    assert!(fx.try_compose(&slices, Some("acme")).is_ok());
    // Strict for globex: its own violation is an error with the field path.
    match fx.try_compose(&slices, Some("globex")) {
        Err(ComposeError::Slice(error)) => {
            assert_eq!(error.field, "routes[0].host");
            assert_eq!(error.reason, R::HostNotOwned);
            assert_eq!(error.violations.len(), 1);
        }
        other => panic!("expected a slice error, got {other:?}"),
    }
    // Unknown strict tenant.
    assert!(matches!(
        fx.try_compose(&slices, Some("ghost")),
        Err(ComposeError::Slice(_))
    ));
}

#[test]
fn f030_strict_error_lists_at_most_twenty_violations() {
    let fx = Fx::new();
    let routes: String = (0..30)
        .map(|i| format!("  - {{id: b{i}, listener: web, host: other.test, pathPrefix: /{i}, upstream: api}}\n"))
        .collect();
    match fx.try_compose(&acme_basic(&routes), Some("acme")) {
        Err(ComposeError::Slice(error)) => assert_eq!(error.violations.len(), 20),
        other => panic!("expected a slice error, got {other:?}"),
    }
    // Lenient mode reports up to 100 and never fails.
    let c = fx.compose(&acme_basic(&routes));
    assert_eq!(excluded(&c, "acme").len(), 30);
}

#[test]
fn f030_composition_is_deterministic_and_independent_of_input_order() {
    let mut fx = Fx::new();
    let mut slices = acme_basic(&routes_n(3));
    slices.insert(
        "globex".into(),
        slice(
            "upstreams:\n  - {id: u, endpoints: [{address: '10.30.1.1:8080', weight: 1}]}\nroutes:\n  - {id: g, listener: web, host: globex.example.com, pathPrefix: /, upstream: u}\n",
        ),
    );
    let first = serde_json::to_string(&fx.compose(&slices).config).unwrap();
    assert_eq!(
        first,
        serde_json::to_string(&fx.compose(&slices).config).unwrap()
    );
    // Tenants listed in a different order in the platform config compose the same objects.
    fx.tenancy().tenants.reverse();
    let reversed = fx.compose(&slices).config;
    let mut a = serde_json::to_value(serde_json::from_str::<Config>(&first).unwrap()).unwrap();
    let mut b = serde_json::to_value(&reversed).unwrap();
    a["tenancy"] = serde_json::Value::Null;
    b["tenancy"] = serde_json::Value::Null;
    assert_eq!(a, b);
    // Slice order inside a slice is significant (document order decides quotas), but the digest
    // of identical slices is stable.
    assert_eq!(
        slice_canonical_bytes(&slices["acme"]),
        slice_canonical_bytes(&slices["acme"].clone())
    );
}

// ---------------------------------------------------------------------------------------------
// verify_composed
// ---------------------------------------------------------------------------------------------

fn composed_pair(fx: &Fx) -> Config {
    let mut slices = acme_basic(&routes_n(1));
    slices.insert(
        "globex".into(),
        slice(
            "upstreams:\n  - {id: u, endpoints: [{address: '10.30.1.1:8080', weight: 1}]}\nroutes:\n  - {id: g, listener: web, host: globex.example.com, pathPrefix: /, upstream: u}\n",
        ),
    );
    let c = fx.compose(&slices);
    assert!(c.statuses.values().all(|s| s.excluded.is_empty()));
    c.config
}

#[test]
fn f030_verify_composed_accepts_composed_output_and_rejects_hand_built_violations() {
    let fx = Fx::new();
    let good = composed_pair(&fx);
    verify_composed(&good, &[]).unwrap();
    validate(&good).unwrap();

    let route = |c: &Config, id: &str| c.routes.iter().position(|r| r.id == id).unwrap();
    let upstream = |c: &Config, id: &str| c.upstreams.iter().position(|u| u.id == id).unwrap();

    // Route of globex referencing acme's upstream (no grant).
    let mut bad = good.clone();
    let i = route(&bad, "globex/g");
    bad.routes[i].upstream = "acme/api".into();
    assert_eq!(
        verify_composed(&bad, &[]).unwrap_err().field(),
        format!("routes[{i}].upstream")
    );
    assert!(validate(&bad).is_err(), "validate runs the same check");

    // Host outside the claims.
    let mut bad = good.clone();
    let i = route(&bad, "acme/r1");
    bad.routes[i].host = "globex.example.com".into();
    assert_eq!(
        verify_composed(&bad, &[]).unwrap_err().field(),
        format!("routes[{i}].host")
    );

    // Listener not permitted.
    let mut bad = good.clone();
    let i = route(&bad, "globex/g");
    bad.routes[i].listener = "secure".into();
    assert_eq!(
        verify_composed(&bad, &[]).unwrap_err().field(),
        format!("routes[{i}].listener")
    );

    // Endpoint to the metadata address.
    let mut bad = good.clone();
    let i = upstream(&bad, "acme/api");
    bad.upstreams[i].endpoints[0].address = "169.254.169.254:80".parse().unwrap();
    assert_eq!(
        verify_composed(&bad, &[]).unwrap_err().field(),
        format!("upstreams[{i}].endpoints[0].address")
    );

    // Reserved own address.
    let reserved = ["10.20.1.1:8080".parse().unwrap()];
    assert!(verify_composed(&good, &reserved).is_err());

    // Over budget.
    let mut bad = good.clone();
    bad.tenancy.as_mut().unwrap().tenants[0].budgets.max_routes = 1;
    let mut extra = bad.routes[route(&bad, "acme/r1")].clone();
    extra.id = "acme/r2".into();
    extra.path_prefix = Some("/other".into());
    bad.routes.push(extra);
    let error = verify_composed(&bad, &[]).unwrap_err();
    assert_eq!(
        error.field(),
        format!("routes[{}].id", bad.routes.len() - 1)
    );

    // Unknown tenant tag and a non-https/default tenant certificate.
    let mut bad = good.clone();
    let i = route(&bad, "acme/r1");
    bad.routes[i].tenant = Some("ghost".into());
    assert_eq!(
        verify_composed(&bad, &[]).unwrap_err().field(),
        format!("routes[{i}].tenant")
    );

    // Platform objects are never subject to tenant policy.
    let mut p = good.clone();
    p.upstreams[0].endpoints[0].address = "127.0.0.1:9000".parse().unwrap();
    verify_composed(&p, &[]).unwrap();
}

#[test]
fn f030_verify_composed_enforces_tenant_certificate_rules() {
    let fx = Fx::new();
    write_cert(&fx.tdir("acme"), "web", &["www.acme.example.com"]);
    let c = fx.compose(&cert_slice("acme", "[secure]", "[]"));
    let good = c.config;
    verify_composed(&good, &[]).unwrap();
    let mut bad = good.clone();
    bad.listeners[1].tls.as_mut().unwrap().certificates[0].default = true;
    assert_eq!(
        verify_composed(&bad, &[]).unwrap_err().field(),
        "listeners[1].tls.certificates[0].default"
    );
    let mut bad = good.clone();
    bad.listeners[1].tls.as_mut().unwrap().certificates[0].hosts =
        vec!["globex.example.com".into()];
    assert_eq!(
        verify_composed(&bad, &[]).unwrap_err().field(),
        "listeners[1].tls.certificates[0].hosts[0]"
    );
    let mut bad = good.clone();
    bad.tenancy.as_mut().unwrap().tenants[0].listeners = vec!["web".into()];
    assert!(verify_composed(&bad, &[]).is_err());
}

// ---------------------------------------------------------------------------------------------
// strip / split / reject
// ---------------------------------------------------------------------------------------------

#[test]
fn fr17_split_inverts_compose_for_accepted_objects() {
    let mut fx = Fx::new();
    write_cert(&fx.tdir("acme"), "web", &["www.acme.example.com"]);
    write_secret(&fx.tdir("acme").join("secret.key"), &"s".repeat(40), 0o600);
    fx.tenancy().grants = vec![Grant {
        owner: "platform".into(),
        kind: GrantKind::Upstream,
        name: "shared".into(),
        to: "acme".into(),
    }];
    let slices = one(
        "acme",
        "upstreams:\n  - {id: api, endpoints: [{address: '10.20.1.1:8080', weight: 1}]}\nroutes:\n  - {id: r, listener: web, host: acme.example.com, pathPrefix: /, upstream: api}\n  - {id: s, listener: web, host: acme.example.com, pathPrefix: /s, upstream: platform/shared}\n  - {id: h, listener: web, host: acme.example.com, pathPrefix: /h, upstream: api, auth: {jwt: {issuers: [i], audiences: [a], algorithms: [HS256], hmacSecretFile: secret.key}}}\ncertificates:\n  - {id: web, certFile: web.pem, keyFile: web.key, listeners: [secure], hosts: [www.acme.example.com]}\n",
    );
    let c = fx.compose(&slices);
    assert!(
        excluded(&c, "acme").is_empty(),
        "{:?}",
        excluded(&c, "acme")
    );
    let (base, got) = split_tenant_objects(&c.config);
    assert_eq!(got, slices);
    // The base is the platform configuration (tenancy kept, asset dir pinned).
    assert_eq!(base.routes.len(), fx.base.routes.len());
    assert_eq!(base.upstreams.len(), fx.base.upstreams.len());
    assert_eq!(
        base.listeners[1].tls.as_ref().unwrap().certificates.len(),
        0
    );
    assert_eq!(strip_tenant_objects(&c.config).routes.len(), 1);
    // And recomposing the split result gives the same configuration.
    let root = fx.root();
    let again = compose(&base, &got, &fx.ctx(&root, None)).unwrap();
    assert_eq!(
        serde_json::to_string(&again.config).unwrap(),
        serde_json::to_string(&c.config).unwrap()
    );
}

#[test]
fn fr17_platform_path_rejects_tagged_objects_and_tenant_fields_need_tenancy() {
    let fx = Fx::new();
    let c = composed_pair(&fx);
    assert_eq!(
        reject_tenant_objects(&c).unwrap_err().field(),
        "routes[1].tenant"
    );
    reject_tenant_objects(&fx.base).unwrap();
    reject_tenant_objects(&strip_tenant_objects(&c)).unwrap();

    // Without a tenancy section any tenant field is a validation error with its field path.
    let mut plain = fx.base.clone();
    plain.tenancy = None;
    validate(&plain).unwrap();
    let mut bad = plain.clone();
    bad.routes[0].tenant = Some("acme".into());
    assert_eq!(validate(&bad).unwrap_err().field(), "routes[0].tenant");
    let mut bad = plain.clone();
    bad.upstreams[0].tenant = Some("acme".into());
    assert_eq!(validate(&bad).unwrap_err().field(), "upstreams[0].tenant");
    let mut bad = plain.clone();
    bad.listeners[1]
        .tls
        .as_mut()
        .unwrap()
        .certificates
        .push(ferrum_model::ListenerCertificate {
            cert_file: "a".into(),
            key_file: "b".into(),
            hosts: vec![],
            default: false,
            tenant: Some("acme".into()),
        });
    assert_eq!(
        validate(&bad).unwrap_err().field(),
        "listeners[1].tls.certificates[0].tenant"
    );
}

#[test]
fn fr17_admin_identity_tenant_requires_a_known_tenant() {
    let fx = Fx::new();
    let dir = fx.dir.path();
    write_cert(&dir.join("admin"), "admin", &["admin.example.com"]);
    let token = dir.join("admin.token");
    write_secret(&token, &"t".repeat(40), 0o600);
    let with = |tenant: &str, tenancy: bool| {
        let mut base = fx.base.clone();
        if !tenancy {
            base.tenancy = None;
        }
        let mut v = serde_json::to_value(&base).unwrap();
        v["admin"] = serde_json::json!({
            "bind": "127.0.0.1:19901",
            "authTokenFile": token,
            "mtls": {
                "certFile": dir.join("admin/admin.pem"),
                "keyFile": dir.join("admin/admin.key"),
                "clientCaFile": dir.join("admin/admin.pem"),
                "identities": [{"subject": "ci.acme", "role": "write", "tenant": tenant}]
            }
        });
        parse(serde_json::to_string(&v).unwrap().as_bytes())
    };
    assert!(with("acme", true).is_ok());
    assert_eq!(
        with("ghost", true).unwrap_err().field(),
        "admin.mtls.identities[0].tenant"
    );
    assert_eq!(
        with("acme", false).unwrap_err().field(),
        "admin.mtls.identities[0].tenant"
    );
}

// ---------------------------------------------------------------------------------------------
// parse_slice and fragments
// ---------------------------------------------------------------------------------------------

#[test]
fn fr17_parse_slice_is_strict() {
    let ok = parse_slice(
        format!(
            "{API}routes:\n  - {{id: r, listener: web, host: a.test, pathPrefix: /, upstream: u}}\n"
        )
        .as_bytes(),
    )
    .unwrap();
    assert_eq!(ok.routes.len(), 1);
    let json = br#"{"apiVersion":"ferrum.io/v1alpha1","upstreams":[{"id":"u","endpoints":[{"address":"10.0.0.1:80","weight":1}]}]}"#;
    assert_eq!(parse_slice(json).unwrap().upstreams.len(), 1);

    for (body, field) in [
        ("apiVersion: v2\n".to_owned(), "apiVersion"),
        (format!("{API}listeners: []\n"), "listeners"),
        (format!("{API}bogus: 1\n"), "bogus"),
        (
            format!(
                "{API}routes:\n  - {{id: r, listener: web, host: a.test, upstream: u, tenant: globex}}\n"
            ),
            "routes[0].tenant",
        ),
        (
            format!("{API}upstreams:\n  - {{id: u, endpoints: [], tenant: globex}}\n"),
            "upstreams[0].tenant",
        ),
        (
            format!("{API}upstreams:\n  - {{id: u, endpoints: [], dynamic: true}}\n"),
            "upstreams[0].dynamic",
        ),
        (
            format!(
                "{API}routes:\n  - {{id: r, listener: web, host: a.test, upstream: u, extra: 1}}\n"
            ),
            "routes[0].extra",
        ),
    ] {
        assert_eq!(
            parse_slice(body.as_bytes()).unwrap_err().field(),
            field,
            "{body}"
        );
    }
    assert!(parse_slice(&vec![b' '; 2 * 1024 * 1024]).is_err());
    assert!(parse_slice(b"\xff\xfe").is_err());
}

#[test]
fn fr17_upstream_fragment_applies_the_validate_checks() {
    let good: Upstream =
        serde_json::from_str(r#"{"id":"u","endpoints":[{"address":"10.0.0.1:80","weight":1}]}"#)
            .unwrap();
    validate_upstream_fragment(&good, "upstreams[0]").unwrap();
    for (json, field) in [
        (r#"{"id":"u","endpoints":[]}"#, "upstreams[0].endpoints"),
        (
            r#"{"id":"u","endpoints":[{"address":"0.0.0.0:80","weight":1}]}"#,
            "upstreams[0].endpoints[0].address",
        ),
        (
            r#"{"id":"u","endpoints":[{"address":"10.0.0.1:80","weight":0}]}"#,
            "upstreams[0].endpoints[0].weight",
        ),
        (
            r#"{"id":"u","tls":true,"endpoints":[{"address":"10.0.0.1:80","weight":1}]}"#,
            "upstreams[0].tlsName",
        ),
        (
            r#"{"id":"u","tlsName":"x.test","endpoints":[{"address":"10.0.0.1:80","weight":1}]}"#,
            "upstreams[0].tlsName",
        ),
        (
            r#"{"id":"a b","endpoints":[{"address":"10.0.0.1:80","weight":1}]}"#,
            "upstreams[0].id",
        ),
        (
            r#"{"id":"u","healthCheck":{"path":"/","intervalMs":10,"timeoutMs":20,"unhealthyThreshold":1,"healthyThreshold":1},"endpoints":[{"address":"10.0.0.1:80","weight":1}]}"#,
            "upstreams[0].healthCheck.timeoutMs",
        ),
    ] {
        let u: Upstream = serde_json::from_str(json).unwrap();
        assert_eq!(
            validate_upstream_fragment(&u, "upstreams[0]")
                .unwrap_err()
                .field(),
            field,
            "{json}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// deep checks (validate_assets)
// ---------------------------------------------------------------------------------------------

#[test]
fn fr17_deep_check_covers_tenant_tokens_and_file_confinement() {
    let mut fx = Fx::new();
    let token = fx.dir.path().join("acme.token");
    write_secret(&token, &"a".repeat(40), 0o600);
    fx.tenant_mut("acme").token_file = Some(token.clone());
    validate_assets(&fx.base).unwrap();
    // Group-readable token files are refused exactly like the admin token.
    write_secret(&token, &"a".repeat(40), 0o644);
    assert_eq!(
        validate_assets(&fx.base).unwrap_err().field(),
        "tenancy.tenants[0].tokenFile"
    );
    write_secret(&token, "short", 0o600);
    assert_eq!(
        validate_assets(&fx.base).unwrap_err().field(),
        "tenancy.tenants[0].tokenFile"
    );
    // Two tenants cannot share a credential.
    write_secret(&token, &"a".repeat(40), 0o600);
    let other = fx.dir.path().join("globex.token");
    write_secret(&other, &"a".repeat(40), 0o600);
    fx.tenant_mut("globex").token_file = Some(other.clone());
    assert_eq!(
        validate_assets(&fx.base).unwrap_err().field(),
        "tenancy.tenants[1].tokenFile"
    );
    write_secret(&other, &"b".repeat(40), 0o600);
    validate_assets(&fx.base).unwrap();

    // File references of tagged objects must resolve inside the tenant asset dir.
    let mut fx = Fx::new();
    write_secret(&fx.tdir("acme").join("secret.key"), &"s".repeat(40), 0o600);
    write_secret(&fx.dir.path().join("outside.key"), &"o".repeat(40), 0o600);
    let c = fx.compose(&hmac_route("secret.key"));
    assert!(excluded(&c, "acme").is_empty());
    validate_assets(&c.config).unwrap();
    let mut bad = c.config.clone();
    let i = bad.routes.iter().position(|r| r.id == "acme/r").unwrap();
    bad.routes[i]
        .auth
        .as_mut()
        .unwrap()
        .jwt
        .as_mut()
        .unwrap()
        .hmac_secret_file = Some(fx.dir.path().join("outside.key"));
    assert_eq!(
        validate_assets(&bad).unwrap_err().field(),
        format!("routes[{i}].auth.jwt.hmacSecretFile")
    );
    // A hand-built tenant without an asset dir has no confinement root: fail closed.
    let mut bad = c.config.clone();
    bad.tenancy.as_mut().unwrap().tenants[0].asset_dir = None;
    assert!(validate_assets(&bad).is_err());
    fx.tenant_mut("acme").asset_dir = None;
}

#[test]
fn fr17_composed_config_pins_the_asset_dir_and_carries_the_tenancy_policy() {
    let fx = Fx::new();
    let c = fx.compose(&acme_basic(""));
    let tenancy = c.config.tenancy.as_ref().unwrap();
    assert_eq!(
        tenancy.tenants[0].asset_dir.as_deref(),
        Some(fx.tdir("acme").as_path())
    );
    assert_eq!(tenancy.tenants.len(), 3);
    // Statuses exist for every tenant, including those without a slice.
    assert_eq!(
        c.statuses.keys().map(String::as_str).collect::<Vec<_>>(),
        ["acme", "globex", "initech"]
    );
}

#[test]
fn f029_platform_validation_errors_carry_field_paths() {
    type ConfigMutator = fn(&mut Config);
    let cases: [(&str, ConfigMutator); 9] = [
        ("tenancy.tenants", |c| {
            c.tenancy.as_mut().unwrap().tenants.clear()
        }),
        ("tenancy.tenants[0].id", |c| {
            c.tenancy.as_mut().unwrap().tenants[0].id = "Platform".into()
        }),
        ("tenancy.tenants[1].id", |c| {
            c.tenancy.as_mut().unwrap().tenants[1].id = "acme".into()
        }),
        ("tenancy.tenants[0].hosts", |c| {
            c.tenancy.as_mut().unwrap().tenants[0].hosts.clear()
        }),
        ("tenancy.tenants[0].hosts[0]", |c| {
            c.tenancy.as_mut().unwrap().tenants[0].hosts[0] = "bad host".into()
        }),
        ("tenancy.tenants[0].listeners[0]", |c| {
            c.tenancy.as_mut().unwrap().tenants[0].listeners[0] = "nowhere".into()
        }),
        ("tenancy.tenants[0].destinations.allowNetworks[0]", |c| {
            c.tenancy.as_mut().unwrap().tenants[0]
                .destinations
                .allow_networks[0] = "10.0.0.0/33".into()
        }),
        ("tenancy.platform.denyNetworks[0]", |c| {
            c.tenancy.as_mut().unwrap().platform.deny_networks = vec!["nope".into()]
        }),
        ("tenancy.maxTenantLabels", |c| {
            c.tenancy.as_mut().unwrap().max_tenant_labels = 0
        }),
    ];
    for (field, mutate) in cases {
        let mut fx = Fx::new();
        mutate(&mut fx.base);
        assert_eq!(validate(&fx.base).unwrap_err().field(), field);
    }
    // Reserved ids and the 256-tenant cap.
    let mut fx = Fx::new();
    fx.tenancy().tenants = (0..257)
        .map(|i| ferrum_model::Tenant {
            id: format!("t{i}"),
            hosts: vec![format!("t{i}.example.com")],
            listeners: vec![],
            gateways: vec![],
            asset_dir: None,
            token_file: None,
            budgets: ferrum_model::TenantBudgets {
                max_routes: 10,
                ..Default::default()
            },
            destinations: Default::default(),
        })
        .collect();
    assert_eq!(validate(&fx.base).unwrap_err().field(), "tenancy.tenants");
    fx.tenancy().tenants.truncate(256);
    validate(&fx.base).unwrap();
}

#[test]
fn f030_hundreds_of_tenants_validate_quickly() {
    let mut fx = Fx::new();
    fx.tenancy().tenants = (0..256)
        .map(|i| ferrum_model::Tenant {
            id: format!("t{i}"),
            hosts: (0..64)
                .map(|h| format!("h{h}.t{i}.example.com"))
                .chain([format!("*.w{i}.example.com")])
                .collect(),
            listeners: vec![],
            gateways: vec![],
            asset_dir: None,
            token_file: None,
            budgets: ferrum_model::TenantBudgets {
                max_routes: 10,
                ..Default::default()
            },
            destinations: Default::default(),
        })
        .collect();
    let started = std::time::Instant::now();
    validate_tenancy(&fx.base).unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn f029_slices_for_unknown_tenants_are_ignored() {
    let fx = Fx::new();
    let mut slices = acme_basic(&routes_n(1));
    slices.insert("ghost".into(), slice("routes: []\n"));
    let c = fx.compose(&slices);
    assert!(!c.statuses.contains_key("ghost"));
    assert!(excluded(&c, "acme").is_empty());
}

#[test]
fn fr17_compose_rejects_a_base_with_tagged_objects_and_invalid_tenancy() {
    let fx = Fx::new();
    let tagged = composed_pair(&fx);
    let root = fx.root();
    let error = compose(&tagged, &BTreeMap::new(), &fx.ctx(&root, None)).unwrap_err();
    assert!(matches!(error, ComposeError::Platform(_)));
    let mut bad = fx.base.clone();
    bad.tenancy.as_mut().unwrap().tenants[1].hosts = vec!["acme.example.com".into()];
    assert!(matches!(
        compose(&bad, &BTreeMap::new(), &fx.ctx(&root, None)),
        Err(ComposeError::Platform(_))
    ));
    let mut none = fx.base.clone();
    none.tenancy = None;
    assert!(matches!(
        compose(&none, &BTreeMap::new(), &fx.ctx(&root, None)),
        Err(ComposeError::Platform(_))
    ));
}

#[test]
fn fr17_shipped_examples_are_valid() {
    let platform = include_str!("../../../config/examples/tenancy.yaml");
    let config = parse(platform.as_bytes()).expect("config/examples/tenancy.yaml");
    assert_eq!(config.tenancy.as_ref().unwrap().tenants.len(), 2);
    let slice = parse_slice(include_bytes!(
        "../../../config/examples/tenancy-slice.yaml"
    ))
    .expect("slice example");
    let dir = tempfile::tempdir().unwrap();
    let ctx = ComposeContext {
        asset_root: dir.path(),
        reserved: &[],
        strict_tenant: Some("acme"),
    };
    let slices = BTreeMap::from([("acme".to_owned(), slice)]);
    // The example is meant to compose cleanly in strict mode against its platform file.
    let composed = compose(&config, &slices, &ctx).expect("strict compose of the example");
    assert_eq!(composed.statuses["acme"].usage.routes, 2);
}

// ---------------------------------------------------------------------------------------------
// Dedicated listeners (listeners[].tenant, listeners[].maxConnections)
// ---------------------------------------------------------------------------------------------

fn dedicated(fx: &mut Fx, max_connections: Option<usize>) {
    fx.base.listeners.push(ferrum_model::Listener {
        name: "ded".into(),
        bind: "127.0.0.1:18081".parse().unwrap(),
        protocol: ferrum_model::ListenerProtocol::Http,
        tls: None,
        tenant: Some("acme".into()),
        max_connections,
    });
    fx.tenant_mut("acme").listeners.push("ded".into());
}

#[test]
fn fr17_dedicated_listener_validation() {
    let mut fx = Fx::new();
    dedicated(&mut fx, Some(50));
    assert!(validate_tenancy(&fx.base).is_ok());

    // Unknown owner, owner not listing it, another tenant also listing it.
    let mut bad = Fx::new();
    dedicated(&mut bad, None);
    bad.base.listeners[2].tenant = Some("nobody".into());
    assert_eq!(
        validate_tenancy(&bad.base).unwrap_err().field(),
        "listeners[2].tenant"
    );
    let mut bad = Fx::new();
    dedicated(&mut bad, None);
    bad.tenant_mut("acme").listeners.retain(|l| l != "ded");
    assert_eq!(
        validate_tenancy(&bad.base).unwrap_err().field(),
        "listeners[2].tenant"
    );
    let mut bad = Fx::new();
    dedicated(&mut bad, None);
    bad.tenant_mut("globex").listeners.push("ded".into());
    assert_eq!(
        validate_tenancy(&bad.base).unwrap_err().field(),
        "listeners[2].tenant"
    );

    // maxConnections: needs a tenant, bounded by limits.maxConnections.
    for cap in [0usize, 10_001] {
        let mut bad = Fx::new();
        dedicated(&mut bad, Some(cap));
        assert_eq!(
            validate_tenancy(&bad.base).unwrap_err().field(),
            "listeners[2].maxConnections"
        );
    }
    let mut bad = Fx::new();
    bad.base.listeners[0].max_connections = Some(5);
    assert_eq!(
        validate_tenancy(&bad.base).unwrap_err().field(),
        "listeners[0].maxConnections"
    );
    // Several capped dedicated listeners per tenant are allowed.
    let mut multi = Fx::new();
    dedicated(&mut multi, Some(5));
    add_second_dedicated(&mut multi, Some(7));
    assert!(validate_tenancy(&multi.base).is_ok());
}

fn add_second_dedicated(fx: &mut Fx, cap: Option<usize>) {
    let mut second = fx.base.listeners[2].clone();
    second.name = "ded2".into();
    second.bind = "127.0.0.1:18082".parse().unwrap();
    second.max_connections = cap;
    fx.base.listeners.push(second);
    fx.tenant_mut("acme").listeners.push("ded2".into());
}

#[test]
fn fr17_tenant_wide_connection_budget_validation() {
    let tenant_cap = |fx: &mut Fx, cap: usize| {
        fx.tenant_mut("acme").budgets.max_connections = Some(cap);
    };
    // Valid: two dedicated listeners, per-listener caps within the tenant budget.
    let mut ok = Fx::new();
    dedicated(&mut ok, Some(5));
    add_second_dedicated(&mut ok, Some(7));
    tenant_cap(&mut ok, 8);
    assert!(validate_tenancy(&ok.base).is_ok());

    // A per-listener cap above the tenant budget.
    let mut bad = Fx::new();
    dedicated(&mut bad, Some(5));
    add_second_dedicated(&mut bad, Some(9));
    tenant_cap(&mut bad, 8);
    assert_eq!(
        validate_tenancy(&bad.base).unwrap_err().field(),
        "listeners[3].maxConnections"
    );

    // Out of range (0 and above limits.maxConnections).
    for cap in [0usize, 10_001] {
        let mut bad = Fx::new();
        dedicated(&mut bad, None);
        tenant_cap(&mut bad, cap);
        let field = validate_tenancy(&bad.base).unwrap_err().field().to_owned();
        assert!(field.ends_with("budgets.maxConnections"), "{field}");
    }

    // A tenant without any dedicated listener cannot set a budget (not attributable).
    let mut bad = Fx::new();
    tenant_cap(&mut bad, 5);
    let field = validate_tenancy(&bad.base).unwrap_err().field().to_owned();
    assert!(
        field.starts_with("tenancy.tenants[") && field.ends_with("budgets.maxConnections"),
        "{field}"
    );

    // Unset budgets serialise as before (byte-identical when unused).
    let json = serde_json::to_string(&Fx::new().base.tenancy).unwrap();
    assert!(!json.contains("maxConnections"));
}

#[test]
fn fr17_dedicated_listener_refuses_platform_and_other_tenant_routes() {
    let mut fx = Fx::new();
    dedicated(&mut fx, None);
    // Positive control: the owner attaches.
    let ok = fx.compose(&acme_basic(
        "  - {id: r, listener: ded, host: acme.example.com, pathPrefix: /, upstream: api}\n",
    ));
    assert!(excluded(&ok, "acme").is_empty());
    assert_eq!(route_ids(&ok), ["platform-health", "acme/r"]);
    assert!(verify_composed(&ok.config, &[]).is_ok());

    // A platform route may not attach.
    let mut platform = Fx::new();
    dedicated(&mut platform, None);
    platform.base.routes[0].listener = "ded".into();
    assert_eq!(
        validate_tenancy(&platform.base).unwrap_err().field(),
        "routes[0].listener"
    );

    // Another tenant is refused at compose (not permitted) and by verify_composed.
    let mut other = Fx::new();
    dedicated(&mut other, None);
    let c = other.compose(&one(
        "globex",
        "upstreams:\n  - {id: u, endpoints: [{address: '10.30.1.1:8080', weight: 1}]}\nroutes:\n  - {id: r, listener: ded, host: globex.example.com, pathPrefix: /, upstream: u}\n",
    ));
    assert_eq!(
        reasons(&c, "globex"),
        [(ObjectKind::Route, "r".into(), R::ListenerNotPermitted)]
    );
    let mut tampered = ok.config.clone();
    tampered.routes[1].tenant = Some("globex".into());
    assert!(verify_composed(&tampered, &[]).is_err());
}

#[test]
fn fr17_dedicated_listener_fields_require_tenancy() {
    let yaml = "apiVersion: ferrum.io/v1alpha1\nlisteners:\n  - {name: a, bind: '127.0.0.1:18090', protocol: http, tenant: acme}\nroutes: []\nupstreams: []\n";
    let error = parse(yaml.as_bytes()).unwrap_err();
    assert_eq!(error.field(), "listeners[0].tenant");
    let yaml = yaml.replace("tenant: acme", "maxConnections: 5");
    let error = parse(yaml.as_bytes()).unwrap_err();
    assert_eq!(error.field(), "listeners[0].maxConnections");
}

#[test]
fn fr17_mirror_targets_resolve_and_obey_grants() {
    let fx = Fx::new();
    let c = fx.compose(&acme_basic(
        "  - {id: ok, listener: web, host: acme.example.com, pathPrefix: /a, upstream: api, mirrors: [{upstream: api, percent: 10}], backendTimeoutMs: 1000}\n  - {id: bad, listener: web, host: acme.example.com, pathPrefix: /b, upstream: api, mirrors: [{upstream: 'platform/shared'}]}\n  - {id: slow, listener: web, host: acme.example.com, pathPrefix: /c, upstream: api, backendTimeoutMs: 3600000}\n",
    ));
    let ok = c.config.routes.iter().find(|r| r.id == "acme/ok").unwrap();
    assert_eq!(ok.mirrors[0].upstream, "acme/api");
    let denied: Vec<_> = excluded(&c, "acme")
        .iter()
        .map(|e| (e.id.as_str(), e.reason))
        .collect();
    assert_eq!(
        denied,
        [("bad", R::RefNotPermitted), ("slow", R::QuotaExceeded)]
    );
}

// Review fix: a tenant route may not reflect any Origin with credentials.
#[test]
fn fr17_tenant_cors_wildcard_origin_with_credentials_is_refused() {
    let fx = Fx::new();
    let route = |id: &str, cors: &str| {
        format!(
            "  - {{id: {id}, listener: web, host: acme.example.com, pathPrefix: /{id}, upstream: api, cors: {cors}}}\n"
        )
    };
    let routes = [
        route("bad", "{allowOrigins: ['*'], allowCredentials: true}"),
        route("anon", "{allowOrigins: ['*']}"),
        route(
            "named",
            "{allowOrigins: ['https://app.example.com'], allowCredentials: true}",
        ),
    ]
    .concat();
    let c = fx.compose(&acme_basic(&routes));
    assert_eq!(
        reasons(&c, "acme"),
        [(ObjectKind::Route, "bad".into(), R::FeatureNotPermitted)]
    );
    assert_eq!(
        route_ids(&c),
        ["platform-health", "acme/anon", "acme/named"]
    );
}

// ---------------------------------------------------------------------------------------------
// FR-19 (RL-05): platform distributed limits that name tenant routes (design section 8)
// ---------------------------------------------------------------------------------------------

fn with_distributed(fx: &mut Fx, routes: &[&str]) {
    fx.base.rate_limit_backend = Some(
        serde_json::from_value(serde_json::json!({
            "realm": "prod-eu1",
            "endpoint": "redis.internal.example:6380",
            "caFile": "/etc/ferrum/redis/ca.crt",
            "usernameFile": "/etc/ferrum/redis/username",
            "passwordFile": "/etc/ferrum/redis/password",
        }))
        .unwrap(),
    );
    fx.base.distributed_rate_limits = serde_json::from_value(serde_json::json!([
        {"id": "acme-orders", "owner": "acme", "routes": routes,
         "requestsPerSecond": 1, "burst": 8, "generation": 1, "failureMode": "closed"},
        {"id": "acme-total", "kind": "tenant", "owner": "globex",
         "requestsPerSecond": 10, "burst": 20, "generation": 1, "failureMode": "open"},
    ]))
    .unwrap();
}

#[test]
fn fr19_compose_drops_references_to_routes_the_tenant_no_longer_serves() {
    let mut fx = Fx::new();
    with_distributed(&mut fx, &["acme/orders", "acme/carts"]);
    let both = "  - {id: orders, listener: web, host: acme.example.com, pathPrefix: /orders, upstream: api}\n  - {id: carts, listener: web, host: acme.example.com, pathPrefix: /carts, upstream: api}\n";
    let composed = fx.compose(&acme_basic(both));
    validate(&composed.config).unwrap();
    assert_eq!(
        composed.config.distributed_rate_limits[0].routes,
        ["acme/orders", "acme/carts"]
    );
    // The tenant deletes one route: its reference goes, the other route stays bound. Strict
    // (the tenant's own PUT) and lenient composition both succeed.
    let one_route = "  - {id: orders, listener: web, host: acme.example.com, pathPrefix: /orders, upstream: api}\n";
    for strict in [None, Some("acme")] {
        let composed = fx.try_compose(&acme_basic(one_route), strict).unwrap();
        validate(&composed.config).unwrap();
        assert_eq!(
            composed.config.distributed_rate_limits[0].routes,
            ["acme/orders"]
        );
        assert_eq!(composed.config.distributed_rate_limits.len(), 2);
    }
    // An excluded route (here: a host the tenant does not own) is not served either.
    let excluded_route = "  - {id: orders, listener: web, host: globex.example.com, pathPrefix: /orders, upstream: api}\n";
    let composed = fx.compose(&acme_basic(excluded_route));
    validate(&composed.config).unwrap();
    assert_eq!(composed.config.distributed_rate_limits.len(), 1);
    // No route left: the route entry is dropped; the tenant-kind entry is untouched.
    let composed = fx.compose(&acme_basic(""));
    validate(&composed.config).unwrap();
    assert_eq!(composed.config.distributed_rate_limits.len(), 1);
    assert_eq!(composed.config.distributed_rate_limits[0].id, "acme-total");
}

#[test]
fn fr19_compose_keeps_platform_mistakes_and_forged_owners_invalid() {
    let mut fx = Fx::new();
    let orders = "  - {id: orders, listener: web, host: acme.example.com, pathPrefix: /orders, upstream: api}\n";
    // A reference outside the owner's namespace is never pruned: owner mismatch or a missing
    // route stays a platform error.
    for routes in [
        &["acme/orders", "platform-health"][..],
        &["acme/orders", "globex/ghost"],
    ] {
        with_distributed(&mut fx, routes);
        let error = match fx.try_compose(&acme_basic(orders), None) {
            Err(ComposeError::Platform(error)) => error,
            other => panic!("expected a platform error, got {other:?}"),
        };
        assert_eq!(
            error.field(),
            "distributedRateLimits[0].routes[1]",
            "{error}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// FR-19 (RL-09 case C): the platform base of delegated mode names tenant routes it does not
// contain (design sections 2.2 and 2.3)
// ---------------------------------------------------------------------------------------------

fn entry(id: &str, owner: Option<&str>, routes: &[&str]) -> ferrum_model::DistributedRateLimit {
    let mut value = serde_json::json!({
        "id": id, "routes": routes, "requestsPerSecond": 1, "burst": 8, "generation": 1,
        "failureMode": "closed",
    });
    if let Some(owner) = owner {
        value["owner"] = owner.into();
    }
    serde_json::from_value(value).unwrap()
}

fn tenant_kind(id: &str, owner: &str) -> ferrum_model::DistributedRateLimit {
    serde_json::from_value(serde_json::json!({
        "id": id, "kind": "tenant", "owner": owner, "requestsPerSecond": 1, "burst": 8,
        "generation": 1, "failureMode": "open",
    }))
    .unwrap()
}

#[test]
fn fr19_platform_base_defers_references_to_tenant_routes_to_the_composition() {
    let mut fx = Fx::new();
    with_distributed(&mut fx, &["acme/orders"]);
    let base = fx.base.clone();
    let json = serde_json::to_vec(&base).unwrap();
    let path = fx.dir.path().join("platform.json");
    fs::write(&path, &json).unwrap();
    // The operator's document (file, admin API body, sidecar platform base) is a platform base:
    // the tenant route is not part of it yet.
    validate_platform(&base).unwrap();
    parse(&json).unwrap();
    load(&path).unwrap();
    load_with_assets(&path).unwrap();
    // As a served configuration (composed, recovered, Kubernetes) the route must exist.
    for (name, result) in [
        ("validate", validate(&base)),
        ("validate_distributed", validate_distributed(&base)),
        ("collect_assets", collect_assets(&base).map(drop)),
        (
            "load_with_assets_limited",
            load_with_assets_limited(&path, 8 * 1024 * 1024).map(drop),
        ),
    ] {
        let error = result.expect_err(name);
        assert_eq!(
            error.field(),
            "distributedRateLimits[0].routes[0]",
            "{name}"
        );
        assert!(
            error.message().contains("route does not exist"),
            "{name}: {error}"
        );
    }

    let orders = "  - {id: orders, listener: web, host: acme.example.com, pathPrefix: /orders, upstream: api}\n";
    // The tenant serves the route: the composed configuration binds it under every rule.
    let composed = fx.compose(&acme_basic(orders));
    validate(&composed.config).unwrap();
    assert_eq!(
        composed.config.distributed_rate_limits[0].routes,
        ["acme/orders"]
    );
    // It does not (yet): the composition prunes the reference and the entry, so the served
    // configuration never names a missing route. Publishing the route later binds it.
    let composed = fx.compose(&acme_basic(""));
    validate(&composed.config).unwrap();
    assert_eq!(composed.config.distributed_rate_limits.len(), 1);
    assert_eq!(composed.config.distributed_rate_limits[0].id, "acme-total");
    // A route that exists is never skipped: a tenant redirect route is refused when composed.
    let redirect = "  - {id: orders, listener: web, host: acme.example.com, pathPrefix: /orders, redirect: {scheme: https}}\n";
    match fx.try_compose(&acme_basic(redirect), Some("acme")) {
        Err(ComposeError::Platform(error)) => {
            assert_eq!(error.field(), "distributedRateLimits[0].routes[0]");
            assert!(error.message().contains("redirect routes"), "{error}");
        }
        other => panic!("expected a platform error, got {other:?}"),
    }
}

#[test]
fn fr19_platform_base_still_checks_owner_shape_and_coverage() {
    let mut fx = Fx::new();
    with_distributed(&mut fx, &["acme/orders"]);
    let cases: Vec<(Vec<ferrum_model::DistributedRateLimit>, &str, &str)> = vec![
        // Forged ownership: the composed ID names another tenant, or the platform.
        (
            vec![entry("o", Some("acme"), &["globex/orders"])],
            "distributedRateLimits[0].routes[0]",
            "owner mismatch",
        ),
        (
            vec![entry("o", None, &["acme/orders"])],
            "distributedRateLimits[0].routes[0]",
            "owner mismatch",
        ),
        (
            vec![entry("o", Some("acme"), &["platform-health"])],
            "distributedRateLimits[0].routes[0]",
            "owner mismatch",
        ),
        // A platform entry on a missing platform route.
        (
            vec![entry("o", None, &["missing"])],
            "distributedRateLimits[0].routes[0]",
            "route does not exist",
        ),
        // Not the composed ID of a declared tenant's route.
        (
            vec![entry("o", Some("acme"), &["acme/a/b"])],
            "distributedRateLimits[0].routes[0]",
            "route does not exist",
        ),
        (
            vec![entry("o", Some("acme"), &["umbrella/orders"])],
            "distributedRateLimits[0].routes[0]",
            "route does not exist",
        ),
        (
            vec![entry("o", Some("umbrella"), &["umbrella/orders"])],
            "distributedRateLimits[0].owner",
            "not a declared tenant",
        ),
        // At most one entry per route, deferred or not.
        (
            vec![entry("o", Some("acme"), &["acme/orders", "acme/orders"])],
            "distributedRateLimits[0].routes[1]",
            "duplicate route",
        ),
        (
            vec![
                entry("a", Some("acme"), &["acme/orders"]),
                entry("b", Some("acme"), &["acme/orders"]),
            ],
            "distributedRateLimits[1].routes[0]",
            "covered by more than one",
        ),
        (
            vec![
                tenant_kind("t", "acme"),
                entry("o", Some("acme"), &["acme/orders"]),
            ],
            "distributedRateLimits[1].routes[0]",
            "covered by more than one",
        ),
    ];
    for (limits, field, message) in cases {
        let mut config = fx.base.clone();
        config.distributed_rate_limits = limits;
        for (name, result) in [
            ("validate_platform", validate_platform(&config)),
            (
                "parse",
                parse(&serde_json::to_vec(&config).unwrap()).map(drop),
            ),
        ] {
            let error = result.expect_err(name);
            assert_eq!(error.field(), field, "{name}: {error}");
            assert!(error.message().contains(message), "{name}: {error}");
        }
        // The served-configuration pass refuses it too (possibly earlier, at a missing route).
        validate(&config).expect_err("validate");
    }
    // Without tenancy nothing is deferred: the platform pass is the full one.
    let mut config = fx.base.clone();
    config.tenancy = None;
    config.distributed_rate_limits = vec![entry("o", None, &["missing"])];
    assert_eq!(
        validate_platform(&config).unwrap_err().field(),
        validate(&config).unwrap_err().field()
    );
}

#[test]
fn f029_a_composed_config_counts_tenant_routes_once_in_the_route_pool() {
    // The tenants' own routes are what the pool is for: they must not shrink it too.
    let mut fx = Fx::new();
    for (tenant, max) in [(0, 5000), (1, 4989), (2, 1)] {
        fx.tenancy().tenants[tenant].budgets.max_routes = max;
    }
    let platform = fx.base.routes.len();
    assert!(platform <= 10, "the budgets above fill the pool");
    let composed = fx.compose(&acme_basic(&routes_n(13)));
    assert!(composed.config.routes.len() > platform + 10);
    validate(&composed.config).unwrap();
    // The pool itself is still enforced.
    fx.tenancy().tenants[1].budgets.max_routes = 5000;
    let error = validate(&fx.base).unwrap_err();
    assert!(error.message().contains("route pool"), "{error}");
}

/// The tenants of a Gateway: its platform routes are held back by the controller, one by one.
#[test]
fn fr17_platform_routes_do_not_shrink_the_pool_of_gateway_tenants() {
    let config = |tenant: &str| {
        format!(
            "apiVersion: ferrum.io/v1alpha1\nlisteners:\n  - {{name: web, bind: '127.0.0.1:18080', protocol: http}}\nroutes:\n  - {{id: p, listener: web, host: www.example.org, pathPrefix: /, upstream: u}}\nupstreams:\n  - {{id: u, endpoints: [{{address: '10.0.0.1:80', weight: 1}}]}}\ntenancy:\n  tenants:\n    - {{id: acme, hosts: [acme.example.com], {tenant}, budgets: {{maxRoutes: 5000}}}}\n    - {{id: globex, hosts: [globex.example.com], {tenant}, budgets: {{maxRoutes: 5000}}}}\n"
        )
    };
    parse(config("gateways: [infra/shared]").as_bytes()).unwrap();
    let error = parse(config("listeners: [web]").as_bytes()).unwrap_err();
    assert!(error.message().contains("route pool"), "{error}");
}
