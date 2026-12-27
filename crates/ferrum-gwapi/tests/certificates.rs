//! FR-16: a certificate a pod cannot serve is reported on its listener; it never makes the config
//! of the whole Gateway invalid. Every scenario is loaded the way the pods load it.

mod common;

use common::{FixtureView, SecretKind, assert_loads, copy, ec_key, make_cert, options};
use ferrum_gwapi::{GatewayOutcome, ObjectKey, TlsSecret};
use ferrum_model::ListenerCertificate;
use openssl::{pkey::PKey, rsa::Rsa};

/// `(listener name, hostname, certificate)`, all on port 443 next to a plain HTTP listener.
fn gateway(listeners: &[(&str, &str, &TlsSecret)]) -> GatewayOutcome {
    let mut text = String::from(
        "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata: {name: gw, namespace: infra}\nspec:\n  gatewayClassName: ferrum\n  listeners:\n  - {name: http, port: 80, protocol: HTTP}\n",
    );
    for (name, hostname, _) in listeners {
        let hostname = match *hostname {
            "" => String::new(),
            host => format!("hostname: \"{host}\", "),
        };
        text.push_str(&format!(
            "  - {{name: {name}, port: 443, protocol: HTTPS, {hostname}tls: {{certificateRefs: [{{name: {name}}}]}}}}\n"
        ));
    }
    let mut view = FixtureView::from_texts(&[], &[text]);
    for (name, _, secret) in listeners {
        view.secrets.insert(
            ObjectKey {
                namespace: "infra".into(),
                name: (*name).into(),
            },
            SecretKind::Pem(copy(secret)),
        );
    }
    let gw = ObjectKey {
        namespace: "infra".into(),
        name: "gw".into(),
    };
    let out = ferrum_gwapi::translate_gateway(&view, &gw, &options());
    assert_loads(&out, "certificates");
    // Whatever happens on 443, the other listener is served.
    assert!(out.config.listeners.iter().any(|l| l.name == "p80"));
    out
}

fn cert(sans: &[&str]) -> TlsSecret {
    make_cert(sans, &ec_key(), -1, 30)
}

fn certificates(out: &GatewayOutcome) -> &[ListenerCertificate] {
    out.config
        .listeners
        .iter()
        .find(|l| l.name == "p443")
        .and_then(|l| l.tls.as_ref())
        .map_or(&[], |tls| &tls.certificates)
}

fn uses(certificate: &ListenerCertificate, secret: &TlsSecret) -> bool {
    let id = ferrum_k8s_contract::Asset::new(secret.cert_pem.clone()).id;
    certificate.cert_file.ends_with(id)
}

/// `(ResolvedRefs reason, its message, Programmed status)` of a listener.
fn status(out: &GatewayOutcome, listener: &str) -> (String, String, bool) {
    let conditions = &out
        .gateway
        .listeners
        .iter()
        .find(|l| l.name == listener)
        .expect("listener")
        .conditions;
    let get = |type_: &str| conditions.iter().find(|c| c.type_ == type_).expect(type_);
    let resolved = get("ResolvedRefs");
    (
        resolved.reason.clone(),
        resolved.message.clone(),
        get("Programmed").status,
    )
}

#[test]
fn fr16_unusable_certificate_material_refuses_only_its_listener() {
    let good = cert(&["good.example.com"]);
    let other = cert(&["bad.example.com"]);
    let weak = make_cert(
        &["bad.example.com"],
        &PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap(),
        -1,
        30,
    );
    let encrypted = ec_key()
        .private_key_to_pem_pkcs8_passphrase(openssl::symm::Cipher::aes_128_cbc(), b"x")
        .unwrap();
    let garbage = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_vec();
    let cases = [
        (
            "does not match",
            other.cert_pem.clone(),
            good.key_pem.clone(),
        ),
        ("unencrypted", other.cert_pem.clone(), encrypted),
        ("could not parse", garbage, other.key_pem.clone()),
        ("OpenSSL refuses", weak.cert_pem, weak.key_pem),
    ];
    for (why, cert_pem, key_pem) in cases {
        let bad = TlsSecret { cert_pem, key_pem };
        let out = gateway(&[
            ("bad", "bad.example.com", &bad),
            ("good", "good.example.com", &good),
        ]);
        let (reason, message, programmed) = status(&out, "bad");
        assert_eq!(reason, "InvalidCertificateRef", "{why}");
        assert!(message.contains(why), "{why}: {message}");
        assert!(message.contains("infra/bad"), "{message}");
        assert!(!programmed, "{why}");
        assert!(status(&out, "good").2, "{why}");
        let served = certificates(&out);
        assert_eq!(served.len(), 1, "{why}");
        assert!(uses(&served[0], &good), "{why}");
    }
}

/// Time alone must not take a listener (or the Gateway's address) away: clients refuse it anyway.
#[test]
fn fr16_expired_and_not_yet_valid_certificates_stay_served() {
    let expired = make_cert(&["old.example.com"], &ec_key(), -30, -1);
    let future = make_cert(&["new.example.com"], &ec_key(), 1, 30);
    let out = gateway(&[
        ("old", "old.example.com", &expired),
        ("new", "new.example.com", &future),
    ]);
    assert!(status(&out, "old").2 && status(&out, "new").2);
    assert_eq!(certificates(&out).len(), 2);
}

#[test]
fn fr16_certificates_without_common_names_keep_implicit_hosts() {
    let (a, b) = (cert(&["a.example.com"]), cert(&["*.b.example.com"]));
    let out = gateway(&[("a", "a.example.com", &a), ("b", "x.b.example.com", &b)]);
    let served = certificates(&out);
    assert_eq!(served.len(), 2);
    assert!(served.iter().all(|c| c.hosts.is_empty()));
    assert!(served[0].default && !served[1].default);
}

#[test]
fn fr16_a_name_of_two_certificates_goes_to_the_listener_with_that_hostname() {
    let (a, b) = (
        cert(&["*.example.com", "a.org"]),
        cert(&["*.example.com", "b.org"]),
    );
    let out = gateway(&[("a", "a.example.com", &a), ("b", "b.example.com", &b)]);
    assert!(status(&out, "a").2 && status(&out, "b").2);
    let served = certificates(&out);
    assert_eq!(served.len(), 2);
    assert!(uses(&served[0], &a) && served[0].default);
    assert_eq!(served[0].hosts, ["a.example.com", "*.example.com", "a.org"]);
    assert!(uses(&served[1], &b));
    assert_eq!(served[1].hosts, ["b.example.com", "b.org"]);
}

#[test]
fn fr16_a_certificate_left_without_a_name_is_not_published() {
    // The listener without a hostname would be the default, but `a.example.com` belongs to the
    // other listener and nothing else is left for it.
    let (any, a) = (cert(&["a.example.com"]), cert(&["a.example.com"]));
    let out = gateway(&[("any", "", &any), ("a", "a.example.com", &a)]);
    assert!(status(&out, "any").2 && status(&out, "a").2);
    let served = certificates(&out);
    assert_eq!(served.len(), 1);
    assert!(uses(&served[0], &a) && served[0].default);

    // Without a hostname to decide it, the first listener keeps the name.
    let out = gateway(&[("any", "", &any), ("b", "b.example.com", &a)]);
    let served = certificates(&out);
    assert_eq!(served.len(), 1);
    assert!(uses(&served[0], &any) && served[0].default);
}

#[test]
fn fr16_a_certificate_without_dns_names_works_only_as_the_default() {
    let (named, bare) = (cert(&["a.example.com"]), cert(&[]));
    let out = gateway(&[
        ("a", "a.example.com", &named),
        ("bare", "b.example.com", &bare),
    ]);
    let (reason, message, programmed) = status(&out, "bare");
    assert_eq!(reason, "InvalidCertificateRef");
    assert!(message.contains("no DNS name"), "{message}");
    assert!(!programmed && status(&out, "a").2);
    assert_eq!(certificates(&out).len(), 1);

    // As the certificate of the listener without a hostname it is the default.
    let out = gateway(&[("a", "a.example.com", &named), ("bare", "", &bare)]);
    assert!(status(&out, "bare").2);
    let served = certificates(&out);
    assert_eq!(served.len(), 2);
    assert!(uses(&served[1], &bare) && served[1].default);
}

#[test]
fn fr16_a_certificate_with_too_many_names_serves_its_listener_and_the_first_ones() {
    let names: Vec<String> = (0..300).map(|i| format!("h{i}.example.com")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let big = cert(&names);
    let out = gateway(&[("big", "h299.example.com", &big)]);
    assert!(status(&out, "big").2);
    let served = certificates(&out);
    assert_eq!(served[0].hosts.len(), ferrum_config::MAX_CERTIFICATE_HOSTS);
    assert_eq!(served[0].hosts[..2], ["h299.example.com", "h0.example.com"]);
}
