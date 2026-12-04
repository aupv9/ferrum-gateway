//! Fuzz-style properties for config and router parsing (F-015): arbitrary input must be
//! rejected or accepted without panicking, and accepted configs must be self-consistent.

use ferrum_config::parse;
use ferrum_router::normalize_authority;
use proptest::prelude::*;

const VALID: &str = r#"
apiVersion: ferrum.io/v1alpha1
listeners:
  - {name: http, bind: "127.0.0.1:18080", protocol: http}
routes:
  - {id: r, listener: http, host: localhost, pathPrefix: /api, upstream: u}
upstreams:
  - id: u
    endpoints: [{address: "127.0.0.1:9", weight: 1}]
"#;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn config_parse_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = parse(&bytes);
    }

    #[test]
    fn config_parse_never_panics_on_mutated_valid_documents(index in 0usize..VALID.len(), byte in any::<u8>(), cut in 0usize..VALID.len()) {
        let mut mutated = VALID.as_bytes().to_vec();
        mutated[index] = byte;
        let _ = parse(&mutated);
        let _ = parse(&mutated[..cut]);
    }

    #[test]
    fn authority_normalisation_never_panics(text in "\\PC{0,128}") {
        if let Ok((host, port)) = normalize_authority(&text) {
            prop_assert!(!host.is_empty());
            prop_assert!(port.is_none_or(|port| port > 0));
        }
    }

    #[test]
    fn unknown_listener_fields_are_rejected(key in "[a-z]{3,12}") {
        let doc = VALID.replace("protocol: http}", &format!("protocol: http, zz{key}: 1}}"));
        prop_assert!(parse(doc.as_bytes()).is_err());
    }
}

#[test]
fn baseline_document_is_valid() {
    parse(VALID.as_bytes()).unwrap();
}
