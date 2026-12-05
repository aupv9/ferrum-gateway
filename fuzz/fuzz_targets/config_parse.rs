//! F-015: `ferrum_config::parse` (YAML and JSON, which is a YAML subset) on arbitrary bytes.
//! Properties: no panic; an accepted config validates again and survives a JSON round trip.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(config) = ferrum_config::parse(data) else { return };
    ferrum_config::validate(&config).expect("accepted config must validate again");
    let json = serde_json::to_vec(&config).expect("serialise");
    let again = ferrum_config::parse(&json).expect("a serialised accepted config must parse");
    assert!(ferrum_fuzz::same_config(&again, &config), "JSON round trip changed the config");
    let _ = ferrum_admin::redact_config(&config);
});
