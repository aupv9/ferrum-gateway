//! F-015/v0.3: the controller -> data plane Secret contract. Two modes by the first byte:
//! raw (arbitrary Secret `data` straight into `decode_secret`) and structured (a self-consistent
//! Secret is built from the input so that the digest check is passed and the gunzip, asset and
//! config decoding paths are reached). Properties: no panic; encode -> decode round trips.
#![no_main]
use std::collections::BTreeMap;
use std::io::Write;

use ferrum_k8s_contract::{
    Asset, KEY_ASSET_PREFIX, KEY_CONFIG, KEY_META, SecretMeta, asset_id, decode_secret, digest,
};
use libfuzzer_sys::fuzz_target;

fn gz(bytes: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(bytes).expect("gzip");
    enc.finish().expect("gzip finish")
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = data.split_first() else { return };
    let records = ferrum_fuzz::split_records(rest, 8);
    if mode & 1 == 0 {
        // raw: record i is value of a rotating set of keys (meta, config, asset.<hex>, other)
        let mut map = BTreeMap::new();
        for (i, rec) in records.iter().enumerate() {
            let key = match i {
                0 => KEY_META.to_owned(),
                1 => KEY_CONFIG.to_owned(),
                _ => {
                    let (name, value) = rec.split_at(rec.len().min(32));
                    map.insert(
                        format!("{KEY_ASSET_PREFIX}{}", String::from_utf8_lossy(name)),
                        value.to_vec(),
                    );
                    continue;
                }
            };
            map.insert(key, rec.to_vec());
        }
        let _ = decode_secret(&map);
        return;
    }
    // structured: record 0 = config JSON, records 1.. = assets.
    let config_json = records.first().copied().unwrap_or_default();
    let assets: Vec<Asset> = records
        .iter()
        .skip(1)
        .map(|b| Asset { id: asset_id(b), bytes: b.to_vec() })
        .collect();
    let meta = SecretMeta {
        format: 1,
        revision: 1 + u64::from(*mode >> 1),
        digest: digest(config_json, &assets),
        listener_hash: "0".repeat(64),
        generation: 1,
    };
    let mut map = BTreeMap::new();
    map.insert(KEY_META.to_owned(), serde_json::to_vec(&meta).expect("meta"));
    map.insert(KEY_CONFIG.to_owned(), gz(config_json));
    for a in &assets {
        map.insert(format!("{KEY_ASSET_PREFIX}{}", a.id), a.bytes.clone());
    }
    match decode_secret(&map) {
        Ok(decoded) => {
            assert_eq!(decoded.config_json, config_json, "config bytes changed in transit");
            assert_eq!(decoded.meta, meta);
            // What the data plane does next with the decoded config.
            let _ = ferrum_config::parse(&decoded.config_json);
        }
        Err(error) => {
            // Only identical asset content (duplicate ids) or the size/asset-count caps may
            // reject a well-formed Secret.
            let text = error.to_string();
            let duplicate = assets.len() > 1
                && assets.iter().enumerate().any(|(i, a)| assets[..i].iter().any(|b| b.id == a.id));
            assert!(
                duplicate || text.contains("large") || text.contains("many") || text.contains("limit"),
                "a self-consistent Secret was rejected: {text}"
            );
        }
    }
});
