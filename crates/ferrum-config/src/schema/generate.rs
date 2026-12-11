//! Builds a document's schema: schemars derives the structure from the model types, this module normalizes it and
//! `overlay.rs` adds descriptions, limits, patterns and conditional rules.

use ferrum_model::{Config, TenancyConfig, TenantSlice};
use schemars::generate::SchemaSettings;
use serde_json::{Map, Value, json};

use super::Document;
use super::overlay::{self, Schema};

/// Formats JSON Schema draft-07 defines; schemars also emits Rust integer widths (`uint16`, `int64`...), which
/// editors report as unknown formats. Their bounds stay as `minimum`/`maximum`.
const STANDARD_FORMATS: [&str; 7] = [
    "date-time",
    "email",
    "hostname",
    "ipv4",
    "ipv6",
    "uri",
    "uri-reference",
];

/// The generated schema of `document`.
///
/// # Panics
///
/// Panics when the overlay names a definition or property the model no longer has; the schema tests turn that into
/// a failure that points at the stale overlay entry.
pub fn generate(document: Document) -> Value {
    let generator = SchemaSettings::draft07().for_deserialize().into_generator();
    let (root_name, root) = match document {
        Document::Config => ("Config", generator.into_root_schema_for::<Config>()),
        Document::TenantSlice => (
            "TenantSlice",
            generator.into_root_schema_for::<TenantSlice>(),
        ),
        Document::Tenancy => (
            "TenancyConfig",
            generator.into_root_schema_for::<TenancyConfig>(),
        ),
    };
    let mut schema = Schema::from_root(root.to_value(), root_name);
    schema.walk_mut(&mut normalize);
    overlay::apply(&mut schema);
    if document == Document::TenantSlice {
        restrict_slice(&mut schema);
        overlay::apply_to_copies(&mut schema);
    }
    schema.finish(document)
}

/// The committed text of `document`: pretty JSON with a trailing newline.
pub fn render(document: Document) -> String {
    let mut text = serde_json::to_string_pretty(&generate(document)).expect("a schema serializes");
    text.push('\n');
    text
}

/// Drops derived descriptions (the model's doc comments are written for developers) and non-standard formats.
fn normalize(object: &mut Map<String, Value>) {
    object.remove("description");
    if object
        .get("format")
        .and_then(Value::as_str)
        .is_some_and(|format| !STANDARD_FORMATS.contains(&format))
    {
        object.remove("format");
    }
}

/// A slice reuses `Route` and `Upstream`, but a tenant may not set `tenant` or `scope`, and its upstreams cannot be
/// dynamic (`ferrum_config::tenancy::parse_slice`). The slice gets its own copies without those fields.
fn restrict_slice(schema: &mut Schema) {
    let mut route = schema.definition("Route").clone();
    for field in ["tenant", "scope"] {
        remove_property(&mut route, field);
    }
    let mut upstream = schema.definition("Upstream").clone();
    remove_property(&mut upstream, "tenant");
    upstream["properties"]["dynamic"] = json!({
        "type": "boolean",
        "const": false,
        "default": false,
        "description": "Tenants cannot declare dynamic upstreams; leave it out or set false.",
    });
    schema.insert_definition("TenantRoute", route);
    schema.insert_definition("TenantUpstream", upstream);
    let slice = schema.definition_mut("TenantSlice");
    slice["properties"]["routes"]["items"] = json!({ "$ref": "#/definitions/TenantRoute" });
    slice["properties"]["upstreams"]["items"] = json!({ "$ref": "#/definitions/TenantUpstream" });
    schema.remove_unreferenced();
}

fn remove_property(definition: &mut Value, field: &str) {
    let removed = definition["properties"]
        .as_object_mut()
        .and_then(|properties| properties.remove(field));
    assert!(removed.is_some(), "slice restriction: no property {field}");
    if let Some(required) = definition.get_mut("required").and_then(Value::as_array_mut) {
        required.retain(|name| name != field);
    }
}
