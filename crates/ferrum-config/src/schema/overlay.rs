//! What the model types cannot say about themselves: user-facing descriptions, numeric limits, string patterns and
//! the rules that tie fields together. Limits come from the validators' constants wherever one exists, so the schema
//! and `ferrum check` cannot drift apart silently.
//!
//! Every helper panics when it names a definition or property that does not exist (`Schema::definition_mut`,
//! `Def::prop`), so a renamed field fails the schema tests instead of leaving a stale entry. Definitions absent
//! from a document (a `Route` in the tenancy schema) are skipped; `known_definitions` lets the tests check that
//! every overlay entry still names a real type.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use serde::Serialize;
use serde_json::{Map, Value, json};

use super::Document;
use super::content;

/// A document's schema while it is being built: the root type lives in `definitions` like every other type until
/// [`Schema::finish`] inlines it.
pub struct Schema {
    root_name: &'static str,
    definitions: BTreeMap<String, Value>,
}

impl Schema {
    /// Splits a schemars root schema into its definitions and the root type's own schema.
    pub fn from_root(mut root: Value, root_name: &'static str) -> Schema {
        let object = root.as_object_mut().expect("a root schema is an object");
        let mut definitions: BTreeMap<String, Value> = object
            .remove("definitions")
            .and_then(|value| match value {
                Value::Object(map) => Some(map.into_iter().collect()),
                _ => None,
            })
            .unwrap_or_default();
        for key in ["$schema", "title"] {
            object.remove(key);
        }
        definitions.insert(root_name.to_owned(), root);
        Schema {
            root_name,
            definitions,
        }
    }

    /// Whether this document has a definition named `name`.
    pub fn has(&self, name: &str) -> bool {
        self.definitions.contains_key(name)
    }

    /// The definition `name`.
    ///
    /// # Panics
    ///
    /// When there is no such definition.
    pub fn definition(&self, name: &str) -> &Value {
        self.definitions
            .get(name)
            .unwrap_or_else(|| panic!("schema overlay: no definition {name}"))
    }

    /// The definition `name`, mutably.
    ///
    /// # Panics
    ///
    /// When there is no such definition.
    pub fn definition_mut(&mut self, name: &str) -> &mut Value {
        self.definitions
            .get_mut(name)
            .unwrap_or_else(|| panic!("schema overlay: no definition {name}"))
    }

    pub fn insert_definition(&mut self, name: &str, value: Value) {
        self.definitions.insert(name.to_owned(), value);
    }

    /// Applies `visit` to every schema object of every definition.
    pub fn walk_mut(&mut self, visit: &mut impl FnMut(&mut Map<String, Value>)) {
        for definition in self.definitions.values_mut() {
            walk_schema(definition, visit);
        }
    }

    /// Drops definitions no longer reachable from the root.
    pub fn remove_unreferenced(&mut self) {
        let mut reachable = BTreeSet::from([self.root_name.to_owned()]);
        let mut pending = vec![self.root_name.to_owned()];
        while let Some(name) = pending.pop() {
            let mut refs = Vec::new();
            collect_refs(&self.definitions[&name], &mut refs);
            for target in refs {
                if reachable.insert(target.clone()) {
                    pending.push(target);
                }
            }
        }
        self.definitions.retain(|name, _| reachable.contains(name));
    }

    /// The published document: the root type inline, the others under `definitions`, and every `$ref` that has
    /// sibling keywords wrapped in `allOf` (draft-07 ignores the siblings of a `$ref`).
    pub fn finish(mut self, document: Document) -> Value {
        self.remove_unreferenced();
        let root = self
            .definitions
            .remove(self.root_name)
            .expect("root definition");
        let mut refs = Vec::new();
        for definition in self.definitions.values() {
            collect_refs(definition, &mut refs);
        }
        assert!(
            !refs.iter().any(|name| name == self.root_name),
            "the root type {} is referenced from another definition",
            self.root_name
        );
        let mut out = Map::new();
        out.insert(
            "$schema".into(),
            json!("http://json-schema.org/draft-07/schema#"),
        );
        out.insert(
            "$comment".into(),
            json!(format!(
                "Generated from the Ferrum model types and crates/ferrum-config/src/schema/overlay.rs; do not edit. \
                 Regenerate with UPDATE_GOLDEN=1 cargo test -p ferrum-config --features schema --test schema. \
                 Advisory: `ferrum check` also verifies references, uniqueness and files. Document: {}.",
                document.name()
            )),
        );
        out.insert("title".into(), json!(content::title(document)));
        let Value::Object(root) = root else {
            panic!("root schema is an object")
        };
        out.extend(root);
        if !self.definitions.is_empty() {
            out.insert(
                "definitions".into(),
                Value::Object(self.definitions.into_iter().collect()),
            );
        }
        let mut out = Value::Object(out);
        wrap_refs_with_siblings(&mut out);
        out
    }
}

/// Visits a schema and its subschemas (not the maps that hold them, so a property named `description` is safe).
fn walk_schema(schema: &mut Value, visit: &mut impl FnMut(&mut Map<String, Value>)) {
    let Value::Object(object) = schema else {
        return;
    };
    visit(object);
    for key in ["properties", "definitions", "patternProperties"] {
        if let Some(Value::Object(children)) = object.get_mut(key) {
            for child in children.values_mut() {
                walk_schema(child, visit);
            }
        }
    }
    for key in [
        "items",
        "additionalProperties",
        "not",
        "if",
        "then",
        "else",
        "contains",
        "propertyNames",
    ] {
        if let Some(child) = object.get_mut(key) {
            walk_schema(child, visit);
        }
    }
    for key in ["allOf", "anyOf", "oneOf"] {
        if let Some(Value::Array(children)) = object.get_mut(key) {
            for child in children {
                walk_schema(child, visit);
            }
        }
    }
}

fn collect_refs(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(object) => {
            if let Some(Value::String(target)) = object.get("$ref")
                && let Some(name) = target.strip_prefix("#/definitions/")
            {
                out.push(name.to_owned());
            }
            for child in object.values() {
                collect_refs(child, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect_refs(item, out)),
        _ => {}
    }
}

fn wrap_refs_with_siblings(value: &mut Value) {
    match value {
        Value::Object(object) => {
            if object.len() > 1
                && let Some(target) = object.remove("$ref")
            {
                object.insert("allOf".into(), json!([{ "$ref": target }]));
            }
            object.values_mut().for_each(wrap_refs_with_siblings);
        }
        Value::Array(items) => items.iter_mut().for_each(wrap_refs_with_siblings),
        _ => {}
    }
}

/// Applies the overlay of [`content::overlay`] to the definitions present in `schema`.
pub fn apply(schema: &mut Schema) {
    for def in content::overlay() {
        if schema.has(def.name) {
            def.apply(schema.definition_mut(def.name));
        }
    }
}

/// Applies the overlay to the definitions a document adds after the first pass (the slice's `TenantRoute` and
/// `TenantUpstream` copies), so their own edits do not touch the originals.
pub fn apply_to_copies(schema: &mut Schema) {
    for def in content::overlay() {
        if matches!(def.name, "TenantRoute" | "TenantUpstream") && schema.has(def.name) {
            def.apply(schema.definition_mut(def.name));
        }
    }
}

/// Names of every definition the overlay edits (the tests check each exists in some document).
pub fn overlay_definitions() -> Vec<&'static str> {
    content::overlay().iter().map(|def| def.name).collect()
}

/// Edits for one definition.
pub struct Def {
    name: &'static str,
    description: Option<&'static str>,
    props: Vec<(&'static str, Prop)>,
    rules: Vec<Value>,
}

/// Starts the edits of definition `name`.
pub fn def(name: &'static str) -> Def {
    Def {
        name,
        description: None,
        props: Vec::new(),
        rules: Vec::new(),
    }
}

impl Def {
    /// The definition's description (shown when hovering the key that holds it).
    pub fn describe(mut self, text: &'static str) -> Def {
        self.description = Some(text);
        self
    }

    /// Edits property `name`.
    pub fn prop(mut self, name: &'static str, edit: impl FnOnce(Prop) -> Prop) -> Def {
        self.props.push((name, edit(Prop::default())));
        self
    }

    /// Adds a rule that ties fields together; rules are combined with `allOf`.
    pub fn rule(mut self, rule: Value) -> Def {
        self.rules.push(rule);
        self
    }

    fn apply(&self, definition: &mut Value) {
        let object = definition
            .as_object_mut()
            .expect("a definition is an object");
        if let Some(text) = self.description {
            object.insert("description".into(), json!(text));
        }
        for (name, prop) in &self.props {
            let schema = object
                .get_mut("properties")
                .and_then(|properties| properties.get_mut(*name))
                .unwrap_or_else(|| panic!("schema overlay: {} has no property {name}", self.name));
            prop.apply(schema);
        }
        if !self.rules.is_empty() {
            let all_of = object.entry("allOf").or_insert_with(|| json!([]));
            let all_of = all_of.as_array_mut().expect("allOf is an array");
            all_of.extend(self.rules.iter().cloned());
        }
    }
}

/// Edits for one property. Keywords for numbers, strings and arrays are added next to the derived type; for a
/// nullable property (`Option<T>`) they constrain the non-null value only, which is what JSON Schema does anyway.
#[derive(Default)]
pub struct Prop {
    keywords: Map<String, Value>,
    item_keywords: Map<String, Value>,
}

impl Prop {
    pub fn describe(mut self, text: &'static str) -> Prop {
        self.keywords.insert("description".into(), json!(text));
        self
    }

    /// Inclusive bounds of a number.
    pub fn range(mut self, min: impl Into<Value>, max: impl Into<Value>) -> Prop {
        self.keywords.insert("minimum".into(), min.into());
        self.keywords.insert("maximum".into(), max.into());
        self
    }

    /// Inclusive bounds of a number, given as the validator's constant.
    pub fn within(self, bounds: &RangeInclusive<u64>) -> Prop {
        self.range(*bounds.start(), *bounds.end())
    }

    pub fn min(mut self, min: impl Into<Value>) -> Prop {
        self.keywords.insert("minimum".into(), min.into());
        self
    }

    /// The only value allowed.
    pub fn constant(mut self, value: impl Into<Value>) -> Prop {
        self.keywords.insert("const".into(), value.into());
        self
    }

    /// A string pattern, with the message editors show when it does not match.
    pub fn pattern(mut self, regex: &str, message: &'static str) -> Prop {
        self.keywords.insert("pattern".into(), json!(regex));
        self.keywords
            .insert("patternErrorMessage".into(), json!(message));
        self
    }

    pub fn min_length(mut self, length: usize) -> Prop {
        self.keywords.insert("minLength".into(), json!(length));
        self
    }

    pub fn max_length(mut self, length: usize) -> Prop {
        self.keywords.insert("maxLength".into(), json!(length));
        self
    }

    pub fn min_items(mut self, count: usize) -> Prop {
        self.keywords.insert("minItems".into(), json!(count));
        self
    }

    pub fn max_items(mut self, count: usize) -> Prop {
        self.keywords.insert("maxItems".into(), json!(count));
        self
    }

    pub fn unique_items(mut self) -> Prop {
        self.keywords.insert("uniqueItems".into(), json!(true));
        self
    }

    /// Restricts the value to `values` (for text the model types as free, such as HTTP methods, or numbers such as
    /// redirect status codes).
    pub fn one_of_values<T: Serialize>(mut self, values: &[T]) -> Prop {
        self.keywords.insert("enum".into(), json!(values));
        self
    }

    /// A pattern for every item of a list of strings.
    pub fn item_pattern(mut self, regex: &str, message: &'static str) -> Prop {
        self.item_keywords.insert("pattern".into(), json!(regex));
        self.item_keywords
            .insert("patternErrorMessage".into(), json!(message));
        self
    }

    pub fn item_range(mut self, min: impl Into<Value>, max: impl Into<Value>) -> Prop {
        self.item_keywords.insert("minimum".into(), min.into());
        self.item_keywords.insert("maximum".into(), max.into());
        self
    }

    pub fn item_max_length(mut self, length: usize) -> Prop {
        self.item_keywords.insert("maxLength".into(), json!(length));
        self
    }

    pub fn item_values<T: Serialize>(mut self, values: &[T]) -> Prop {
        self.item_keywords.insert("enum".into(), json!(values));
        self
    }

    fn apply(&self, schema: &mut Value) {
        let object = schema
            .as_object_mut()
            .expect("a property schema is an object");
        let nullable = object
            .get("type")
            .and_then(Value::as_array)
            .is_some_and(|types| types.iter().any(|ty| ty == "null"));
        for (key, value) in &self.keywords {
            let mut value = value.clone();
            // `enum` (unlike `minimum` or `pattern`) also applies to null, which an optional field may be.
            if key == "enum" && nullable {
                value
                    .as_array_mut()
                    .expect("enum is a list")
                    .push(Value::Null);
            }
            object.insert(key.clone(), value);
        }
        if !self.item_keywords.is_empty() {
            let items = object
                .get_mut("items")
                .and_then(Value::as_object_mut)
                .expect("schema overlay: item keywords on a property that is not a list");
            for (key, value) in &self.item_keywords {
                items.insert(key.clone(), value.clone());
            }
        }
    }
}

/// A condition: `field` is present and not null (the model reads a null as absent, so both count as unset).
pub fn set(field: &str) -> Value {
    json!({ "required": [field], "properties": { field: { "not": { "type": "null" } } } })
}

/// A requirement: none of `fields` is set (each is absent or null).
pub fn unset(fields: &[&str]) -> Value {
    let properties: Map<String, Value> = fields
        .iter()
        .map(|field| ((*field).to_owned(), json!({ "type": "null" })))
        .collect();
    json!({ "properties": properties })
}

/// Exactly one of `fields` is set.
pub fn exactly_one_of(fields: &[&str], message: &str) -> Value {
    let branches: Vec<Value> = fields.iter().map(|field| set(field)).collect();
    json!({ "oneOf": branches, "errorMessage": message })
}

/// At most one of `fields` is set.
pub fn at_most_one_of(fields: &[&str], message: &str) -> Value {
    let pairs: Vec<Value> = fields
        .iter()
        .enumerate()
        .flat_map(|(i, a)| {
            fields[i + 1..]
                .iter()
                .map(move |b| json!({ "allOf": [set(a), set(b)] }))
        })
        .collect();
    json!({ "not": { "anyOf": pairs }, "errorMessage": message })
}

/// When `field` is set, every field of `needs` is set too.
pub fn requires(field: &str, needs: &[&str], message: &str) -> Value {
    let all: Vec<Value> = needs.iter().map(|need| set(need)).collect();
    json!({ "if": set(field), "then": { "allOf": all }, "errorMessage": message })
}

/// When the object matches `condition`, it must match `then`.
pub fn if_then(condition: Value, then: Value, message: &str) -> Value {
    json!({ "if": condition, "then": then, "errorMessage": message })
}

/// When the object matches `condition`, it must match `then`; otherwise `otherwise`.
pub fn if_then_else(condition: Value, then: Value, otherwise: Value, message: &str) -> Value {
    json!({ "if": condition, "then": then, "else": otherwise, "errorMessage": message })
}

/// A condition: `field` is present and equal to `value`.
pub fn field_is(field: &str, value: Value) -> Value {
    json!({ "required": [field], "properties": { field: { "const": value } } })
}
