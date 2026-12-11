//! A JSON Schema draft-07 validator for exactly the keywords the generated schemas use.
//!
//! Hand-written instead of a dependency (ADR-008, `docs/dependencies.md`): the schemas use a small, fixed subset,
//! and `KNOWN_KEYWORDS` plus the `schemas_use_only_known_keywords` test guarantee that a keyword this validator does
//! not implement can never appear unnoticed. Patterns are written to mean the same in ECMA-262 (editors) and the
//! `regex` crate: no look-around, no back-references, `[0-9]` rather than `\d`.

use std::collections::HashMap;

use regex::Regex;
use serde_json::{Map, Value};

/// Keywords the validator understands. Annotations are accepted and ignored.
pub const KNOWN_KEYWORDS: &[&str] = &[
    // annotations
    "$schema",
    "$comment",
    "title",
    "description",
    "default",
    "errorMessage",
    "patternErrorMessage",
    "definitions",
    "format",
    // validation
    "$ref",
    "type",
    "enum",
    "const",
    "properties",
    "required",
    "additionalProperties",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "pattern",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
    "dependencies",
];

pub struct Validator<'a> {
    root: &'a Value,
    regexes: std::cell::RefCell<HashMap<String, Regex>>,
}

impl<'a> Validator<'a> {
    pub fn new(root: &'a Value) -> Validator<'a> {
        Validator {
            root,
            regexes: Default::default(),
        }
    }

    /// Every violation, as `<instance path>: <reason>`.
    pub fn errors(&self, instance: &Value) -> Vec<String> {
        let mut errors = Vec::new();
        self.check(self.root, instance, "$", &mut errors);
        errors
    }

    pub fn is_valid(&self, instance: &Value) -> bool {
        self.errors(instance).is_empty()
    }

    fn resolve(&self, reference: &str) -> &'a Value {
        let name = reference
            .strip_prefix("#/definitions/")
            .unwrap_or_else(|| panic!("unsupported $ref {reference}"));
        self.root["definitions"]
            .get(name)
            .unwrap_or_else(|| panic!("dangling $ref {reference}"))
    }

    fn regex(&self, pattern: &str) -> Regex {
        self.regexes
            .borrow_mut()
            .entry(pattern.to_owned())
            .or_insert_with(|| {
                Regex::new(pattern).unwrap_or_else(|e| panic!("bad pattern {pattern}: {e}"))
            })
            .clone()
    }

    fn check(&self, schema: &'a Value, value: &Value, at: &str, errors: &mut Vec<String>) {
        let schema = match schema {
            Value::Bool(true) => return,
            Value::Bool(false) => {
                errors.push(format!("{at}: not allowed"));
                return;
            }
            Value::Object(object) => object,
            other => panic!("schema at {at} is not an object: {other}"),
        };
        if let Some(Value::String(reference)) = schema.get("$ref") {
            self.check(self.resolve(reference), value, at, errors);
        }
        if let Some(expected) = schema.get("type") {
            let types: Vec<&str> = match expected {
                Value::String(one) => vec![one.as_str()],
                Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
                _ => panic!("bad type at {at}"),
            };
            if !types.iter().any(|kind| has_type(value, kind)) {
                errors.push(format!(
                    "{at}: expected {}, got {}",
                    types.join(" or "),
                    kind_of(value)
                ));
                return;
            }
        }
        if let Some(Value::Array(allowed)) = schema.get("enum")
            && !allowed.iter().any(|candidate| json_eq(candidate, value))
        {
            errors.push(format!(
                "{at}: {value} is not one of {}",
                Value::Array(allowed.clone())
            ));
        }
        if let Some(expected) = schema.get("const")
            && !json_eq(expected, value)
        {
            errors.push(format!("{at}: expected {expected}"));
        }
        match value {
            Value::Object(object) => self.check_object(schema, object, at, errors),
            Value::Array(items) => self.check_array(schema, items, at, errors),
            Value::String(text) => self.check_string(schema, text, at, errors),
            Value::Number(_) => check_number(schema, value, at, errors),
            _ => {}
        }
        if let Some(Value::Array(all)) = schema.get("allOf") {
            for sub in all {
                self.check(sub, value, at, errors);
            }
        }
        if let Some(Value::Array(any)) = schema.get("anyOf")
            && !any.iter().any(|sub| self.valid(sub, value))
        {
            errors.push(format!("{at}: matches none of anyOf"));
        }
        if let Some(Value::Array(one)) = schema.get("oneOf") {
            let matches = one.iter().filter(|sub| self.valid(sub, value)).count();
            if matches != 1 {
                let message = schema
                    .get("errorMessage")
                    .and_then(Value::as_str)
                    .unwrap_or("oneOf");
                errors.push(format!("{at}: {message} ({matches} branches match)"));
            }
        }
        if let Some(not) = schema.get("not")
            && self.valid(not, value)
        {
            let message = schema
                .get("errorMessage")
                .and_then(Value::as_str)
                .unwrap_or("matches `not`");
            errors.push(format!("{at}: {message}"));
        }
        if let Some(condition) = schema.get("if") {
            let branch = if self.valid(condition, value) {
                schema.get("then")
            } else {
                schema.get("else")
            };
            if let Some(branch) = branch
                && !self.valid(branch, value)
            {
                let message = schema
                    .get("errorMessage")
                    .and_then(Value::as_str)
                    .unwrap_or("if/then");
                errors.push(format!("{at}: {message}"));
            }
        }
    }

    fn valid(&self, schema: &'a Value, value: &Value) -> bool {
        let mut errors = Vec::new();
        self.check(schema, value, "$", &mut errors);
        errors.is_empty()
    }

    fn check_object(
        &self,
        schema: &'a Map<String, Value>,
        object: &Map<String, Value>,
        at: &str,
        errors: &mut Vec<String>,
    ) {
        if let Some(Value::Array(required)) = schema.get("required") {
            for name in required.iter().filter_map(Value::as_str) {
                if !object.contains_key(name) {
                    errors.push(format!("{at}: missing {name}"));
                }
            }
        }
        let properties = schema.get("properties").and_then(Value::as_object);
        for (name, child) in object {
            let path = format!("{at}.{name}");
            match properties.and_then(|properties| properties.get(name)) {
                Some(sub) => self.check(sub, child, &path, errors),
                None => match schema.get("additionalProperties") {
                    Some(Value::Bool(false)) => errors.push(format!("{path}: unknown field")),
                    Some(sub @ Value::Object(_)) => self.check(sub, child, &path, errors),
                    _ => {}
                },
            }
        }
        if let Some(Value::Object(dependencies)) = schema.get("dependencies") {
            for (name, needs) in dependencies {
                if !object.contains_key(name) {
                    continue;
                }
                match needs {
                    Value::Array(fields) => {
                        for field in fields.iter().filter_map(Value::as_str) {
                            if !object.contains_key(field) {
                                errors.push(format!("{at}: {name} needs {field}"));
                            }
                        }
                    }
                    sub => self.check(sub, &Value::Object(object.clone()), at, errors),
                }
            }
        }
    }

    fn check_array(
        &self,
        schema: &'a Map<String, Value>,
        items: &[Value],
        at: &str,
        errors: &mut Vec<String>,
    ) {
        if let Some(min) = schema.get("minItems").and_then(Value::as_u64)
            && (items.len() as u64) < min
        {
            errors.push(format!("{at}: fewer than {min} items"));
        }
        if let Some(max) = schema.get("maxItems").and_then(Value::as_u64)
            && items.len() as u64 > max
        {
            errors.push(format!("{at}: more than {max} items"));
        }
        if schema.get("uniqueItems") == Some(&Value::Bool(true)) {
            for (i, item) in items.iter().enumerate() {
                if items[..i].iter().any(|earlier| json_eq(earlier, item)) {
                    errors.push(format!("{at}[{i}]: duplicate item"));
                }
            }
        }
        if let Some(sub) = schema.get("items") {
            for (i, item) in items.iter().enumerate() {
                self.check(sub, item, &format!("{at}[{i}]"), errors);
            }
        }
    }

    fn check_string(
        &self,
        schema: &'a Map<String, Value>,
        text: &str,
        at: &str,
        errors: &mut Vec<String>,
    ) {
        let length = text.chars().count() as u64;
        if let Some(min) = schema.get("minLength").and_then(Value::as_u64)
            && length < min
        {
            errors.push(format!("{at}: shorter than {min}"));
        }
        if let Some(max) = schema.get("maxLength").and_then(Value::as_u64)
            && length > max
        {
            errors.push(format!("{at}: longer than {max}"));
        }
        if let Some(Value::String(pattern)) = schema.get("pattern")
            && !self.regex(pattern).is_match(text)
        {
            errors.push(format!("{at}: {text:?} does not match {pattern}"));
        }
    }
}

fn check_number(schema: &Map<String, Value>, value: &Value, at: &str, errors: &mut Vec<String>) {
    let number = value.as_f64().expect("a number");
    if let Some(min) = schema.get("minimum").and_then(Value::as_f64)
        && number < min
    {
        errors.push(format!("{at}: {value} is below {min}"));
    }
    if let Some(max) = schema.get("maximum").and_then(Value::as_f64)
        && number > max
    {
        errors.push(format!("{at}: {value} is above {max}"));
    }
}

fn has_type(value: &Value, kind: &str) -> bool {
    match kind {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => {
            value.is_i64() || value.is_u64() || value.as_f64().is_some_and(|n| n.fract() == 0.0)
        }
        other => panic!("unknown type {other}"),
    }
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// JSON equality where 1 and 1.0 are the same number, as JSON Schema requires.
fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| json_eq(p, q))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| json_eq(v, w)))
        }
        _ => a == b,
    }
}

/// Every key used as a keyword anywhere in `schema` (the maps under `properties` and `definitions` hold names).
pub fn keywords(schema: &Value, out: &mut std::collections::BTreeSet<String>) {
    let Value::Object(object) = schema else {
        return;
    };
    for (key, child) in object {
        out.insert(key.clone());
        match key.as_str() {
            "properties" | "definitions" | "dependencies" => {
                if let Value::Object(children) = child {
                    for grandchild in children.values() {
                        keywords(grandchild, out);
                    }
                }
            }
            "allOf" | "anyOf" | "oneOf" => {
                if let Value::Array(children) = child {
                    children.iter().for_each(|sub| keywords(sub, out));
                }
            }
            "items" | "additionalProperties" | "not" | "if" | "then" | "else" => {
                keywords(child, out)
            }
            _ => {}
        }
    }
}
