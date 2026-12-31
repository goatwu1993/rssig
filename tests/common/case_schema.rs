//! `tests/cases.json` against `tests/cases.schema.json`, and the schema
//! against the runner: another implementation reads the schema, this one its
//! Serde types and `Suite::validate`, so the two must refuse the same suites.
use crate::spec_suite::Suite;
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::Path,
};

/// The rules the runner alone holds, by a part of its message: each needs the
/// other fields of the case, another case, or the documents.
const RUNNER_ONLY: [&str; 9] = [
    "duplicate case id",
    "which no index under docs/ defines",
    "so its ID must start with",
    "names a URL that crl_responses does not",
    "values of a case add up to at most",
    "which crl_public_http_only denies first",
    "json_absent contradicts json",
    "json_absent parent is not an object",
    // JSON Schema counts 1.0 as an integer; Serde does not.
    "invalid type: floating point `1.0`",
];

struct Schema {
    schemas: boon::Schemas,
    index: boon::SchemaIndex,
}

impl Schema {
    /// Compiling it also checks the schema against its draft's own schema.
    fn committed() -> Self {
        let mut schemas = boon::Schemas::new();
        let mut compiler = boon::Compiler::new();
        let at = "mem:///cases.schema.json";
        compiler.add_resource(at, schema_document()).unwrap();
        let index = compiler
            .compile(at, &mut schemas)
            .unwrap_or_else(|error| panic!("{error:#}"));
        Self { schemas, index }
    }

    fn judge(&self, suite: &Value) -> Result<(), String> {
        self.schemas
            .validate(suite, self.index)
            .map_err(|error| format!("{error:#}"))
    }
}

fn schema_document() -> Value {
    serde_json::from_str(include_str!("../cases.schema.json")).unwrap()
}

fn runner(suite: &Value) -> Result<(), String> {
    serde_json::from_value::<Suite>(suite.clone())
        .map_err(|error| error.to_string())?
        .validate()
}

#[test]
fn the_committed_cases_conform_to_their_schema() {
    let suite = serde_json::from_str(include_str!("../cases.json")).unwrap();
    Schema::committed()
        .judge(&suite)
        .unwrap_or_else(|error| panic!("{error}"));
}

/// Cases that together hold every field the schema has
/// (`the_seeds_hold_every_property_of_the_schema`).
fn seeds() -> Vec<Value> {
    let url = "http://crl.example.invalid/test.crl";
    vec![
        json!({
            "id": "crl-001-seed", "decision": "CRL-001", "input": "a.exe",
            "command": ["verify", "--fetch-crls"],
            "crl_responses": {(url): "a.crl"},
            "crl_response_pad_to": {(url): 9},
            "crl_errors": {"http://crl.example.invalid/other.crl": "failed"},
            "crl_certificate_responses": {
                ("0".repeat(64)): "a.crl",
                ("1".repeat(64)): {
                    "crls": [{"file": "a.crl", "pad_to": 9, "url": url}],
                    "failures": [{"kind": "denied", "url": url}],
                },
                ("2".repeat(64)): {"error": {"kind": "abort"}},
            },
            "expect": {
                "exit_code": 1,
                "json": {"ok": false, "results": [{"ok": false}]},
                "json_absent": ["/gone", "/a~1b/c"],
                "contains": {"/detail": "x"},
                "crl_requests": [url],
            },
        }),
        json!({
            "id": "crl-001-seed", "decision": "CRL-001", "inputs": ["a.exe", "b.exe"], "command": ["verify"],
            "crl_responses": {(url): "a.crl"},
            "crl_errors": {"http://crl.lan/test.crl": "unknown"},
            "expect": {
                "exit_code": 2, "stdout": "",
                "stderr_contains": ["x"], "stderr_once": ["x"],
            },
        }),
        json!({
            "id": "crl-001-seed", "decision": "CRL-001", "command": ["--help"],
            "crl_responses": {(url): "a.crl"}, "crl_public_http_only": true,
            "expect": {"exit_code": 0, "stderr": "", "stdout_contains": ["x"]},
        }),
        json!({
            "id": "crl-001-seed", "decision": "CRL-001", "command": ["--help"],
            "expect": {"exit_code": 0, "json": {}},
        }),
    ]
}

/// What a value is replaced with, or a map's key.
fn values() -> &'static [Value] {
    static VALUES: std::sync::LazyLock<Vec<Value>> = std::sync::LazyLock::new(all_values);
    &VALUES
}

fn all_values() -> Vec<Value> {
    let mut values = vec![
        json!(null),
        json!(true),
        json!(false),
        json!(-1),
        json!(0),
        json!(1),
        json!(1.0),
        json!(255),
        json!(256),
        json!(16_777_216),
        json!(16_777_217),
        json!(67_108_864),
        json!([]),
        json!([""]),
        json!(["x"]),
        json!([null]),
        json!(["/x", "/x"]),
        json!({}),
        json!({"x": "x"}),
        json!({"x": null}),
        json!([{"x": null}]),
        json!({"file": "a.crl"}),
        json!({"kind": "failed"}),
        json!({"error": {"kind": "failed"}}),
    ];
    values.extend(
        [
            "",
            ".",
            "..",
            "x",
            "/",
            "/x",
            "/x/",
            "/~0",
            "/~2",
            "/x~",
            "/ok",
            "/ok/x",
            "a/b",
            "a\\b",
            "denied",
            "failed",
            "abort",
            "unknown",
            "broken",
            "CRL-001",
            "CRL-1",
            "CRL-0001",
            "crl-001",
            "http://crl.example.invalid/x.crl",
            "http://crl.lan/x.crl",
        ]
        .map(Value::from),
    );
    // Serde reads a struct from the list of its fields' values, and a variant
    // from an object that names it.
    values.extend([
        json!(["a.crl"]),
        json!(["failed"]),
        json!([["http://crl.example.invalid/test.crl"], 1, {"ok": false}]),
        json!([1, "fixtures", [{"id": "crl-001-x", "decision": "CRL-001", "command": ["x"], "expect": {"exit_code": 0, "json": {}}}]]),
        json!({"denied": null}),
        json!("CRL-999"),
    ]);
    // Whatever the schema lists, so that a value only it knows is tried.
    each_member(&schema_document(), &mut |key, value| {
        if key == "enum" {
            values.extend(value.as_array().unwrap().iter().cloned());
        }
    });
    values.push("f".repeat(64).into());
    values.push("F".repeat(64).into());
    values
}

/// Every document one change away from `node`: at each place in it a value is
/// replaced, an element or member is taken out, given twice or added, or a key
/// is renamed. `members` are the members to add.
fn changed(node: &Value, members: &[(String, Value)]) -> Vec<Value> {
    let mut all = values().to_vec();
    match node {
        Value::Array(items) => {
            for (at, item) in items.iter().enumerate() {
                let with = |put: Vec<Value>| {
                    let mut items = items.clone();
                    items.splice(at..=at, put);
                    Value::Array(items)
                };
                all.push(with(vec![]));
                all.push(with(vec![item.clone(), item.clone()]));
                all.extend(
                    changed(item, members)
                        .into_iter()
                        .map(|new| with(vec![new])),
                );
            }
        }
        Value::Object(fields) => {
            let with = |gone: Option<&String>, new: Option<(String, Value)>| {
                let mut fields = fields.clone();
                if let Some(key) = gone {
                    fields.remove(key);
                }
                fields.extend(new);
                Value::Object(fields)
            };
            for (key, value) in fields {
                all.push(with(Some(key), None));
                for name in values().iter().filter_map(Value::as_str) {
                    all.push(with(Some(key), Some((name.into(), value.clone()))));
                }
                for new in changed(value, members) {
                    all.push(with(None, Some((key.clone(), new))));
                }
            }
            for (key, value) in members.iter().filter(|(key, _)| !fields.contains_key(key)) {
                all.push(with(None, Some((key.clone(), value.clone()))));
            }
        }
        _ => {}
    }
    all
}

fn each_member(node: &Value, visit: &mut impl FnMut(&String, &Value)) {
    match node {
        Value::Array(items) => items.iter().for_each(|item| each_member(item, visit)),
        Value::Object(fields) => {
            for (key, value) in fields {
                visit(key, value);
                each_member(value, visit);
            }
        }
        _ => {}
    }
}

/// The members the seeds hold, each with every value it has there.
fn members(seeds: &[Value]) -> Vec<(String, Value)> {
    let mut members = Vec::new();
    for seed in seeds {
        each_member(seed, &mut |key, value| {
            let member = (key.clone(), value.clone());
            if !members.contains(&member) {
                members.push(member);
            }
        });
    }
    members
}

fn suite(cases: Vec<Value>) -> Value {
    json!({"schema_version": 1, "fixtures": "fixtures", "cases": cases})
}

/// A field no seed holds would be one no changed suite tries.
#[test]
fn the_seeds_hold_every_property_of_the_schema() {
    let held: BTreeSet<String> = members(&[suite(seeds())])
        .into_iter()
        .map(|m| m.0)
        .collect();
    let mut missing = Vec::new();
    each_member(&schema_document(), &mut |key, value| {
        if key == "properties" {
            let named = value.as_object().unwrap().keys();
            missing.extend(named.filter(|name| !held.contains(*name)).cloned());
        }
    });
    assert!(missing.is_empty(), "{missing:?}");
}

/// Every pinned result has a reason (docs/decisions.md): neither side reads a
/// case that names no decision.
#[test]
fn a_case_without_a_decision_is_refused() {
    let mut case = seeds().remove(0);
    case.as_object_mut().unwrap().remove("decision");
    let suite = suite(vec![case]);
    let schema = Schema::committed().judge(&suite).unwrap_err();
    assert!(schema.contains("missing properties 'decision'"), "{schema}");
    let runner = runner(&suite).unwrap_err();
    assert!(runner.contains("missing field `decision`"), "{runner}");
}

/// The schema and the runner refuse the same suites, but for [`RUNNER_ONLY`].
#[test]
fn the_schema_and_the_runner_refuse_the_same_suites() {
    let schema = Schema::committed();
    let seeds = seeds();
    let members = members(&seeds);
    let mut suites = Vec::new();
    for seed in &seeds {
        let one = suite(vec![seed.clone()]);
        assert_eq!(
            (schema.judge(&one), runner(&one)),
            (Ok(()), Ok(())),
            "{one}"
        );
        suites.extend(
            changed(seed, &members)
                .into_iter()
                .map(|case| suite(vec![case])),
        );
    }
    suites.extend(changed(
        &suite(vec![seeds[3].clone()]),
        &[("x".into(), json!(1))],
    ));
    let mut padded = seeds[0].clone();
    for at in 0..5 {
        let url = format!("http://crl.example.invalid/{at}.crl");
        padded["crl_responses"][&url] = json!("a.crl");
        padded["crl_response_pad_to"][&url] = json!(16_777_216);
    }
    suites.push(suite(vec![padded]));
    let mut problems = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for suite in suites {
        match (schema.judge(&suite), runner(&suite)) {
            (Ok(()), Ok(())) | (Err(_), Err(_)) => {}
            (Err(error), Ok(())) => {
                problems.insert(format!("only the schema refuses: {error}"), suite);
            }
            (Ok(()), Err(error)) => match RUNNER_ONLY.iter().find(|part| error.contains(**part)) {
                Some(part) => {
                    seen.insert(*part);
                }
                None => {
                    problems.insert(format!("only the runner refuses: {error}"), suite);
                }
            },
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
    assert_eq!(
        seen,
        BTreeSet::from(RUNNER_ONLY),
        "a listed rule nothing breaks"
    );
}

/// A JSON document in which no object gives a key twice. Serde keeps the last
/// of two in a map or a `Value`, so the first would be an expectation that
/// nothing checks.
struct Unrepeated;

impl<'de> Deserialize<'de> for Unrepeated {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Any;
        impl<'de> Visitor<'de> for Any {
            type Value = Unrepeated;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E>(self, _: bool) -> Result<Unrepeated, E> {
                Ok(Unrepeated)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Unrepeated, E> {
                Ok(Unrepeated)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Unrepeated, E> {
                Ok(Unrepeated)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Unrepeated, E> {
                Ok(Unrepeated)
            }
            fn visit_str<E>(self, _: &str) -> Result<Unrepeated, E> {
                Ok(Unrepeated)
            }
            fn visit_unit<E>(self) -> Result<Unrepeated, E> {
                Ok(Unrepeated)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unrepeated, A::Error> {
                while seq.next_element::<Unrepeated>()?.is_some() {}
                Ok(Unrepeated)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unrepeated, A::Error> {
                let mut keys = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if keys.contains(&key) {
                        return Err(A::Error::custom(format!("the key {key:?} is given twice")));
                    }
                    keys.insert(key);
                    map.next_value::<Unrepeated>()?;
                }
                Ok(Unrepeated)
            }
        }
        deserializer.deserialize_any(Any)
    }
}

#[test]
fn no_object_of_a_specification_file_repeats_a_key() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut files: Vec<_> = std::fs::read_dir(&tests)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    assert!(files.contains(&tests.join("cases.json")));
    files.push(tests.join("fixtures/manifest.json"));
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        serde_json::from_str::<Unrepeated>(&text)
            .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
    }
    let repeated = |text| {
        serde_json::from_str::<Unrepeated>(text)
            .err()
            .map(|e| e.to_string())
    };
    assert_eq!(
        repeated(r#"{"a": [1, -1, 1.5, null, true, "a"], "b": {"a": 1}}"#),
        None
    );
    for text in [r#"{"a": 1, "a": 1}"#, r#"[{"b": {"a": 1, "\u0061": 2}}]"#] {
        let error = repeated(text).unwrap();
        assert!(error.contains("the key \"a\" is given twice"), "{error}");
    }
}
