//! The JSON documents the command prints against `tests/output.schema.json`,
//! which another implementation reads in place of the Rust report types
//! (`tests/repository/output_schema.rs` holds the two together).
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::LazyLock};

struct Schema {
    schemas: boon::Schemas,
    index: boon::SchemaIndex,
    details: BTreeSet<String>,
}

static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
    let document: Value = serde_json::from_str(include_str!("../output.schema.json")).unwrap();
    let details = document["$defs"]["Details"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    let at = "mem:///output.schema.json";
    compiler.add_resource(at, document).unwrap();
    // Compiling it also checks the schema against its draft's own schema.
    let index = compiler
        .compile(at, &mut schemas)
        .unwrap_or_else(|error| panic!("{error:#}"));
    Schema {
        schemas,
        index,
        details,
    }
});

fn judge(output: &Value) -> Result<(), String> {
    SCHEMA
        .schemas
        .validate(output, SCHEMA.index)
        .map_err(|error| format!("{error:#}"))
}

/// The members of every `details` in `output` that the schema does not list.
/// The schema refuses none, as a reader must not.
fn unlisted_details(output: &Value, unlisted: &mut BTreeSet<String>) {
    match output {
        Value::Array(items) => items.iter().for_each(|v| unlisted_details(v, unlisted)),
        Value::Object(members) => {
            if let Some(Value::Object(details)) = members.get("details") {
                let new = details.keys().filter(|key| !SCHEMA.details.contains(*key));
                unlisted.extend(new.cloned());
            }
            members.values().for_each(|v| unlisted_details(v, unlisted));
        }
        _ => {}
    }
}

/// What of a command's document the schema refuses or does not name.
pub fn check(output: &Value, failures: &mut Vec<String>) {
    if let Err(error) = judge(output) {
        failures.push(format!("tests/output.schema.json refuses it: {error}"));
    }
    let mut unlisted = BTreeSet::new();
    unlisted_details(output, &mut unlisted);
    if !unlisted.is_empty() {
        failures.push(format!(
            "`Details` in tests/output.schema.json lacks {unlisted:?}"
        ));
    }
}

/// What the command prints for `arguments` and a file of `tests/fixtures/`.
fn printed(arguments: &[&str], file: &str) -> Value {
    printed_with(arguments, "good.crl", file)
}

fn printed_with(arguments: &[&str], crl: &str, file: &str) -> Value {
    let fixture = |name: &str| format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let mut command = vec!["rssig".to_owned()];
    command.extend(arguments.iter().map(|argument| (*argument).to_owned()));
    if arguments[0] == "verify" {
        command.extend(["--no-system-roots", "--time", "1800000000"].map(String::from));
        command.extend(["--roots".into(), fixture("root.der")]);
        command.extend(["--crl".into(), fixture(crl)]);
    }
    command.push(fixture(file));
    let mut stdout = Vec::new();
    rssig::cli::run(command, &mut stdout).unwrap();
    serde_json::from_slice(&stdout).unwrap()
}

/// Every place of `node`, as a JSON pointer.
fn places(node: &Value, at: &str, all: &mut Vec<String>) {
    all.push(at.to_owned());
    match node {
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                places(item, &format!("{at}/{index}"), all);
            }
        }
        Value::Object(members) => {
            for (key, member) in members {
                places(member, &format!("{at}/{key}"), all);
            }
        }
        _ => {}
    }
}

/// Of each document: no value may be `null`, any object may have one member
/// more, and exactly the members listed may be taken out.
#[test]
fn a_broken_document_is_refused_and_a_longer_one_is_not() {
    let documents: [(Value, &[&str]); 3] = [
        (printed(&["verify"], "tsa-good.exe"), &[]),
        (
            printed(&["verify"], "bad-nested-signature.exe"),
            &["signatures"],
        ),
        (
            printed(&["parse"], "tsa-good.exe"),
            &[
                "basic_constraints",
                "certificate",
                "cms",
                "extended_key_usage",
                "key_usage",
                "name",
                "parsed_time",
                "tst_info",
                "value",
                "version",
            ],
        ),
    ];
    for (document, optional) in documents {
        assert_eq!(judge(&document), Ok(()), "{document}");
        let mut all = Vec::new();
        places(&document, "", &mut all);
        let mut taken_out = BTreeSet::new();
        for at in &all {
            let mut changed = document.clone();
            *changed.pointer_mut(at).unwrap() = Value::Null;
            assert!(judge(&changed).is_err(), "null at {at:?}");
            let mut changed = document.clone();
            if let Some(object) = changed.pointer_mut(at).unwrap().as_object_mut() {
                object.insert("a_later_member".into(), json!(1));
                assert_eq!(judge(&changed), Ok(()), "one more at {at:?}");
            }
            let Some((parent, key)) = at.rsplit_once('/') else {
                continue;
            };
            let mut changed = document.clone();
            if let Some(object) = changed.pointer_mut(parent).unwrap().as_object_mut() {
                object.remove(key);
                if judge(&changed).is_ok() {
                    taken_out.insert(key);
                }
            }
        }
        assert_eq!(taken_out, optional.iter().copied().collect(), "{document}");
    }
}

/// The rules the schema states on when a member is written, broken in a document
/// the command prints: what is put at a place, or taken out.
#[test]
fn a_document_that_contradicts_itself_is_refused() {
    let accepted = printed(&["verify"], "tsa-good.exe");
    let rejected = printed(&["verify"], "bad-nested-signature.exe");
    let rdp = printed(&["verify"], "good-rdp-unsigned-change.rdp");
    let package = printed(&["verify"], "good-appx-catalog.msix");
    let bundle = printed(&["verify"], "good.appxbundle");
    let catalog = printed(&["verify"], "good.cat");
    let list = format!("{}/tests/fixtures/listing.cat", env!("CARGO_MANIFEST_DIR"));
    let listed = printed(&["verify", "--catalog", &list], "unsigned.navx");
    let listed_catalog = printed(&["verify", "--catalog", &list], "good.cat");
    let listing = listed["results"][0]["catalog"].clone();
    let unparsed = printed(&["parse"], "root.der");
    let revoked = printed_with(
        &["verify"],
        "time-root-revoked-leaf-superseded-at-signing.crl",
        "time-expired-timestamped.exe",
    );
    let failed = rejected["results"][0]["signatures"][1].clone();
    let error = failed["error"].clone();
    let pem = json!([{"sha256": "0".repeat(64), "pem": "-----BEGIN CERTIFICATE-----\n"}]);
    let crls = json!([{"sha256": "0".repeat(64), "pem": "-----BEGIN X509 CRL-----\n"}]);
    let warning = |code: &str| json!([{ "code": code }]);
    let both = json!([{"code": "trust_not_checked"}, {"code": "revocation_not_checked"}]);
    let member = "/appx/bundle_packages/0/verification";
    let rows: Vec<(&Value, Vec<(String, Value)>)> = vec![
        (&accepted, vec![("/signatures".into(), json!([]))]),
        (&accepted, vec![("/signatures".into(), json!([failed]))]),
        (&accepted, vec![("/signatures/1".into(), failed.clone())]),
        (&accepted, vec![("/error".into(), error.clone())]),
        (
            &accepted,
            vec![
                ("/rdp".into(), rdp["results"][0]["rdp"].clone()),
                ("/warnings".into(), warning("unsigned_settings")),
            ],
        ),
        (
            &accepted,
            vec![
                ("/appx".into(), package["results"][0]["appx"].clone()),
                ("/warnings".into(), warning("catalog_not_verified")),
            ],
        ),
        (
            &accepted,
            vec![("/warnings".into(), warning("trust_not_checked"))],
        ),
        (
            &accepted,
            vec![("/warnings".into(), warning("revocation_not_checked"))],
        ),
        (
            &accepted,
            vec![("/warnings".into(), warning("unsigned_settings"))],
        ),
        (
            &accepted,
            vec![("/warnings".into(), warning("catalog_not_verified"))],
        ),
        (
            &accepted,
            vec![("/policy/revocation".into(), json!("none"))],
        ),
        (
            &accepted,
            vec![
                ("/policy/revocation".into(), json!("none")),
                ("/warnings".into(), warning("revocation_not_checked")),
                ("/crls".into(), crls.clone()),
            ],
        ),
        // Without a path, `path` and `time` have no place.
        (
            &accepted,
            vec![
                ("/policy/revocation".into(), json!("none")),
                ("/policy/trust".into(), json!("none")),
                ("/warnings".into(), both.clone()),
            ],
        ),
        (&accepted, vec![("/signatures/0/digests".into(), json!({}))]),
        (
            &accepted,
            vec![("/signatures/0/timestamp".into(), Value::Null)],
        ),
        (&accepted, vec![("/signatures/0/error".into(), error)]),
        (&accepted, vec![("/signatures/0/parent".into(), json!(0))]),
        (
            &rejected,
            vec![("/format".into(), json!("pe_authenticode"))],
        ),
        (&rejected, vec![("/certificates".into(), pem.clone())]),
        (&rejected, vec![("/crls".into(), crls.clone())]),
        (
            &rejected,
            vec![("/crl_retrieval".into(), json!({"artifacts": []}))],
        ),
        (
            &rejected,
            vec![("/warnings".into(), warning("unsigned_settings"))],
        ),
        (
            &rejected,
            vec![("/warnings".into(), warning("catalog_not_verified"))],
        ),
        (
            &rejected,
            vec![("/warnings".into(), warning("trust_not_checked"))],
        ),
        (
            &rejected,
            vec![
                ("/policy/trust".into(), json!("none")),
                ("/warnings".into(), warning("trust_not_checked")),
            ],
        ),
        (
            &rejected,
            vec![("/signatures/0/warnings".into(), json!([]))],
        ),
        (
            &rejected,
            vec![("/signatures/1/warnings".into(), warning("a_later_code"))],
        ),
        (
            &rdp,
            vec![
                ("/rdp".into(), Value::Null),
                ("/warnings".into(), json!([])),
            ],
        ),
        (&rdp, vec![("/warnings".into(), json!([]))]),
        (
            &rdp,
            vec![(
                "/signatures/0/digests".into(),
                accepted["results"][0]["signatures"][0]["digests"].clone(),
            )],
        ),
        (
            &package,
            vec![
                ("/appx".into(), Value::Null),
                ("/warnings".into(), json!([])),
            ],
        ),
        (&package, vec![("/warnings".into(), json!([]))]),
        (&catalog, vec![("/warnings".into(), json!([]))]),
        (
            &catalog,
            vec![(
                "/signatures/0/digests".into(),
                accepted["results"][0]["signatures"][0]["digests"].clone(),
            )],
        ),
        (
            &accepted,
            vec![("/warnings".into(), warning("no_file_checked"))],
        ),
        (
            &rejected,
            vec![("/warnings".into(), warning("no_file_checked"))],
        ),
        // Through a catalog a file has the digest that lists it, and no report
        // or warning of its own; `file` is such a digest alone.
        (&listed, vec![("/signatures/0/digests".into(), Value::Null)]),
        (&listed, vec![("/catalog".into(), Value::Null)]),
        (&listed, vec![("/catalog/sha256".into(), Value::Null)]),
        (
            &listed_catalog,
            vec![("/warnings".into(), warning("no_file_checked"))],
        ),
        (
            &rdp,
            vec![
                ("/catalog".into(), listing.clone()),
                (
                    "/signatures/0/digests".into(),
                    listed["results"][0]["signatures"][0]["digests"].clone(),
                ),
            ],
        ),
        (&package, vec![("/catalog".into(), listing)]),
        (&bundle, vec![(format!("{member}/certificates"), pem)]),
        (&bundle, vec![(format!("{member}/crls"), crls)]),
        (
            &bundle,
            vec![(format!("{member}/crl_retrieval"), json!({"artifacts": []}))],
        ),
        (&bundle, vec![("/appx/bundle_packages".into(), Value::Null)]),
        (&bundle, vec![("/appx/kind".into(), json!("package"))]),
        (&rejected, vec![("/signatures".into(), json!([]))]),
        (
            &accepted,
            vec![
                ("/policy/revocation".into(), json!("none")),
                ("/warnings".into(), warning("revocation_not_checked")),
                ("/crl_retrieval".into(), json!({"artifacts": []})),
            ],
        ),
        (
            &unparsed,
            vec![
                ("/policy".into(), rejected["results"][0]["policy"].clone()),
                ("/warnings".into(), json!([])),
            ],
        ),
    ];
    let details = "/error/details";
    let rows = rows.into_iter().chain([
        (
            &revoked,
            vec![(format!("{details}/crl/issuer"), Value::Null)],
        ),
        (
            &revoked,
            vec![(
                format!("{details}/crl_entries/0/extensions/0/value_der_hex"),
                Value::Null,
            )],
        ),
    ]);
    // The document's own members, beside its results'.
    for member in ["type", "title", "detail"] {
        let mut changed = accepted.clone();
        changed[member] = rejected[member].clone();
        assert!(judge(&changed).is_err(), "{member} of an accepted document");
    }
    for (document, changes) in rows {
        assert_eq!(judge(document), Ok(()), "{document}");
        let mut changed = document.clone();
        for (at, value) in &changes {
            let (parent, key) = at.rsplit_once('/').unwrap();
            match changed["results"][0].pointer_mut(parent).unwrap() {
                Value::Array(items) => items.push(value.clone()),
                Value::Object(members) if value.is_null() => {
                    members.remove(key).unwrap();
                }
                Value::Object(members) => {
                    members.insert(key.into(), value.clone());
                }
                other => panic!("{at} is in {other}"),
            }
        }
        assert!(judge(&changed).is_err(), "{changes:?}");
    }
}

/// Reading convention 4 of docs/compatibility.md, and a `details` member the
/// schema does not list: both pass the schema, and the second fails a case.
#[test]
fn a_name_the_schema_does_not_know_is_refused_only_as_a_member_of_details() {
    let mut document = printed(&["verify"], "bad-nested-signature.exe");
    let error = &mut document["results"][0]["error"];
    error["code"] = json!("a_later_code");
    let mut failures = Vec::new();
    check(&document, &mut failures);
    assert_eq!(failures, Vec::<String>::new());
    document["results"][0]["error"]["details"]["a_later_member"] = json!(1);
    assert_eq!(judge(&document), Ok(()));
    check(&document, &mut failures);
    assert!(
        matches!(&failures[..], [one] if one.contains("a_later_member")),
        "{failures:?}"
    );
}
