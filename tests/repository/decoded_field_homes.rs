//! The table `tests/decoded-field-homes.tsv`: for each check a `verify`
//! case makes of a decoded field in a certificate's or a CRL's report, the `parse`
//! case or the Rust test that makes the same check (INSPECT-T006, step 2 of
//! `docs/tasks/limit-t043.md`). The redesigned result stops writing those
//! fields, and a check may leave a case only when it has such a home.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::tasks::{read, root};

const TABLE: &str = "tests/decoded-field-homes.tsv";

/// Whether `token` is an index into a list.
pub(crate) fn index(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit())
}

/// The member a pointer names under the innermost report it is in, as its
/// tokens, and whether that report is a CRL's and not a certificate's.
fn member(pointer: &str) -> Option<(bool, Vec<&str>)> {
    let tokens: Vec<&str> = pointer.split('/').skip(1).collect();
    let mut found = None;
    for (at, token) in tokens.iter().enumerate() {
        let before = at.checked_sub(1).map(|i| tokens[i]);
        let listed = |list: &str| index(token) && before == Some(list);
        let certificate = *token == "certificate"
            || listed("embedded_certificates")
            || listed("chain")
            || (index(token) && before.is_some_and(|b| b.starts_with("certificates_")));
        let crl = listed("crls") || (*token == "crl" && before == Some("details"));
        if certificate || crl {
            found = Some((crl, at + 1));
        }
    }
    found.map(|(crl, from)| (crl, tokens[from..].to_vec()))
}

/// Whether the assertion at `pointer` is counted: it is of a decoded member
/// of a certificate's report or a CRL's that the redesigned result does not
/// write, or writes as text. `absent` says that the assertion is that nothing
/// is there.
fn counted(pointer: &str, absent: bool) -> bool {
    let Some((crl, rest)) = member(pointer) else {
        return false;
    };
    if crl {
        // What names the CRL and stays, its PEM under `--include crls`
        // (CLI-T021) and what CRL-065's bounds write or leave out, which is
        // no decoded field.
        match rest.as_slice() {
            []
            | ["sha256" | "role" | "this_update" | "next_update" | "pem"]
            | ["issuer_length" | "issuer_sha256" | "extensions_omitted"]
            | ["issuer", "display"]
            | ["issuer", "common_names", ..]
            | ["extensions", _, "value_length" | "value_sha256"] => false,
            ["issuer" | "der_hex" | "revoked_certificates"]
            | ["extensions", _, "value_der_hex"]
                if absent =>
            {
                false
            }
            _ => true,
        }
    } else {
        !matches!(
            rest.as_slice(),
            // Which certificate it is; an error names one by these (PATH-042).
            [] | ["sha256" | "subject" | "subject_length"]
                | ["subject", "display"]
                | ["subject", "common_names", ..]
        )
    }
}

/// The pointers of the leaves of an expected document: each value that is
/// not a list or an object, and each empty list or object.
fn leaves(value: &Value, at: &str, found: &mut Vec<String>) {
    match value {
        Value::Object(members) if !members.is_empty() => {
            for (name, member) in members {
                leaves(member, &format!("{at}/{name}"), found);
            }
        }
        Value::Array(elements) if !elements.is_empty() => {
            for (number, element) in elements.iter().enumerate() {
                leaves(element, &format!("{at}/{number}"), found);
            }
        }
        _ => found.push(at.to_owned()),
    }
}

/// Every assertion of a case as `(kind, pointer)`, the kind being the member
/// of `expect` that holds it.
fn assertions(case: &Value) -> Vec<(&'static str, String)> {
    let expect = &case["expect"];
    let mut found = Vec::new();
    if let Some(json) = expect.get("json") {
        let mut pointers = Vec::new();
        leaves(json, "", &mut pointers);
        found.extend(pointers.into_iter().map(|p| ("json", p)));
    }
    for pointer in expect["json_absent"].as_array().into_iter().flatten() {
        found.push(("json_absent", pointer.as_str().unwrap().to_owned()));
    }
    for pointer in expect["contains"].as_object().into_iter().flatten() {
        found.push(("contains", pointer.0.clone()));
    }
    found
}

/// What a case asserts by `kind` at `pointer`: the value or the fragment,
/// and nothing for an absence.
fn asserted(case: &Value, kind: &str, pointer: &str) -> Option<Value> {
    let expect = &case["expect"];
    match kind {
        "json" => expect["json"]
            .pointer(pointer)
            .filter(|v| !matches!(v, Value::Object(m) if !m.is_empty()))
            .filter(|v| !matches!(v, Value::Array(e) if !e.is_empty()))
            .cloned(),
        "contains" => expect["contains"].get(pointer).cloned(),
        "json_absent" => expect["json_absent"]
            .as_array()?
            .iter()
            .any(|p| p == pointer)
            .then_some(Value::Null),
        _ => None,
    }
}

/// The `sha256` a case asserts of the report that `pointer` is under.
fn report_hash<'a>(case: &'a Value, pointer: &str) -> Option<&'a Value> {
    let (_, rest) = member(pointer)?;
    let tail: usize = rest.iter().map(|token| token.len() + 1).sum();
    let report = &pointer[..pointer.len() - tail];
    case["expect"]["json"].pointer(&format!("{report}/sha256"))
}

/// Whether the `parse` case makes at `at` the check the `verify` case makes
/// at `pointer`: on the same file, by the same kind of assertion, of the
/// same member of a certificate and with the same value, and, where both
/// cases assert the certificate's `sha256`, of the same certificate. Where
/// one does not, only the cases' output says whether the certificate is the
/// same (docs/testing.md, "Homes of decoded-field checks").
fn same_check(verify: &Value, parse: &Value, kind: &str, pointer: &str, at: &str) -> bool {
    let (Some((false, here)), Some((false, there))) = (member(at), member(pointer)) else {
        return false;
    };
    let same_certificate = match (report_hash(verify, pointer), report_hash(parse, at)) {
        (Some(one), Some(other)) => one == other,
        _ => true,
    };
    let made = asserted(parse, kind, at);
    verify["input"].is_string()
        && verify["input"] == parse["input"]
        && same_certificate
        && there == here
        && made.is_some()
        && made == asserted(verify, kind, pointer)
}

/// The counted checks of every `verify` case, by case.
fn counted_checks(cases: &Value) -> BTreeMap<String, BTreeSet<(String, String)>> {
    let mut found = BTreeMap::new();
    for case in cases["cases"].as_array().unwrap() {
        if case["command"][0] != "verify" {
            continue;
        }
        let checks: BTreeSet<_> = assertions(case)
            .into_iter()
            .filter(|(kind, pointer)| counted(pointer, *kind == "json_absent"))
            .map(|(kind, pointer)| (kind.to_owned(), pointer))
            .collect();
        if !checks.is_empty() {
            found.insert(case["id"].as_str().unwrap().to_owned(), checks);
        }
    }
    found
}

/// A row of the table: the case, the kind of assertion, its pointer and the
/// home.
pub(crate) type Row = (String, String, String, String);

pub(crate) fn rows(table: &str) -> Result<Vec<Row>, String> {
    let mut lines = table.lines();
    if lines.next() != Some("case\tkind\tpointer\thome") {
        return Err("the table's first line is not `case`, `kind`, `pointer`, `home`".into());
    }
    lines
        .enumerate()
        .map(
            |(number, line)| match line.split('\t').collect::<Vec<_>>()[..] {
                [case, kind, pointer, home] => Ok((
                    case.to_owned(),
                    kind.to_owned(),
                    pointer.to_owned(),
                    home.to_owned(),
                )),
                _ => Err(format!("line {} has not four fields", number + 2)),
            },
        )
        .collect()
}

/// What is wrong with the table, given the case list and a reader of the
/// tree's files. With `every_case`, a counted check of a case the table does
/// not name is wrong too.
fn problems(
    table: &str,
    cases: &Value,
    file: &dyn Fn(&str) -> Option<String>,
    every_case: bool,
) -> Vec<String> {
    let rows = match rows(table) {
        Ok(rows) => rows,
        Err(problem) => return vec![problem],
    };
    let checks = counted_checks(cases);
    let by_id: BTreeMap<&str, &Value> = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["id"].as_str().unwrap(), c))
        .collect();
    let mut found = Vec::new();
    let mut listed: BTreeMap<&str, BTreeSet<(String, String)>> = BTreeMap::new();
    for (case, kind, pointer, home) in &rows {
        let check = (kind.clone(), pointer.clone());
        if !checks.get(case).is_some_and(|c| c.contains(&check)) {
            found.push(format!(
                "{case}: `{kind}` at {pointer} is not a counted check of a `verify` case"
            ));
        }
        if !listed.entry(case).or_default().insert(check) {
            found.push(format!("{case}: `{kind}` at {pointer} has two rows"));
        }
        let exists =
            if let Some((id, at)) = home.strip_prefix("case:").and_then(|h| h.split_once(':')) {
                by_id.get(id).is_some_and(|parse| {
                    parse["command"][0] == "parse"
                        && by_id
                            .get(case.as_str())
                            .is_some_and(|verify| same_check(verify, parse, kind, pointer, at))
                })
            } else if let Some((path, function)) =
                home.strip_prefix("test:").and_then(|h| h.split_once("::"))
            {
                file(path).is_some_and(|text| text.contains(&format!("\nfn {function}() {{")))
            } else {
                false
            };
        if !exists {
            found.push(format!(
                "{case}: the home `{home}` of {pointer} is no `parse` case that makes the check and no test function"
            ));
        }
    }
    for (case, checks) in &checks {
        let rows = listed.get(case.as_str());
        if rows.is_none() && !every_case {
            continue;
        }
        for (kind, pointer) in checks {
            if !rows.is_some_and(|r| r.contains(&(kind.clone(), pointer.clone()))) {
                found.push(format!("{case}: `{kind}` at {pointer} has no row"));
            }
        }
    }
    found
}

fn committed(every_case: bool) -> Vec<String> {
    let top = root();
    let cases: Value = serde_json::from_str(&read("tests/cases.json")).unwrap();
    problems(
        &read(TABLE),
        &cases,
        &|path| std::fs::read_to_string(top.join(path)).ok(),
        every_case,
    )
}

#[test]
fn every_row_names_a_check_a_verify_case_makes_and_a_home_that_makes_it() {
    let found = committed(false);
    assert!(
        found.is_empty(),
        "{TABLE}:\n{}\nA change that renames a case or a test the table lists renames it in the \
         row. One that removes an assertion the table lists moves the row, with its home, to \
         the table of removed assertions (docs/tasks/limit-t043.md, \"The guard for \
         assertions\").",
        found.join("\n")
    );
}

/// The recount: a `verify` case added since the table was written may make a
/// counted check that has no row, which the step of the redesign that
/// removes the member gives a home first (`docs/tasks/limit-t043.md`, "The
/// guard for assertions").
#[test]
#[ignore = "on demand: the recount for cases added since the table"]
fn every_counted_check_has_a_row() {
    let found = committed(true);
    assert!(found.is_empty(), "{TABLE}:\n{}", found.join("\n"));
}

#[test]
fn the_rule_counts_decoded_members_and_not_what_names_or_bounds() {
    let result = "/results/0";
    for (pointer, absent, expected) in [
        // A certificate's report, wherever a result holds one.
        ("/signatures/0/certificate/not_before", false, true),
        (
            "/signatures/0/certificate/subject/rdns/1/0/asn1_tag",
            false,
            true,
        ),
        (
            "/signatures/0/certificate/basic_constraints/path_length",
            true,
            true,
        ),
        (
            "/signatures/0/embedded_certificates/1/undecoded_extensions/0/oid",
            false,
            true,
        ),
        ("/signatures/0/trust/chain/2/version", false, true),
        // A certificate as an error names it, by a text or a length.
        ("/error/details/certificate/subject", false, false),
        ("/error/details/certificate/subject_length", true, false),
        (
            "/error/details/certificates_without_crl/0/subject",
            false,
            false,
        ),
        ("/signatures/0/trust/chain/2/key_usage", true, true),
        (
            "/signatures/0/timestamp_verification/certificate/key_usage/usages/0",
            false,
            true,
        ),
        (
            "/signatures/0/timestamp_verification/trust/chain/1/not_after",
            false,
            true,
        ),
        ("/error/details/certificate/not_after", false, true),
        (
            "/error/details/certificates_with_expired_crl/0/not_after",
            false,
            true,
        ),
        ("/signatures/0/certificate/subject/rdns", false, true),
        (
            "/signatures/0/certificate/issuer/common_names/0",
            false,
            true,
        ),
        (
            "/error/details/certificates_without_crl/0/issuer/display",
            false,
            true,
        ),
        // What names a certificate stays.
        ("/signatures/0/certificate/sha256", false, false),
        ("/signatures/0/certificate/subject/display", false, false),
        (
            "/signatures/0/certificate/subject/common_names",
            false,
            false,
        ),
        (
            "/signatures/0/certificate/subject/common_names/0",
            false,
            false,
        ),
        ("/signatures/0/trust/chain/1", false, false),
        (
            "/error/details/certificates_with_expired_crl/0/sha256",
            false,
            false,
        ),
        // A CRL's report.
        ("/crls/0/issuer/rdns/0/0/value", false, true),
        ("/crls/0/issuer/rdns/0/0/value", true, true),
        ("/crls/1/signature_algorithm/oid", false, true),
        ("/crls/0/issuer/rdns", false, true),
        ("/error/details/crl/extensions/8", true, true),
        ("/crls/0/extensions/3/value_der_hex", false, true),
        ("/error/details/crl/extensions/0/critical", false, true),
        (
            "/error/details/unusable_crl/details/crl/signature_algorithm/name",
            false,
            true,
        ),
        (
            "/signature_outcomes/0/error/details/crl/extensions/1/oid",
            false,
            true,
        ),
        // What names a CRL stays, and CRL-065's bounds are no decoded field.
        ("/crls/0", false, false),
        ("/crls/0/sha256", false, false),
        ("/crls/0/role", false, false),
        ("/crls/0/pem", false, false),
        ("/crls/0/pem", true, false),
        ("/error/details/crl/pem", true, false),
        ("/crls/0/this_update", false, false),
        ("/crls/0/next_update", false, false),
        ("/crls/0/issuer/display", false, false),
        ("/crls/0/issuer/common_names/0", false, false),
        ("/crls/0/issuer/common_names", true, false),
        ("/error/details/crl/issuer_length", false, false),
        ("/error/details/crl/issuer_sha256", false, false),
        ("/error/details/crl/extensions_omitted", false, false),
        ("/error/details/crl/extensions_omitted", true, false),
        ("/error/details/crl/extensions/2/value_length", false, false),
        ("/error/details/crl/extensions/2/value_sha256", false, false),
        ("/error/details/crl/extensions/2/value_der_hex", true, false),
        ("/error/details/crl/issuer", true, false),
        ("/crls/0/der_hex", true, false),
        ("/crls/0/revoked_certificates", true, false),
        // Not under a report.
        ("/signatures/0/certificate_sha256", false, false),
        ("/error/details/certificate_sha256", false, false),
        ("/error/details/not_before", false, false),
        (
            "/error/details/crl_entries/0/extensions/0/oid",
            false,
            false,
        ),
        ("/signatures/0/crl/signature_algorithm", false, false),
        ("/signatures/0/trust/required_eku/oid", false, false),
        ("/signatures/0/trust/lifetime_signing", false, false),
        ("/signatures/0/fractional_seconds", false, false),
        ("/signatures/0/revoked_after_signing", false, false),
        ("/signatures/0/decided_without_next_update", false, false),
        (
            "/signatures/0/unverified_certificate_choices/0/der",
            false,
            false,
        ),
        ("/crl_retrieval/artifacts/0/sha256", false, false),
    ] {
        assert_eq!(
            counted(&format!("{result}{pointer}"), absent),
            expected,
            "{pointer}, absent: {absent}"
        );
    }
    // An empty list or object that a case asserts is a leaf, as a value is.
    let mut found = vec![];
    leaves(
        &serde_json::json!({"a": [], "b": {}, "c": [{"d": 1}]}),
        "",
        &mut found,
    );
    assert_eq!(found, ["/a", "/b", "/c/0/d"]);
}

#[test]
fn a_row_is_wrong_when_its_case_pointer_or_home_is_not_there() {
    const SIGNER: &str = "/results/0/signatures/0/certificate";
    const CHOICE: &str = "/results/0/signatures/0/certificate_choices/1/certificate";
    const LISTED_VALUE: &str = "/results/0/signatures/0/crls/0/extensions/0/value_der_hex";
    let cases = serde_json::json!({"cases": [
        {"id": "v", "input": "a.exe", "command": ["verify"], "expect": {
            "json": {"results": [{"signatures": [{"certificate": {"version": 3, "sha256": "aa"}}]}]},
            "json_absent": [format!("{SIGNER}/key_usage/critical")],
            "contains": {format!("{SIGNER}/issuer/display"): "CN="}}},
        {"id": "c", "input": "a.exe", "command": ["verify"], "expect": {
            "json": {"results": [{"signatures": [{"crls": [{"signature_algorithm": "x"}]}]}]}}},
        {"id": "fragment", "input": "a.exe", "command": ["verify"], "expect": {
            "contains": {LISTED_VALUE: "5a"}}},
        {"id": "placed", "input": "a.exe", "command": ["verify"], "expect": {
            "json": {"results": [{"signatures": [{"certificate": {
                "undecoded_extensions": [{"oid": "1.2"}], "key_usage": {"critical": true}}}]}]}}},
        {"id": "empty", "input": "a.exe", "command": ["verify"], "expect": {
            "json": {"results": [{"signatures": [{"certificate": {
                "extensions": [], "basic_constraints": {}}}]}]}}},
        {"id": "other", "command": ["verify"], "expect": {
            "json": {"results": [{"signatures": [{"certificate": {"version": 3}}]}]}}},
        {"id": "p", "input": "a.exe", "command": ["parse"], "expect": {
            "json": {"results": [{"signatures": [{"certificate_choices": [
                {}, {"certificate": {
                    "version": 3, "not_after": 3, "sha256": "aa", "signature_algorithm": "x"}}]}]}]},
            "json_absent": [format!("{CHOICE}/key_usage/critical"), format!("{CHOICE}/key_usage")],
            "contains": {format!("{CHOICE}/issuer/display"): "CN="}}},
        {"id": "q", "input": "a.exe", "command": ["parse"], "expect": {
            "json": {"results": [{"signatures": [{"certificate_choices": [
                {}, {"certificate": {"version": 1}}]}]}]},
            "contains": {format!("{CHOICE}/issuer/display"): "O="}}},
        // The assertions `p` makes: on another file; of another certificate,
        // of a member of it and of a member of that member; and of a
        // certificate the case does not name.
        {"id": "file", "input": "b.exe", "command": ["parse"], "expect": {
            "json": {"results": [{"signatures": [{"certificate_choices": [
                {}, {"certificate": {"version": 3, "sha256": "aa"}}]}]}]}}},
        {"id": "twin", "input": "a.exe", "command": ["parse"], "expect": {
            "json": {"results": [{"signatures": [{"certificate_choices": [
                {}, {"certificate": {"version": 3, "sha256": "bb"}}]}]}]},
            "json_absent": [format!("{CHOICE}/key_usage/critical")]}},
        {"id": "unnamed", "input": "a.exe", "command": ["parse"], "expect": {
            "json": {"results": [{"signatures": [{"certificate_choices": [
                {}, {"certificate": {"version": 3}}]}]}]}}},
        // The fragment `p` holds, held as a whole value.
        {"id": "kind", "input": "a.exe", "command": ["parse"], "expect": {
            "json": {"results": [{"signatures": [{"certificate_choices": [
                {}, {"certificate": {"issuer": {"display": "CN="}}}]}]}]}}},
        // The member `p` holds of a certificate, held of a CRL; and the empty
        // list and object that `empty` asserts.
        {"id": "listed", "input": "a.exe", "command": ["parse"], "expect": {
            "json": {"results": [{"signatures": [{"crls": [{"version": 3}]}]}]}}},
        {"id": "holds", "input": "a.exe", "command": ["parse"], "expect": {
            "json": {"results": [{"signatures": [{"certificate_choices": [
                {}, {"certificate": {"extensions": [], "basic_constraints": {}}}]}]}]}}},
        // The member and the value `placed` asserts, also at another place
        // in the list and under another member; and absences of the member
        // that holds the one `v` asserts absent and of one that it holds.
        {"id": "places", "input": "a.exe", "command": ["parse"], "expect": {
            "json": {"results": [{"signatures": [{"certificate_choices": [
                {}, {"certificate": {
                    "undecoded_extensions": [{"oid": "1.2"}, {"oid": "1.2"}],
                    "key_usage": {"critical": true},
                    "extended_key_usage": {"critical": true}}}]}]}]}}},
        {"id": "near", "input": "a.exe", "command": ["parse"], "expect": {
            "json_absent": [
                format!("{CHOICE}/key_usage"), format!("{CHOICE}/key_usage/critical/more")]}},
        // The assertion `p` makes, by a case that names no file, as `other`
        // names none.
        {"id": "none", "command": ["parse"], "expect": {
            "json": {"results": [{"signatures": [{"certificate_choices": [
                {}, {"certificate": {"version": 3}}]}]}]}}},
    ]});
    let file = |path: &str| {
        (path == "tests/t.rs")
            .then(|| "\nfn reads() {\n}\n    fn inner() {\n    }\n// fn noted() {\nfn takes(a: u8) {\n}\n".to_owned())
    };
    let head = "case\tkind\tpointer\thome\n";
    let version = format!("v\tjson\t{SIGNER}/version\tcase:p:{CHOICE}/version\n");
    let key_usage = format!(
        "v\tjson_absent\t{SIGNER}/key_usage/critical\tcase:p:{CHOICE}/key_usage/critical\n"
    );
    let issuer = format!("v\tcontains\t{SIGNER}/issuer/display\tcase:p:{CHOICE}/issuer/display\n");
    let whole = format!("{head}{version}{key_usage}{issuer}");
    assert_eq!(problems(&whole, &cases, &file, false), [""; 0]);
    // A test function is a home too.
    let by_test = whole.replace(
        &format!("case:p:{CHOICE}/key_usage/critical"),
        "test:tests/t.rs::reads",
    );
    assert_eq!(problems(&by_test, &cases, &file, false), [""; 0]);
    // A `parse` case that does not name the certificate is a home as far as
    // this test can tell.
    let unnamed = whole.replace(
        &format!("case:p:{CHOICE}/version"),
        &format!("case:unnamed:{CHOICE}/version"),
    );
    assert_eq!(problems(&unnamed, &cases, &file, false), [""; 0]);
    // An empty list or object is a check, and has a home as a value has.
    let empty = format!(
        "empty\tjson\t{SIGNER}/extensions\tcase:holds:{CHOICE}/extensions\n\
         empty\tjson\t{SIGNER}/basic_constraints\tcase:holds:{CHOICE}/basic_constraints\n"
    );
    assert_eq!(
        problems(&format!("{whole}{empty}"), &cases, &file, false),
        [""; 0]
    );
    // A member has its home at the same place of the same lists and under
    // the same members, not where the last name alone is the same.
    let first = format!(
        "placed\tjson\t{SIGNER}/undecoded_extensions/0/oid\tcase:places:{CHOICE}/undecoded_extensions/0/oid\n"
    );
    let critical = format!(
        "placed\tjson\t{SIGNER}/key_usage/critical\tcase:places:{CHOICE}/key_usage/critical\n"
    );
    let both = format!("{whole}{first}{critical}");
    assert_eq!(problems(&both, &cases, &file, false), [""; 0]);
    for (from, to) in [
        (
            format!("case:places:{CHOICE}/undecoded_extensions/0/oid"),
            format!("case:places:{CHOICE}/undecoded_extensions/1/oid"),
        ),
        (
            format!("case:places:{CHOICE}/key_usage/critical"),
            format!("case:places:{CHOICE}/extended_key_usage/critical"),
        ),
    ] {
        assert!(both.contains(&from), "{from}");
        let found = problems(&both.replace(&from, &to), &cases, &file, false);
        assert!(
            matches!(&found[..], [one] if one.contains(&format!("the home `{to}` of "))
                && one.ends_with("is no `parse` case that makes the check and no test function")),
            "{to}: {found:?}"
        );
    }
    // The cases the table does not name are the recount's.
    const LISTED: &str = "/results/0/signatures/0/crls/0/signature_algorithm";
    assert_eq!(
        problems(&whole, &cases, &file, true),
        [
            format!("c: `json` at {LISTED} has no row"),
            format!("empty: `json` at {SIGNER}/basic_constraints has no row"),
            format!("empty: `json` at {SIGNER}/extensions has no row"),
            format!("fragment: `contains` at {LISTED_VALUE} has no row"),
            format!("other: `json` at {SIGNER}/version has no row"),
            format!("placed: `json` at {SIGNER}/key_usage/critical has no row"),
            format!("placed: `json` at {SIGNER}/undecoded_extensions/0/oid has no row"),
        ]
    );
    assert_eq!(
        problems(&format!("{head}{version}{issuer}"), &cases, &file, false),
        [format!(
            "v: `json_absent` at {SIGNER}/key_usage/critical has no row"
        )]
    );
    assert_eq!(
        problems(&format!("{whole}{version}"), &cases, &file, false),
        [format!("v: `json` at {SIGNER}/version has two rows")]
    );
    // A home that is a `verify` case, a case that is not there, a `parse`
    // case on another file or of another certificate (for a member of it
    // and for a member of that member), one that asserts another value,
    // the member of a CRL, another fragment, the fragment as a whole value,
    // another member or nothing there; an absence of the member that holds
    // the check's, of the member of a certificate the case does not say it
    // of, or of members next to it alone; a home with no pointer; a
    // function that is not there, that does not start its line, that
    // takes arguments, or whose file is not there; and a home of neither
    // form.
    for (from, to) in [
        (
            format!("case:p:{CHOICE}/version"),
            format!("case:v:{SIGNER}/version"),
        ),
        (
            format!("case:p:{CHOICE}/version"),
            format!("case:r:{CHOICE}/version"),
        ),
        (
            format!("case:p:{CHOICE}/version"),
            format!("case:file:{CHOICE}/version"),
        ),
        (
            format!("case:p:{CHOICE}/version"),
            format!("case:twin:{CHOICE}/version"),
        ),
        (
            format!("case:p:{CHOICE}/key_usage/critical"),
            format!("case:twin:{CHOICE}/key_usage/critical"),
        ),
        (
            format!("case:p:{CHOICE}/version"),
            format!("case:q:{CHOICE}/version"),
        ),
        (
            format!("case:p:{CHOICE}/version"),
            "case:listed:/results/0/signatures/0/crls/0/version".to_owned(),
        ),
        (
            format!("case:p:{CHOICE}/issuer/display"),
            format!("case:q:{CHOICE}/issuer/display"),
        ),
        (
            format!("case:p:{CHOICE}/issuer/display"),
            format!("case:kind:{CHOICE}/issuer/display"),
        ),
        (
            format!("case:p:{CHOICE}/version"),
            format!("case:p:{CHOICE}/not_after"),
        ),
        (
            format!("case:p:{CHOICE}/version"),
            format!("case:p:{CHOICE}/key_usage/critical"),
        ),
        (
            format!("case:p:{CHOICE}/version"),
            format!("case:p:{CHOICE}/not_before"),
        ),
        (
            format!("case:p:{CHOICE}/key_usage/critical"),
            format!("case:p:{CHOICE}/key_usage"),
        ),
        (
            format!("case:p:{CHOICE}/key_usage/critical"),
            "case:p:/results/0/signatures/0/certificate_choices/0/certificate/key_usage/critical"
                .to_owned(),
        ),
        (
            format!("case:p:{CHOICE}/key_usage/critical"),
            format!("case:near:{CHOICE}/key_usage/critical"),
        ),
        (format!("case:p:{CHOICE}/version"), "case:p".to_owned()),
        (
            format!("case:p:{CHOICE}/key_usage/critical"),
            "test:tests/t.rs::read".to_owned(),
        ),
        (
            format!("case:p:{CHOICE}/key_usage/critical"),
            "test:tests/u.rs::reads".to_owned(),
        ),
        (
            format!("case:p:{CHOICE}/key_usage/critical"),
            "test:tests/t.rs::inner".to_owned(),
        ),
        (
            format!("case:p:{CHOICE}/key_usage/critical"),
            "test:tests/t.rs::noted".to_owned(),
        ),
        (
            format!("case:p:{CHOICE}/key_usage/critical"),
            "test:tests/t.rs::takes".to_owned(),
        ),
        (
            format!("case:p:{CHOICE}/key_usage/critical"),
            "tests/t.rs::reads".to_owned(),
        ),
    ] {
        assert!(whole.contains(&from), "{from}");
        let found = problems(&whole.replace(&from, &to), &cases, &file, false);
        assert!(
            matches!(&found[..], [one] if one.contains(&format!("the home `{to}` of "))
                && one.ends_with("is no `parse` case that makes the check and no test function")),
            "{to}: {found:?}"
        );
    }
    // A member of a CRL with the same member of a certificate as its home,
    // and a check of a case that names no file with a `parse` case that
    // names none: the two are not known to read one file.
    for (row, to) in [
        (
            format!("c\tjson\t{LISTED}\tcase:p:{CHOICE}/signature_algorithm\n"),
            format!("case:p:{CHOICE}/signature_algorithm"),
        ),
        (
            format!("other\tjson\t{SIGNER}/version\tcase:none:{CHOICE}/version\n"),
            format!("case:none:{CHOICE}/version"),
        ),
    ] {
        let found = problems(&format!("{whole}{row}"), &cases, &file, false);
        assert!(
            matches!(&found[..], [one] if one.contains(&format!("the home `{to}` of "))
                && one.ends_with("is no `parse` case that makes the check and no test function")),
            "{to}: {found:?}"
        );
    }
    // A pointer the case does not assert, a kind it does not assert it by,
    // a member the rule does not count, and a case that is not there.
    for row in [
        format!("v\tjson\t{SIGNER}/not_after\ttest:tests/t.rs::reads\n"),
        format!("v\tjson_absent\t{SIGNER}/version\ttest:tests/t.rs::reads\n"),
        format!("v\tjson\t{SIGNER}/sha256\ttest:tests/t.rs::reads\n"),
        format!("w\tjson\t{SIGNER}/version\ttest:tests/t.rs::reads\n"),
    ] {
        let found = problems(&format!("{whole}{row}"), &cases, &file, false);
        assert!(
            matches!(&found[..], [one] if one.ends_with("is not a counted check of a `verify` case")),
            "{row}: {found:?}"
        );
    }
    assert_eq!(
        problems("case\tpointer\n", &cases, &file, false),
        ["the table's first line is not `case`, `kind`, `pointer`, `home`"]
    );
    assert_eq!(
        problems(&format!("{head}v\tjson\n"), &cases, &file, false),
        ["line 2 has not four fields"]
    );
    assert_eq!(
        problems(
            &format!("{head}v\tjson\t{SIGNER}/version\ttest:tests/t.rs::reads\tmore\n"),
            &cases,
            &file,
            false
        ),
        ["line 2 has not four fields"]
    );
}
