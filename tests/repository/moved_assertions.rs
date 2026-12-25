//! The table `tests/moved-assertions.tsv`: one row for each assertion that
//! left a `verify` case when the result of `rssig verify` became the answer
//! of `schema_version` 2, with the case or the Rust test that makes it, or
//! the reason nothing has to (docs/testing.md, "Assertions that left a
//! case"). A row's kind is the member of `expect` that held the assertion
//! (`json`, `json_absent`, `contains`), or `length` for the length a list was
//! asserted at; its pointer is into the result the case asserted, which is
//! not the answer's layout. A home is `case:<id>:<pointer>`, a case and where
//! it makes the assertion; `test:<file>::<function>`, a Rust test; or
//! `reason:<name>`, one of [`REASONS`]. A row whose home is [`LIBRARY`] has a
//! fifth field, the value the case asserted, which that test asserts of the
//! library's result. The test here holds each row to an assertion that is
//! gone from its case and to a home that is there. No `verify` case asserts
//! under a `trust/chain`: one that does fails here, and is written against
//! `path`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::tasks::{read, root};

const TABLE: &str = "tests/moved-assertions.tsv";
const HEADER: &str = "case\tkind\tpointer\thome\tvalue";

/// The test that asserts, of the library's result, what a row's fifth field
/// holds.
const LIBRARY: &str = "test:engine/tests/result_members.rs::\
                       the_library_gives_what_a_case_asserted_of_a_member_the_answer_leaves_out";

/// Why an assertion needs no home, by the name a row gives, with the last
/// token of the pointers it is a reason for.
const REASONS: [(&str, &str); 1] = [
    // A CRL of a result had one role, `supplied`: every CRL of the store
    // (TRUST-006). The answer names a CRL by its SHA-256 alone.
    ("one-role", "role"),
];

/// A row: case, kind, pointer, home, and the value where it has one.
type Row = (String, String, String, String, Option<String>);

/// Whether `token` is an index into a list.
fn index(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit())
}

/// The rows of the table, or what is wrong with its form.
fn rows(table: &str) -> Result<Vec<Row>, String> {
    let mut lines = table.lines();
    if lines.next() != Some(HEADER) {
        return Err(
            "the table's first line is not `case`, `kind`, `pointer`, `home`, `value`".into(),
        );
    }
    lines
        .enumerate()
        .map(|(number, line)| {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields[..] {
                [case, kind, pointer, home] | [case, kind, pointer, home, _] => Ok((
                    case.to_owned(),
                    kind.to_owned(),
                    pointer.to_owned(),
                    home.to_owned(),
                    fields.get(4).map(|value| (*value).to_owned()),
                )),
                _ => Err(format!("line {} has not four fields or five", number + 2)),
            }
        })
        .collect()
}

/// Whether `case` makes an assertion of this kind at `pointer`. For `json`
/// and `length`, anything the expected document holds there counts.
fn holds(case: &Value, kind: &str, pointer: &str) -> bool {
    let expect = &case["expect"];
    let listed = |member: &str| {
        expect[member]
            .as_array()
            .is_some_and(|all| all.iter().any(|p| p == pointer))
    };
    match kind {
        "json" | "length" => expect["json"].pointer(pointer).is_some(),
        "json_absent" => listed("json_absent"),
        "contains" => expect["contains"].get(pointer).is_some(),
        _ => false,
    }
}

/// For an assertion at `pointer`, under a `trust/chain`, of a member `path`
/// gives (the list, an element, a certificate's `sha256` or its subject):
/// the list of signatures the chain's signature is in, and what follows the
/// signature's index in the home. Nothing for a decoded field, whose home is
/// a `parse` case or a Rust test.
fn in_path(pointer: &str) -> Option<(String, String)> {
    let (owner, rest) = pointer.split_once("/trust/chain")?;
    let tokens: Vec<&str> = rest.split('/').skip(1).collect();
    let member = match tokens.as_slice() {
        [] => String::new(),
        [n] if index(n) => format!("/{n}"),
        [n, "sha256"] if index(n) => format!("/{n}/sha256"),
        [n, "subject", "display"] | [n, "subject", "common_names", ..] if index(n) => {
            format!("/{n}/subject")
        }
        _ => return None,
    };
    let (signature, timestamp) = match owner.strip_suffix("/timestamp_verification") {
        Some(signature) => (signature, "/timestamp"),
        None => (owner, ""),
    };
    let (signatures, number) = signature.rsplit_once('/')?;
    (index(number) && signatures.ends_with("/signatures"))
        .then(|| (signatures.to_owned(), format!("{timestamp}/path{member}")))
}

/// Whether `home` is `at` of `case`: under `signatures`, the same member of
/// some signature's `path`. The index may differ from the pointer's, since
/// the answer lists the signatures that failed among those that verified.
fn is_in_path(home: &str, case: &str, at: &(String, String)) -> bool {
    let (signatures, member) = at;
    home.strip_prefix(&format!("case:{case}:{signatures}/"))
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(number, rest)| index(number) && format!("/{rest}") == *member)
}

/// Each assertion a `verify` case makes at or under a `trust/chain`, as
/// `<case>: <kind> at <pointer>`.
fn under_a_chain(cases: &Value) -> Vec<String> {
    const CHAIN: &str = "/trust/chain";
    fn chains(value: &Value, at: &str, found: &mut Vec<String>) {
        if at.ends_with(CHAIN) {
            return found.push(at.to_owned());
        }
        match value {
            Value::Object(members) => members
                .iter()
                .for_each(|(name, member)| chains(member, &format!("{at}/{name}"), found)),
            Value::Array(elements) => elements
                .iter()
                .enumerate()
                .for_each(|(n, element)| chains(element, &format!("{at}/{n}"), found)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    for case in cases["cases"].as_array().unwrap() {
        if case["command"][0] != "verify" {
            continue;
        }
        let (id, expect) = (case["id"].as_str().unwrap(), &case["expect"]);
        let mut pointers = Vec::new();
        chains(&expect["json"], "", &mut pointers);
        found.extend(pointers.iter().map(|at| format!("{id}: json at {at}")));
        let absent = expect["json_absent"].as_array().into_iter().flatten();
        let absent = absent
            .filter_map(Value::as_str)
            .map(|at| ("json_absent", at));
        let contains = expect["contains"].as_object().into_iter().flatten();
        let contains = contains.map(|(at, _)| ("contains", at.as_str()));
        for (kind, at) in absent.chain(contains) {
            if at.contains(&format!("{CHAIN}/")) || at.ends_with(CHAIN) {
                found.push(format!("{id}: {kind} at {at}"));
            }
        }
    }
    found
}

/// What is wrong with the table, given the case list and a reader of the
/// tree's files.
fn problems(table: &str, cases: &Value, file: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let rows = match rows(table) {
        Ok(rows) => rows,
        Err(problem) => return vec![problem],
    };
    let by_id: BTreeMap<&str, &Value> = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["id"].as_str().unwrap(), c))
        .collect();
    let mut found = Vec::new();
    let mut listed = BTreeSet::new();
    for (case, kind, pointer, home, value) in &rows {
        if !["json", "json_absent", "contains", "length"].contains(&kind.as_str()) {
            found.push(format!("{case}: `{kind}` is no kind of assertion"));
            continue;
        }
        if !listed.insert((case, kind, pointer)) {
            found.push(format!("{case}: `{kind}` at {pointer} has two rows"));
        }
        match by_id.get(case.as_str()) {
            Some(verify) if verify["command"][0] == "verify" => {
                if holds(verify, kind, pointer) {
                    found.push(format!(
                        "{case}: the case still asserts `{kind}` at {pointer}"
                    ));
                }
            }
            _ => found.push(format!("{case}: no `verify` case has this name")),
        }
        let there =
            if let Some((id, at)) = home.strip_prefix("case:").and_then(|h| h.split_once(':')) {
                by_id.get(id).is_some_and(|made| holds(made, kind, at))
            } else if let Some((path, function)) =
                home.strip_prefix("test:").and_then(|h| h.split_once("::"))
            {
                file(path).is_some_and(|text| text.contains(&format!("\nfn {function}() {{")))
            } else if let Some(name) = home.strip_prefix("reason:") {
                REASONS.iter().any(|(reason, member)| {
                    *reason == name && pointer.rsplit_once('/').is_some_and(|(_, m)| m == *member)
                })
            } else {
                false
            };
        if !there {
            found.push(format!(
                "{case}: the home `{home}` of {pointer} is no case that asserts there, no test \
                 function and no reason for such a member"
            ));
        }
        // The library test reads the value; an absence has none.
        let needs_value = home == LIBRARY && kind != "json_absent";
        match value {
            Some(text) if needs_value => {
                if serde_json::from_str::<Value>(text).is_err() {
                    found.push(format!("{case}: the value of {pointer} is not JSON"));
                }
            }
            None if !needs_value => {}
            Some(_) => found.push(format!(
                "{case}: {pointer} has a value, which only an assertion the library test makes has"
            )),
            None => found.push(format!(
                "{case}: {pointer} has no value for the library test"
            )),
        }
        if let Some(at) = in_path(pointer)
            && !is_in_path(home, case, &at)
        {
            found.push(format!(
                "{case}: the home of {pointer} is not {}/<n>{} of the same case",
                at.0, at.1
            ));
        }
    }
    found
}

/// Every assertion about a `trust.chain` is made of `path` (CLI-T021), and
/// the answer has no `trust.chain` (LIMIT-T043): a case written against the
/// chain would assert a member nothing writes.
#[test]
fn no_verify_case_asserts_under_a_chain() {
    let cases: Value = serde_json::from_str(&read("tests/cases.json")).unwrap();
    let found = under_a_chain(&cases);
    assert!(
        found.is_empty(),
        "a `verify` case asserts a path by `path` (its certificates by `sha256` and `subject`), \
         and a decoded field in a `parse` case or a Rust test \
         (docs/testing.md, \"Assertions that left a case\"):\n{}",
        found.join("\n")
    );
}

#[test]
fn every_row_names_an_assertion_that_left_its_case_and_a_home_that_is_there() {
    let top = root();
    let cases: Value = serde_json::from_str(&read("tests/cases.json")).unwrap();
    let found = problems(&read(TABLE), &cases, &|path| {
        std::fs::read_to_string(top.join(path)).ok()
    });
    assert!(
        found.is_empty(),
        "{TABLE}:\n{}\nA change that renames a case or a test a row names renames it in the row; \
         one that moves an assertion again gives the row its new home \
         (docs/testing.md, \"Assertions that left a case\").",
        found.join("\n")
    );
}

#[test]
fn a_row_is_wrong_when_its_assertion_is_still_made_or_its_home_is_not_there() {
    const SIGNER: &str = "/results/0/signatures/0";
    let cases = serde_json::json!({"cases": [
        {"id": "v", "command": ["verify"], "expect": {
            "json": {"results": [{"signatures": [{
                "path": [{"sha256": "aa", "subject": "CN=a"}, {}],
                "timestamp": {"path": [{"sha256": "bb"}]}}, {
                "path": [{"sha256": "cc"}]}]}]},
            "json_absent": [format!("{SIGNER}/certificate/key_usage")],
            "contains": {format!("{SIGNER}/path/0/subject"): "CN="}}},
        // A case that still asserts under `trust/chain`.
        {"id": "still", "command": ["verify"], "expect": {
            "json": {"results": [{"signatures": [{
                "trust": {"chain": [{"sha256": "aa"}, {}]}, "path": [{"sha256": "aa"}, {}]}]}]},
            "json_absent": [format!("{SIGNER}/trust/chain/1/key_usage")],
            "contains": {format!("{SIGNER}/trust/chain/0/issuer/display"): "CN="}}},
        {"id": "p", "command": ["parse"], "expect": {
            "json": {"results": [{"certificate": {"version": 3, "rdns": [[{}]]}}]},
            "json_absent": ["/results/0/certificate/key_usage"],
            "contains": {"/results/0/certificate/issuer/display": "CN="}}},
    ]});
    let (library, function) = LIBRARY["test:".len()..].split_once("::").unwrap();
    let file = |path: &str| match path {
        "tests/a.rs" => Some("\nfn reads() {\n}\n".to_owned()),
        _ if path == library => Some(format!("\nfn {function}() {{\n}}\n")),
        _ => None,
    };
    let chain = format!("{SIGNER}/trust/chain");
    let path = format!("{SIGNER}/path");
    // Only the case that still asserts there is found, once for each kind;
    // a `parse` case is not read.
    assert_eq!(
        under_a_chain(&cases),
        [
            format!("still: json at {chain}"),
            format!("still: json_absent at {chain}/1/key_usage"),
            format!("still: contains at {chain}/0/issuer/display"),
        ]
    );
    let check = |row: &[&str]| {
        let table = format!("{HEADER}\n{}\n", row.join("\t"));
        problems(&table, &cases, &file)
    };
    let role = "/results/0/crls/0/role";
    let eku = format!("{SIGNER}/trust/required_eku/oid");
    let right: [&[&str]; 16] = [
        // A reason, for the member it is a reason for.
        &["v", "json", role, "reason:one-role"],
        // What the library test asserts, with its value; an absence has none.
        &["v", "json", &eku, LIBRARY, "\"1.2.3\""],
        &["v", "length", &format!("{SIGNER}/crls"), LIBRARY, "2"],
        &[
            "v",
            "json_absent",
            &format!("{SIGNER}/trust/required_eku/name"),
            LIBRARY,
        ],
        // A chain's member in the path of another signature of the list.
        &[
            "v",
            "json",
            &format!("{chain}/0/sha256"),
            "case:v:/results/0/signatures/1/path/0/sha256",
        ],
        &["v", "length", &chain, &format!("case:v:{path}")],
        &[
            "v",
            "json",
            &format!("{chain}/1"),
            &format!("case:v:{path}/1"),
        ],
        &[
            "v",
            "json",
            &format!("{chain}/0/sha256"),
            &format!("case:v:{path}/0/sha256"),
        ],
        &[
            "v",
            "json",
            &format!("{chain}/0/subject/display"),
            &format!("case:v:{path}/0/subject"),
        ],
        &[
            "v",
            "json",
            &format!("{chain}/0/subject/common_names/0"),
            &format!("case:v:{path}/0/subject"),
        ],
        &[
            "v",
            "length",
            &format!("{chain}/0/subject/common_names"),
            &format!("case:v:{path}/0/subject"),
        ],
        &[
            "v",
            "json",
            &format!("{SIGNER}/timestamp_verification/trust/chain/0/sha256"),
            &format!("case:v:{SIGNER}/timestamp/path/0/sha256"),
        ],
        // A decoded field: a `parse` case's assertion of the row's kind, or
        // a test function.
        &[
            "v",
            "json",
            &format!("{chain}/0/version"),
            "case:p:/results/0/certificate/version",
        ],
        &[
            "v",
            "length",
            &format!("{chain}/0/subject/rdns"),
            "case:p:/results/0/certificate/rdns",
        ],
        &[
            "v",
            "json_absent",
            &format!("{chain}/1/key_usage"),
            "case:p:/results/0/certificate/key_usage",
        ],
        &[
            "v",
            "contains",
            &format!("{chain}/0/issuer/display"),
            "test:tests/a.rs::reads",
        ],
    ];
    for row in right {
        assert_eq!(check(row), Vec::<String>::new(), "{row:?}");
    }
    let two = format!("{HEADER}\n{0}\n{0}\n", right[5].join("\t"));
    assert_eq!(problems(&two, &cases, &file).len(), 1, "a row twice");
    let wrong: [&[&str]; 25] = [
        // No such reason, and a reason for another member.
        &["v", "json", role, "reason:none"],
        &["v", "json", "/results/0/crls/0/sha256", "reason:one-role"],
        // The library test's row without a value, with one that is no
        // JSON, and an absence with one; a value for another home.
        &["v", "json", &eku, LIBRARY],
        &["v", "json", &eku, LIBRARY, "1.2.3"],
        &["v", "json_absent", &eku, LIBRARY, "1"],
        &["v", "json", role, "reason:one-role", "\"supplied\""],
        // A signer's chain in a timestamp's path, and the reverse.
        &[
            "v",
            "json",
            &format!("{chain}/0/sha256"),
            &format!("case:v:{SIGNER}/timestamp/path/0/sha256"),
        ],
        &[
            "v",
            "json",
            &format!("{SIGNER}/timestamp_verification/trust/chain/0/sha256"),
            &format!("case:v:{path}/0/sha256"),
        ],
        // The case still makes the assertion, by each kind.
        &["still", "length", &chain, &format!("case:still:{path}")],
        &[
            "still",
            "json",
            &format!("{chain}/0/sha256"),
            &format!("case:still:{path}/0/sha256"),
        ],
        &[
            "still",
            "json",
            &format!("{chain}/1"),
            &format!("case:still:{path}/1"),
        ],
        &[
            "still",
            "json_absent",
            &format!("{chain}/1/key_usage"),
            "case:p:/results/0/certificate/key_usage",
        ],
        &[
            "still",
            "contains",
            &format!("{chain}/0/issuer/display"),
            "case:p:/results/0/certificate/issuer/display",
        ],
        // No such case, and a case that is not a `verify` case.
        &[
            "gone",
            "json",
            &format!("{chain}/0/version"),
            "test:tests/a.rs::reads",
        ],
        &[
            "p",
            "json",
            &format!("{chain}/0/version"),
            "test:tests/a.rs::reads",
        ],
        // The home is not there: no such case, nothing at the pointer,
        // an assertion of another kind, no such file, no such function, and
        // a home of neither form.
        &[
            "v",
            "json",
            &format!("{chain}/0/version"),
            "case:gone:/results/0/certificate/version",
        ],
        &[
            "v",
            "json",
            &format!("{chain}/0/version"),
            "case:p:/results/0/certificate/not_after",
        ],
        &[
            "v",
            "json_absent",
            &format!("{chain}/0/version"),
            "case:p:/results/0/certificate/version",
        ],
        &[
            "v",
            "json",
            &format!("{chain}/0/version"),
            "test:tests/b.rs::reads",
        ],
        &[
            "v",
            "json",
            &format!("{chain}/0/version"),
            "test:tests/a.rs::read",
        ],
        &["v", "json", &format!("{chain}/0/version"), "a Rust test"],
        // What `path` gives has its home in `path` of the same case, at the
        // same place.
        &[
            "v",
            "json",
            &format!("{chain}/0/sha256"),
            "test:tests/a.rs::reads",
        ],
        &[
            "v",
            "json",
            &format!("{chain}/1/sha256"),
            &format!("case:v:{path}/0/sha256"),
        ],
        &[
            "v",
            "json",
            &format!("{chain}/0/sha256"),
            &format!("case:still:{path}/0/sha256"),
        ],
        // No kind of assertion.
        &[
            "v",
            "value",
            &format!("{chain}/0/version"),
            "test:tests/a.rs::reads",
        ],
    ];
    for row in wrong {
        assert_eq!(check(row).len(), 1, "{row:?}: {:?}", check(row));
    }
    let short = format!("{HEADER}\nv\tjson\n");
    assert_eq!(problems(&short, &cases, &file).len(), 1, "a short row");
    let long = format!("{HEADER}\nv\tjson\t{eku}\t{LIBRARY}\t1\t2\n");
    assert_eq!(problems(&long, &cases, &file).len(), 1, "a long row");
    assert_eq!(problems("", &cases, &file).len(), 1, "no header");
}

#[test]
fn only_what_path_gives_of_a_chain_has_its_home_there() {
    const LIST: &str = "/r/signatures";
    for (pointer, home) in [
        ("/r/signatures/0/trust/chain", Some("/path")),
        ("/r/signatures/0/trust/chain/2", Some("/path/2")),
        (
            "/r/signatures/0/trust/chain/2/sha256",
            Some("/path/2/sha256"),
        ),
        (
            "/r/signatures/0/trust/chain/2/subject/display",
            Some("/path/2/subject"),
        ),
        (
            "/r/signatures/0/trust/chain/2/subject/common_names",
            Some("/path/2/subject"),
        ),
        (
            "/r/signatures/0/trust/chain/2/subject/common_names/0",
            Some("/path/2/subject"),
        ),
        (
            "/r/signatures/3/timestamp_verification/trust/chain/0/sha256",
            Some("/timestamp/path/0/sha256"),
        ),
        ("/r/signatures/0/trust/chain/2/subject/rdns/0/0/value", None),
        ("/r/signatures/0/trust/chain/2/subject", None),
        ("/r/signatures/0/trust/chain/2/issuer/display", None),
        ("/r/signatures/0/trust/chain/2/not_after", None),
        ("/r/signatures/0/trust/chain/x/sha256", None),
        ("/r/signatures/0/trust/chain/x", None),
        ("/r/signatures/0/trust/chain/", None),
        ("/r/signatures/0/trust/chain/x/subject/display", None),
        ("/r/signatures/0/trust/chain/2/sha256/0", None),
        ("/r/signatures/0/trust/chain/2/subject/display/0", None),
        ("/r/signatures/0/trust/chain/2/issuer/common_names", None),
        ("/r/signatures/0/trust/revocation/status", None),
        ("/r/signatures/0/certificate/sha256", None),
        // No signature of a list owns the chain.
        ("/r/trust/chain/0/sha256", None),
        ("/r/signatures/x/trust/chain/0/sha256", None),
        ("/r/signatures//trust/chain/0/sha256", None),
        ("/r/nested/0/trust/chain/0/sha256", None),
    ] {
        let found = in_path(pointer);
        assert_eq!(
            found
                .as_ref()
                .map(|(list, member)| (list.as_str(), member.as_str())),
            home.map(|member| (LIST, member)),
            "{pointer}"
        );
    }
    let at = (LIST.to_owned(), "/path/2/sha256".to_owned());
    assert!(is_in_path("case:v:/r/signatures/0/path/2/sha256", "v", &at));
    assert!(is_in_path("case:v:/r/signatures/7/path/2/sha256", "v", &at));
    for home in [
        "case:w:/r/signatures/0/path/2/sha256",
        "case:v:/r/signatures/0/path/1/sha256",
        "case:v:/r/signatures/0/timestamp/path/2/sha256",
        "case:v:/r/signatures/x/path/2/sha256",
        "case:v:/q/signatures/0/path/2/sha256",
        "test:tests/a.rs::reads",
    ] {
        assert!(!is_in_path(home, "v", &at), "{home}");
    }
}
