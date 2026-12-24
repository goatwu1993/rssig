//! The table `tests/moved-assertions.tsv`: one row for each assertion a step
//! of the redesigned result took out of a `verify` case, with the case or
//! the Rust test that makes it now (`docs/tasks/limit-t043.md`, "The guard
//! for assertions"; CLI-T021 wrote the first rows, of the assertions under
//! `trust/chain`, and copied in those LIMIT-T053 took from under an error's
//! `details`, which merged first). A row's kind is the member of `expect` that held the
//! assertion (`json`, `json_absent`, `contains`), or `length` for the length
//! a list was asserted at. The test holds each row to an assertion that is
//! gone from its case and to a home that is there; that no assertion left
//! without a row is shown, for each step, by the script in the description
//! of the step's pull request, over the cases before and after. No `verify` case asserts under a
//! `trust/chain` any more: one added after the move fails here, and is
//! written against `path`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::decoded_field_homes::{index, rows};
use crate::tasks::{read, root};

const TABLE: &str = "tests/moved-assertions.tsv";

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

/// Where an assertion at `pointer`, under a `trust/chain`, has its home in
/// `path`, when it is of a member `path` gives: the list, an element, a
/// certificate's `sha256` or its subject. Nothing for a decoded field, whose
/// home is a `parse` case or a Rust test.
fn in_path(pointer: &str) -> Option<String> {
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
    Some(format!("{owner}/path{member}"))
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
    for (case, kind, pointer, home) in &rows {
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
            } else {
                false
            };
        if !there {
            found.push(format!(
                "{case}: the home `{home}` of {pointer} is no case that asserts there and no test function"
            ));
        }
        if let Some(at) = in_path(pointer)
            && *home != format!("case:{case}:{at}")
        {
            found.push(format!(
                "{case}: the home of {pointer} is not {at} of the same case"
            ));
        }
    }
    found
}

/// CLI-T021 moved every assertion about a `trust.chain` to `path`, and the
/// step that takes `trust.chain` out of a result (LIMIT-T043) removes none:
/// a case written since against the chain would leave with it.
#[test]
fn no_verify_case_asserts_under_a_chain() {
    let cases: Value = serde_json::from_str(&read("tests/cases.json")).unwrap();
    let found = under_a_chain(&cases);
    assert!(
        found.is_empty(),
        "a `verify` case asserts a path by `path` (its certificates by `sha256` and `subject`), \
         and a decoded field in a `parse` case or a Rust test \
         (docs/tasks/limit-t043.md, \"The guard for assertions\"):\n{}",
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
         (docs/tasks/limit-t043.md, \"The guard for assertions\").",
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
                "timestamp_verification": {"path": [{"sha256": "bb"}]}}]}]},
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
    let file = |path: &str| (path == "tests/a.rs").then(|| "\nfn reads() {\n}\n".to_owned());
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
        let table = format!("case\tkind\tpointer\thome\n{}\n", row.join("\t"));
        problems(&table, &cases, &file)
    };
    let right: [[&str; 4]; 11] = [
        ["v", "length", &chain, &format!("case:v:{path}")],
        [
            "v",
            "json",
            &format!("{chain}/1"),
            &format!("case:v:{path}/1"),
        ],
        [
            "v",
            "json",
            &format!("{chain}/0/sha256"),
            &format!("case:v:{path}/0/sha256"),
        ],
        [
            "v",
            "json",
            &format!("{chain}/0/subject/display"),
            &format!("case:v:{path}/0/subject"),
        ],
        [
            "v",
            "json",
            &format!("{chain}/0/subject/common_names/0"),
            &format!("case:v:{path}/0/subject"),
        ],
        [
            "v",
            "length",
            &format!("{chain}/0/subject/common_names"),
            &format!("case:v:{path}/0/subject"),
        ],
        [
            "v",
            "json",
            &format!("{SIGNER}/timestamp_verification/trust/chain/0/sha256"),
            &format!("case:v:{SIGNER}/timestamp_verification/path/0/sha256"),
        ],
        // A decoded field: a `parse` case's assertion of the row's kind, or
        // a test function.
        [
            "v",
            "json",
            &format!("{chain}/0/version"),
            "case:p:/results/0/certificate/version",
        ],
        [
            "v",
            "length",
            &format!("{chain}/0/subject/rdns"),
            "case:p:/results/0/certificate/rdns",
        ],
        [
            "v",
            "json_absent",
            &format!("{chain}/1/key_usage"),
            "case:p:/results/0/certificate/key_usage",
        ],
        [
            "v",
            "contains",
            &format!("{chain}/0/issuer/display"),
            "test:tests/a.rs::reads",
        ],
    ];
    for row in &right {
        assert_eq!(check(row), Vec::<String>::new(), "{row:?}");
    }
    let two = format!("case\tkind\tpointer\thome\n{0}\n{0}\n", right[0].join("\t"));
    assert_eq!(problems(&two, &cases, &file).len(), 1, "a row twice");
    let wrong: [[&str; 4]; 17] = [
        // The case still makes the assertion, by each kind.
        ["still", "length", &chain, &format!("case:still:{path}")],
        [
            "still",
            "json",
            &format!("{chain}/0/sha256"),
            &format!("case:still:{path}/0/sha256"),
        ],
        [
            "still",
            "json",
            &format!("{chain}/1"),
            &format!("case:still:{path}/1"),
        ],
        [
            "still",
            "json_absent",
            &format!("{chain}/1/key_usage"),
            "case:p:/results/0/certificate/key_usage",
        ],
        [
            "still",
            "contains",
            &format!("{chain}/0/issuer/display"),
            "case:p:/results/0/certificate/issuer/display",
        ],
        // No such case, and a case that is not a `verify` case.
        [
            "gone",
            "json",
            &format!("{chain}/0/version"),
            "test:tests/a.rs::reads",
        ],
        [
            "p",
            "json",
            &format!("{chain}/0/version"),
            "test:tests/a.rs::reads",
        ],
        // The home is not there: no such case, nothing at the pointer,
        // an assertion of another kind, no such file, no such function, and
        // a home of neither form.
        [
            "v",
            "json",
            &format!("{chain}/0/version"),
            "case:gone:/results/0/certificate/version",
        ],
        [
            "v",
            "json",
            &format!("{chain}/0/version"),
            "case:p:/results/0/certificate/not_after",
        ],
        [
            "v",
            "json_absent",
            &format!("{chain}/0/version"),
            "case:p:/results/0/certificate/version",
        ],
        [
            "v",
            "json",
            &format!("{chain}/0/version"),
            "test:tests/b.rs::reads",
        ],
        [
            "v",
            "json",
            &format!("{chain}/0/version"),
            "test:tests/a.rs::read",
        ],
        ["v", "json", &format!("{chain}/0/version"), "a Rust test"],
        // What `path` gives has its home in `path` of the same case, at the
        // same place.
        [
            "v",
            "json",
            &format!("{chain}/0/sha256"),
            "test:tests/a.rs::reads",
        ],
        [
            "v",
            "json",
            &format!("{chain}/1/sha256"),
            &format!("case:v:{path}/0/sha256"),
        ],
        [
            "v",
            "json",
            &format!("{chain}/0/sha256"),
            &format!("case:still:{path}/0/sha256"),
        ],
        // No kind of assertion.
        [
            "v",
            "value",
            &format!("{chain}/0/version"),
            "test:tests/a.rs::reads",
        ],
    ];
    for row in &wrong {
        assert_eq!(check(row).len(), 1, "{row:?}: {:?}", check(row));
    }
    let short = "case\tkind\tpointer\thome\nv\tjson\n";
    assert_eq!(problems(short, &cases, &file).len(), 1, "a short row");
    assert_eq!(problems("", &cases, &file).len(), 1, "no header");
}

#[test]
fn only_what_path_gives_of_a_chain_has_its_home_there() {
    for (pointer, home) in [
        ("/r/trust/chain", Some("/r/path")),
        ("/r/trust/chain/2", Some("/r/path/2")),
        ("/r/trust/chain/2/sha256", Some("/r/path/2/sha256")),
        (
            "/r/trust/chain/2/subject/display",
            Some("/r/path/2/subject"),
        ),
        (
            "/r/trust/chain/2/subject/common_names",
            Some("/r/path/2/subject"),
        ),
        (
            "/r/trust/chain/2/subject/common_names/0",
            Some("/r/path/2/subject"),
        ),
        ("/r/t/trust/chain/0/sha256", Some("/r/t/path/0/sha256")),
        ("/r/trust/chain/2/subject/rdns/0/0/value", None),
        ("/r/trust/chain/2/subject", None),
        ("/r/trust/chain/2/issuer/display", None),
        ("/r/trust/chain/2/not_after", None),
        ("/r/trust/chain/x/sha256", None),
        ("/r/trust/revocation/status", None),
        ("/r/certificate/sha256", None),
    ] {
        assert_eq!(in_path(pointer).as_deref(), home, "{pointer}");
    }
}
