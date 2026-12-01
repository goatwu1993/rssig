//! The verification states in `docs/compatibility.md` are what the CLI
//! writes (DOC-T006). The table is read from the document, so a changed
//! member and a changed table both fail here.
use rssig::cli;
use serde_json::Value;
use std::{ffi::OsString, path::Path};

/// The document, relative to the repository root.
const DOCUMENT: &str = "docs/compatibility.md";
/// The heading of the state table.
const STATES: &str = "## Verification states";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Run the CLI in-process with fixture names resolved, and return the one
/// JSON document it writes.
fn run(arguments: &[&str]) -> Value {
    let fixtures = root().join("tests/fixtures");
    let mut argv = vec![OsString::from("rssig")];
    argv.extend(
        arguments
            .iter()
            .map(|argument| match argument.strip_prefix("fixtures/") {
                Some(name) => fixtures.join(name).into_os_string(),
                None => OsString::from(argument),
            }),
    );
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = cli::run_with_writers(argv, &mut stdout, &mut stderr).unwrap();
    assert_eq!(exit, 0, "{}", String::from_utf8_lossy(&stdout));
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    serde_json::from_slice(&stdout).expect("exactly one JSON document")
}

/// The fixture each verify column of the table is the output for.
const VERIFIED: &str = "fixtures/good-appx-catalog.msix";
/// The fixture the parse-only column is the output for.
const PARSED: &str = "fixtures/good-pe64.exe";
/// A primary signature and a nested one with an RFC 3161 timestamp, which
/// verify in every mode: the signature rows of the table must hold for each
/// signature and each timestamp in it too.
const SIGNATURES: &str = "fixtures/time-nested-expired-timestamped.exe";
/// The prefix of the table's rows that describe one signature.
const SIGNATURE_ROW: &str = "/results/0/signatures/0";

/// The command for `state`, a column of the table, on `input`.
fn command<'a>(state: &str, input: &'a str) -> Vec<&'a str> {
    let roots = ["--no-system-roots", "--roots", "fixtures/root.der"];
    let mode: Vec<&str> = match state {
        "parse-only" => return vec!["parse", input],
        "integrity-only" => vec!["--integrity-only"],
        "revocation-disabled" => [&roots[..], &["--no-revocation"]].concat(),
        "trusted" => [&roots[..], &["--crl", "fixtures/good.crl"]].concat(),
        other => panic!("{DOCUMENT} names a state with no command: {other}"),
    };
    let mut command = vec!["verify", "--time", "1800000000"];
    command.extend(mode);
    command.push(input);
    command
}

/// The cells of the table rows after `heading`: the header first.
fn table(document: &str, heading: &str) -> Vec<Vec<String>> {
    let mut lines = document.lines().skip_while(|line| *line != heading);
    assert!(lines.next().is_some(), "{DOCUMENT} has no `{heading}`");
    let rows: Vec<&str> = lines
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .collect();
    rows.iter()
        .enumerate()
        .filter(|(at, _)| *at != 1)
        .map(|(_, line)| {
            line.trim_matches('|')
                .split('|')
                .map(|cell| cell.trim().to_owned())
                .collect()
        })
        .collect()
}

/// Whether `value` is what `cell` says: `absent` (absent or `null`, reading
/// convention 2), `present` (neither), or a backticked JSON value.
fn matches(cell: &str, value: Option<&Value>) -> bool {
    let value = value.filter(|v| !v.is_null());
    match cell {
        "absent" => value.is_none(),
        "present" => value.is_some(),
        _ => {
            let literal = cell
                .strip_prefix('`')
                .and_then(|c| c.strip_suffix('`'))
                .unwrap_or_else(|| panic!("a state cell is absent, present or `json`: {cell}"));
            let expected: Value = serde_json::from_str(literal).unwrap();
            value == Some(&expected)
        }
    }
}

#[test]
fn the_documented_verification_states_match_the_output() {
    let document = std::fs::read_to_string(root().join(DOCUMENT)).unwrap();
    let rows = table(&document, STATES);
    let states = &rows[0][1..];
    assert_eq!(
        states,
        [
            "parse-only",
            "integrity-only",
            "revocation-disabled",
            "trusted"
        ],
        "the table has one column per state"
    );
    assert!(rows.len() > 5, "the table has its rows");
    let mut problems = Vec::new();
    let mut check = |state: &str, pointer: &str, cell: &str, value: Option<&Value>| {
        if !matches(cell, value) {
            problems.push(format!(
                "{state} {pointer}: documented {cell}, got {value:?}"
            ));
        }
    };
    for (column, state) in states.iter().enumerate() {
        let input = if *state == "parse-only" {
            PARSED
        } else {
            VERIFIED
        };
        let output = run(&command(state, input));
        for row in &rows[1..] {
            let pointer = row[0].trim_matches('`');
            check(state, pointer, &row[column + 1], output.pointer(pointer));
        }
        // Every signature shows the state, and every timestamp its trust.
        // `parse` reports no state per signature: it lists nested ones under
        // `inspection`, and every row it would check here is absent.
        if *state == "parse-only" {
            continue;
        }
        let output = run(&command(state, SIGNATURES));
        let signatures = output["results"][0]["signatures"].as_array().unwrap();
        assert!(signatures.len() > 1, "{SIGNATURES} has a nested signature");
        let timestamped = signatures
            .iter()
            .filter(|s| {
                s.get("timestamp_verification")
                    .is_some_and(|t| !t.is_null())
            })
            .count();
        assert!(timestamped > 0, "{SIGNATURES} has a timestamp");
        for row in &rows[1..] {
            let pointer = row[0].trim_matches('`');
            let Some(member) = pointer.strip_prefix(SIGNATURE_ROW) else {
                continue;
            };
            for (at, signature) in signatures.iter().enumerate() {
                let here = format!("{SIGNATURES} signature {at} {member}");
                check(state, &here, &row[column + 1], signature.pointer(member));
                // A signature without a timestamp has none to check.
                let timestamp = signature
                    .get("timestamp_verification")
                    .filter(|t| !t.is_null());
                if let (true, Some(timestamp)) = (member.starts_with("/trust"), timestamp) {
                    let here = format!("{SIGNATURES} signature {at} timestamp {member}");
                    check(state, &here, &row[column + 1], timestamp.pointer(member));
                }
            }
        }
    }
    assert_eq!(problems, Vec::<String>::new());
}

/// A cell matches only its own value, and `absent` takes `null` too.
#[test]
fn a_state_cell_matches_only_its_value() {
    let null = Value::Null;
    let yes = Value::Bool(true);
    assert!(matches("absent", None) && matches("absent", Some(&null)));
    assert!(!matches("absent", Some(&yes)) && !matches("present", Some(&null)));
    assert!(matches("present", Some(&yes)) && matches("`true`", Some(&yes)));
    assert!(!matches("`false`", Some(&yes)) && !matches("`true`", None));
    assert!(matches("`\"good\"`", Some(&Value::from("good"))));
}
