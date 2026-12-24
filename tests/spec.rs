//! Load the portable CLI specification with Serde and exercise the CLI library.
#[path = "common/crosscheck.rs"]
mod crosscheck;
#[path = "common/spec_suite.rs"]
mod spec_suite;

use rssig::cli;
use serde::Serialize;
use serde_json::Value;
use spec_suite::{Argument, Case, Suite};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ffi::OsString,
    path::{Path, PathBuf},
};

/// The starts a "Decided by" may have: the forms docs/decisions.md, "Entry
/// format", lists.
const DECIDERS: [&str; 14] = [
    "owner, ",
    "owner (",
    "Microsoft documents",
    "references agree",
    "OpenSSL followed",
    "BoringSSL followed",
    "Bouncy Castle followed",
    "osslsigncode followed",
    "jsign followed",
    "relic followed",
    "written argument",
    "written choice",
    "review fix, PR #",
    "\u{2014}",
];

/// The clauses of a "Decided by": it is split at each `;` outside brackets,
/// quotation marks and code.
fn clauses(by: &str) -> Vec<&str> {
    let (mut depth, mut quoted, mut code, mut from) = (0_i32, false, false, 0);
    let mut found = Vec::new();
    for (at, c) in by.char_indices() {
        match c {
            '`' => code = !code,
            '"' if !code => quoted = !quoted,
            '(' if !code && !quoted => depth += 1,
            // One that closes nothing, as after a list's letter, joins no
            // later clauses.
            ')' if !code && !quoted => depth = (depth - 1).max(0),
            ';' if !code && !quoted && depth == 0 => {
                found.push(&by[from..at]);
                from = at + 1;
            }
            _ => {}
        }
    }
    found.push(&by[from..]);
    found
}

/// What is wrong with the form of a "Decided by": it starts with none of
/// [`DECIDERS`], or an owner's answer it names (`owner, ` or `owner (`) has
/// no `PR #N` after it in its clause, before the clause's next answer.
fn decided_by_problem(by: &str) -> Option<String> {
    if !DECIDERS.iter().any(|start| by.starts_with(start)) {
        return Some(format!(
            "starts with no form the entry format lists: {by:?}"
        ));
    }
    let numbered = |text: &str| {
        text.match_indices("PR #")
            .any(|(at, pr)| text[at + pr.len()..].starts_with(|c: char| c.is_ascii_digit()))
    };
    clauses(by).into_iter().find_map(|clause| {
        let answers: Vec<(usize, usize)> = clause
            .match_indices("owner")
            .map(|(at, word)| (at, at + word.len()))
            .filter(|(at, end)| {
                !clause[..*at].ends_with(|c: char| c.is_alphanumeric())
                    && (clause[*end..].starts_with(", ") || clause[*end..].starts_with(" ("))
            })
            .collect();
        answers.iter().enumerate().find_map(|(index, (at, end))| {
            let until = answers.get(index + 1).map_or(clause.len(), |next| next.0);
            (!numbered(&clause[*end..until]))
                .then(|| format!("an owner's answer has no PR: {:?}", &clause[*at..]))
        })
    })
}

/// Reads every decision entry (docs/decisions.md, "Pinned expectations") from the
/// given documents, each ID with what it pins (`acceptance` or
/// `diagnostics`): a level-three heading `### PREFIX-NNN: title`
/// followed by `- **Status:**`, `- **Decided by:**` and `- **Pins:**` fields
/// before the next heading, a field going on over indented lines. Status is `Decided` or `Observed`: a dropped entry
/// leaves its index in a reindex instead of staying as a tombstone
/// (docs/decisions.md, "IDs").
fn parse_decisions(
    documents: impl IntoIterator<Item = (String, String)>,
) -> Result<BTreeMap<String, String>, String> {
    let is_id = |id: &str| {
        id.split_once('-').is_some_and(|(prefix, number)| {
            !prefix.is_empty()
                && prefix.bytes().all(|b| b.is_ascii_uppercase())
                && number.len() == 3
                && number.bytes().all(|b| b.is_ascii_digit())
        })
    };
    let mut entries = BTreeMap::new();
    for (name, text) in documents {
        let mut lines = text.lines().peekable();
        while let Some(line) = lines.next() {
            let Some((id, _title)) = line.strip_prefix("### ").and_then(|h| h.split_once(": "))
            else {
                continue;
            };
            if !is_id(id) {
                continue;
            }
            let mut field = BTreeMap::new();
            while let Some(next) = lines.next_if(|l| !l.starts_with('#')) {
                for key in ["Status", "Decided by", "Pins"] {
                    if let Some(value) = next.strip_prefix(&format!("- **{key}:**")) {
                        let mut value = value.trim().to_owned();
                        while let Some(more) = lines.next_if(|l| l.starts_with("  ")) {
                            value.push(' ');
                            value.push_str(more.trim());
                        }
                        field.insert(key, value);
                    }
                }
            }
            let get = |key| field.get(key).cloned().unwrap_or_default();
            let (status, by, pins) = (get("Status"), get("Decided by"), get("Pins"));
            if !matches!(status.as_str(), "Decided" | "Observed") {
                return Err(format!("{name}: {id} has an unknown status {status:?}"));
            }
            if by.is_empty() || (by == "—") != (status == "Observed") {
                return Err(format!(
                    "{name}: {id} needs decided by `—` exactly when Observed, got {by:?}"
                ));
            }
            if let Some(problem) = decided_by_problem(&by) {
                return Err(format!("{name}: {id} \"Decided by\" {problem}"));
            }
            if !matches!(pins.as_str(), "acceptance" | "diagnostics") {
                return Err(format!(
                    "{name}: {id} pins must be acceptance or diagnostics, got {pins:?}"
                ));
            }
            if entries.insert(id.to_owned(), pins).is_some() {
                return Err(format!("{name}: duplicate decision {id}"));
            }
        }
    }
    Ok(entries)
}

/// The decision entries of every Markdown document directly under `docs/`,
/// each with what it pins.
fn committed_decisions() -> Result<&'static BTreeMap<String, String>, String> {
    static INDEX: std::sync::OnceLock<Result<BTreeMap<String, String>, String>> =
        std::sync::OnceLock::new();
    INDEX
        .get_or_init(|| {
            let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs");
            let mut documents = Vec::new();
            for entry in std::fs::read_dir(&docs).map_err(|e| format!("docs/: {e}"))? {
                let path = entry.map_err(|e| format!("docs/: {e}"))?.path();
                if path.extension().is_some_and(|e| e == "md") {
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    documents.push((
                        format!("docs/{}", path.file_name().unwrap().to_string_lossy()),
                        text,
                    ));
                }
            }
            parse_decisions(documents)
        })
        .as_ref()
        .map_err(Clone::clone)
}

#[derive(Serialize)]
struct CaseResult {
    id: String,
    command: Vec<String>,
    exit_code: u8,
    output: Value,
    stdout: String,
    stderr: String,
    failures: Vec<String>,
}
impl Suite {
    fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1 || self.fixtures.is_empty() || self.cases.is_empty() {
            return Err("invalid suite version, fixtures path, or empty suite".into());
        }
        let mut ids = HashSet::new();
        for case in &self.cases {
            if let Some(id) = &case.decision
                && !committed_decisions()?.contains_key(id)
            {
                return Err(format!(
                    "case {} names decision {id}, which no index under docs/ defines",
                    case.id
                ));
            }
            if let Some(id) = &case.decision
                && !case
                    .id
                    .starts_with(&format!("{}-", id.to_ascii_lowercase()))
            {
                return Err(format!(
                    "case {} names decision {id}, so its ID must start with {}- (docs/decisions.md, \"Cases\")",
                    case.id,
                    id.to_ascii_lowercase()
                ));
            }
            let expect = &case.expect;
            if let Some(pads) = &case.crl_response_pad_to {
                let Some(responses) = &case.crl_responses else {
                    return Err(format!(
                        "crl_response_pad_to requires crl_responses: {}",
                        case.id
                    ));
                };
                if pads.is_empty()
                    || pads.keys().any(|url| !responses.contains_key(url))
                    || pads.values().any(|size| !(1..=MAX_PAD_TO).contains(size))
                {
                    return Err(format!(
                        "crl_response_pad_to maps a URL of crl_responses to a size from 1 to {MAX_PAD_TO}: {}",
                        case.id
                    ));
                }
                if pads
                    .values()
                    .fold(0_usize, |sum, size| sum.saturating_add(*size))
                    > MAX_PAD_TOTAL
                {
                    return Err(format!(
                        "the pad_to values of a case add up to at most {MAX_PAD_TOTAL}: {}",
                        case.id
                    ));
                }
            }
            if case.crl_errors.is_some() && case.crl_responses.is_none() {
                return Err(format!("crl_errors requires crl_responses: {}", case.id));
            }
            // The screen comes first, so an injected error for a URL it
            // refuses would never be returned.
            if case.crl_public_http_only == Some(true)
                && let Some(url) = case
                    .crl_errors
                    .iter()
                    .flat_map(BTreeMap::keys)
                    .find(|url| rssig::crl::check_public_http_url(url).is_err())
            {
                return Err(format!(
                    "crl_errors names {url}, which crl_public_http_only denies first: {}",
                    case.id
                ));
            }
            match case.crl_public_http_only {
                Some(false) => {
                    return Err(format!(
                        "crl_public_http_only must be true or absent: {}",
                        case.id
                    ));
                }
                Some(true) if case.crl_certificate_responses.is_some() => {
                    return Err(format!(
                        "crl_public_http_only does not screen crl_certificate_responses: {}",
                        case.id
                    ));
                }
                Some(true) if case.crl_responses.is_none() => {
                    return Err(format!(
                        "crl_public_http_only requires crl_responses: {}",
                        case.id
                    ));
                }
                _ => {}
            }
            if let Some(answers) = &case.crl_certificate_responses {
                if case.crl_responses.is_none() {
                    return Err(format!(
                        "crl_certificate_responses requires crl_responses: {}",
                        case.id
                    ));
                }
                let digest = |key: &String| {
                    key.len() == 64
                        && key
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                };
                if !answers.iter().all(|(key, answer)| {
                    digest(key)
                        && answer
                            .files()
                            .into_iter()
                            .all(|name| spec_suite::is_fixture_name(name))
                }) {
                    return Err(format!(
                        "crl_certificate_responses maps a lowercase SHA-256 to a fixture file name or a scripted answer: {}",
                        case.id
                    ));
                }
                let mut padded = case
                    .crl_response_pad_to
                    .iter()
                    .flat_map(BTreeMap::values)
                    .fold(0_usize, |sum, size| sum.saturating_add(*size));
                for answer in answers.values() {
                    if let spec_suite::CertificateAnswer::Scripted(script) = answer {
                        if let Some(problem) = scripted_answer_problem(script) {
                            return Err(format!("a scripted answer {problem}: {}", case.id));
                        }
                        // Saturating: the count of bodies is not bounded, and
                        // a sum that wraps on a 32-bit host would pass.
                        padded = script
                            .crls
                            .iter()
                            .flatten()
                            .filter_map(|crl| crl.pad_to)
                            .fold(padded, usize::saturating_add);
                    }
                }
                if padded > MAX_PAD_TOTAL {
                    return Err(format!(
                        "the pad_to values of a case add up to at most {MAX_PAD_TOTAL}: {}",
                        case.id
                    ));
                }
            }
            if expect.crl_requests.is_some() && case.crl_responses.is_none() {
                return Err(format!(
                    "crl_requests requires an injected source: {}",
                    case.id
                ));
            }
            let modes = usize::from(expect.json.is_some())
                + usize::from(!expect.stdout_contains.is_empty())
                + usize::from(!expect.stderr_contains.is_empty());
            if modes != 1 || (expect.json.is_none() && !expect.contains.is_empty()) {
                return Err(format!(
                    "expected one JSON or text output mode: {}",
                    case.id
                ));
            }
            if !expect.stderr_once.is_empty() && expect.stderr_contains.is_empty() {
                return Err(format!("stderr_once requires stderr_contains: {}", case.id));
            }
            validate_json_absent(&case.id, expect)?;
            if case.id.is_empty() || !ids.insert(&case.id) || case.command.is_empty() {
                return Err(format!("empty/duplicate case id or command: {}", case.id));
            }
            if case.input.is_some() && case.inputs.is_some() {
                return Err(format!(
                    "input and inputs are mutually exclusive: {}",
                    case.id
                ));
            }
            if case.inputs.as_ref().is_some_and(Vec::is_empty) {
                return Err(format!("inputs must not be empty: {}", case.id));
            }
            if !case
                .input
                .iter()
                .chain(case.inputs.iter().flatten())
                .all(|name| spec_suite::is_fixture_name(name))
            {
                return Err(format!("input must be a fixture file name: {}", case.id));
            }
            if !case
                .crl_responses
                .iter()
                .flat_map(BTreeMap::values)
                .all(|name| spec_suite::is_fixture_name(name))
            {
                return Err(format!(
                    "crl_responses body must be a fixture file name: {}",
                    case.id
                ));
            }
            if case
                .expect
                .contains
                .keys()
                .any(|p| !p.is_empty() && !p.starts_with('/'))
            {
                return Err(format!("invalid JSON Pointer: {}", case.id));
            }
        }
        Ok(())
    }
}

fn compare(expected: &Value, actual: &Value, pointer: &str, failures: &mut Vec<String>) {
    match (expected, actual) {
        (Value::Object(expected), Value::Object(actual)) => {
            for (key, value) in expected {
                let child = format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1"));
                match actual.get(key) {
                    Some(actual) => compare(value, actual, &child, failures),
                    None => failures.push(format!("{child}: missing expected field")),
                }
            }
        }
        (Value::Array(expected), Value::Array(actual)) => {
            if expected.len() != actual.len() {
                failures.push(format!(
                    "{pointer}: expected {} array elements, got {}",
                    expected.len(),
                    actual.len()
                ));
            }
            for (i, (expected, actual)) in expected.iter().zip(actual).enumerate() {
                compare(expected, actual, &format!("{pointer}/{i}"), failures);
            }
        }
        _ if expected == actual => {}
        _ => failures.push(format!("{pointer}: expected {expected}, got {actual}")),
    }
}

/// The most one body may pad to: twice the 8 MiB a retrieved CRL may have, so a
/// body over the cap fits and a typo cannot make the runner allocate without
/// bound. The schema states it as `maximum`. `validate` checks it and the
/// case total; `execute` checks it again, and the total of each response.
const MAX_PAD_TO: usize = 2 * rssig_engine::retrieval::MAX_CRL_BYTES;

/// The most the `pad_to` values of a case may add up to: twice the 32 MiB of
/// trust evidence a verification may take in all (supplied roots and CRLs
/// included), so a case can exceed that allowance. Unpadded bodies are
/// committed fixtures, whose size the manifest pins.
const MAX_PAD_TOTAL: usize = 2 * rssig_engine::retrieval::MAX_TOTAL_BYTES;

/// What is wrong with a scripted answer, by the rules the schema states: it
/// holds bodies and failures, or one error; a list that is present is not
/// empty; a url is not empty; a pad_to is between 1 and [`MAX_PAD_TO`].
fn scripted_answer_problem(script: &spec_suite::ScriptedAnswer) -> Option<String> {
    let lists = script.crls.is_some() || script.failures.is_some();
    if script.error.is_none() && !lists {
        return Some("holds nothing".to_owned());
    }
    if script.error.is_some() && lists {
        return Some("holds an error beside bodies or failures".to_owned());
    }
    if script.crls.as_ref().is_some_and(Vec::is_empty)
        || script.failures.as_ref().is_some_and(Vec::is_empty)
    {
        return Some("has an empty list".to_owned());
    }
    let urls = script.crls.iter().flatten().map(|crl| &crl.url).chain(
        script
            .failures
            .iter()
            .flatten()
            .chain(script.error.iter())
            .map(|failure| &failure.url),
    );
    if urls.into_iter().any(|url| url.as_deref() == Some("")) {
        return Some("has an empty url".to_owned());
    }
    if script.crls.iter().flatten().any(|crl| {
        crl.pad_to
            .is_some_and(|size| !(1..=MAX_PAD_TO).contains(&size))
    }) {
        return Some(format!("has a pad_to outside 1 to {MAX_PAD_TO}"));
    }
    None
}

/// The rules for `expect.json_absent` that hold before a case runs. A mistyped
/// ancestor that `json` does not mention is caught by `check_absent` instead.
fn validate_json_absent(id: &str, expect: &spec_suite::Expectation) -> Result<(), String> {
    if expect.json_absent.is_empty() {
        return Ok(());
    }
    let Some(json) = &expect.json else {
        return Err(format!("json_absent requires json: {id}"));
    };
    let mut seen = BTreeSet::new();
    for pointer in &expect.json_absent {
        if !seen.insert(pointer) {
            return Err(format!("json_absent repeats a pointer: {id}"));
        }
        // Every token names something (no empty member name), and only the
        // escapes ~0 and ~1 occur.
        let valid = pointer.strip_prefix('/').is_some_and(|rest| {
            rest.split('/').all(|token| {
                !token.is_empty()
                    && token
                        .split('~')
                        .skip(1)
                        .all(|after| after.starts_with(['0', '1']))
            })
        });
        if !valid {
            return Err(format!(
                "json_absent holds a JSON Pointer to a member: {id}"
            ));
        }
        if json.pointer(pointer).is_some() {
            return Err(format!("json_absent contradicts json: {id}"));
        }
        // `json` already shows that the parent cannot be an object, so the
        // case could never pass.
        let parent = pointer.rsplit_once('/').map_or("", |(parent, _)| parent);
        if json
            .pointer(parent)
            .is_some_and(|parent| !parent.is_object())
        {
            return Err(format!("json_absent parent is not an object in json: {id}"));
        }
    }
    Ok(())
}

/// A plain fixture-name answer is a body the source may return, so it must fit
/// both the request's allowance and the 8 MiB a body may have (CRL-045): a body
/// over either is given on purpose with `pad_to`, never by a fixture that happens
/// to be large.
fn unpadded_answer_over_allowance(name: &str, len: usize, max_bytes: usize) -> Option<String> {
    let cap = max_bytes.min(rssig_engine::retrieval::MAX_CRL_BYTES);
    (len > cap).then(|| {
        format!(
            "the answer {name} ({len} bytes) exceeds the {cap} bytes a body may have here; \
             use a scripted body with pad_to to return one over a cap"
        )
    })
}

/// `name` under `fixtures`. A test may run a case it changed without
/// validating it, so the name is checked here too: relative, and never
/// climbing out of the fixture directory.
fn fixture_path(fixtures: &Path, name: &str) -> std::path::PathBuf {
    let path = Path::new(name);
    assert!(
        path.is_relative()
            && !path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)),
        "a fixture name must stay in the fixture directory: {name}"
    );
    fixtures.join(path)
}

/// The size each scripted body is sent at, and what is wrong with the bodies,
/// the files being `lens` bytes long, under an allowance of `max_bytes`.
/// A body is padded to its `pad_to` when that is in range and the response's
/// padded total stays within [`MAX_PAD_TOTAL`]; otherwise it goes at its own
/// size. Each body is judged by what the bodies before it left of the
/// allowance, counted from the sizes actually sent, as the engine counts it:
/// a body within the caps spends it, one over them does not.
fn scripted_bodies(
    crls: &[spec_suite::ScriptedCrl],
    lens: &[usize],
    max_bytes: usize,
) -> (Vec<usize>, Vec<String>) {
    let mut remaining = max_bytes;
    let mut padded = 0_usize;
    let mut sizes = Vec::new();
    let mut problems = Vec::new();
    for (crl, &len) in crls.iter().zip(lens) {
        problems.extend(pad_to_problem(crl, len));
        let mut size = len;
        // A pad_to of the file's own size pads nothing and counts for nothing.
        if let Some(pad) = crl.pad_to.filter(|&pad| pad > len && pad <= MAX_PAD_TO) {
            // Bounded here too, per response, as each pad_to is: a test may
            // run a changed case without validating it. `validate` bounds
            // the case total.
            if padded.saturating_add(pad) > MAX_PAD_TOTAL {
                problems.push(format!(
                    "the pad_to values of a response add up to at most {MAX_PAD_TOTAL}"
                ));
            } else {
                padded += pad;
                size = pad;
            }
        }
        // A body sent at its own size, for whatever reason, must fit the
        // caps: only a body padded on purpose may be over one, since a source
        // that returns more than it may is a case, and the engine judges it.
        if size == len {
            problems.extend(unpadded_answer_over_allowance(&crl.file, len, remaining));
        }
        if size <= remaining.min(rssig_engine::retrieval::MAX_CRL_BYTES) {
            remaining -= size;
        }
        sizes.push(size);
    }
    (sizes, problems)
}

/// What is wrong with a scripted body's `pad_to`, the file being `len`
/// bytes long: a `pad_to` only pads, so one under the file's size would cut
/// it. One outside 1 to [`MAX_PAD_TO`] is `scripted_answer_problem`'s, named
/// once, and is never padded to.
fn pad_to_problem(crl: &spec_suite::ScriptedCrl, len: usize) -> Option<String> {
    crl.pad_to
        .filter(|&size| (1..=MAX_PAD_TO).contains(&size) && size < len)
        .map(|size| format!("pad_to {size} is shorter than {} ({len} bytes)", crl.file))
}

/// Every pointer in `pointers` must name a member that is absent from an
/// object that exists in `actual`.
fn check_absent(pointers: &[String], actual: &Value, failures: &mut Vec<String>) {
    for pointer in pointers {
        let (parent, member) = pointer.rsplit_once('/').unwrap_or(("", pointer));
        // RFC 6901 section 4: decode ~1 before ~0.
        let member = member.replace("~1", "/").replace("~0", "~");
        match actual.pointer(parent) {
            Some(Value::Object(object)) => {
                if let Some(found) = object.get(&member) {
                    failures.push(format!("{pointer}: expected absent, found {found}"));
                }
            }
            // A missing parent would make a typo in the pointer pass.
            _ => failures.push(format!(
                "{pointer}: the parent is not an object, so absence proves nothing"
            )),
        }
    }
}

/// TEST-T039: a JSON `null` anywhere in the output is a failure, an error's
/// `details` and values nested in arrays included. An absent value is left
/// out, never written as `null` (docs/compatibility.md, "Absent versus
/// null"); the report check in `tests/repository/compatibility.rs` sees only
/// the report structs' fields, not `serde_json::Value`s such as `details`.
fn check_no_null(actual: &Value, pointer: &str, failures: &mut Vec<String>) {
    match actual {
        Value::Null => failures.push(format!(
            "{}: the output has a null; an absent value is left out",
            if pointer.is_empty() { "/" } else { pointer }
        )),
        Value::Object(object) => {
            for (key, value) in object {
                let key = key.replace('~', "~0").replace('/', "~1");
                check_no_null(value, &format!("{pointer}/{key}"), failures);
            }
        }
        Value::Array(items) => {
            for (i, value) in items.iter().enumerate() {
                check_no_null(value, &format!("{pointer}/{i}"), failures);
            }
        }
        _ => {}
    }
}

/// What an accepted file's answer may take, in octets of compact JSON, when
/// the command has no `--include`: [`ANSWER_BYTES`], and for each signature
/// [`SIGNATURE_BYTES`], and for each certificate the answer names (a
/// signature's `signer`, each element of its `path`, and the same of its
/// `timestamp`) [`NAME_BYTES`], which holds a subject of 1,024 octets as text
/// and the warnings about the certificate (docs/limit.md, LIMIT-007).
/// Outside the bound: the command's own `file`, `file_hex` and `ok`; `rdp`,
/// `appx` and `crl_retrieval`, which grow with the file or the retrieval;
/// a signature's `digests.page_hashes`, which has an entry for each page of a
/// PE; and the `error` of a signature that failed under `--signatures any`,
/// which is an error object of its own size, as a rejected file's is.
const ANSWER_BYTES: usize = 1024;
const SIGNATURE_BYTES: usize = 1024;
const NAME_BYTES: usize = 8 * 1024;

/// The octets of an accepted result that [`ANSWER_BYTES`] and the two
/// allowances bound, and the bound.
fn answer_size(result: &Value) -> (usize, usize) {
    let mut answer = result.clone();
    let members = answer.as_object_mut().expect("a result is an object");
    for outside in ["file", "file_hex", "ok", "rdp", "appx", "crl_retrieval"] {
        members.remove(outside);
    }
    let names = |named: &Value| {
        usize::from(named.get("signer").is_some()) + named["path"].as_array().map_or(0, Vec::len)
    };
    let (mut signatures, mut named) = (0, 0);
    for signature in answer["signatures"].as_array_mut().into_iter().flatten() {
        signatures += 1;
        named += names(signature) + signature.get("timestamp").map_or(0, names);
        if signature["verified"] == false {
            signature.as_object_mut().unwrap().remove("error");
        }
        if let Some(digests) = signature["digests"].as_object_mut() {
            digests.remove("page_hashes");
        }
    }
    let size = serde_json::to_vec(&answer).unwrap().len();
    (
        size,
        ANSWER_BYTES + SIGNATURE_BYTES * signatures + NAME_BYTES * named,
    )
}

/// Every accepted result of a `verify` command without `--include` is
/// within the bound of [`answer_size`].
fn check_answer_size(command: &[String], output: &Value, failures: &mut Vec<String>) {
    if command.first().map(String::as_str) != Some("verify")
        || command.iter().any(|a| a.starts_with("--include"))
    {
        return;
    }
    let results = output["results"].as_array().into_iter().flatten();
    for (number, result) in results.enumerate().filter(|(_, r)| r["ok"] == true) {
        let (size, bound) = answer_size(result);
        if size > bound {
            failures.push(format!(
                "/results/{number}: the answer takes {size} octets, over the {bound} its \
                 signatures and the certificates it names allow"
            ));
        }
    }
}

/// Every error object in the output (one with a `code` or a `message`), a
/// per-file error or a `crl_retrieval.failures` entry, has a `detail` equal
/// to its `message`, as docs/problems.md states for emitted errors (CLI
/// candidate rule `problem-detail`, CRL-T060). A command document's own
/// `type`, `title` and `detail` carry no `code` and are not error objects,
/// and neither is an entry of a `warnings` list, whose `code` says what
/// qualifies an answer and which has no prose (LIMIT-T043).
fn check_detail_is_message(actual: &Value, pointer: &str, failures: &mut Vec<String>) {
    match actual {
        Value::Object(object) => {
            let detail = object.get("detail").and_then(Value::as_str);
            let warning = pointer.rsplit_once('/').is_some_and(|(list, index)| {
                list.ends_with("/warnings") && index.bytes().all(|b| b.is_ascii_digit())
            });
            if !warning
                && (object.contains_key("code") || object.contains_key("message"))
                && (detail.is_none() || detail != object.get("message").and_then(Value::as_str))
            {
                failures.push(format!(
                    "{pointer}: detail {:?} differs from message {:?}",
                    object.get("detail"),
                    object.get("message")
                ));
            }
            for (key, value) in object {
                let key = key.replace('~', "~0").replace('/', "~1");
                check_detail_is_message(value, &format!("{pointer}/{key}"), failures);
            }
        }
        Value::Array(items) => {
            for (i, value) in items.iter().enumerate() {
                check_detail_is_message(value, &format!("{pointer}/{i}"), failures);
            }
        }
        _ => {}
    }
}

/// The engine files whose error enums `Debug` once wrote into messages
/// (LIB-T021): the path builder's failures and DER structures, the CRL
/// reader's faults and defects, the trust-loading codes.
const ERROR_ENUM_FILES: &[&str] = &[
    "engine/src/trust/rssig_path/error.rs",
    "engine/src/trust/rssig_crl.rs",
    "engine/src/trust/crl_reading.rs",
    "engine/src/trust/error.rs",
];

/// webpki error names that revocation reports wrote as text, which no enum of
/// rssig's names (`RevocationFailure` wrote them as string literals).
const WEBPKI_ONLY_NAMES: &[&str] = &["InvalidCrlSignatureForPublicKey", "IssuerNotCrlSigner"];

/// Variant names that are also names a spec gives, so a message may carry them
/// as prose (`SignedData`, the ASN.1 type). As a variant they are written
/// `TrailingData(SignedData)`, which the tuple rule finds.
const PROSE_NAMES: &[&str] = &["SignedData", "SubjectPublicKeyInfo", "GeneralName"];

/// The variant names of every enum in [`ERROR_ENUM_FILES`], and
/// [`WEBPKI_ONLY_NAMES`], but not [`PROSE_NAMES`], read from the
/// source so a new variant is covered without a list to keep.
fn error_variant_names() -> &'static BTreeSet<String> {
    static NAMES: std::sync::OnceLock<BTreeSet<String>> = std::sync::OnceLock::new();
    NAMES.get_or_init(read_error_variant_names)
}

/// The variant names of every enum in `files`, or of those `only` names,
/// read from the source.
fn enum_variant_names(files: &[&str], only: Option<&[&str]>) -> BTreeSet<String> {
    struct Variants<'a>(BTreeSet<String>, Option<&'a [&'a str]>);
    impl<'ast> syn::visit::Visit<'ast> for Variants<'_> {
        fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
            if self
                .1
                .is_none_or(|only| only.iter().any(|name| item.ident == name))
            {
                self.0
                    .extend(item.variants.iter().map(|v| v.ident.to_string()));
            }
            syn::visit::visit_item_enum(self, item);
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Variants(BTreeSet::new(), only);
    for file in files {
        let source = std::fs::read_to_string(root.join(file)).unwrap();
        syn::visit::Visit::visit_file(&mut found, &syn::parse_file(&source).unwrap());
    }
    found.0
}

fn read_error_variant_names() -> BTreeSet<String> {
    let mut found = enum_variant_names(ERROR_ENUM_FILES, None);
    found.extend(WEBPKI_ONLY_NAMES.iter().map(|name| name.to_string()));
    // Only a name of two words or more can be told from prose (`Revoked`).
    found.retain(|name| !PROSE_NAMES.contains(&name.as_str()) && is_multi_word(name));
    found
}

/// The file of the JSON result's enums, by which a log record names a code,
/// a stage or a status only as the result writes it (LIB-T026):
/// `invalid_signature`, never `InvalidSignature`.
const RESULT_ENUM_FILE: &str = "engine/src/domain.rs";

/// The enums of [`RESULT_ENUM_FILE`] whose values records write, besides
/// `Stage`, and whose every name a record must not carry, one-word names
/// (`Good`, `Unsigned`, `Configuration`, `Sha256`, `Superseded`) included:
/// a code, a revocation status, a content digest's algorithm, the verified
/// format and the reason of a listing discounted after the signing time.
const NAMED_ENUMS: &[&str] = &[
    "ErrorCode",
    "RevocationStatus",
    "DigestAlgorithm",
    "VerifiedFormat",
    "DatedRevocationReason",
];

/// The result enums whose names are words of the input or of a specification
/// (an RDP `signscope` names `GatewayHostname`, which an `invalid_rdp`
/// message repeats; `KeyCertSign`, `CodeSigning`, `EmailAddress`): an error
/// message a record carries may hold them, so they are not looked for. No
/// record writes a value of these enums.
const INPUT_NAMED_ENUMS: &[&str] = &[
    "RdpSignScope",
    "OidName",
    "KeyUsageName",
    "NameAttributeName",
];

/// The `Stage` names that are English words, which an error message a
/// record carries may start a sentence with (`Certificate has no ...`): they
/// are found only inside a sentence ([`stage_word_in_sentence`]). Every other
/// `Stage` name (`Cms`, `Powershell`, `CertificateChain`) is found anywhere.
/// Asserted to be `Stage`'s, so a renamed stage leaves no stale word.
const STAGE_WORDS: &[&str] = &["Input", "Certificate", "Timestamp", "Revocation"];

/// The certificate-policy failures, which a log record names by their
/// `details.reason` (LIB-T026). Their names of one word are prose a parser's
/// message starts with too (`Malformed directory`, from the MSI reader); the
/// `Debug` text of such a variant is a struct, which [`debug_text_in`] finds.
const POLICY_ENUM_FILE: &str = "engine/src/trust/policy.rs";

fn is_multi_word(name: &str) -> bool {
    name.chars()
        .zip(name.chars().skip(1))
        .any(|(a, b)| a.is_ascii_lowercase() && b.is_ascii_uppercase())
}

/// The names a record must not carry (LIB-T026): those of the values records
/// write, which are every name of [`NAMED_ENUMS`], the `Stage` names but
/// [`STAGE_WORDS`] and the certificate-policy failures' names of two words
/// or more; the names of two words or more of every other result enum but
/// [`INPUT_NAMED_ENUMS`], whose values no record writes today, so a record
/// that starts to write one by `Debug` is found (a digit before a capital
/// starts a word too, so `Pkcs9Countersignature` counts); the names
/// [`error_variant_names`] finds in a message; and `None`. A record that
/// starts to write such a value adds its enum to [`NAMED_ENUMS`].
fn logged_variant_names() -> &'static BTreeSet<String> {
    static NAMES: std::sync::OnceLock<BTreeSet<String>> = std::sync::OnceLock::new();
    NAMES.get_or_init(|| {
        let mut names = enum_variant_names(&[RESULT_ENUM_FILE], Some(NAMED_ENUMS));
        let stages = enum_variant_names(&[RESULT_ENUM_FILE], Some(&["Stage"]));
        for word in STAGE_WORDS {
            assert!(stages.contains(*word), "{word} is not a Stage");
        }
        names.extend(
            stages
                .into_iter()
                .filter(|name| !STAGE_WORDS.contains(&name.as_str())),
        );
        names.extend(
            enum_variant_names(&[POLICY_ENUM_FILE], Some(&["PolicyFailure"]))
                .into_iter()
                .filter(|name| is_multi_word(name)),
        );
        let input_words = enum_variant_names(&[RESULT_ENUM_FILE], Some(INPUT_NAMED_ENUMS));
        names.extend(
            enum_variant_names(&[RESULT_ENUM_FILE], None)
                .into_iter()
                .filter(|name| {
                    let digit_then_capital = name
                        .chars()
                        .zip(name.chars().skip(1))
                        .any(|(a, b)| a.is_ascii_digit() && b.is_ascii_uppercase());
                    (is_multi_word(name) || digit_then_capital) && !input_words.contains(name)
                }),
        );
        names.extend(error_variant_names().iter().cloned());
        // An absent `Option` (`Some(` is a tuple, which is found anyway).
        names.insert("None".to_owned());
        names
    })
}

/// A log record's message with the text it quotes emptied, or `None` when a
/// quotation does not close. The engine quotes text from the input (a
/// subject, a URL, a path) Debug-escaped in double quotes on purpose
/// (docs/logging.md, "Limits"); that text is the input's, not a name of
/// rssig's. A record's own words carry no `"`, and escaped quotations pair,
/// so a quote left open means a raw `"` in the record, which would pair with
/// a later quotation and hide the text between them. A `"` written as a
/// character, `'"'`, is no quotation: an XML parser's message names the byte
/// it found so (roxmltree: `expected '=' not '"' at 1:8`).
fn unquoted(message: &str) -> Option<String> {
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(open) = rest.find('"') {
        let before = rest[..open]
            .chars()
            .next_back()
            .or_else(|| out.chars().next_back());
        out.push_str(&rest[..=open]);
        rest = &rest[open + 1..];
        if before == Some('\'') && rest.starts_with('\'') {
            continue;
        }
        // The closing quote, past escaped characters.
        let mut escaped = false;
        let close = rest.char_indices().find_map(|(i, c)| {
            let closes = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            closes.then_some(i)
        })?;
        out.push('"');
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// `text` with each single-quoted word emptied: a parser's message quotes
/// the input's own words so (roxmltree: `expected 'BlockMap' tag, not
/// 'Block'`), and `BlockMap` there is the input's tag, not a stage. Only a
/// span with no white space, opened where no word ends, counts, so an
/// apostrophe (`signer's ... isn't`) hides nothing.
fn single_quoted_words_emptied(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('\'') {
        let opens_word = !rest[..open]
            .chars()
            .next_back()
            .or_else(|| out.chars().next_back())
            .is_some_and(is_word_char);
        out.push_str(&rest[..=open]);
        rest = &rest[open + 1..];
        if let Some(close) = rest.find('\'')
            && opens_word
            && close > 0
            && !rest[..close].contains(char::is_whitespace)
        {
            out.push('\'');
            rest = &rest[close + 1..];
        }
    }
    out.push_str(rest);
    out
}

/// A [`STAGE_WORDS`] name inside a sentence of `text`: after a lowercase
/// word or a digit, or alone in parentheses, as a stage written by `Debug`
/// is (`at stage Certificate`, `(Timestamp)`); not starting a sentence,
/// following `: ` or opening a parenthesis, as an error message's prose does
/// (`: Certificate has no ...`, `(Revocation list issuer)`).
fn stage_word_in_sentence(text: &str) -> Option<String> {
    STAGE_WORDS.iter().find_map(|word| {
        text.match_indices(word).find_map(|(at, _)| {
            let after = text[at + word.len()..].chars().next();
            let before = text[..at].chars().next_back();
            let previous = text[..at].trim_end_matches(' ').chars().next_back();
            let inside = previous.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                || (before == Some('(') && after == Some(')'));
            (!after.is_some_and(is_word_char) && !before.is_some_and(is_word_char) && inside)
                .then(|| (*word).to_owned())
        })
    })
}

/// The first Rust `Debug` text in a log record (LIB-T026): a quotation that
/// does not close, what [`debug_text_in`] finds in its unquoted text, its
/// single-quoted words emptied ([`single_quoted_words_emptied`]), with
/// every name of [`logged_variant_names`], or a [`STAGE_WORDS`] name inside a
/// sentence.
fn debug_text_in_record(message: &str) -> Option<String> {
    let Some(text) = unquoted(message) else {
        return Some("a quotation that does not close".to_owned());
    };
    let text = single_quoted_words_emptied(&text);
    debug_text_in(&text, logged_variant_names()).or_else(|| stage_word_in_sentence(&text))
}

/// A fragment of each record that names a code, a status, a policy failure
/// or a CRL body's URL (LIB-T026). The guard reads a record only where a
/// case produces it, so the run asserts that some case produces each.
const NAMED_RECORDS: &[&str] = &[
    "verification failed (",
    "set aside under `any` (",
    "; revocation status ",
    "candidate path rejected: certificate policies: ",
    " bytes from \"",
    " bytes naming no URL",
];

std::thread_local! {
    /// The log records [`execute`] has checked on this thread (LIB-T026).
    static RECORDS_CHECKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The [`NAMED_RECORDS`] those records included.
    static RECORDS_SEEN: std::cell::RefCell<BTreeSet<&'static str>> =
        const { std::cell::RefCell::new(BTreeSet::new()) };
}

/// Every verification record a case's run delivers, at every level.
#[derive(Default)]
struct Records(std::sync::Mutex<Vec<String>>);
impl rssig_engine::log::Logger for Records {
    fn log(&self, record: &rssig_engine::log::Record<'_>) {
        self.0.lock().unwrap().push(record.message.to_string());
    }
}

/// The first Rust `Debug` text in a message (LIB-T021): a tuple or struct
/// value (`Name(`, `Name { field: `), or a unit variant of one of the error
/// enums that wrote its name into messages (`UnknownIssuer`, from
/// [`error_variant_names`]). A message is prose; its structured parts are
/// `details`. A name is found only if `variants` holds it: the JSON check
/// passes names of two words or more ([`error_variant_names`]), as a one-word
/// variant (`Sha256`) reads as a capitalized word there, and the vocabulary
/// cases pin those; a log record's check also passes one-word names
/// ([`logged_variant_names`]). Names a spec gives (`AppxSignature.p7x`,
/// `GeneralizedTime`) are prose, which is why no capitalization alone counts.
fn debug_text_in(message: &str, variants: &BTreeSet<String>) -> Option<String> {
    let chars: Vec<char> = message.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_ascii_alphabetic() || (i > 0 && is_word_char(chars[i - 1])) {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && is_word_char(chars[i]) {
            i += 1;
        }
        let word: String = chars[start..i].iter().collect();
        // `CRL(s)` is a plural, not a tuple.
        let tuple = chars.get(i) == Some(&'(') && chars.get(i + 1..i + 3) != Some(&['s', ')']);
        if word.starts_with(|c: char| c.is_ascii_uppercase()) && tuple {
            return Some(format!("{word}("));
        }
        if variants.contains(&word) {
            return Some(word);
        }
    }
    message.find(" { ").and_then(|at| {
        let field: String = message[at + 3..]
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || *c == '_')
            .collect();
        (!field.is_empty() && message[at + 3 + field.len()..].starts_with(": "))
            .then(|| message[at..].to_string())
    })
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// No error object's `message`, `detail` or `causes` carries Rust `Debug`
/// text (LIB-T021).
fn check_no_debug_text(
    actual: &Value,
    variants: &BTreeSet<String>,
    pointer: &str,
    failures: &mut Vec<String>,
) {
    match actual {
        Value::Object(object) => {
            for (key, value) in object {
                let at = format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1"));
                match (key.as_str(), value) {
                    ("message" | "detail", Value::String(text)) => {
                        if let Some(found) = debug_text_in(text, variants) {
                            failures.push(format!("{at}: Rust Debug text {found:?} in {text:?}"));
                        }
                    }
                    ("causes", Value::Array(causes)) => {
                        for (i, cause) in causes.iter().enumerate() {
                            if let Some(found) =
                                cause.as_str().and_then(|c| debug_text_in(c, variants))
                            {
                                failures.push(format!(
                                    "{at}/{i}: Rust Debug text {found:?} in {cause}"
                                ));
                            }
                        }
                    }
                    _ => {}
                }
                check_no_debug_text(value, variants, &at, failures);
            }
        }
        Value::Array(items) => {
            for (i, value) in items.iter().enumerate() {
                check_no_debug_text(value, variants, &format!("{pointer}/{i}"), failures);
            }
        }
        _ => {}
    }
}

/// A failed command document, or one with a root `detail`, repeats the
/// Problem Details members of its first failed input, and has no root `error`
/// member (docs/problems.md, LIB-T017).
fn check_root_problem(actual: &Value, failures: &mut Vec<String>) {
    let Some(root) = actual
        .as_object()
        .filter(|o| o.contains_key("detail") || o.get("ok") == Some(&Value::Bool(false)))
    else {
        return;
    };
    if root.contains_key("error") {
        failures.push("/error: a command document has no root `error` member".into());
    }
    let error = root
        .get("results")
        .and_then(Value::as_array)
        .and_then(|results| results.iter().find(|r| r["ok"] == false))
        .map(|r| &r["error"]);
    for member in ["type", "title", "detail"] {
        let repeated = error.and_then(|e| e.get(member));
        if repeated.is_none() || root.get(member) != repeated {
            failures.push(format!(
                "/{member}: root {:?} does not repeat the failed input's {repeated:?}",
                root.get(member)
            ));
        }
    }
}

fn argv(
    case: &Case,
    parent: &Path,
    fixtures: &Path,
    fixture_prefix: &Path,
    extra: &[String],
) -> Vec<OsString> {
    let mut args = vec![OsString::from("rssig")];
    for argument in spec_suite::classify(case.command.iter().map(String::as_str), fixture_prefix) {
        args.push(match argument {
            Argument::Plain(argument) | Argument::Positional(argument) => argument.into(),
            Argument::Path(path) => parent.join(path).into_os_string(),
            Argument::InlinePath { flag, path } => {
                format!("{flag}={}", parent.join(path).display()).into()
            }
        });
        if args.len() == 2 && case.command.first().is_some_and(|c| c == "verify") {
            // TEST-T031: the extra arguments follow the `verify` subcommand.
            args.extend(extra.iter().map(OsString::from));
        }
    }
    args.extend(
        case.input
            .iter()
            .chain(case.inputs.iter().flatten())
            .map(|name| fixtures.join(name).into_os_string()),
    );
    args
}

/// TEST-T031: arguments `scripts/verdict-report.sh` adds after `verify`
/// (`RSSIG_SPEC_EXTRA_ARGS`, split on spaces), to run every case again under
/// another option such as `--signatures any`. Empty in an ordinary run. A case
/// that is not a `verify` case, or already gives the first of them (as
/// `--flag value` or `--flag=value`), keeps its own and gets none.
fn extra_verify_args(case: &Case, extra: Option<&str>) -> Vec<String> {
    let extra: Vec<String> = extra
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let applies = case.command.first().is_some_and(|c| c == "verify")
        && extra.first().is_some_and(|flag| {
            !case
                .command
                .iter()
                .any(|c| c == flag || c.starts_with(&format!("{flag}=")))
        });
    if applies { extra } else { Vec::new() }
}

/// TEST-T031: the exit code a report records for a case whose run panicked.
const PANICKED: u8 = 254;

/// TEST-T031: whether this is a verdict run, which only
/// `scripts/verdict-report.sh` starts (`RSSIG_VERDICT_RUN=1`).
fn verdict_run() -> bool {
    std::env::var_os("RSSIG_VERDICT_RUN").is_some_and(|v| v == "1")
}

/// TEST-T031: the extra arguments a case runs with: those given
/// (`RSSIG_SPEC_EXTRA_ARGS`), in a verdict run only, so a stray variable
/// changes neither an ordinary run nor `make coverage`.
fn case_extra(case: &Case, verdict_run: bool, extra: Option<String>) -> Vec<String> {
    extra_verify_args(case, verdict_run.then_some(extra).flatten().as_deref())
}

/// TEST-T031: run one case for a verdict report: a panic is that case's
/// verdict, with its message, so a fix that turns a crash into a rejection
/// shows and the other cases are still reported.
fn run_for_verdict(case: &Case, run: impl FnOnce() -> CaseResult) -> CaseResult {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).unwrap_or_else(|payload| {
        let message = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        CaseResult {
            id: case.id.clone(),
            command: case.command.clone(),
            exit_code: PANICKED,
            output: Value::Null,
            stdout: String::new(),
            stderr: String::new(),
            failures: vec![format!("panicked: {message}")],
        }
    })
}

/// TEST-T031: what a case's verdict is in a specification report
/// (`RSSIG_SPEC_REPORT`): its exit code, the document's `ok`, and each
/// result's `ok`, error `code` and `stage`. `None` for a case the runner did
/// not run.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Verdict {
    exit_code: u64,
    ok: Option<bool>,
    results: Vec<(Option<bool>, Option<String>, Option<String>)>,
}

fn verdicts(report: &Value) -> BTreeMap<String, Option<Verdict>> {
    let text = |v: &Value| v.as_str().map(str::to_owned);
    report["results"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|case| {
            let id = case["id"].as_str().unwrap_or_default().to_owned();
            let not_run = case["failures"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|f| f.as_str().is_some_and(|f| f.starts_with("not run:")));
            let verdict = (!not_run).then(|| Verdict {
                exit_code: case["exit_code"].as_u64().unwrap_or(u64::MAX),
                ok: case["output"]["ok"].as_bool(),
                results: case["output"]["results"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|r| {
                        (
                            r["ok"].as_bool(),
                            text(&r["error"]["code"]),
                            text(&r["error"]["stage"]),
                        )
                    })
                    .collect(),
            });
            (id, verdict)
        })
        .collect()
}

/// TEST-T031: every case whose verdict differs between two reports, one line
/// each, reject-to-accept first, then accept-to-reject, then any other change
/// of exit code, code or stage, then cases only one report ran.
fn verdict_changes(base: &Value, head: &Value) -> Vec<String> {
    // Per input: a multi-input case can loosen one input while another still
    // fails and the document stays `ok: false`.
    let accepted = |v: &Verdict| -> Vec<bool> {
        if v.results.is_empty() {
            vec![v.ok.unwrap_or(v.exit_code == 0)]
        } else {
            v.results.iter().map(|r| r.0 == Some(true)).collect()
        }
    };
    // Whether some input moves away from `from` (false: a rejected input is
    // now accepted; true: an accepted one is now rejected).
    let moved = |b: &Verdict, h: &Verdict, from: bool| {
        let (b, h) = (accepted(b), accepted(h));
        if b.len() == h.len() {
            b.iter()
                .zip(&h)
                .any(|(was, is)| *was == from && *is != from)
        } else {
            // Different result counts (one side exited before reporting every
            // input): some input moved if the other side has one the first
            // side did not have.
            h.contains(&!from) && b.contains(&from)
        }
    };
    let (base, head) = (verdicts(base), verdicts(head));
    let mut lines: Vec<(u8, String)> = Vec::new();
    for id in base.keys().chain(head.keys()).collect::<BTreeSet<_>>() {
        let show = |v: Option<&Verdict>| match v {
            None => "not run".to_owned(),
            Some(v) => {
                let results: Vec<String> = v
                    .results
                    .iter()
                    .map(|(ok, code, stage)| match (ok, code, stage) {
                        (Some(true), _, _) => "ok".to_owned(),
                        (_, Some(code), Some(stage)) => format!("{code}@{stage}"),
                        (_, Some(code), None) => code.clone(),
                        _ => "?".to_owned(),
                    })
                    .collect();
                format!("exit {} [{}]", v.exit_code, results.join(", "))
            }
        };
        let line = |rank, what: &str, b: Option<&Verdict>, h: Option<&Verdict>| {
            (rank, format!("{what}: {id}: {} -> {}", show(b), show(h)))
        };
        match (
            base.get(id).cloned().flatten(),
            head.get(id).cloned().flatten(),
        ) {
            (Some(b), Some(h)) if b == h => {}
            (None, None) => {}
            (Some(b), Some(h)) => {
                // A document-level flip with unchanged inputs (a root error)
                // counts in its direction too.
                let document = |v: &Verdict| v.ok.unwrap_or(v.exit_code == 0);
                let (loosened, tightened) = (
                    moved(&b, &h, false) || !document(&b) && document(&h),
                    moved(&b, &h, true) || document(&b) && !document(&h),
                );
                if loosened {
                    lines.push(line(0, "REJECT-TO-ACCEPT", Some(&b), Some(&h)));
                }
                if tightened {
                    lines.push(line(1, "accept-to-reject", Some(&b), Some(&h)));
                }
                if !loosened && !tightened {
                    lines.push(line(2, "changed", Some(&b), Some(&h)));
                }
            }
            (b, h) => lines.push(line(3, "only one side ran", b.as_ref(), h.as_ref())),
        }
    }
    lines.sort();
    lines.into_iter().map(|(_, line)| line).collect()
}

/// TEST-T031: compare two specification reports, the base's and the head's
/// (`RSSIG_VERDICT_BASE`, `RSSIG_VERDICT_HEAD`), and print every verdict that
/// moved. Run by `scripts/verdict-report.sh`, never by an ordinary run.
#[test]
#[ignore = "on demand: scripts/verdict-report.sh"]
fn verdict_report() {
    let read = |var: &str| -> Value {
        let path = std::env::var_os(var).unwrap_or_else(|| panic!("{var} is not set"));
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    };
    let (base, head) = (read("RSSIG_VERDICT_BASE"), read("RSSIG_VERDICT_HEAD"));
    let not_run = |report: &Value| verdicts(report).values().filter(|v| v.is_none()).count();
    let changes = verdict_changes(&base, &head);
    println!(
        "{} verdict change(s); cases not run, so not compared: base {}, head {}",
        changes.len(),
        not_run(&base),
        not_run(&head)
    );
    for change in changes {
        println!("{change}");
    }
}

/// Whether a scripted URL names one of the listed points: spelled as listed,
/// or equal to it after both are normalized as URLs (the WHATWG URL
/// serialization, which the engine compares).
fn names_a_listed_point(url: &str, points: &[String]) -> bool {
    let normalized = |raw: &str| url::Url::parse(raw).ok().map(String::from);
    points.iter().any(|point| {
        point == url || normalized(url).is_some_and(|url| normalized(point) == Some(url))
    })
}

/// What the case holds stdout's JSON document to: the `json` and `json_absent`
/// expectations, no `null` anywhere (TEST-T039), and, when nothing is
/// expected of it, that a command's diagnostics are plain text.
fn check_document(
    case: &Case,
    output: &Result<Value, serde_json::Error>,
    stderr: &[u8],
    failures: &mut Vec<String>,
) {
    if let Some(expected) = &case.expect.json {
        match output {
            Ok(output) => {
                compare(expected, output, "", failures);
                check_absent(&case.expect.json_absent, output, failures);
            }
            Err(error) => {
                failures.push(format!("stdout must be exactly one JSON document: {error}"))
            }
        }
    } else if output.is_ok() || serde_json::from_slice::<Value>(stderr).is_ok() {
        failures.push("command diagnostics must be plain text, not JSON".into());
    }
    if let Ok(output) = output {
        check_no_null(output, "", failures);
    }
}

fn execute(case: &Case, parent: &Path, fixtures: &Path, fixture_prefix: &Path) -> CaseResult {
    let extra = case_extra(
        case,
        verdict_run(),
        std::env::var("RSSIG_SPEC_EXTRA_ARGS").ok(),
    );
    let command = argv(case, parent, fixtures, fixture_prefix, &extra);
    // A case with no injected source runs the built-in one, which resolves
    // and fetches any point its URL policy passes: such a case is not run.
    let would_resolve = built_in_source_points_it_would_resolve(case, fixtures, fixture_prefix);
    if !would_resolve.is_empty() {
        return CaseResult {
            id: case.id.clone(),
            command: command
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect(),
            exit_code: u8::MAX,
            output: Value::Null,
            stdout: String::new(),
            stderr: String::new(),
            failures: vec![format!(
                "not run: the built-in CRL source may resolve a point ({would_resolve:?}); \
                 inject a source with crl_responses"
            )],
        };
    }
    struct Source<'a> {
        responses: &'a BTreeMap<String, String>,
        /// The size each URL's body is zero-padded to.
        pad_to: Option<&'a BTreeMap<String, usize>>,
        by_certificate: Option<&'a BTreeMap<String, spec_suite::CertificateAnswer>>,
        errors: Option<&'a BTreeMap<String, rssig_engine::domain::CrlSourceErrorKind>>,
        /// Screen each URL with the built-in source's policy before requesting it.
        public_http_only: bool,
        fixtures: &'a Path,
        requests: &'a mut Vec<String>,
        /// What is wrong with the case itself, reported as its failures.
        problems: &'a mut Vec<String>,
        /// The certificates whose answer, plain or scripted, the engine asked for.
        asked: &'a mut std::collections::BTreeSet<String>,
    }
    impl rssig_engine::retrieval::CrlSource for Source<'_> {
        fn crls(
            &mut self,
            request: &rssig_engine::retrieval::CrlRequest<'_>,
        ) -> Result<rssig_engine::retrieval::CrlResponse, rssig_engine::retrieval::CrlSourceError>
        {
            use sha2::Digest;
            let certificate: String = sha2::Sha256::digest(request.certificate)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            // A source keyed by certificate answers such a certificate with
            // its answer alone, within the allowance, and requests none of
            // its listed URLs.
            if let Some(answer) = self
                .by_certificate
                .and_then(|answers| answers.get(&certificate))
            {
                self.asked.insert(certificate.clone());
                use rssig_engine::retrieval::{CrlResponse, CrlSourceError, SourcedCrl};
                let read =
                    |name: &String| std::fs::read(fixture_path(self.fixtures, name)).unwrap();
                let failure = |failure: &spec_suite::ScriptedFailure| {
                    let error = CrlSourceError::new(failure.kind, "injected CRL source failure");
                    match &failure.url {
                        Some(url) => error.with_url(url.clone()),
                        None => error,
                    }
                };
                // A scripted URL that is no listed point of this request would
                // turn a case about the point into one about a URL outside
                // the request. A source may name one, but a case must not do
                // it by accident. A point may be named as listed or in its
                // normalized form, which the engine matches too.
                let unlisted = |url: &Option<String>| {
                    url.as_ref()
                        .filter(|url| !names_a_listed_point(url, request.distribution_points))
                        .map(|url| {
                            format!(
                                "scripted url {url} is not a listed point of the request {:?} \
                                 (spell it as listed or in its normalized form)",
                                request.distribution_points
                            )
                        })
                };
                return match answer {
                    spec_suite::CertificateAnswer::Fixture(name) => {
                        let bytes = read(name);
                        self.problems.extend(unpadded_answer_over_allowance(
                            name,
                            bytes.len(),
                            request.max_bytes,
                        ));
                        Ok(CrlResponse::new().with_crl(SourcedCrl::new(bytes)))
                    }
                    spec_suite::CertificateAnswer::Scripted(script) => {
                        // Every problem of the answer is found first: its shape
                        // (checked here too, as a test may run a changed case
                        // without validating it), its sizes and its URLs. An
                        // answer with any problem is never sent: the source
                        // aborts instead, so the engine never runs a response
                        // other than the one the case scripts, and the case
                        // fails on the problems, each named.
                        let crls = script.crls.as_deref().unwrap_or_default();
                        let files: Vec<Vec<u8>> = crls.iter().map(|crl| read(&crl.file)).collect();
                        let lens: Vec<usize> = files.iter().map(Vec::len).collect();
                        let (sizes, mut problems) = scripted_bodies(crls, &lens, request.max_bytes);
                        if let Some(problem) = scripted_answer_problem(script) {
                            problems.push(format!("a scripted answer {problem}"));
                        }
                        let urls = crls
                            .iter()
                            .map(|crl| &crl.url)
                            .chain(script.failures.iter().flatten().map(|f| &f.url))
                            .chain(script.error.iter().map(|e| &e.url));
                        for url in urls {
                            problems.extend(unlisted(url));
                        }
                        if !problems.is_empty() {
                            self.problems.extend(problems);
                            return Err(CrlSourceError::new(
                                rssig_engine::domain::CrlSourceErrorKind::Abort,
                                "the case's scripted answer has a problem; nothing is sent",
                            ));
                        }
                        if let Some(error) = &script.error {
                            return Err(failure(error));
                        }
                        let mut response = CrlResponse::new();
                        for ((crl, mut bytes), size) in crls.iter().zip(files).zip(sizes) {
                            bytes.resize(size, 0);
                            let body = SourcedCrl::new(bytes);
                            response = response.with_crl(match &crl.url {
                                Some(url) => body.with_url(url.clone()),
                                None => body,
                            });
                        }
                        for item in script.failures.iter().flatten() {
                            response = response.with_failure(failure(item));
                        }
                        Ok(response)
                    }
                };
            }
            let response = rssig_engine::retrieval::fetch_each(request, |url, max_bytes| {
                use rssig_engine::domain::CrlSourceErrorKind;
                use rssig_engine::retrieval::CrlSourceError;
                // A URL the built-in source refuses before resolving is never
                // requested (CRL-037).
                if self.public_http_only {
                    rssig::crl::check_public_http_url(url)?;
                }
                self.requests.push(url.to_owned());
                if let Some(kind) = self.errors.and_then(|errors| errors.get(url)) {
                    return Err(CrlSourceError::new(*kind, "injected CRL fetch error"));
                }
                let name = self.responses.get(url).ok_or_else(|| {
                    CrlSourceError::new(CrlSourceErrorKind::Failed, "no injected CRL response")
                })?;
                let mut bytes = std::fs::read(fixture_path(self.fixtures, name)).unwrap();
                match self.pad_to.and_then(|pads| pads.get(url)) {
                    // Only padding: a size under the file's would cut it, and
                    // one outside the bound is `validate`'s, never padded to.
                    Some(&size) if (bytes.len()..=MAX_PAD_TO).contains(&size) => {
                        bytes.resize(size, 0);
                    }
                    Some(&size) => self.problems.push(format!(
                        "pad_to {size} for {url} is not from the size of {name} ({} bytes) to {MAX_PAD_TO}",
                        bytes.len()
                    )),
                    None => self
                        .problems
                        .extend(unpadded_answer_over_allowance(name, bytes.len(), max_bytes)),
                }
                Ok(rssig_engine::retrieval::SourcedCrl::new(bytes))
            });
            Ok(response)
        }
    }
    let mut requests = Vec::new();
    let mut problems = Vec::new();
    let mut asked = std::collections::BTreeSet::new();
    // One run of the case, with or without a logger.
    let run = |logger: Option<&Records>,
               requests: &mut Vec<String>,
               problems: &mut Vec<String>,
               asked: &mut BTreeSet<String>| {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let mut source = case.crl_responses.as_ref().map(|responses| Source {
            responses,
            pad_to: case.crl_response_pad_to.as_ref(),
            by_certificate: case.crl_certificate_responses.as_ref(),
            errors: case.crl_errors.as_ref(),
            public_http_only: case.crl_public_http_only == Some(true),
            fixtures,
            requests,
            problems,
            asked,
        });
        let mut host = cli::Host::new();
        if let Some(source) = source.as_mut() {
            host = host.with_crl_source(source);
        }
        if let Some(logger) = logger {
            host = host.with_logger(logger);
        }
        let exit_code = cli::run_with_host(&command, &mut stdout, &mut stderr, host).unwrap();
        (exit_code, stdout, stderr)
    };
    // The run the case pins is the binary's, which injects no logger.
    // LIB-T026: a second run with a logger, whose records are checked below;
    // a logger changes nothing a run writes (docs/logging.md, "Limits"). It
    // runs on its own thread, at the same time: the differentials' counts
    // are per thread, so this thread's stay those of the pinned runs.
    let records = Records::default();
    let (logged, (exit_code, stdout, stderr)) = std::thread::scope(|scope| {
        let logged = scope.spawn(|| {
            let (mut requests, mut problems, mut asked) = (Vec::new(), Vec::new(), BTreeSet::new());
            let run = run(Some(&records), &mut requests, &mut problems, &mut asked);
            (run, requests, problems, asked)
        });
        let pinned = run(None, &mut requests, &mut problems, &mut asked);
        (
            logged
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            pinned,
        )
    });
    let (logged, logged_requests, mut logged_problems, logged_asked) = logged;
    let output = serde_json::from_slice::<Value>(&stdout);
    // The engine asks about several certificates, and a source is called for
    // each: say each problem once.
    problems.sort_unstable();
    problems.dedup();
    logged_problems.sort_unstable();
    logged_problems.dedup();
    let mut failures = Vec::new();
    if logged_problems != problems {
        failures.push(format!(
            "a logger changed what the CRL source found wrong with the case: \
             {logged_problems:?} with one, {problems:?} without"
        ));
    }
    failures.extend(problems);
    if logged_requests != requests {
        failures.push(format!(
            "a logger changed the CRL requests: {logged_requests:?} with one, {requests:?} without"
        ));
    }
    if logged_asked != asked {
        failures.push(format!(
            "a logger changed the certificates the CRL source was asked about: \
             {logged_asked:?} with one, {asked:?} without"
        ));
    }
    if logged.0 != exit_code {
        failures.push(format!(
            "a logger changed the exit code: {} with one, {exit_code} without",
            logged.0
        ));
    }
    for (part, with, without) in [
        ("stdout", logged.1, stdout.clone()),
        ("stderr", logged.2, stderr.clone()),
    ] {
        if with != without {
            failures.push(format!(
                "a logger changed the {part}: {:?} with one, {:?} without",
                String::from_utf8_lossy(&with),
                String::from_utf8_lossy(&without)
            ));
        }
    }
    // An answer, plain or scripted, nobody asked for means the case no longer tests what
    // it says: the certificate's hash went stale, or the engine stopped asking.
    for key in case
        .crl_certificate_responses
        .iter()
        .flat_map(BTreeMap::keys)
    {
        if !asked.contains(key) {
            failures.push(format!(
                "the injected answer for certificate {key} was never requested (a stale \
                 hash, or the engine stopped before asking: look at the other failures first)"
            ));
        }
    }
    if let Some(expected) = &case.expect.crl_requests {
        compare(
            &serde_json::json!(expected),
            &serde_json::json!(requests),
            "/crl_requests",
            &mut failures,
        );
    }
    check_document(case, &output, &stderr, &mut failures);
    let output = output.unwrap_or(Value::Null);
    let stdout = String::from_utf8(stdout).unwrap();
    let stderr = String::from_utf8(stderr).unwrap();
    for (name, actual, expected, fragments) in [
        (
            "stdout",
            &stdout,
            case.expect.stdout.as_deref(),
            &case.expect.stdout_contains,
        ),
        (
            "stderr",
            &stderr,
            case.expect.stderr.as_deref(),
            &case.expect.stderr_contains,
        ),
    ] {
        if let Some(expected) = expected {
            if actual != expected {
                failures.push(format!("{name}: expected {expected:?}, got {actual:?}"));
            }
        } else if name == "stderr" && fragments.is_empty() && !actual.is_empty() {
            failures.push(format!("unexpected stderr: {actual:?}"));
        }
        for fragment in fragments {
            if !actual.contains(fragment) {
                failures.push(format!("{name}: expected {fragment:?}, got {actual:?}"));
            }
        }
    }
    for fragment in &case.expect.stderr_once {
        let count = stderr.matches(fragment.as_str()).count();
        if count != 1 {
            failures.push(format!(
                "stderr: expected {fragment:?} exactly once, found {count}: {stderr:?}"
            ));
        }
    }
    if exit_code != case.expect.exit_code {
        failures.push(format!(
            "exit code: expected {}, got {exit_code}",
            case.expect.exit_code
        ));
    }
    check_detail_is_message(&output, "", &mut failures);
    check_answer_size(&case.command, &output, &mut failures);
    check_no_debug_text(&output, error_variant_names(), "", &mut failures);
    for message in records.0.into_inner().unwrap() {
        RECORDS_CHECKED.set(RECORDS_CHECKED.get() + 1);
        RECORDS_SEEN.with_borrow_mut(|seen| {
            seen.extend(NAMED_RECORDS.iter().filter(|f| message.contains(*f)));
        });
        if let Some(found) = debug_text_in_record(&message) {
            failures.push(format!(
                "log record: Rust Debug text {found:?} in {message:?}"
            ));
        }
    }
    check_root_problem(&output, &mut failures);
    for (pointer, fragment) in &case.expect.contains {
        if !output
            .pointer(pointer)
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains(fragment))
        {
            failures.push(format!(
                "{pointer}: expected string containing {fragment:?}"
            ));
        }
    }
    CaseResult {
        id: case.id.clone(),
        command: command
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect(),
        exit_code,
        output,
        stdout,
        stderr,
        failures,
    }
}

/// Every case's `decision` names an entry in force in a committed decision
/// index, and the committed indexes are well formed.
#[test]
fn case_decisions_name_committed_entries() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let suite: Suite =
        serde_json::from_slice(&std::fs::read(root.join("tests/cases.json")).unwrap()).unwrap();
    suite.validate().unwrap();
    let decisions = committed_decisions().unwrap();
    assert!(
        decisions.contains_key("CRL-001"),
        "docs/crl.md is not indexed"
    );
    assert!(
        suite.cases.iter().any(|case| case.decision.is_some()),
        "no case names a decision"
    );
}

/// The cases that `text` names. A word is a run of letters, digits, `.`,
/// `_` and `-`, less the dots that end a sentence; it names cases when it
/// - is a case ID of `ids` with a hyphen, in backticks or not;
/// - names a family by a start of their IDs (`pe-001-` in `pe-001-*`,
///   `pe-001-ba` in `pe-001-ba*`): a word with three digits and a hyphen
///   after its first part, that a case ID starts with, in backticks or not.
///
/// A code span names cases when it
/// - names a family by an end of their IDs (`-revoked`, `*-revoked`): a
///   hyphen, then a word, that a case ID ends with. A command-line option
///   alone in backticks (`-untrusted`) that a case ID ends with is such an
///   end too, so an entry writes the option with its command (`openssl
///   verify -untrusted`);
/// - is shaped as a case ID (`pe-001-gone`): the first part of some case's
///   ID, three digits, a hyphen and lowercase letters, digits and hyphens.
///   It counts even when no case has that ID any more, since an entry may
///   name a case since removed; a family of removed cases (`pe-001-gone-*`)
///   is not counted.
///
/// A case ID without a hyphen (`rfc3161`) is also a word, so prose naming it
/// is not told apart from a case and is not counted.
fn cases_named<'t>(text: &'t str, ids: &BTreeSet<&str>) -> BTreeSet<&'t str> {
    let family = |word: &str| {
        word.split_once('-').is_some_and(|(_, rest)| {
            rest.len() >= 4
                && rest.as_bytes()[..3].iter().all(u8::is_ascii_digit)
                && rest.as_bytes()[3] == b'-'
        }) && ids.iter().any(|id| id.starts_with(word))
    };
    let shaped = |code: &str| {
        code.split_once('-').is_some_and(|(prefix, rest)| {
            ids.iter().any(|id| {
                id.strip_prefix(prefix)
                    .is_some_and(|tail| tail.starts_with('-'))
            }) && rest.len() > 4
                && rest.as_bytes()[..3].iter().all(u8::is_ascii_digit)
                && rest.as_bytes()[3] == b'-'
                && rest[4..]
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    };
    let removed = text
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|code| shaped(code));
    let ends = text
        .split('`')
        .skip(1)
        .step_by(2)
        .map(|code| code.trim_start_matches(['*', '…']))
        .filter(|code| {
            code.starts_with('-')
                && !code.starts_with("--")
                && ids.iter().any(|id| id.ends_with(code))
        });
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        .map(|word| word.trim_end_matches('.'))
        .filter(|word| word.contains('-') && (ids.contains(word) || family(word)))
        .chain(ends)
        .chain(removed)
        .collect()
}

/// `cases_named` finds a case ID in backticks and at a sentence's end, a
/// family of cases named by a start of their IDs or, in backticks, by an end
/// of them, and a code span shaped as a case ID no case has; and not a case
/// ID inside a longer word, a fixture's file name, a start no case ID
/// continues, a start without three digits and a hyphen after its first
/// part, an end no case ID has, an end out of backticks, an option (`--x`),
/// a span only nearly shaped as a case ID, or a case ID without a hyphen.
#[test]
fn cases_named_finds_a_case_id_in_prose() {
    let ids = BTreeSet::from([
        "pe-001-bad",
        "pe-001-bad-ku",
        "pe-0012-x",
        "msi-abc-v4",
        "good-pe64",
        "revoked",
        "x--ku",
    ]);
    let named = |text| cases_named(text, &ids).into_iter().collect::<Vec<_>>();
    assert_eq!(named("as `pe-001-bad` shows"), ["pe-001-bad"]);
    assert_eq!(named("it fails in pe-001-bad."), ["pe-001-bad"]);
    assert_eq!(named("as `good-pe64` shows"), ["good-pe64"]);
    assert_eq!(named("the removed `pe-777-gone-2`"), ["pe-777-gone-2"]);
    assert!(named("pe-777-gone, `pe-777-gone.exe`, `Pe-777-gone`, `pe-77a-gone`").is_empty());
    assert!(named("`-777-gone`, `pe-777-Gone`, `pe-7777-gone` and `pe-777-`").is_empty());
    assert!(named("`aes-128-cbc` and `pe-777-gone-*`").is_empty());
    assert_eq!(named("the `pe-001-*` cases"), ["pe-001-"]);
    assert_eq!(named("`pe-001-bad-{ku,eku}`"), ["pe-001-bad-"]);
    assert_eq!(named("`pe-001-ba*`"), ["pe-001-ba"]);
    assert_eq!(named("the `-bad-ku` case"), ["-bad-ku"]);
    assert_eq!(named("the `*-ku` cases"), ["-ku"]);
    assert_eq!(named("the `…-ku` cases"), ["-ku"]);
    assert_eq!(named("`-ku`, but not `openssl x -ku`"), ["-ku"]);
    assert!(named("`-crl_check`, `bad-ku` and -bad-ku").is_empty());
    assert!(named("pe-001-bad-too and `good-pe64.exe`").is_empty());
    assert!(named("`pe-002-*`, `good-*`, `pe-001` and `pe-0`").is_empty());
    assert!(named("`msi-abc-*` and `pe-0012*`").is_empty());
    assert!(named("a revoked signer").is_empty());
    assert!(named("`--ku`").is_empty());
}

/// The text of each decision entry of `decisions` in `document`, from the
/// line after its `### PREFIX-NNN: ` heading to the next heading, its lines
/// joined so that a code span wrapped onto the next line stays one span.
fn entry_texts(document: &str, decisions: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut current = false;
    for line in document.lines() {
        if line.starts_with('#') {
            let id = line
                .strip_prefix("### ")
                .and_then(|h| h.split_once(": "))
                .map(|(id, _)| id)
                .filter(|id| decisions.contains_key(*id));
            current = id.is_some();
            if let Some(id) = id {
                entries.push((id.to_owned(), String::new()));
            }
        } else if current && let Some((_, body)) = entries.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    entries
}

/// `entry_texts` reads an entry to the next heading of any level, and only
/// entries the decisions hold, and keeps a code span wrapped across lines
/// whole, so `cases_named` reads a backticked end after it.
#[test]
fn entry_texts_keep_a_wrapped_code_span_whole() {
    let decisions = BTreeMap::from([("PE-900".to_owned(), "acceptance".to_owned())]);
    let document = "### PE-900: t\nsee `a\nb` and `-bad-ku`\n## Other\n`-x-ku`\n\
                    ### PE-901: u\n`-y-ku`\n";
    let entries = entry_texts(document, &decisions);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, "PE-900");
    let ids = BTreeSet::from(["pe-900-bad-ku", "pe-900-x-ku", "pe-900-y-ku"]);
    let named: Vec<_> = cases_named(&entries[0].1, &ids).into_iter().collect();
    assert_eq!(named, ["-bad-ku"]);
}

/// An entry does not list its cases (docs/decisions.md, "Entry format"): no
/// decision entry under docs/, from the line after its heading to the next
/// heading, names a case of `tests/cases.json` or a family of them as
/// [`cases_named`] reads them.
#[test]
fn no_entry_names_a_case() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let suite: Suite =
        serde_json::from_slice(&std::fs::read(root.join("tests/cases.json")).unwrap()).unwrap();
    let ids: BTreeSet<&str> = suite.cases.iter().map(|case| case.id.as_str()).collect();
    let decisions = committed_decisions().unwrap();
    let mut named: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for entry in std::fs::read_dir(root.join("docs")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "md") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for (id, body) in entry_texts(&text, decisions) {
            let cases = cases_named(&body, &ids);
            if !cases.is_empty() {
                named.insert(id, cases.into_iter().map(str::to_owned).collect());
            }
        }
    }
    assert!(
        named.is_empty(),
        "an entry does not list its cases (docs/decisions.md, \"Entry format\"): \
         say what the cases or their guards hold instead, and write a command-line \
         option that a case ID ends with beside its command: {named:?}"
    );
}

/// The most words a decision entry has beside its "Decided by" and "Unit
/// tests" fields (docs/decisions.md, "Length and shape", which says why).
const MAX_ENTRY_WORDS: usize = 250;

/// The entries longer than [`MAX_ENTRY_WORDS`], each index's until its trim
/// task takes them out. This list and the two below only shrink: an entry
/// that is not on them is brought to the shape, not added, but for what
/// docs/decisions.md, "Length and shape", lets an older pull request add. It
/// holds no lengths, so that an edit of a long entry changes no number here.
const LONGER_ENTRIES: &[&str] = &[
    "ALG-001",
    "ALG-002",
    "ALG-004",
    "ALG-005",
    "ALG-006",
    "ALG-007",
    "ALG-008",
    "APPX-014",
    "CAB-001",
    "CAB-003",
    "CAB-007",
    "CAB-008",
    "CRL-002",
    "CRL-007",
    "CRL-008",
    "CRL-009",
    "CRL-010",
    "CRL-013",
    "CRL-015",
    "CRL-016",
    "CRL-017",
    "CRL-020",
    "CRL-027",
    "CRL-028",
    "CRL-033",
    "CRL-037",
    "CRL-039",
    "CRL-041",
    "CRL-042",
    "CRL-043",
    "CRL-045",
    "CRL-046",
    "CRL-047",
    "CRL-049",
    "CRL-051",
    "CRL-052",
    "CRL-053",
    "CRL-055",
    "CRL-056",
    "CRL-057",
    "CRL-058",
    "CRL-059",
    "CRL-060",
    "CRL-061",
    "CRL-062",
    "CRL-063",
    "CRL-064",
    "CRL-065",
    "CRL-066",
    "CRL-067",
    "CRL-068",
    "LIMIT-001",
    "LIMIT-002",
    "LIMIT-003",
    "LIMIT-004",
    "LIMIT-005",
    "LIMIT-006",
    "LIMIT-007",
    "LIMIT-008",
    "LIMIT-009",
    "LIMIT-010",
    "LIMIT-011",
    "PATH-006",
    "PATH-007",
    "PATH-011",
    "PATH-013",
    "PATH-014",
    "PATH-015",
    "PATH-016",
    "PATH-022",
    "PATH-023",
    "PATH-025",
    "PATH-026",
    "PATH-027",
    "PATH-028",
    "PATH-029",
    "PATH-031",
    "PATH-032",
    "PATH-033",
    "PATH-034",
    "PATH-035",
    "PATH-036",
    "PATH-037",
    "PATH-038",
    "PATH-039",
    "PATH-040",
    "PATH-041",
    "PATH-042",
    "PE-001",
    "PE-002",
    "PE-003",
    "PE-004",
    "PE-005",
    "PE-008",
    "POLICY-001",
    "POLICY-003",
    "POLICY-004",
    "POLICY-007",
    "POLICY-008",
    "POLICY-009",
    "TIME-005",
    "TIME-013",
    "TIME-014",
    "TIME-015",
    "TIME-017",
    "TRUST-001",
    "TRUST-002",
    "TRUST-003",
    "TRUST-005",
    "TRUST-006",
    "TRUST-007",
    "TRUST-008",
    "TRUST-009",
    "TSA-003",
    "TSA-005",
    "TSA-006",
    "TSA-008",
    "TSA-010",
];

/// The entries without "Sources", until CRL-T128 adds them.
const ENTRIES_WITHOUT_SOURCES: &[&str] = &["CRL-040"];

/// The entries that no case names and that have no "Unit tests", until their
/// index's trim task names a test.
const ENTRIES_WITHOUT_A_TEST: &[&str] = &[];

/// A decision entry's shape: its words outside "Decided by" and "Unit tests",
/// whether its "Sources" hold text, and whether its "Unit tests" name a `.rs`
/// file. That such a field names a test of the file is
/// `every_unit_test_an_entry_names_is_in_a_file_it_names`'s to check.
#[derive(Debug, PartialEq)]
struct EntryShape {
    words: usize,
    sources: bool,
    unit_tests: bool,
}

impl EntryShape {
    fn is_too_long(&self) -> bool {
        self.words > MAX_ENTRY_WORDS
    }
}

/// The shape of an entry's text as [`entry_texts`] gives it. A field starts at
/// `- **Label:**` and goes on over the lines right after it that two spaces
/// indent, as [`parse_decisions`] and the check of "Unit tests" in
/// `tests/repository/names.rs` read one; any other line is the entry's own
/// text again. Words are what white space separates, a list's marks and a
/// field's label included.
fn entry_shape(body: &str) -> EntryShape {
    let mut shape = EntryShape {
        words: 0,
        sources: false,
        unit_tests: false,
    };
    let mut field = "";
    for line in body.lines() {
        let mut text = line;
        if !line.starts_with("  ") {
            (field, text) = line
                .strip_prefix("- **")
                .and_then(|rest| rest.split_once(":**"))
                .unwrap_or(("", line));
        }
        shape.sources |= field == "Sources" && !text.trim().is_empty();
        shape.unit_tests |= field == "Unit tests" && text.contains(".rs`");
        if !matches!(field, "Decided by" | "Unit tests") {
            shape.words += line.split_whitespace().count();
        }
    }
    shape
}

/// The lines starting with `#` that cut an entry's text short, each after its
/// entry's ID: [`entry_texts`] ends an entry at any such line, and only what
/// Markdown reads as a level-two heading or the next entry's is an end; what
/// follows any other would be counted nowhere.
fn cut_short(document: &str, decisions: &BTreeMap<String, String>) -> Vec<String> {
    let headings: BTreeSet<usize> = pulldown_cmark::Parser::new(document)
        .into_offset_iter()
        .filter(|(event, _)| {
            matches!(
                event,
                pulldown_cmark::Event::Start(pulldown_cmark::Tag::Heading { .. })
            )
        })
        .map(|(_, range)| range.start)
        .collect();
    let mut found = Vec::new();
    let mut current = None;
    let mut next = 0;
    for line in document.split_inclusive('\n') {
        let at = next;
        next += line.len();
        let line = line.trim_end();
        if !line.starts_with('#') {
            continue;
        }
        let id = line
            .strip_prefix("### ")
            .and_then(|heading| heading.split_once(": "))
            .map(|(id, _)| id)
            .filter(|id| decisions.contains_key(*id));
        if headings.contains(&at) && (id.is_some() || line.starts_with("## ")) {
            current = id;
        } else if let Some(entry) = current {
            found.push(format!("{entry} is cut short by {line:?}"));
        }
    }
    found
}

/// The entries of a list of exceptions that have no place on it, and the
/// entries that break the rule and are not on it.
fn list_problems(name: &str, list: &[&str], breaks: &BTreeMap<&str, bool>) -> Vec<String> {
    let mut problems = Vec::new();
    for id in list {
        match breaks.get(id) {
            None => problems.push(format!("{name} lists {id}, which is no entry")),
            Some(false) => problems.push(format!("{name} lists {id}, which no longer needs it")),
            Some(true) => {}
        }
    }
    for (id, _) in breaks.iter().filter(|(_, breaks)| **breaks) {
        if !list.contains(id) {
            problems.push(format!("{id} breaks the rule of {name}"));
        }
    }
    problems
}

/// A decision entry has the shape docs/decisions.md, "Entry format", gives:
/// at most [`MAX_ENTRY_WORDS`] words, "Sources", and "Unit tests" where no
/// case names it; but for the three lists above, which hold no entry that has
/// the shape or that is gone. No line cuts an entry's text short
/// ([`cut_short`]).
#[test]
fn every_entry_keeps_to_its_shape() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let suite: Suite =
        serde_json::from_slice(&std::fs::read(root.join("tests/cases.json")).unwrap()).unwrap();
    let pinned: BTreeSet<&str> = suite
        .cases
        .iter()
        .filter_map(|case| case.decision.as_deref())
        .collect();
    let decisions = committed_decisions().unwrap();
    let mut shapes: BTreeMap<String, EntryShape> = BTreeMap::new();
    let mut cut = Vec::new();
    for entry in std::fs::read_dir(root.join("docs")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "md") {
            let text = std::fs::read_to_string(&path).unwrap();
            cut.extend(cut_short(&text, decisions));
            for (id, body) in entry_texts(&text, decisions) {
                shapes.insert(id, entry_shape(&body));
            }
        }
    }
    assert!(shapes.keys().eq(decisions.keys()), "every entry is read");
    let breaking = |rule: &dyn Fn(&str, &EntryShape) -> bool| {
        shapes
            .iter()
            .map(|(id, shape)| (id.as_str(), rule(id, shape)))
            .collect::<BTreeMap<_, _>>()
    };
    let longer = breaking(&|_, shape| shape.is_too_long());
    let unsourced = breaking(&|_, shape| !shape.sources);
    let untested = breaking(&|id, shape| !shape.unit_tests && !pinned.contains(id));
    let problems = [
        cut,
        list_problems("LONGER_ENTRIES", LONGER_ENTRIES, &longer),
        list_problems(
            "ENTRIES_WITHOUT_SOURCES",
            ENTRIES_WITHOUT_SOURCES,
            &unsourced,
        ),
        list_problems("ENTRIES_WITHOUT_A_TEST", ENTRIES_WITHOUT_A_TEST, &untested),
    ]
    .concat();
    assert!(
        problems.is_empty(),
        "an entry holds its rule, who decided it, its reason with the source and its tests, in at \
         most {MAX_ENTRY_WORDS} words beside \"Decided by\" and \"Unit tests\" \
         (docs/decisions.md, \"Length and shape\", which says what to cut first): {problems:#?}"
    );
}

/// `entry_shape` counts the words of an entry outside the two fields that are
/// not counted, over their wrapped lines and nested lists, counts the text
/// after them again, and finds Sources only with text in it and "Unit tests"
/// only with a `.rs` file.
#[test]
fn an_entrys_shape_is_read_from_its_text() {
    let shape = |body| {
        let EntryShape {
            words,
            sources,
            unit_tests,
        } = entry_shape(body);
        (words, sources, unit_tests)
    };
    assert_eq!(shape("One two\nthree.\n\n- a list\n"), (6, false, false));
    let full = "Rule text.\n\n- **Status:** Decided\n- **Decided by:** owner, PR #1:\n  \"many words\"\n  more\n\
                - **Sources:**\n  - RFC 5280\n- **Unit tests:** `a_test` in\n  `a.rs`\n- **Note:** last\n";
    assert_eq!(shape(full), (2 + 3 + 2 + 3 + 3, true, true));
    assert_eq!(
        shape("- **Unit tests:** `a_test`, none\n\nA paragraph after `b.rs`.\n"),
        (4, false, false)
    );
    assert_eq!(
        shape("- **Decided by:** x\n- own item\n  wrapped\n"),
        (4, false, false)
    );
    assert_eq!(
        shape("- **Sources:**\n\n- **Unit tests:**\n"),
        (2, false, false)
    );
    // Text that a blank line or a narrower indent parts from its field is the
    // entry's own, so a test named there is none.
    assert_eq!(
        shape("- **Unit tests:**\n\n  - `a_test` in `a.rs`\n"),
        (4, false, false)
    );
    assert_eq!(
        shape("- **Unit tests:** none, see\n `a.rs`\n- **Sources:**\n\n  - x\n"),
        (5, false, false)
    );
    assert_eq!(shape("the **Sources:** of it\n"), (4, false, false));
    assert!(!entry_shape(&"word ".repeat(250)).is_too_long());
    assert!(entry_shape(&"word ".repeat(251)).is_too_long());
}

/// A deeper heading, one that is no entry's, and a `#` line of a code block,
/// of any level, cut an entry short; a level-two heading and the next entry
/// end it, and what follows a level-two heading is no entry's.
#[test]
fn a_line_that_cuts_an_entry_short_is_found() {
    let decisions = BTreeMap::from([
        ("PE-001".to_owned(), "acceptance".to_owned()),
        ("PE-002".to_owned(), "acceptance".to_owned()),
    ]);
    let found = |document| cut_short(document, &decisions);
    let whole = "# T\n### Before\n### PE-001: a\nx\n### PE-002: b\n~~~\nx\n~~~\n## End\n#### Sub\n";
    assert!(found(whole).is_empty());
    let cut = "### PE-001: a\n#### More\n### PE-002: b\n~~~\n# run\n```\n## run\n```\n~~~\n### PE-009: c\n";
    assert_eq!(
        found(cut),
        [
            "PE-001 is cut short by \"#### More\"",
            "PE-002 is cut short by \"# run\"",
            "PE-002 is cut short by \"## run\"",
            "PE-002 is cut short by \"### PE-009: c\""
        ]
    );
}

/// A list of exceptions fails on an entry that breaks its rule and is not on
/// it, on one that no longer breaks it, and on one that is gone.
#[test]
fn a_list_of_exceptions_holds_exactly_the_entries_that_need_it() {
    let breaks = BTreeMap::from([("PE-001", true), ("PE-002", false), ("PE-003", true)]);
    let problems = |list: &[&str]| list_problems("LIST", list, &breaks);
    assert!(problems(&["PE-001", "PE-003"]).is_empty());
    assert_eq!(problems(&["PE-001"]), ["PE-003 breaks the rule of LIST"]);
    assert_eq!(
        problems(&["PE-001", "PE-002", "PE-003", "PE-009"]),
        [
            "LIST lists PE-002, which no longer needs it",
            "LIST lists PE-009, which is no entry"
        ]
    );
}

/// Every case without a `decision` is claimed by exactly one decision index
/// and one of its candidate rules in `tests/decision-claims.json`, and each
/// candidate key is listed in that index's "Candidate rules" section.
#[test]
fn undecided_cases_are_claimed_by_exactly_one_index() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let suite: Suite =
        serde_json::from_slice(&std::fs::read(root.join("tests/cases.json")).unwrap()).unwrap();
    let claims: Value =
        serde_json::from_slice(&std::fs::read(root.join("tests/decision-claims.json")).unwrap())
            .unwrap();
    let index = std::fs::read_to_string(root.join("docs/decisions.md")).unwrap();
    let files: BTreeMap<&str, &str> = index
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("| `")?;
            let (prefix, rest) = rest.split_once("-` | [")?;
            let (_, rest) = rest.split_once("](")?;
            Some((prefix, rest.split_once(')')?.0))
        })
        .collect();
    let decided: HashSet<&str> = suite
        .cases
        .iter()
        .filter(|case| case.decision.is_some())
        .map(|case| case.id.as_str())
        .collect();
    let mut claimed = HashSet::new();
    for (prefix, keys) in claims["claims"].as_object().expect("claims object") {
        let file = files
            .get(prefix.as_str())
            .unwrap_or_else(|| panic!("{prefix} is not listed in docs/decisions.md"));
        let text = std::fs::read_to_string(root.join("docs").join(file)).unwrap();
        let section = text
            .split_once("\n## Candidate rules\n")
            .map(|(_, rest)| rest.split("\n## ").next().unwrap_or(rest))
            .unwrap_or_else(|| panic!("docs/{file} has no Candidate rules section"));
        for (key, ids) in keys.as_object().expect("candidate keys") {
            assert!(
                section.contains(&format!("- `{key}`:")),
                "docs/{file} does not list candidate rule `{key}` under Candidate rules"
            );
            for id in ids.as_array().expect("case list") {
                let id = id.as_str().expect("case id");
                assert!(
                    !decided.contains(id),
                    "{id} names a decision but is still claimed"
                );
                assert!(claimed.insert(id.to_owned()), "{id} is claimed twice");
            }
        }
    }
    let unclaimed: Vec<_> = suite
        .cases
        .iter()
        .filter(|case| case.decision.is_none() && !claimed.contains(&case.id))
        .map(|case| case.id.as_str())
        .collect();
    assert!(unclaimed.is_empty(), "unclaimed cases: {unclaimed:?}");
    let unknown: Vec<_> = claimed
        .iter()
        .filter(|id| !suite.cases.iter().any(|case| &case.id == *id))
        .collect();
    assert!(unknown.is_empty(), "claims name unknown cases: {unknown:?}");
}

/// The indexes whose acceptance entries integrity-only verification runs
/// (POLICY-009), besides the format indexes, which `docs/decisions.md` lists.
/// `CLI-` judges an input before its format is known alike in every mode; a
/// command it refuses (exit 2) judges no file, as LIMIT-006's refusal
/// judges none.
const INTEGRITY_ONLY_INDEXES: &[&str] = &["CMS", "ALG", "TSA", "LIMIT", "CLI"];

/// The indexes whose entries integrity-only verification does not hold to
/// running in this mode, each for the reason given. Every index
/// `docs/decisions.md` lists is a format index, one of
/// [`INTEGRITY_ONLY_INDEXES`] or one of these.
const EXCLUDED_INDEXES: &[(&str, &str)] = &[
    (
        "PATH",
        "it judges a certificate path, which this mode builds none of, but \
         the reading of a certificate (PATH-033, PATH-034), which \
         PATH_FREE_ENTRIES holds, and the EKU and KeyUsage of a signer and \
         its CAs (PATH-007, PATH-008), which PATH_ENTRIES holds as \
         unchecked",
    ),
    (
        "CRL",
        "it judges revocation on a path and CRL retrieval, which this mode \
         runs none of",
    ),
    (
        "TIME",
        "it judges certificates on a path at an instant, but TIME-004, \
         which PATH_FREE_ENTRIES holds",
    ),
    (
        "TRUST",
        "it loads roots and CRLs, which this mode takes none of",
    ),
    (
        "POLICY",
        "it states the modes themselves, but the signature policy \
         (POLICY-001, POLICY-002, POLICY-012, POLICY-013) and repeated \
         verification (POLICY-010), \
         which PATH_FREE_ENTRIES holds",
    ),
    ("INSPECT", "it judges `parse`, which has no mode"),
];

/// Acceptance entries of [`EXCLUDED_INDEXES`] whose check needs no
/// certificate path (POLICY-009): of `TIME-`, that a timestamp is not after
/// the validation time; of `PATH-`, how an embedded certificate is read
/// (PATH-033, PATH-034, PATH-040, which also refuses a TSTInfo `tsa` name, and
/// PATH-041); of
/// `POLICY-`, the signature policy and that verifying again gives the same
/// result.
const PATH_FREE_ENTRIES: &[&str] = &[
    "TIME-004",
    "PATH-033",
    "PATH-034",
    "PATH-040",
    "PATH-041",
    "POLICY-001",
    "POLICY-002",
    "POLICY-010",
    "POLICY-012",
    "POLICY-013",
];

/// Acceptance entries that judge the certificates of a signer's or a TSA's
/// path, which integrity-only verification does not build (POLICY-009): it
/// accepts what they reject, the TSA's EKU (TSA-003), the EKU (PATH-007) and
/// KeyUsage (PATH-008) of a signer and its CAs, and an RDP signer's EKU
/// (RDP-003).
const PATH_ENTRIES: &[&str] = &["TSA-003", "PATH-007", "PATH-008", "RDP-003"];

/// Acceptance entries of those indexes that judge no file under
/// `--integrity-only`, each for the reason given.
const UNREACHED_ENTRIES: &[(&str, &str)] = &[
    (
        "LIMIT-001",
        "it bounds the path search, and this mode builds no path",
    ),
    (
        "LIMIT-002",
        "it bounds the CRL store, and this mode takes no CRL",
    ),
    (
        "LIMIT-006",
        "its file count refuses the command before any file is verified \
         (exit 2, `limit-006-129-files`), and its store holds the roots and \
         CRLs this mode takes none of",
    ),
    ("LIMIT-008", "it bounds `parse`, which has no mode"),
    (
        "LIMIT-011",
        "it bounds the signers of CRLs, and this mode checks no revocation",
    ),
    (
        "LIMIT-012",
        "it bounds the CRL signatures one path search checks, and this mode \
         checks no revocation",
    ),
];

/// The acceptance entries of `indexes`, [`PATH_FREE_ENTRIES`] and
/// [`PATH_ENTRIES`], but [`UNREACHED_ENTRIES`], that no case pins under
/// `--integrity-only`. An entry that rejects a file is pinned by a run that
/// rejects one too (exit 1 with an error code, the one the entry's other
/// `verify` cases reject that input with, if any do); one that only accepts,
/// by a run that verifies. The run is a case that names the entry, or a
/// POLICY-009 case on an input the entry's own `verify` cases judge alike,
/// with the same code. Each of [`PATH_ENTRIES`] is pinned instead by a
/// POLICY-009 case that verifies an input the entry rejects. A `parse` case
/// is no evidence, since `parse` can judge a file otherwise than `verify`.
fn unpinned_under_integrity_only<'a>(
    cases: &[Case],
    decisions: &'a BTreeMap<String, String>,
    indexes: &[&str],
) -> Vec<&'a str> {
    let integrity_only = |case: &Case| case.command.iter().any(|a| a == "--integrity-only");
    let code = |case: &Case| {
        case.expect
            .json
            .as_ref()
            .and_then(|json| json.pointer("/results/0/error/code"))
            .cloned()
    };
    // A file rejected with a code, not a refused command (exit 2).
    let rejected = |case: &Case| case.expect.exit_code == 1 && code(case).is_some();
    let verify = |case: &Case| case.command.first().is_some_and(|c| c == "verify");
    let mut unpinned = Vec::new();
    for (id, pins) in decisions {
        let id = id.as_str();
        let prefix = id.split_once('-').map_or(id, |(prefix, _)| prefix);
        if pins != "acceptance"
            || !(indexes.contains(&prefix)
                || PATH_FREE_ENTRIES.contains(&id)
                || PATH_ENTRIES.contains(&id))
            || UNREACHED_ENTRIES.iter().any(|(entry, _)| *entry == id)
        {
            continue;
        }
        let path = PATH_ENTRIES.contains(&id);
        let own: Vec<&Case> = cases
            .iter()
            .filter(|case| case.decision.as_deref() == Some(id) && verify(case))
            .collect();
        let rejects = own.iter().any(|case| rejected(case));
        // The codes the entry's cases outside this mode reject an input with.
        let codes = |input: &Option<String>| -> Vec<Value> {
            own.iter()
                .filter(|case| rejected(case) && !integrity_only(case) && case.input.is_some())
                .filter(|case| &case.input == input)
                .filter_map(|case| code(case))
                .collect()
        };
        let pinned = cases.iter().filter(|run| integrity_only(run)).any(|run| {
            match run.decision.as_deref() {
                Some(d) if d == id && !path => {
                    if rejects {
                        let codes = codes(&run.input);
                        rejected(run)
                            && (codes.is_empty() || code(run).is_some_and(|c| codes.contains(&c)))
                    } else {
                        run.expect.exit_code == 0
                    }
                }
                Some("POLICY-009") => own.iter().any(|case| {
                    case.input.is_some()
                        && case.input == run.input
                        && if path {
                            rejected(case) && run.expect.exit_code == 0
                        } else if rejects {
                            rejected(case) && rejected(run) && code(run) == code(case)
                        } else {
                            case.expect.exit_code == 0 && run.expect.exit_code == 0
                        }
                }),
                _ => false,
            }
        });
        if !pinned {
            unpinned.push(id);
        }
    }
    unpinned
}

/// POLICY-009's Note: every acceptance entry of a format index and of
/// [`INTEGRITY_ONLY_INDEXES`], and each of [`PATH_FREE_ENTRIES`] and
/// [`PATH_ENTRIES`], is pinned under `--integrity-only` as
/// [`unpinned_under_integrity_only`] says, but
/// [`UNREACHED_ENTRIES`]. A new entry of those indexes that runs in no
/// integrity-only case fails here, and so does a new index that is neither
/// held nor in [`EXCLUDED_INDEXES`].
#[test]
fn every_check_that_needs_no_path_is_pinned_under_integrity_only() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let suite: Suite =
        serde_json::from_slice(&std::fs::read(root.join("tests/cases.json")).unwrap()).unwrap();
    let index = std::fs::read_to_string(root.join("docs/decisions.md")).unwrap();
    let listed: BTreeSet<&str> = index
        .lines()
        .filter_map(|line| {
            line.strip_prefix("| `")?
                .split_once("-` | [")
                .map(|(p, _)| p)
        })
        .collect();
    let mut indexes = format_indexes(&index);
    indexes.extend(INTEGRITY_ONLY_INDEXES);
    let classified: BTreeSet<&str> = indexes
        .iter()
        .copied()
        .chain(EXCLUDED_INDEXES.iter().map(|(prefix, _)| *prefix))
        .collect();
    assert_eq!(
        classified.len(),
        indexes.len() + EXCLUDED_INDEXES.len(),
        "an index is classified twice"
    );
    assert_eq!(
        classified, listed,
        "every index docs/decisions.md lists is held or excluded, and only those"
    );
    let decisions = committed_decisions().unwrap();
    for id in PATH_FREE_ENTRIES
        .iter()
        .chain(PATH_ENTRIES)
        .chain(UNREACHED_ENTRIES.iter().map(|(id, _)| id))
    {
        assert_eq!(
            decisions.get(*id).map(String::as_str),
            Some("acceptance"),
            "{id} is not an acceptance entry"
        );
    }
    let unpinned = unpinned_under_integrity_only(&suite.cases, decisions, &indexes);
    assert!(
        unpinned.is_empty(),
        "no integrity-only case pins these entries' checks (POLICY-009): {unpinned:?}"
    );
}

/// A refused command (exit 2), a failure without an error code or one with
/// another code than the entry's on the same input does not pin an entry's check under
/// `--integrity-only`, by its own case or by a POLICY-009 case; a rejection
/// with the entry's code does.
#[test]
fn integrity_only_pinning_needs_a_file_rejected_with_a_code() {
    let case = |id: &str, decision: &str, input: &str, mode: &str, exit: u8, code: Option<&str>| {
        let mut expect = serde_json::json!({ "exit_code": exit });
        if let Some(code) = code {
            expect["json"] = serde_json::json!({ "results": [{ "error": { "code": code } }] });
        }
        serde_json::from_value::<Case>(serde_json::json!({
            "id": id,
            "decision": decision,
            "input": input,
            "command": ["verify", mode],
            "expect": expect,
        }))
        .unwrap()
    };
    let decisions = BTreeMap::from([("PE-900".to_owned(), "acceptance".to_owned())]);
    let full = case(
        "full",
        "PE-900",
        "bad.exe",
        "--no-revocation",
        1,
        Some("invalid_pe"),
    );
    let pinned = |run: Case| {
        unpinned_under_integrity_only(&[full.clone(), run], &decisions, &["PE"]).is_empty()
    };
    let own = |exit, code| case("io", "PE-900", "bad.exe", "--integrity-only", exit, code);
    let policy = |exit, code| {
        case(
            "io",
            "POLICY-009",
            "bad.exe",
            "--integrity-only",
            exit,
            code,
        )
    };
    assert!(pinned(own(1, Some("invalid_pe"))));
    assert!(!pinned(own(2, Some("invalid_pe"))));
    assert!(!pinned(own(1, None)));
    assert!(!pinned(own(1, Some("malformed_cms"))));
    // Another input of the entry may fail another of its checks.
    assert!(pinned(case(
        "io",
        "PE-900",
        "other.exe",
        "--integrity-only",
        1,
        Some("malformed_cms")
    )));
    assert!(pinned(policy(1, Some("invalid_pe"))));
    assert!(!pinned(policy(1, Some("malformed_cms"))));
    assert!(!pinned(policy(2, Some("invalid_pe"))));
    // A `parse` case's code is not the one `verify` rejects the file with.
    let mut parse = case(
        "parse",
        "PE-900",
        "bad.exe",
        "--format",
        1,
        Some("malformed_cms"),
    );
    parse.command[0] = "parse".into();
    assert!(
        !unpinned_under_integrity_only(
            &[full.clone(), parse.clone(), own(1, Some("malformed_cms"))],
            &decisions,
            &["PE"]
        )
        .is_empty()
    );
    assert!(
        !unpinned_under_integrity_only(
            &[parse, policy(1, Some("malformed_cms"))],
            &decisions,
            &["PE"]
        )
        .is_empty()
    );
    // An entry that only accepts is pinned by a run that verifies.
    let accepts = case("full", "PE-900", "good.exe", "--no-revocation", 0, None);
    let only = |run: Case| {
        unpinned_under_integrity_only(&[accepts.clone(), run], &decisions, &["PE"]).is_empty()
    };
    assert!(only(case(
        "io",
        "PE-900",
        "good.exe",
        "--integrity-only",
        0,
        None
    )));
    assert!(!only(case(
        "io",
        "POLICY-009",
        "good.exe",
        "--integrity-only",
        1,
        Some("invalid_pe")
    )));
    assert!(only(case(
        "io",
        "POLICY-009",
        "good.exe",
        "--integrity-only",
        0,
        None
    )));
    // A path entry is pinned by a POLICY-009 run that verifies an input the
    // entry rejects, not one it accepts.
    let path = BTreeMap::from([("PATH-007".to_owned(), "acceptance".to_owned())]);
    let path_case =
        |input: &str, exit, code| case("full", "PATH-007", input, "--no-revocation", exit, code);
    let path_pinned = |cases: &[Case]| unpinned_under_integrity_only(cases, &path, &[]).is_empty();
    let verified = |input: &str| case("io", "POLICY-009", input, "--integrity-only", 0, None);
    assert!(path_pinned(&[
        path_case("bad-eku.exe", 1, Some("invalid_eku")),
        verified("bad-eku.exe")
    ]));
    assert!(!path_pinned(&[
        path_case("bad-eku.exe", 1, Some("invalid_eku")),
        path_case("good.exe", 0, None),
        verified("good.exe")
    ]));
    let codeless = case("full", "PE-900", "bad.exe", "--no-revocation", 1, None);
    assert!(
        !unpinned_under_integrity_only(&[codeless, policy(1, None)], &decisions, &["PE"])
            .is_empty()
    );
}

/// Runs a `verify` case again under `--integrity-only`, without the trust
/// options and CRL sources that mode refuses.
fn run_integrity_only(case: &Case, parent: &Path, fixtures: &Path, prefix: &Path) -> CaseResult {
    let mut run = case.clone();
    let mut command = vec!["verify".to_owned(), "--integrity-only".to_owned()];
    let mut args = case.command[1..].iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--roots" | "--crl" => {
                args.next();
            }
            "--no-system-roots"
            | "--no-revocation"
            | "--fetch-crls"
            | "--require-critical-tsa-eku" => {}
            a if a.starts_with("--roots=") || a.starts_with("--crl=") => {}
            _ => command.push(arg.clone()),
        }
    }
    run.command = command;
    run.crl_responses = None;
    run.crl_response_pad_to = None;
    run.crl_errors = None;
    run.crl_certificate_responses = None;
    run.crl_public_http_only = None;
    execute(&run, parent, fixtures, prefix)
}

/// The format indexes, from the format row of `docs/decisions.md`.
fn format_indexes(index: &str) -> Vec<&str> {
    let row = index
        .lines()
        .find(|line| line.starts_with("| How is a file of this format parsed and hashed"))
        .expect("docs/decisions.md names the format indexes");
    let indexes: Vec<&str> = row
        .split('|')
        .nth(2)
        .unwrap()
        .split(',')
        .map(|prefix| prefix.trim().trim_matches('`').trim_end_matches('-'))
        .collect();
    assert!(indexes.len() >= 8, "format indexes: {indexes:?}");
    indexes
}

/// Cases of [`EXCLUDED_INDEXES`]' acceptance entries whose entry's check
/// does not run under `--integrity-only`, though their file still fails
/// there, with the same code, on another index's check.
const REJECTED_ELSEWHERE: &[(&str, &str)] = &[
    (
        "crl-011-fetch-integrity-first",
        "CRL-011 says nothing is fetched for an input that cannot verify; this \
         file fails its image hash in every mode",
    ),
    (
        "crl-011-fetch-invalid-nested-signature-requests-nothing",
        "CRL-011 says nothing is fetched for an input that cannot verify; this \
         file fails a nested signature's CMS check (CMS-001) in every mode",
    ),
];

/// The entry this rule belongs to: its integrity-only cases pin the checks
/// of other entries in this mode, and none of its own.
const MODE_ENTRY: &str = "POLICY-009";

/// What [`EXCLUDED_INDEXES`], [`UNREACHED_ENTRIES`] and [`PATH_ENTRIES`]
/// claim: every `verify`
/// case of an excluded acceptance entry that rejects a file, run under `--integrity-only` (again
/// without its trust options, or as written if it already runs so), verifies
/// it or fails it otherwise, unless the entry is one of
/// [`PATH_FREE_ENTRIES`], which the integrity-only cases pin, or
/// [`MODE_ENTRY`], or the case is one of [`REJECTED_ELSEWHERE`]. A new entry
/// of an excluded index whose check needs no path and rejects a file fails
/// here, and so does an entry wrongly listed as unreached. An entry that only
/// accepts cannot be told apart this way, since a file verifies in this mode
/// whether or not its check needs a path: such an entry is held by listing it
/// in [`PATH_FREE_ENTRIES`] (POLICY-010).
#[test]
fn no_excluded_entry_rejects_a_file_alike_under_integrity_only() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let suite: Suite =
        serde_json::from_slice(&std::fs::read(parent.join("cases.json")).unwrap()).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let decisions = committed_decisions().unwrap();
    for (id, _) in REJECTED_ELSEWHERE {
        assert!(
            suite.cases.iter().any(|case| case.id == *id),
            "{id} is not a case"
        );
    }
    let code = |json: Option<&Value>| {
        json.and_then(|j| j.pointer("/results/0/error/code"))
            .cloned()
    };
    let (mut rerun, mut alike, mut refused) = (0, Vec::new(), Vec::new());
    for case in &suite.cases {
        let Some(id) = case.decision.as_deref() else {
            continue;
        };
        let excluded = EXCLUDED_INDEXES
            .iter()
            .any(|(index, _)| id.split_once('-').is_some_and(|(p, _)| p == *index))
            || UNREACHED_ENTRIES.iter().any(|(entry, _)| *entry == id)
            || PATH_ENTRIES.contains(&id);
        let expected = code(case.expect.json.as_ref());
        if !excluded
            || decisions.get(id).map(String::as_str) != Some("acceptance")
            || PATH_FREE_ENTRIES.contains(&id)
            || id == MODE_ENTRY
            || REJECTED_ELSEWHERE
                .iter()
                .any(|(other, _)| *other == case.id)
            || case.command.first().map(String::as_str) != Some("verify")
            || case.expect.exit_code != 1
            || expected.is_none()
        {
            continue;
        }
        // Its own integrity-only case already says how this mode judges it.
        if case.command.iter().any(|a| a == "--integrity-only") {
            alike.push(format!("{id} ({})", case.id));
            continue;
        }
        let result = run_integrity_only(case, &parent, &fixtures, prefix);
        rerun += 1;
        if result.exit_code == 2 {
            refused.push(case.id.as_str());
        } else if result.exit_code == 1 && code(Some(&result.output)) == expected {
            alike.push(format!("{id} ({})", case.id));
        }
    }
    assert!(rerun > 100, "only {rerun} cases were run again");
    assert!(
        refused.is_empty(),
        "an option left beside --integrity-only refused the command: {refused:?}"
    );
    assert!(
        alike.is_empty(),
        "these entries reject a file alike under --integrity-only, so their \
         check needs no path: hold them in PATH_FREE_ENTRIES with an \
         integrity-only case, or say why in REJECTED_ELSEWHERE: {alike:?}"
    );
}

/// POLICY-009's Note for the format indexes not yet numbered: every claimed
/// `verify` case of their candidate rules (`tests/decision-claims.json`)
/// that rejects a file still rejects it, with the same code, under
/// `--integrity-only` (as written if it runs so, else again without its trust
/// options). Each candidate rule but `support`, which says what verifies, has
/// at least one such case, so that none passes unchecked. Once an index is
/// numbered its entries are held by
/// [`every_check_that_needs_no_path_is_pinned_under_integrity_only`].
#[test]
fn every_claimed_format_rejection_holds_under_integrity_only() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let suite: Suite =
        serde_json::from_slice(&std::fs::read(parent.join("cases.json")).unwrap()).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let claims: Value =
        serde_json::from_slice(&std::fs::read(parent.join("decision-claims.json")).unwrap())
            .unwrap();
    let index = std::fs::read_to_string(parent.join("../docs/decisions.md")).unwrap();
    let formats = format_indexes(&index);
    let code = |json: Option<&Value>| {
        json.and_then(|j| j.pointer("/results/0/error/code"))
            .cloned()
    };
    let (mut unchecked, mut differ) = (Vec::new(), Vec::new());
    for format in formats {
        let Some(keys) = claims["claims"][format].as_object() else {
            continue;
        };
        for (key, ids) in keys {
            let mut checked = false;
            for id in ids.as_array().unwrap() {
                let case = suite.cases.iter().find(|c| c.id == *id).unwrap();
                let expected = code(case.expect.json.as_ref());
                if case.command.first().map(String::as_str) != Some("verify")
                    || case.expect.exit_code != 1
                    || expected.is_none()
                    || case.input.is_none()
                {
                    continue;
                }
                checked = true;
                if case.command.iter().any(|a| a == "--integrity-only") {
                    continue;
                }
                let result = run_integrity_only(case, &parent, &fixtures, prefix);
                if result.exit_code != 1 || code(Some(&result.output)) != expected {
                    differ.push(format!("{format}/{key} ({})", case.id));
                }
            }
            if !checked && key != "support" {
                unchecked.push(format!("{format}/{key}"));
            }
        }
    }
    assert!(
        unchecked.is_empty(),
        "no claimed rejection of these candidate rules was checked: {unchecked:?}"
    );
    assert!(
        differ.is_empty(),
        "these claimed format checks do not reject alike under --integrity-only: \
         {differ:?}"
    );
}

/// The suffix [`input_kind`] gives an MSIX/AppX bundle's kind, whose pinning
/// case must also report its members' signatures
/// ([`pins_an_acceptance_without_revocation`]).
const BUNDLE_KIND: &str = " (bundle)";

/// The kind of input a fixture is, as POLICY-008's Note counts formats: the
/// format detection gives it (`rssig_engine::format::detect`), with an MSP
/// patch, an encoded WSH script (`.vbe`, `.jse`) and an MSIX/AppX bundle
/// told apart from the MSI, plain script and package of the same format by
/// their extension, as `docs/boundaries.md` lists them.
fn input_kind(fixtures: &Path, input: &str) -> String {
    let bytes = std::fs::read(fixtures.join(input)).unwrap();
    let name = Path::new(input).file_name().unwrap().to_str().unwrap();
    let format = rssig_engine::format::detect(&bytes, Some(name))
        .unwrap_or_else(|e| panic!("{input} has no supported format: {e:?}"));
    let extension = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let variant = match extension.as_str() {
        "msp" => " (MSP)",
        "vbe" | "jse" => " (encoded)",
        "appxbundle" | "msixbundle" => BUNDLE_KIND,
        _ => "",
    };
    format!("{format:?}{variant}")
}

/// Whether a case pins that its file verifies under `--no-revocation` with
/// the mode reported (POLICY-008, POLICY-011): a `verify` command with
/// `--no-revocation` and exit code 0 whose expected JSON gives every result
/// `ok: true`, a `policy` whose `trust` is `roots` and whose `revocation` is
/// `none`, and at least one signature, each `verified: true`; and the same
/// `policy` and signatures of every bundle member the result lists
/// (`appx.bundle_packages[].verification`). For a bundle (`bundle`), every
/// result also lists at least one member.
fn pins_an_acceptance_without_revocation(case: &Case, bundle: bool) -> bool {
    /// An answer, a file's or a bundle member's, that reports the mode.
    fn reports_the_mode(answer: &Value) -> bool {
        answer["policy"]["trust"] == "roots"
            && answer["policy"]["revocation"] == "none"
            && answer["signatures"].as_array().is_some_and(|signatures| {
                !signatures.is_empty() && signatures.iter().all(|s| s["verified"] == true)
            })
    }
    let members = |result: &Value| -> Vec<Value> {
        result["appx"]["bundle_packages"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    };
    case.command.first().map(String::as_str) == Some("verify")
        && case.command.iter().any(|a| a == "--no-revocation")
        && case.expect.exit_code == 0
        && case
            .expect
            .json
            .as_ref()
            .and_then(|json| json["results"].as_array())
            .is_some_and(|results| {
                !results.is_empty()
                    && results.iter().all(|result| {
                        let members = members(result);
                        result["ok"] == true
                            && reports_the_mode(result)
                            && (!bundle || !members.is_empty())
                            && members
                                .iter()
                                .all(|member| reports_the_mode(&member["verification"]))
                    })
            })
}

/// The kinds of input (by `kind`) that some case accepts in trusted
/// verification with revocation, a `verify` command with neither
/// `--no-revocation` nor `--integrity-only` and exit code 0, but no case
/// accepts as [`pins_an_acceptance_without_revocation`] says, a kind that
/// ends in [`BUNDLE_KIND`] with its members' signatures.
fn kinds_unpinned_without_revocation(
    cases: &[Case],
    kind: impl Fn(&str) -> String,
) -> BTreeSet<String> {
    let inputs = |case: &Case| -> Vec<String> {
        case.input
            .iter()
            .chain(case.inputs.iter().flatten())
            .cloned()
            .collect()
    };
    let trusted: BTreeSet<String> = cases
        .iter()
        .filter(|case| {
            case.command.first().map(String::as_str) == Some("verify")
                && case.expect.exit_code == 0
                && !case
                    .command
                    .iter()
                    .any(|a| a == "--no-revocation" || a == "--integrity-only")
        })
        .flat_map(&inputs)
        .map(|input| kind(&input))
        .collect();
    // A bundle's pin asks for more than any other kind's, so only a case
    // that pins some kind can pin a bundle.
    let pinned: BTreeSet<String> = cases
        .iter()
        .filter(|case| pins_an_acceptance_without_revocation(case, false))
        .flat_map(|case| inputs(case).into_iter().map(move |input| (case, input)))
        .map(|(case, input)| (case, kind(&input)))
        .filter(|(case, kind)| {
            pins_an_acceptance_without_revocation(case, kind.ends_with(BUNDLE_KIND))
        })
        .map(|(_, kind)| kind)
        .collect();
    trusted.difference(&pinned).cloned().collect()
}

/// POLICY-008 holds in every format: every kind of input trusted
/// verification accepts in some case, as [`input_kind`] tells kinds apart,
/// is also accepted under `--no-revocation` by a case that pins the mode in
/// its result (POLICY-008's Note). A new format, or a new kind of an existing
/// one, that a case verifies with revocation fails here until a case
/// verifies it without.
#[test]
fn every_kind_trusted_verification_accepts_is_accepted_without_revocation() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let suite: Suite =
        serde_json::from_slice(&std::fs::read(parent.join("cases.json")).unwrap()).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let kinds: BTreeSet<String> = suite
        .cases
        .iter()
        .filter(|case| case.command.first().map(String::as_str) == Some("verify"))
        .filter(|case| case.expect.exit_code == 0)
        .flat_map(|case| case.input.iter().chain(case.inputs.iter().flatten()))
        .map(|input| input_kind(&fixtures, input))
        .collect();
    // A hand-kept copy of the formats `docs/boundaries.md` lists, each one a
    // case verifies: a kind dropped from the suite, or one `input_kind`
    // stops telling apart, fails here; a format added there needs adding
    // here by hand.
    let listed = [
        "Pe",
        "Msi",
        "Msi (MSP)",
        "Cab",
        "Navx",
        "Powershell",
        "PowershellXml",
        "Wsh(VbScript)",
        "Wsh(VbScript) (encoded)",
        "Wsh(JScript)",
        "Wsh(JScript) (encoded)",
        "Wsh(Wsf)",
        "Rdp",
        "Appx",
        "Appx (bundle)",
    ];
    assert_eq!(
        kinds,
        listed.iter().map(|k| (*k).to_owned()).collect(),
        "the kinds of input the cases verify"
    );
    let unpinned =
        kinds_unpinned_without_revocation(&suite.cases, |input| input_kind(&fixtures, input));
    assert!(
        unpinned.is_empty(),
        "no case accepts these kinds under --no-revocation with the mode reported \
         (POLICY-008): {unpinned:?}"
    );
}

/// A case for the self-tests of [`kinds_unpinned_without_revocation`]: its
/// input is its ID.
fn mode_case(id: &str, command: &[&str], exit: u8, json: Value) -> Case {
    serde_json::from_value::<Case>(serde_json::json!({
        "id": id,
        "input": id,
        "command": command,
        "expect": { "exit_code": exit, "json": json },
    }))
    .unwrap()
}

/// The expected JSON of an answer with one verified signature, of a file
/// whose path is anchored or not (`trusted`) and whose revocation is checked
/// or not (`checked`).
fn mode_answer(trusted: bool, checked: bool) -> Value {
    serde_json::json!({
        "policy": {
            "trust": if trusted { "roots" } else { "none" },
            "revocation": if checked { "crl" } else { "none" },
        },
        "signatures": [{ "verified": true }],
    })
}

/// The expected JSON of one result that is such an answer.
fn mode_result(trusted: bool, checked: bool) -> Value {
    let mut result = mode_answer(trusted, checked);
    result["ok"] = Value::Bool(true);
    serde_json::json!({ "results": [result] })
}

/// [`kinds_unpinned_without_revocation`] counts a kind pinned only by an
/// accepting `--no-revocation` case whose result reports the mode, a
/// bundle member's signatures included, and for a bundle kind one that
/// lists its members; a refused or failing command, an integrity-only run,
/// or a result that leaves the mode or a bundle's members out pins nothing.
#[test]
fn a_kind_is_pinned_without_revocation_only_by_an_acceptance_reporting_the_mode() {
    let no_revocation = ["verify", "--no-revocation"];
    let member = |members: Value| {
        let mut json = mode_result(true, false);
        json["results"][0]["appx"] = serde_json::json!({ "bundle_packages": members });
        json
    };
    let listed = |trusted: bool, checked: bool| {
        member(serde_json::json!([{ "verification": mode_answer(trusted, checked) }]))
    };
    let with_signatures = |signatures: Value| {
        let mut json = mode_result(true, false);
        json["results"][0]["signatures"] = signatures;
        json
    };
    for kind in ["kind", "kind (bundle)"] {
        let full = mode_case("full", &["verify", "--time"], 0, mode_result(true, true));
        let unpinned = |pin: Case| {
            kinds_unpinned_without_revocation(&[full.clone(), pin], |_| kind.to_owned())
        };
        let bundle = kind.ends_with(BUNDLE_KIND);
        let all = BTreeSet::from([kind.to_owned()]);
        let good = mode_result(true, false);
        let expect = |pins: bool| if pins { BTreeSet::new() } else { all.clone() };
        for (pin, pins) in [
            (mode_case("pin", &no_revocation, 0, good.clone()), !bundle),
            (
                mode_case("member", &no_revocation, 0, listed(true, false)),
                true,
            ),
            (
                mode_case("refused", &no_revocation, 2, listed(true, false)),
                false,
            ),
            (
                mode_case("failed", &no_revocation, 1, listed(true, false)),
                false,
            ),
            (
                mode_case(
                    "integrity",
                    &["verify", "--integrity-only"],
                    0,
                    listed(true, false),
                ),
                false,
            ),
            (
                mode_case(
                    "silent",
                    &no_revocation,
                    0,
                    serde_json::json!({ "ok": true }),
                ),
                false,
            ),
            (
                mode_case(
                    "empty",
                    &no_revocation,
                    0,
                    with_signatures(serde_json::json!([])),
                ),
                false,
            ),
            // A signature that failed and was set aside, or one whose
            // outcome the case does not give.
            (
                mode_case(
                    "set-aside",
                    &no_revocation,
                    0,
                    with_signatures(serde_json::json!([{"verified": true}, {"verified": false}])),
                ),
                false,
            ),
            (
                mode_case(
                    "outcome-unlisted",
                    &no_revocation,
                    0,
                    with_signatures(serde_json::json!([{}])),
                ),
                false,
            ),
            (
                mode_case("checked", &no_revocation, 0, mode_result(true, true)),
                false,
            ),
            (
                mode_case("untrusted", &no_revocation, 0, mode_result(false, false)),
                false,
            ),
            (
                mode_case(
                    "unpinned",
                    &no_revocation,
                    0,
                    serde_json::json!({ "results": [{ "ok": true, "signatures": [{"verified": true}] }] }),
                ),
                false,
            ),
            (
                mode_case("member-checked", &no_revocation, 0, listed(true, true)),
                false,
            ),
            (
                mode_case("member-untrusted", &no_revocation, 0, listed(false, false)),
                false,
            ),
            (
                mode_case(
                    "parse",
                    &["parse", "--no-revocation"],
                    0,
                    listed(true, false),
                ),
                false,
            ),
            (
                mode_case(
                    "no-results",
                    &no_revocation,
                    0,
                    serde_json::json!({ "results": [] }),
                ),
                false,
            ),
            (
                mode_case("not-ok", &no_revocation, 0, {
                    let mut json = listed(true, false);
                    json["results"][0]["ok"] = Value::Bool(false);
                    json
                }),
                false,
            ),
            (
                mode_case(
                    "no-members",
                    &no_revocation,
                    0,
                    member(serde_json::json!([])),
                ),
                !bundle,
            ),
            (
                mode_case(
                    "member-unlisted",
                    &no_revocation,
                    0,
                    member(serde_json::json!([{ "verification": {} }])),
                ),
                false,
            ),
        ] {
            let id = pin.id.clone();
            assert_eq!(unpinned(pin), expect(pins), "{kind}: {id}");
        }
    }
}

/// [`kinds_unpinned_without_revocation`] takes the kinds to pin only from
/// accepting `verify` cases that run with revocation, each input of a
/// several-input case included, and pins each input of a pinning case.
#[test]
fn only_trusted_verification_with_revocation_asks_for_a_kind_to_be_pinned() {
    let several = |id: &str, inputs: &[&str], mode: &str, json: Value| {
        serde_json::from_value::<Case>(serde_json::json!({
            "id": id,
            "inputs": inputs,
            "command": ["verify", mode],
            "expect": { "exit_code": 0, "json": json },
        }))
        .unwrap()
    };
    let checked = mode_result(true, true);
    let cases = [
        mode_case("full", &["verify", "--time"], 0, checked.clone()),
        mode_case(
            "no-revocation",
            &["verify", "--no-revocation"],
            0,
            checked.clone(),
        ),
        mode_case(
            "integrity",
            &["verify", "--integrity-only"],
            0,
            checked.clone(),
        ),
        mode_case("failed", &["verify", "--time"], 1, checked.clone()),
        mode_case("parse", &["parse"], 0, checked.clone()),
        several("several", &["first", "second"], "--time", checked),
        several(
            "pin-several",
            &["first", "other"],
            "--no-revocation",
            mode_result(true, false),
        ),
    ];
    assert_eq!(
        kinds_unpinned_without_revocation(&cases, str::to_owned),
        BTreeSet::from(["full".to_owned(), "second".to_owned()])
    );
}

/// The longest path of the fixtures directory the cases hold for. A result
/// names its file by the path the command was given, so a case that a
/// report limit decides (LIMIT-007) depends on that path's length: each has
/// room for this one and no more is promised.
const FIXTURES_PATH: usize = 160;

#[test]
fn cli_conforms_to_committed_json_specification() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let suite: Suite =
        serde_json::from_slice(&std::fs::read(parent.join("cases.json")).unwrap()).unwrap();
    suite.validate().unwrap();
    let fixtures = parent.join(&suite.fixtures);
    assert!(
        fixtures.as_os_str().len() <= FIXTURES_PATH,
        "the fixtures are {} octets of path deep; the cases a report limit decides hold up to \
         {FIXTURES_PATH} (docs/testing.md, \"Portable CLI specification\")",
        fixtures.as_os_str().len()
    );
    let before = rssig_engine::path_differential_thread_counts();
    let crls_before = rssig_engine::crl_differential_thread_counts();
    let crosscheck_before = rssig_engine::revocation_crosscheck_thread_counts();
    let records_before = RECORDS_CHECKED.get();
    RECORDS_SEEN.with_borrow_mut(BTreeSet::clear);
    let results: Vec<_> = suite
        .cases
        .iter()
        .map(|case| {
            let run = || execute(case, &parent, &fixtures, Path::new(&suite.fixtures));
            if verdict_run() {
                run_for_verdict(case, run)
            } else {
                run()
            }
        })
        .collect();
    let failed: Vec<_> = results
        .iter()
        .filter(|c| !c.failures.is_empty())
        .map(|c| (&c.id, &c.failures))
        .collect();
    if let Some(path) = std::env::var_os("RSSIG_SPEC_REPORT") {
        let path = PathBuf::from(path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let report = serde_json::json!({"ok":failed.is_empty(),"total":results.len(),"passed":results.len()-failed.len(),"failed":failed.len(),"results":results});
        std::fs::write(path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    }
    assert!(failed.is_empty(), "specification failures: {failed:#?}");
    // LIB-T026: the cases ran with a logger, so the check of its records saw
    // some; with none delivered it would pass blind.
    let records = RECORDS_CHECKED.get() - records_before;
    assert!(
        records > suite.cases.len(),
        "the cases' logger delivered {records} records to check"
    );
    let seen = RECORDS_SEEN.with_borrow(Clone::clone);
    let unseen: Vec<_> = NAMED_RECORDS
        .iter()
        .filter(|f| !seen.contains(*f))
        .collect();
    assert!(unseen.is_empty(), "no case produces the records {unseen:?}");
    // PATH-T028: the path differential compared webpki with rssig's builder,
    // the one production uses (PATH-T029), on this run's searches, both
    // accepted and rejected ones. The cases run
    // on this thread, and the counts read are this thread's, so other tests
    // running cases at the same time are not counted.
    let after = rssig_engine::path_differential_thread_counts();
    let (accepted, rejected) = (
        after.accepted - before.accepted,
        after.rejected - before.rejected,
    );
    let predicted = after.predicted - before.predicted;
    let predicted_signers = after.predicted_signers - before.predicted_signers;
    eprintln!(
        "PATH-T028 path differential over tests/cases.json: {accepted} accepted and {rejected} \
         rejected searches compared, {predicted} searches and {predicted_signers} signers with \
         a predicted difference (PATH-027, PATH-045), {} skipped \
         (budget), {} signers, {} root sets, {} roots loaded",
        after.skipped - before.skipped,
        after.signers - before.signers,
        after.anchors - before.anchors,
        after.roots - before.roots,
    );
    assert!(
        after.roots > before.roots,
        "the path differential compared no root as it was loaded"
    );
    assert!(
        accepted > 0 && rejected > 0,
        "the path differential compared {accepted} accepted and {rejected} rejected searches"
    );
    // CRL-T093: the CRL differential compared webpki's CRL reading with
    // rssig's reader, the one production uses, on every CRL this run read,
    // admitted and rejected ones; it skips none.
    let crls = rssig_engine::crl_differential_thread_counts();
    let (admitted, refused) = (
        crls.admitted - crls_before.admitted,
        crls.rejected - crls_before.rejected,
    );
    eprintln!(
        "CRL-T093 CRL differential over tests/cases.json: {admitted} admitted and {refused} \
         rejected CRL readings compared, 0 differences"
    );
    assert!(
        admitted > 0 && refused > 0,
        "the CRL differential compared {admitted} admitted and {refused} rejected CRL readings"
    );
    // CRL-T100: the revocation cross-check judged every certificate of every
    // accepted path with an unknown status denied, but those a typed,
    // predicted difference sets apart.
    let now = rssig_engine::revocation_crosscheck_thread_counts();
    let crosscheck = |field: fn(&rssig_engine::RevocationCrosscheckCounts) -> usize| {
        field(&now) - field(&crosscheck_before)
    };
    eprintln!(
        "CRL-T100 revocation cross-check over tests/cases.json: {} paths, {} certificates \
         confirmed, {} predicted (no nextUpdate), {} predicted (relative point), {} predicted (issuer encoding), {} predicted \
         (removeFromCRL), {} predicted (issuer name spelling), {} predicted (scope name), {} predicted (another key, CRL-007), {} predicted (revoked after signing, TIME-015, TIME-017), {} paths with a \
         certificate webpki cannot read (PATH-027, PATH-045), {} ambiguous-key rejections webpki cannot show",
        crosscheck(|c| c.paths),
        crosscheck(|c| c.confirmed),
        crosscheck(|c| c.without_next_update),
        crosscheck(|c| c.issuer_relative_point),
        crosscheck(|c| c.issuer_encoding),
        crosscheck(|c| c.remove_from_crl),
        crosscheck(|c| c.issuer_name_spelling),
        crosscheck(|c| c.scope_name),
        crosscheck(|c| c.another_key),
        crosscheck(|c| c.revoked_after_signing),
        crosscheck(|c| c.unreadable_paths),
        crosscheck(|c| c.unconfirmed_rejections),
    );
    if cfg!(debug_assertions) {
        assert!(
            crosscheck(|c| c.confirmed) > 0
                && crosscheck(|c| c.without_next_update) > 0
                && crosscheck(|c| c.issuer_relative_point) > 0
                && crosscheck(|c| c.issuer_encoding) > 0
                && crosscheck(|c| c.remove_from_crl) > 0
                // PATH-037: `path-037-issuer-name-in-another-case-verifies`.
                && crosscheck(|c| c.issuer_name_spelling) > 0
                && crosscheck(|c| c.scope_name) > 0
                && crosscheck(|c| c.another_key) > 0
                // The accepted cases with CRLs of PATH-027 and PATH-045.
                && crosscheck(|c| c.unreadable_paths) > 0
                && crosscheck(|c| c.revoked_after_signing) > 0,
            "the revocation cross-check confirmed or predicted too little over tests/cases.json: \
             {now:?} after {crosscheck_before:?}"
        );
    }
    // PATH-027: the policy cases put a critical policy extension in a signer
    // and in an intermediate, so the predicted difference is compared.
    assert!(
        predicted > 0 && predicted_signers > 0,
        "the path differential predicted {predicted} searches and {predicted_signers} signers \
         over tests/cases.json"
    );
    // No case's budget refuses a charge mid-search, so every search is
    // compared; a skip here means the skip rule or a case changed.
    assert_eq!(
        after.skipped - before.skipped,
        0,
        "the path differential skipped searches of tests/cases.json"
    );
}

/// TEST-T031: a verdict report lists a newly accepted case first, ignores a
/// case whose verdict did not move, and names cases only one side ran.
#[test]
fn verdict_changes_list_a_newly_accepted_case_first() {
    let case = |id: &str, exit: u8, ok: bool, code: Option<&str>| {
        serde_json::json!({"id": id, "exit_code": exit, "failures": [],
            "output": {"ok": ok, "results": [{"ok": ok, "error": code.map(|c| serde_json::json!({"code": c, "stage": "certificate_chain"}))}]}})
    };
    let not_run = serde_json::json!({"id": "skipped", "exit_code": 255, "output": null,
        "failures": ["not run: the built-in CRL source may resolve a point"]});
    let base = serde_json::json!({"results": [
        case("loosened", 1, false, Some("untrusted_root")),
        case("tightened", 0, true, None),
        case("recoded", 1, false, Some("untrusted_root")),
        case("same", 1, false, Some("untrusted_root")),
        case("removed", 0, true, None),
        not_run.clone(),
    ]});
    let head = serde_json::json!({"results": [
        case("loosened", 0, true, None),
        case("tightened", 1, false, Some("certificate_revoked")),
        case("recoded", 1, false, Some("certificate_chain_invalid")),
        case("same", 1, false, Some("untrusted_root")),
        case("added", 0, true, None),
        not_run,
    ]});
    let multi = |a: bool| {
        let first = if a {
            serde_json::json!({"ok": true})
        } else {
            serde_json::json!({"ok": false, "error": {"code": "untrusted_root", "stage": "certificate_chain"}})
        };
        serde_json::json!({"id": "multi", "exit_code": 1, "failures": [], "output": {"ok": false,
            "results": [first, {"ok": false, "error": {"code": "invalid_signature", "stage": "cms"}}]}})
    };
    let (mut base, mut head) = (base, head);
    base["results"].as_array_mut().unwrap().push(multi(false));
    head["results"].as_array_mut().unwrap().push(multi(true));
    // The base exits before reporting both inputs; the head accepts one.
    let mut short = multi(false);
    short["id"] = "short".into();
    short["output"] = Value::Null;
    short["exit_code"] = 2.into();
    base["results"].as_array_mut().unwrap().push(short);
    let mut longer = multi(true);
    longer["id"] = "short".into();
    head["results"].as_array_mut().unwrap().push(longer);
    // One input loosens and the other tightens.
    let both = |first: bool| {
        let result = |ok: bool| {
            if ok {
                serde_json::json!({"ok": true})
            } else {
                serde_json::json!({"ok": false, "error": {"code": "untrusted_root", "stage": "certificate_chain"}})
            }
        };
        serde_json::json!({"id": "both", "exit_code": 1, "failures": [],
            "output": {"ok": false, "results": [result(first), result(!first)]}})
    };
    base["results"].as_array_mut().unwrap().push(both(false));
    head["results"].as_array_mut().unwrap().push(both(true));
    // Every input passes on both sides; only the document flips (a root error).
    let root = |ok: bool| {
        serde_json::json!({"id": "root", "exit_code": u8::from(!ok), "failures": [],
            "output": {"ok": ok, "results": [{"ok": true}]}})
    };
    base["results"].as_array_mut().unwrap().push(root(false));
    head["results"].as_array_mut().unwrap().push(root(true));
    let changes = verdict_changes(&base, &head);
    let kinds: Vec<_> = changes
        .iter()
        .map(|l| l.split(": ").take(2).collect::<Vec<_>>().join(": "))
        .collect();
    assert_eq!(
        kinds,
        [
            "REJECT-TO-ACCEPT: both",
            "REJECT-TO-ACCEPT: loosened",
            "REJECT-TO-ACCEPT: multi",
            "REJECT-TO-ACCEPT: root",
            "REJECT-TO-ACCEPT: short",
            "accept-to-reject: both",
            "accept-to-reject: tightened",
            "changed: recoded",
            "only one side ran: added",
            "only one side ran: removed",
        ]
    );
}

/// TEST-T031: the extra arguments land right after `verify`, and a case that
/// is not a `verify` case or already sets the flag (either spelling) gets none.
#[test]
fn verdict_extra_arguments_follow_verify_where_the_case_leaves_the_flag_unset() {
    let case = |command: serde_json::Value| -> Case {
        serde_json::from_value(serde_json::json!({"id": "c", "input": "good-pe32.exe",
            "command": command, "expect": {"exit_code": 0}}))
        .unwrap()
    };
    let extra = Some("--signatures any");
    let plain = case(serde_json::json!(["verify", "--integrity-only"]));
    let given = case(serde_json::json!(["verify", "--signatures", "all"]));
    let inline = case(serde_json::json!(["verify", "--signatures=all"]));
    let parse = case(serde_json::json!(["parse"]));
    assert_eq!(extra_verify_args(&plain, extra), ["--signatures", "any"]);
    assert!(extra_verify_args(&plain, None).is_empty());
    assert!(extra_verify_args(&given, extra).is_empty());
    assert!(extra_verify_args(&inline, extra).is_empty());
    assert!(extra_verify_args(&parse, extra).is_empty());
    let (dir, prefix) = (Path::new("/t"), Path::new("fixtures"));
    let added = extra_verify_args(&plain, extra);
    let args: Vec<String> = argv(&plain, dir, &dir.join("fixtures"), prefix, &added)
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        args[..5],
        ["rssig", "verify", "--signatures", "any", "--integrity-only"]
    );
}

/// TEST-T031: in a verdict run a panicking case becomes that case's verdict,
/// keeping its message, and a case that runs is returned as it is.
#[test]
fn verdict_run_records_a_panicking_case_with_its_message() {
    let case: Case = serde_json::from_value(serde_json::json!({"id": "c",
        "input": "good-pe32.exe", "command": ["verify"], "expect": {"exit_code": 0}}))
    .unwrap();
    // The panic prints through the default hook; the process hook is left alone.
    let panicked = run_for_verdict(&case, || panic!("boom"));
    assert_eq!(panicked.exit_code, PANICKED);
    assert_eq!(panicked.failures, ["panicked: boom"]);
    let report = serde_json::json!({"results": [serde_json::to_value(&panicked).unwrap()]});
    let verdict = verdicts(&report)["c"].clone().unwrap();
    assert_eq!(verdict.exit_code, u64::from(PANICKED));
    let ran = run_for_verdict(&case, || CaseResult {
        id: "c".into(),
        command: vec![],
        exit_code: 0,
        output: Value::Null,
        stdout: String::new(),
        stderr: String::new(),
        failures: vec![],
    });
    assert_eq!(ran.exit_code, 0);
}

/// TEST-T031: outside a verdict run (an ordinary `cargo test`, or `make
/// coverage`, which sets `RSSIG_SPEC_REPORT`) the extra arguments are ignored;
/// `execute` takes them only through `case_extra`.
#[test]
fn extra_arguments_apply_only_in_a_verdict_run() {
    let case: Case = serde_json::from_value(serde_json::json!({"id": "c",
        "input": "good-pe32.exe", "command": ["verify"], "expect": {"exit_code": 0}}))
    .unwrap();
    let extra = || Some("--signatures any".to_owned());
    assert!(case_extra(&case, false, extra()).is_empty());
    assert_eq!(case_extra(&case, true, extra()), ["--signatures", "any"]);
    assert!(case_extra(&case, true, None).is_empty());
    let source = include_str!("spec.rs");
    let reads = source
        .matches(&["std::env::var(\"RSSIG_SPEC", "_EXTRA_ARGS\")"].concat())
        .count();
    assert_eq!(
        reads, 1,
        "RSSIG_SPEC_EXTRA_ARGS is read once, in `execute`, through `case_extra`"
    );
    assert!(source.contains(&["case_extra(", "\n        case,\n        verdict_run(),"].concat()));
}

#[test]
fn specification_comparison_requires_exact_scalars_and_arrays() {
    let mut failures = Vec::new();
    compare(
        &serde_json::json!({"ok":false}),
        &serde_json::json!({"ok":0}),
        "",
        &mut failures,
    );
    assert_eq!(failures.len(), 1);
    failures.clear();
    compare(
        &serde_json::json!({"items":[1]}),
        &serde_json::json!({"items":[1,2]}),
        "",
        &mut failures,
    );
    assert_eq!(failures.len(), 1);
    failures.clear();
    compare(
        &serde_json::json!({"items":[1]}),
        &serde_json::json!({"items":[1],"extra":true}),
        "",
        &mut failures,
    );
    assert!(failures.is_empty());
}

/// The guard against Rust `Debug` text in a message (LIB-T021) finds each
/// shape `{:?}` writes, and none of the prose a message carries.
#[test]
fn debug_text_in_a_message_is_found_and_prose_is_not() {
    let variants = error_variant_names();
    // The enums are read from source: a moved file or a renamed enum would
    // leave the guard blind, so the names it must know are asserted.
    for name in [
        "UnknownIssuer",
        "CertExpired",
        "RequiredEkuNotFoundContext",
        "TrailingData",
        "UnsupportedDeltaCrl",
        "InvalidCrlSignatureForPublicKey",
    ] {
        assert!(
            variants.contains(name),
            "{name} is not read from the engine"
        );
    }
    for planted in [
        // A unit variant, as `UnknownIssuer` is written.
        "certificate chain validation failed: UnknownIssuer",
        // A tuple variant.
        "unsupported or malformed CRL: TrailingData(RevokedCertEntry)",
        "invalid signer certificate: TrailingData(CertificateExtensions)",
        // A struct variant.
        "certificate chain validation failed: CertExpired { time: UnixTime(1), not_after: 0 }",
        "UnsupportedSignatureAlgorithmContext { signature_algorithm_id: [1, 2] }",
        // `Option` and a library's tag type.
        "value Some(\"x\")",
        "tag Tag(0x0c: UTF8String)",
    ] {
        assert!(debug_text_in(planted, variants).is_some(), "{planted}");
    }
    for prose in [
        "certificate chain validation failed: a certificate has expired",
        "unsupported signature algorithm 1.2.840.113549.1.1.5",
        "signer verified: subject \"CN=TestSigner, O=Org\", certificate SHA-256 ab12",
        "package has no AppxSignature.p7x; unsupported CertificateChoices tag",
        "malformed ASN.1 DER value for GeneralizedTime in a PowerShell script",
        "UTF8String, SHA-256, RSA, PKCS7 and X.509 are not variants",
        "unsupported_or_malformed CRL { a prose brace without a field }",
    ] {
        assert_eq!(debug_text_in(prose, variants), None, "{prose}");
    }
    // The check reads every message, detail and cause of an output, and
    // names where.
    let mut failures = Vec::new();
    check_no_debug_text(
        &serde_json::json!({"results": [{"error": {
            "message": "certificate chain validation failed: UnknownIssuer",
            "detail": "fine",
            "causes": ["fine", "TrailingData(Time)"],
            "details": {"reason": "unknown_issuer"},
        }}]}),
        variants,
        "",
        &mut failures,
    );
    assert_eq!(failures.len(), 2, "{failures:?}");
    assert!(
        failures[0].starts_with("/results/0/error/causes/1"),
        "{failures:?}"
    );
    assert!(
        failures[1].starts_with("/results/0/error/message"),
        "{failures:?}"
    );
}

/// The guard against Rust `Debug` text in a log record (LIB-T026) finds a
/// code, a stage, a status or a policy failure written by `Debug`, and an
/// `Option`, and none of the prose or the quoted input a record carries.
#[test]
fn debug_text_in_a_log_record_is_found_and_prose_is_not() {
    let names = logged_variant_names();
    // Read from source: a moved file or a renamed enum would leave the guard
    // blind, so names it must know are asserted, one word and more.
    for name in [
        "InvalidSignature",
        "MalformedCms",
        "CertificateChain",
        "Good",
        "NotChecked",
        "NoValidPolicy",
        "TreeTooLarge",
        "UnknownIssuer",
        "None",
    ] {
        assert!(names.contains(name), "{name} is not read from the engine");
    }
    for prose in [
        "Malformed",
        "Unknown",
        "Revocation",
        "Failed",
        "Certificate",
        "Timestamp",
        "Input",
        "C",
        "O",
        "Any",
    ] {
        assert!(
            !names.contains(prose),
            "{prose} is prose a message may carry"
        );
    }
    for planted in [
        "verification failed (InvalidSignature): signature does not verify",
        "signature at nested depth 1 set aside under `any` (MalformedCms): bad",
        "certificate path of 2 certificate(s) validated at 1; revocation status Good",
        "certificate path of 2 certificate(s) validated at 1; revocation status NotChecked",
        "candidate path rejected: certificate policies: NoValidPolicy",
        "candidate path rejected: certificate policies: Malformed { index: 0, extension: \
         CertificatePolicies }",
        "CRL source returned 5 bytes from Some(\"http://a/b.crl\"); not yet authenticated",
        "CRL source returned 5 bytes from None; not yet authenticated",
        "failed at stage CertificateChain",
        "failed at stage Cms",
        "failed at stage Powershell",
        "signed content digest matches (Sha256)",
        "verifying PeAuthenticode input (5 bytes) at validation time 1",
        "certificate ab is listed with reasonCode Superseded and revocationDate 1",
        "extension set aside: RepeatedExtension",
        "timestamp kind Pkcs9Countersignature",
        // An apostrophe opens no quotation, and a quoted span with a space is
        // no quoted word: neither hides a name.
        "the signer's revocation status Good isn't known",
        "status 'is Good' here",
        "failed at stage Certificate",
        "signature set aside (Timestamp): bad",
        // A raw quote in a record's own text fails the record, whether it
        // stays open or pairs with a later quotation and hides what is
        // between them.
        "verification failed (malformed_cms): bad \"x; revocation status Good",
        "verification failed (malformed_cms): bad \"x; revocation status Good; subject \"CN=A\"",
    ] {
        assert!(debug_text_in_record(planted).is_some(), "{planted}");
    }
    for prose in [
        "verification failed (invalid_signature): signature does not verify",
        "certificate path of 2 certificate(s) validated at 1; revocation status good",
        "candidate path rejected: certificate policies: no_valid_policy",
        "candidate path rejected: certificate policies: malformed_extension: extension \
         2.5.29.32 in \"CN=Signer\"",
        "verification failed (untrusted_root): Unknown issuer for O=Org, C=US, Any policy",
        "verification failed (invalid_certificate): Certificate has no basicConstraints",
        "verification failed (invalid_timestamp): Timestamp token: Input truncated",
        "verification failed (invalid_rdp): missing RDP scoped setting: GatewayHostname",
        "verification failed (invalid_wsh): expected '=' not '\"' at 1:8",
        "verification failed (invalid_appx): expected 'BlockMap' tag, not 'Block' at 9:3",
        "verification failed (invalid_key_usage): no KeyCertSign in CN=A, O=B (Revocation \
         list issuer)",
        "certificate ab is listed by 2 authenticated CRL(s) that do not decide",
        "verification failed (invalid_msi): MSI container: Malformed directory entry",
        "signer verified: subject \"CN=Good Signer, O=Org\", certificate SHA-256 ab12",
        "candidate path rejected: intermediate \"CN=A \\\"Good\\\" (NotChecked) CA\" repeats",
        "CRL source returned 5 bytes from \"http://a/Some(x).crl\"; not yet authenticated",
        "CRL source returned 5 bytes naming no URL; not yet authenticated",
        "asking the CRL source for certificate ab, 2 listed points, first [\"http://a\"]",
    ] {
        assert_eq!(debug_text_in_record(prose), None, "{prose}");
    }
}

#[test]
fn specification_a_problem_whose_detail_differs_from_its_message_fails() {
    let mut failures = Vec::new();
    let failure = |detail: &str| {
        serde_json::json!({
            "type": "t", "code": "c", "detail": detail, "message": "not tried"
        })
    };
    let output = serde_json::json!({
        "error": failure("not tried"),
        "results": [{"error": {"details": {"crl_retrieval": {"failures": [
            failure("not tried"),
            failure("CRL retrieval budget exhausted"),
        ]}}}}],
    });
    check_detail_is_message(&output, "", &mut failures);
    // A command document's own members are not an error object.
    check_detail_is_message(
        &serde_json::json!({"type": "t", "title": "x", "detail": "summary"}),
        "",
        &mut failures,
    );
    assert_eq!(
        failures,
        ["/results/0/error/details/crl_retrieval/failures/1: detail \
             Some(String(\"CRL retrieval budget exhausted\")) differs from message \
             Some(String(\"not tried\"))"]
    );
    // An error object without a message, without a detail or without
    // either is one too, with or without its `type`.
    for object in [
        serde_json::json!({"type": "t", "code": "c", "detail": "d"}),
        serde_json::json!({"type": "t", "code": "c"}),
        serde_json::json!({"code": "c", "message": "m"}),
    ] {
        failures.clear();
        check_detail_is_message(&object, "", &mut failures);
        assert_eq!(failures.len(), 1, "{object}");
    }
    // A warning has a `code` and no prose, and is no error object; an error
    // beside it, or under a member that only ends like the list, still is.
    failures.clear();
    check_detail_is_message(
        &serde_json::json!({"results": [{
            "warnings": [{"code": "trust_not_checked"}],
            "signatures": [{"warnings": [{"code": "c", "path": "signer"}], "error": {"code": "c"}}],
            "other_warnings": {"0": {"code": "c"}},
        }]}),
        "",
        &mut failures,
    );
    assert_eq!(failures.len(), 2, "{failures:?}");
    assert!(failures[0].starts_with("/results/0/other_warnings/0: "));
    assert!(failures[1].starts_with("/results/0/signatures/0/error: "));
}

#[test]
fn specification_an_answer_over_its_size_bound_fails() {
    let name = |subject: String| serde_json::json!({"sha256": "ab", "subject": subject});
    let result = |filler: usize, error: usize| {
        serde_json::json!({
            "file": "f".repeat(4096), "ok": true, "format": "pe_authenticode",
            "policy": {"trust": "roots"}, "warnings": [],
            "rdp": {"unsigned_settings": ["s".repeat(4096)]},
            "appx": {"components": ["c".repeat(4096)]},
            "crl_retrieval": {"failures": ["r".repeat(4096)]},
            "signatures": [
                {"verified": true, "signer": name("CN=a".into()), "warnings": [],
                 "path": [name("n".repeat(filler)), name("CN=root".into())],
                 "digests": {"page_hashes": {"algorithm": "sha256", "value": "p".repeat(4096)}},
                 "timestamp": {"signer": name("CN=tsa".into()), "path": [name("CN=tsa".into())]}},
                {"verified": false, "warnings": [], "error": {"details": "e".repeat(error)}},
            ],
        })
    };
    // Two signatures and five named certificates; the command's members,
    // those that grow with the file or the retrieval, and a failed
    // signature's error are outside it.
    let bound = ANSWER_BYTES + 2 * SIGNATURE_BYTES + 5 * NAME_BYTES;
    let (empty, allowed) = answer_size(&result(0, 0));
    assert_eq!(allowed, bound);
    assert!(empty < 1024, "{empty}");
    assert_eq!(answer_size(&result(0, 50_000)), (empty, bound));
    assert_eq!(answer_size(&result(100, 0)).0, empty + 100);
    let command = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
    let failures = |words: &[&str], filler: usize, ok: bool| {
        let mut one = result(filler, 0);
        one["ok"] = Value::Bool(ok);
        let mut failures = Vec::new();
        let output = serde_json::json!({"results": [result(0, 0), one]});
        check_answer_size(&command(words), &output, &mut failures);
        failures
    };
    assert!(failures(&["verify"], bound - empty, true).is_empty());
    let over = failures(&["verify"], bound - empty + 1, true);
    assert_eq!(over.len(), 1, "{over:?}");
    assert!(
        over[0].starts_with("/results/1: the answer takes "),
        "{over:?}"
    );
    // A rejected file, another command, and a result asked to hold more.
    assert!(failures(&["verify"], bound, false).is_empty());
    assert!(failures(&["parse"], bound, true).is_empty());
    assert!(failures(&["verify", "--include", "crls"], bound, true).is_empty());
    assert!(failures(&["verify", "--include=crls"], bound, true).is_empty());
}

#[test]
fn specification_a_root_problem_repeats_the_first_failed_input() {
    let error = |detail: &str| serde_json::json!({"type": "t", "title": "x", "detail": detail});
    let document = |root: &str| {
        let mut document = error(root);
        document["results"] = serde_json::json!([
            {"ok": true},
            {"ok": false, "error": error("first")},
            {"ok": false, "error": error("second")},
        ]);
        document
    };
    let mut failures = Vec::new();
    check_root_problem(&document("first"), &mut failures);
    assert!(failures.is_empty(), "{failures:?}");
    check_root_problem(&document("second"), &mut failures);
    assert_eq!(failures.len(), 1, "{failures:?}");
    // A root `error` member is the retired command-level shape (LIB-T017).
    failures.clear();
    let mut command = document("first");
    command["error"] = error("first");
    check_root_problem(&command, &mut failures);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].starts_with("/error:"), "{failures:?}");
    // A root problem with nothing failed to repeat is one too.
    failures.clear();
    check_root_problem(&error("orphan"), &mut failures);
    assert_eq!(failures.len(), 3, "{failures:?}");
    // So is a failed document without root members; a passing one has none.
    failures.clear();
    let mut failed = document("first");
    for member in ["type", "title", "detail"] {
        failed.as_object_mut().unwrap().remove(member);
    }
    failed["ok"] = false.into();
    check_root_problem(&failed, &mut failures);
    assert_eq!(failures.len(), 3, "{failures:?}");
    failures.clear();
    check_root_problem(
        &serde_json::json!({"ok": true, "results": [{"ok": true}]}),
        &mut failures,
    );
    assert!(failures.is_empty(), "{failures:?}");
}

/// TEST-T039: the null check walks the whole output, an error's `details`
/// and arrays included, and names each null by its pointer.
#[test]
fn specification_a_null_anywhere_in_the_output_fails() {
    let check = |actual: Value| {
        let mut failures = Vec::new();
        check_no_null(&actual, "", &mut failures);
        failures
    };
    assert!(check(serde_json::json!({"ok": false, "n": 0, "s": "", "e": [], "o": {}})).is_empty());
    let found =
        |pointer: &str| format!("{pointer}: the output has a null; an absent value is left out");
    // A member of the document, of a result, of an error's `details`, and an
    // array element.
    assert_eq!(check(serde_json::json!({"a": null})), [found("/a")]);
    assert_eq!(
        check(serde_json::json!({"results": [{"error": {"details": {"x": null}}}]})),
        [found("/results/0/error/details/x")]
    );
    assert_eq!(
        check(serde_json::json!({"results": [{"error": {"details": {"l": [1, null]}}}]})),
        [found("/results/0/error/details/l/1")]
    );
    // Pointer escapes name the member as compare() does.
    assert_eq!(check(serde_json::json!({"a/b~": null})), [found("/a~1b~0")]);
    // A document that is itself null, and every null is named.
    assert_eq!(check(Value::Null), [found("/")]);
    assert_eq!(check(serde_json::json!([null, {"k": null}])).len(), 2);
}

/// TEST-T039: the check the runner applies to every case (`check_document`)
/// fails a document with a `null` in an error's `details`, whatever the case
/// expects of it, and passes the same document without it.
#[test]
fn specification_a_planted_null_fails_the_case() {
    let case = |expect: serde_json::Value| -> Case {
        serde_json::from_value(serde_json::json!({"id": "c", "input": "good-pe32.exe",
            "command": ["verify"], "expect": expect}))
        .unwrap()
    };
    let judge = |case: &Case, document: &str| {
        let output = serde_json::from_str::<Value>(document);
        let mut failures = Vec::new();
        check_document(case, &output, b"", &mut failures);
        failures
    };
    let planted = r#"{"results":[{"ok":false,"error":{"code":"x","details":{"url":null}}}]}"#;
    let clean = r#"{"results":[{"ok":false,"error":{"code":"x","details":{}}}]}"#;
    // With no `json` expectation, and with one the null would satisfy or
    // leave unchecked.
    for expect in [
        serde_json::json!({"exit_code": 1}),
        serde_json::json!({"exit_code": 1, "json": {"results": [{"ok": false}]}}),
    ] {
        let case = case(expect);
        let failures = judge(&case, planted);
        assert!(
            failures
                .iter()
                .any(|f| f.starts_with("/results/0/error/details/url: the output has a null")),
            "{failures:?}"
        );
        assert!(!judge(&case, clean).iter().any(|f| f.contains("null")));
    }
}

#[test]
fn specification_absence_names_a_missing_member_of_an_existing_object() {
    let actual = serde_json::json!({
        "error": {"code": "x", "details": {"a/b": 1, "none": null}}
    });
    let check = |pointers: &[&str]| {
        let pointers: Vec<String> = pointers.iter().map(|p| (*p).to_owned()).collect();
        let mut failures = Vec::new();
        check_absent(&pointers, &actual, &mut failures);
        failures
    };
    // A member that is not there passes.
    assert!(check(&["/error/details/unusable_crl"]).is_empty());
    // A member that is there fails, whatever its value, null included.
    assert_eq!(
        check(&["/error/code"]),
        ["/error/code: expected absent, found \"x\""]
    );
    assert_eq!(
        check(&["/error/details/none"]),
        ["/error/details/none: expected absent, found null"]
    );
    // Pointer escapes name the member as compare() does.
    assert_eq!(
        check(&["/error/details/a~1b"]),
        ["/error/details/a~1b: expected absent, found 1"]
    );
    // ~01 is the member named ~1, not /.
    let escaped = serde_json::json!({"d": {"~1": 1, "/": 2}});
    let mut failures = Vec::new();
    check_absent(&["/d/~01".to_owned()], &escaped, &mut failures);
    assert_eq!(failures, ["/d/~01: expected absent, found 1"]);
    // A parent that is missing, or not an object, proves nothing: a typo in
    // the pointer must not pass.
    assert_eq!(
        check(&["/error/detail/unusable_crl"]),
        ["/error/detail/unusable_crl: the parent is not an object, so absence proves nothing"]
    );
    assert_eq!(
        check(&["/error/code/x"]),
        ["/error/code/x: the parent is not an object, so absence proves nothing"]
    );
    // Every pointer is checked.
    assert_eq!(
        check(&["/error/code", "/error/details/none", "/error/x"]).len(),
        2
    );
}

/// A forged CRL is reported with `unusable_crl`, so asserting that member
/// absent fails for it and passes for a set-aside CRL: the end-to-end check
/// that `json_absent` can tell the two apart.
#[test]
fn specification_absence_tells_a_forged_crl_from_a_set_aside_one() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let absent = vec!["/results/0/error/details/unusable_crl".to_owned()];
    let (set_aside, forged_id) = (
        "crl-040-forged-crl-naming-another-key-is-set-aside",
        "crl-040-forged-crl-naming-a-same-key-roots-identifier-is-forged",
    );
    let committed = suite
        .cases
        .iter()
        .find(|c| c.id == set_aside)
        .unwrap()
        .expect
        .json_absent
        .clone();
    assert_eq!(committed, absent);
    let mut run = |id: &str, absent: &[String]| {
        let case = suite.cases.iter_mut().find(|c| c.id == id).unwrap();
        case.expect.json_absent = absent.to_vec();
        execute(case, &parent, &fixtures, prefix).failures
    };
    // The set-aside case carries the assertion as committed and passes in
    // `cli_conforms_to_committed_json_specification`. The forged case passes
    // without it, so its failure with it comes from the assertion alone.
    assert!(run(forged_id, &[]).is_empty());
    let forged = run(forged_id, &absent);
    assert!(
        forged.iter().any(|f| f.contains("expected absent, found")),
        "{forged:?}"
    );
}

#[test]
fn specification_json_absent_needs_json_and_contradicts_none_of_it() {
    let validate = |expect: Value| {
        let case = serde_json::json!({"id":"one","command":["--help"],"expect":expect});
        serde_json::from_value::<Suite>(
            serde_json::json!({"schema_version":1,"fixtures":"fixtures","cases":[case]}),
        )
        .unwrap()
        .validate()
    };
    assert!(
        validate(serde_json::json!({"exit_code":0,"json":{"a":{}},"json_absent":["/a/b"]})).is_ok()
    );
    for (expect, message) in [
        (
            serde_json::json!({"exit_code":0,"stderr_contains":["x"],"json_absent":["/a/b"]}),
            "json_absent requires json: one",
        ),
        (
            serde_json::json!({"exit_code":0,"json":{"a":{"b":1}},"json_absent":["/a/b"]}),
            "json_absent contradicts json: one",
        ),
        (
            serde_json::json!({"exit_code":0,"json":{"a":{}},"json_absent":["a/b"]}),
            "json_absent holds a JSON Pointer to a member: one",
        ),
        (
            serde_json::json!({"exit_code":0,"json":{"a":{}},"json_absent":[""]}),
            "json_absent holds a JSON Pointer to a member: one",
        ),
        (
            serde_json::json!({"exit_code":0,"json":{"a":{}},"json_absent":["/a/b","/a/b"]}),
            "json_absent repeats a pointer: one",
        ),
        (
            serde_json::json!({"exit_code":0,"json":{"a":1},"json_absent":["/a/b"]}),
            "json_absent parent is not an object in json: one",
        ),
        (
            serde_json::json!({"exit_code":0,"json":{"a":[]},"json_absent":["/a/0"]}),
            "json_absent parent is not an object in json: one",
        ),
        (
            serde_json::json!({"exit_code":0,"json":{"a":{}},"json_absent":["/a/"]}),
            "json_absent holds a JSON Pointer to a member: one",
        ),
        (
            serde_json::json!({"exit_code":0,"json":{"a":{}},"json_absent":["/a//b"]}),
            "json_absent holds a JSON Pointer to a member: one",
        ),
        (
            serde_json::json!({"exit_code":0,"json":{"a":{}},"json_absent":["//"]}),
            "json_absent holds a JSON Pointer to a member: one",
        ),
        (
            serde_json::json!({"exit_code":0,"json":{"a":{}},"json_absent":["/a/b~2"]}),
            "json_absent holds a JSON Pointer to a member: one",
        ),
        (
            serde_json::json!({"exit_code":0,"json":{"a":{}},"json_absent":["/a/b~"]}),
            "json_absent holds a JSON Pointer to a member: one",
        ),
    ] {
        assert_eq!(validate(expect).unwrap_err(), message);
    }
}

#[test]
fn specification_scripted_answers_hold_bodies_and_failures_or_one_error() {
    let key = "a".repeat(64);
    let suite = |answer: Value| {
        let case = serde_json::json!({
            "id": "one", "command": ["--help"], "crl_responses": {},
            "crl_certificate_responses": {key.clone(): answer},
            "expect": {"exit_code": 0, "json": {"ok": true}}
        });
        serde_json::from_value::<Suite>(
            serde_json::json!({"schema_version":1,"fixtures":"fixtures","cases":[case]}),
        )
    };
    let valid = |answer: Value| suite(answer).unwrap().validate();
    // One file as before, bodies with failures, a failure alone, and an error.
    for answer in [
        serde_json::json!("a.crl"),
        serde_json::json!({"crls": [{"file": "a.crl"}, {"file": "b.crl", "url": "http://x/"}]}),
        serde_json::json!({"failures": [{"kind": "denied"}, {"kind": "abort", "url": "http://x/"}]}),
        serde_json::json!({"crls": [{"file": "a.crl"}], "failures": [{"kind": "failed"}]}),
        serde_json::json!({"error": {"kind": "unknown"}}),
    ] {
        assert!(valid(answer.clone()).is_ok(), "{answer}");
    }
    // Each mistake is named, so a case author knows which rule was broken.
    for (answer, reason) in [
        (serde_json::json!({}), "holds nothing"),
        (serde_json::json!({"crls": []}), "has an empty list"),
        (serde_json::json!({"failures": []}), "has an empty list"),
        (
            serde_json::json!({"crls": [{"file": "a.crl"}], "failures": []}),
            "has an empty list",
        ),
        (
            serde_json::json!({"error": {"kind": "failed"}, "crls": []}),
            "holds an error beside bodies or failures",
        ),
        (
            serde_json::json!({"error": {"kind": "failed"}, "failures": [{"kind": "failed"}]}),
            "holds an error beside bodies or failures",
        ),
        (
            serde_json::json!({"error": {"kind": "failed"}, "crls": [{"file": "a.crl"}]}),
            "holds an error beside bodies or failures",
        ),
        (
            serde_json::json!({"crls": [{"file": "a.crl", "url": ""}]}),
            "has an empty url",
        ),
        (
            serde_json::json!({"failures": [{"kind": "denied", "url": ""}]}),
            "has an empty url",
        ),
        (
            serde_json::json!({"error": {"kind": "failed", "url": ""}}),
            "has an empty url",
        ),
        (
            serde_json::json!({"crls": [{"file": "a.crl", "pad_to": 0}]}),
            "has a pad_to outside 1 to 16777216",
        ),
        (
            serde_json::json!({"crls": [{"file": "a.crl", "pad_to": MAX_PAD_TO + 1}]}),
            "has a pad_to outside 1 to 16777216",
        ),
    ] {
        assert_eq!(
            valid(answer.clone()).unwrap_err(),
            format!("a scripted answer {reason}: one"),
            "{answer}"
        );
    }
    // The bodies of a case pad to the total limit in all, not each.
    let bodies = |count: usize| {
        let crls: Vec<Value> = (0..count)
            .map(|i| serde_json::json!({"file": format!("{i}.crl"), "pad_to": 16777216}))
            .collect();
        let case = serde_json::json!({
            "id": "one", "command": ["--help"], "crl_responses": {},
            "crl_certificate_responses": {key.clone(): {"crls": crls}},
            "expect": {"exit_code": 0, "json": {"ok": true}}
        });
        serde_json::from_value::<Suite>(
            serde_json::json!({"schema_version":1,"fixtures":"fixtures","cases":[case]}),
        )
        .unwrap()
        .validate()
    };
    assert!(bodies(4).is_ok());
    assert_eq!(
        bodies(5).unwrap_err(),
        "the pad_to values of a case add up to at most 67108864: one"
    );
    // The largest pad_to is accepted.
    assert!(valid(serde_json::json!({"crls": [{"file": "a.crl", "pad_to": 16777216}]})).is_ok());
    // A body file is a plain fixture name.
    assert!(
        valid(serde_json::json!({"crls": [{"file": "../a.crl"}]}))
            .unwrap_err()
            .starts_with("crl_certificate_responses maps a lowercase SHA-256")
    );
    // An unknown field, kind or a missing kind is not read, and the error
    // names it.
    for (answer, named) in [
        (
            serde_json::json!({"crl": [{"file": "a.crl"}]}),
            "unknown field `crl`",
        ),
        (
            serde_json::json!({"failures": [{"kind": "broken"}]}),
            "unknown variant `broken`",
        ),
        (
            serde_json::json!({"failures": [{"url": "http://x/"}]}),
            "missing field `kind`",
        ),
        (
            serde_json::json!({"crls": [{"url": "http://x/"}]}),
            "missing field `file`",
        ),
        (
            serde_json::json!(7),
            "fixture file name or a scripted object",
        ),
        (
            serde_json::json!({"error": {"kind": "failed"}, "crls": null}),
            "null is no value",
        ),
        (
            serde_json::json!({"failures": [{"kind": "denied", "url": null}]}),
            "null is no value",
        ),
        (
            serde_json::json!({"crls": [{"file": "a.crl", "pad_to": null}]}),
            "null is no value",
        ),
        // A mistyped field set to null is named as mistyped, not as a null.
        (
            serde_json::json!({"error": {"kind": "failed"}, "crl": null}),
            "unknown field `crl`",
        ),
        (
            serde_json::json!({"failures": [{"kind": "denied", "uri": null}]}),
            "unknown field `uri`",
        ),
    ] {
        let error = suite(answer.clone()).err().unwrap().to_string();
        assert!(error.contains(named), "{answer}: {error}");
    }
}

/// A case that says "the source names the listed point" must really name it:
/// a URL that went stale or was mistyped would turn the case into a test of a
/// URL outside the request, which still passes if the expectation repeats it.
#[test]
fn specification_a_scripted_url_must_name_a_listed_point() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let case = suite
        .cases
        .iter_mut()
        .find(|c| c.id == "crl-026-a-failure-naming-the-point-is-recorded-for-it")
        .unwrap();
    // As committed it names the listed point and passes.
    assert!(
        execute(case, &parent, &fixtures, prefix)
            .failures
            .is_empty()
    );
    let answers = case.crl_certificate_responses.as_mut().unwrap();
    let Some(spec_suite::CertificateAnswer::Scripted(script)) = answers.values_mut().next() else {
        panic!("the case scripts its answer");
    };
    for failure in script.failures.iter_mut().flatten() {
        failure.url = Some("http://crl.example.invalid/typo.crl".into());
    }
    let result = execute(case, &parent, &fixtures, prefix);
    let reported = result
        .failures
        .iter()
        .filter(|f| f.contains("is not a listed point of the request"))
        .count();
    assert_eq!(reported, 1, "{:?}", result.failures);
}

/// The case that names its point by the normalized URL tests that only while
/// its spelling differs from the listed one and normalizes to it: spelled as
/// listed, it would pass as the exact-spelling case does, and spelled as some
/// other point, the runner fails it.
#[test]
fn specification_a_point_named_by_its_normalized_url_is_spelled_otherwise() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let case = suite
        .cases
        .iter()
        .find(|c| {
            c.id == "crl-026-a-failure-naming-the-point-by-its-normalized-url-is-recorded-for-it"
        })
        .unwrap();
    let answers = case.crl_certificate_responses.as_ref().unwrap();
    let Some(spec_suite::CertificateAnswer::Scripted(script)) = answers.values().next() else {
        panic!("the case scripts its answer");
    };
    let urls: Vec<&str> = script
        .failures
        .iter()
        .flatten()
        .filter_map(|f| f.url.as_deref())
        .collect();
    let listed = "http://crl.example.invalid/test.crl";
    assert_eq!(urls.len(), 1, "{urls:?}");
    assert_ne!(urls[0], listed);
    assert!(names_a_listed_point(urls[0], &[listed.to_owned()]));
    // The runner accepts it, and the engine records the source's spelling.
    let result = execute(case, &parent, &fixtures, prefix);
    assert!(result.failures.is_empty(), "{:?}", result.failures);
    // Another point, or a typo, is still no listed point.
    for other in [
        "http://crl.example.invalid/other.crl",
        "http://crl2.example.invalid/test.crl",
        "https://crl.example.invalid/test.crl",
        "not a url",
    ] {
        assert!(
            !names_a_listed_point(other, &[listed.to_owned()]),
            "{other}"
        );
    }
}

/// The CRL-055 cases that name their point by a withheld spelling test that
/// only while the spelling differs from the listed one, normalizes to it and
/// fails screening (whitespace or a control character): spelled cleanly, the
/// entry would be recorded under the listed point anyway and the cases would
/// pass without testing CRL-T057. Each expects every entry under the point
/// as listed, and runs clean.
#[test]
fn specification_a_point_named_by_a_withheld_spelling_fails_screening() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let listed = "http://crl.example.invalid/test.crl";
    for id in [
        "crl-055-a-failure-naming-the-point-by-a-withheld-spelling-is-recorded-under-it-as-listed",
        "crl-055-a-body-naming-the-point-by-a-withheld-spelling-is-recorded-under-it-as-listed",
    ] {
        let case = suite.cases.iter().find(|c| c.id == id).unwrap();
        let answers = case.crl_certificate_responses.as_ref().unwrap();
        let Some(spec_suite::CertificateAnswer::Scripted(script)) = answers.values().next() else {
            panic!("{id} scripts its answer");
        };
        let urls: Vec<&str> = script
            .failures
            .iter()
            .flatten()
            .filter_map(|f| f.url.as_deref())
            .chain(
                script
                    .crls
                    .iter()
                    .flatten()
                    .filter_map(|c| c.url.as_deref()),
            )
            .collect();
        assert_eq!(urls.len(), 1, "{id}: {urls:?}");
        assert_ne!(urls[0], listed, "{id}");
        assert!(names_a_listed_point(urls[0], &[listed.to_owned()]), "{id}");
        assert!(
            urls[0].chars().any(|c| c.is_whitespace() || c.is_control()),
            "{id}: {:?}",
            urls[0]
        );
        let retrieval =
            &case.expect.json.as_ref().unwrap()["results"][0]["error"]["details"]["crl_retrieval"];
        let expected: Vec<&Value> = ["failures", "artifacts"]
            .iter()
            .filter_map(|list| retrieval[list].as_array())
            .flatten()
            .collect();
        assert!(!expected.is_empty(), "{id}");
        for entry in expected {
            assert_eq!(entry["url"], listed, "{id}: {entry}");
        }
        let result = execute(case, &parent, &fixtures, prefix);
        assert!(result.failures.is_empty(), "{id}: {:?}", result.failures);
    }
}

/// The per-body limit is stated twice, in the schema and in the runner.
#[test]
fn specification_the_schema_and_the_runner_agree_on_the_pad_to_limit() {
    let schema: Value = serde_json::from_str(include_str!("cases.schema.json")).unwrap();
    // The same limit for a body fetched by URL.
    assert_eq!(
        schema["properties"]["cases"]["items"]["properties"]["crl_response_pad_to"]["additionalProperties"]
            ["maximum"],
        serde_json::json!(MAX_PAD_TO)
    );
    let maximum = &schema["$defs"]["scriptedAnswer"]["properties"]["crls"]["items"]["properties"]["pad_to"]
        ["maximum"];
    assert_eq!(*maximum, serde_json::json!(MAX_PAD_TO));
    // The total is prose in the schema and the docs: both must state the
    // runner's number.
    let total = MAX_PAD_TOTAL.to_string();
    let described = schema["$defs"]["scriptedAnswer"]["properties"]["crls"]["items"]["properties"]
        ["pad_to"]["description"]
        .as_str()
        .unwrap();
    assert!(described.contains(&total), "{described}");
    assert!(include_str!("../docs/testing.md").contains(&format!("add up to at most {total}")));
}

/// A reviewer once said the schema cannot state the rules of a scripted answer;
/// it does, and this keeps it so. The runner and the schema each enforce them,
/// and nothing else ties the two until the schema is validated mechanically
/// (TEST-T003).
#[test]
fn specification_the_schema_states_the_rules_of_a_scripted_answer() {
    use rssig_engine::domain::CrlSourceErrorKind::{self, Abort, Denied, Failed, Unknown};
    let schema: Value = serde_json::from_str(include_str!("cases.schema.json")).unwrap();
    let defs = &schema["$defs"];
    let answer = &defs["scriptedAnswer"];
    // An answer says something, nothing else is a field, and an error is the
    // whole answer.
    assert_eq!(answer["minProperties"], 1);
    assert_eq!(answer["additionalProperties"], false);
    assert_eq!(
        answer["dependentSchemas"]["error"]["not"]["anyOf"],
        serde_json::json!([{"required": ["crls"]}, {"required": ["failures"]}])
    );
    // A list that is present is not empty, a url is not empty, a pad_to is at
    // least 1.
    assert_eq!(answer["properties"]["crls"]["minItems"], 1);
    assert_eq!(answer["properties"]["failures"]["minItems"], 1);
    let body = &answer["properties"]["crls"]["items"];
    assert_eq!(body["additionalProperties"], false);
    assert_eq!(body["properties"]["url"]["minLength"], 1);
    assert_eq!(body["properties"]["pad_to"]["minimum"], 1);
    let failure = &defs["scriptedFailure"];
    assert_eq!(failure["additionalProperties"], false);
    assert_eq!(failure["properties"]["url"]["minLength"], 1);
    assert_eq!(failure["required"], serde_json::json!(["kind"]));
    // The kinds are the source's four. Every kind the schema lists is one the
    // type reads, and the four are listed; a fifth added to the type is not
    // caught here, since the type is non-exhaustive.
    let listed = failure["properties"]["kind"]["enum"].as_array().unwrap();
    for kind in listed {
        serde_json::from_value::<CrlSourceErrorKind>(kind.clone())
            .unwrap_or_else(|e| panic!("{kind}: {e}"));
    }
    let named: Vec<Value> = [Denied, Failed, Abort, Unknown]
        .iter()
        .map(|kind| serde_json::to_value(kind).unwrap())
        .collect();
    assert_eq!(listed, &named);
}

/// An answer keyed by URL may go unrequested: two cases map one to show that
/// nothing is asked. `expect.crl_requests` is what defends them, so a case that
/// expects the request fails when the engine does not make it.
#[test]
fn specification_an_unrequested_url_answer_is_defended_by_the_request_expectation() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    for id in [
        "crl-018-forged-local-asks-nothing",
        "crl-035-no-next-update-local-asks-nothing",
    ] {
        let case = suite.cases.iter_mut().find(|c| c.id == id).unwrap();
        // The answer is mapped, nothing is requested, and the case says so.
        assert!(!case.crl_responses.as_ref().unwrap().is_empty(), "{id}");
        assert_eq!(case.expect.crl_requests.as_deref(), Some(&[][..]), "{id}");
        assert!(
            execute(case, &parent, &fixtures, prefix)
                .failures
                .is_empty(),
            "{id}"
        );
        // Were the request expected, the case would fail on it.
        case.expect.crl_requests = Some(vec!["http://crl.example.invalid/test.crl".into()]);
        let result = execute(case, &parent, &fixtures, prefix);
        assert!(
            result
                .failures
                .iter()
                .any(|f| f.starts_with("/crl_requests")),
            "{id}: {:?}",
            result.failures
        );
    }
}

#[test]
fn specification_an_unpadded_answer_over_the_allowance_is_a_problem_of_the_case() {
    assert_eq!(unpadded_answer_over_allowance("a.crl", 10, 10), None);
    assert_eq!(unpadded_answer_over_allowance("a.crl", 0, 10), None);
    let problem = unpadded_answer_over_allowance("a.crl", 11, 10).unwrap();
    assert!(problem.contains("a.crl (11 bytes) exceeds the 10 bytes a body may have here"));
    assert!(problem.contains("pad_to"));
    // The per-body cap applies under a larger allowance too.
    let cap = rssig_engine::retrieval::MAX_CRL_BYTES;
    let allowance = rssig_engine::retrieval::MAX_TOTAL_BYTES;
    assert_eq!(
        unpadded_answer_over_allowance("a.crl", cap, allowance),
        None
    );
    assert!(unpadded_answer_over_allowance("a.crl", cap + 1, allowance).is_some());
    // A scripted body is held to the same caps unless pad_to gives its size,
    // and pad_to never cuts the file.
    let body = |pad_to| spec_suite::ScriptedCrl {
        file: "a.crl".into(),
        pad_to,
        url: None,
    };
    let one = |pad_to, len, remaining| scripted_bodies(&[body(pad_to)], &[len], remaining).1;
    let over = |len, remaining| unpadded_answer_over_allowance("a.crl", len, remaining).unwrap();
    assert!(one(None, 10, 10).is_empty());
    assert_eq!(one(None, 11, 10), [over(11, 10)]);
    // A pad_to of the file's own size pads nothing, so it is held to the caps.
    assert_eq!(one(Some(11), 11, 10), [over(11, 10)]);
    assert!(one(Some(12), 11, 10).is_empty());
    assert!(one(Some(cap + 1), 11, 10).is_empty());
    // A pad_to that would cut the file is named, and the body, sent at its
    // own size, is held to the caps too.
    assert_eq!(
        one(Some(10), 11, 10),
        [
            "pad_to 10 is shorter than a.crl (11 bytes)".to_owned(),
            over(11, 10)
        ]
    );
    // A pad_to over the limit is never padded to, so the body is held to the
    // caps; the limit itself is `scripted_answer_problem`'s, named once.
    assert_eq!(one(Some(usize::MAX), 11, 10), [over(11, 10)]);
    assert!(one(Some(0), 1, 10).is_empty());
}

/// An unpadded body is held to what the bodies before it left of the
/// allowance, as the engine counts it, so a case never reaches the allowance
/// by accident; padded bodies over it are the CRL-045 case itself.
#[test]
fn specification_an_unpadded_body_after_a_spent_allowance_is_a_problem_of_the_case() {
    let body = |pad_to| spec_suite::ScriptedCrl {
        file: "a.crl".into(),
        pad_to,
        url: None,
    };
    let cap = rssig_engine::retrieval::MAX_CRL_BYTES;
    // Two padded bodies spend 90 of 100 bytes; an unpadded 10 still fits.
    let spent = [body(Some(45)), body(Some(45)), body(None)];
    assert!(scripted_bodies(&spent, &[1, 1, 10], 100).1.is_empty());
    // One more byte and it does not.
    assert_eq!(
        scripted_bodies(&spent, &[1, 1, 11], 100).1,
        [unpadded_answer_over_allowance("a.crl", 11, 10).unwrap()]
    );
    // A padded body over what is left spends nothing, as the engine counts
    // it (CRL-045), so the body after it still has the room.
    let skipped = [body(Some(90)), body(Some(20)), body(None)];
    assert!(scripted_bodies(&skipped, &[1, 1, 10], 100).1.is_empty());
    // Nor does a padded body over the per-body cap.
    let over = [body(Some(cap + 1)), body(None)];
    assert!(scripted_bodies(&over, &[1, 100], 100).1.is_empty());
    // An unpadded body never spends room it was not given.
    let unpadded = [body(None), body(None)];
    assert_eq!(
        scripted_bodies(&unpadded, &[60, 60], 100).1,
        [unpadded_answer_over_allowance("a.crl", 60, 40).unwrap()]
    );
    // Past the response's padded total a body goes at its own size, and the
    // allowance is counted from the sizes sent. Eight bodies at the cap reach
    // the total; the ninth is sent as its one byte, so the room it would
    // have spent padded is left for the tenth, unpadded.
    let fit = MAX_PAD_TOTAL / cap;
    let many: Vec<_> = (0..=fit)
        .map(|_| body(Some(cap)))
        .chain([body(None)])
        .collect();
    let lens = vec![1; many.len()];
    let (sizes, problems) = scripted_bodies(&many, &lens, (fit + 1) * cap);
    let mut expected = vec![cap; fit];
    expected.extend([1, 1]);
    assert_eq!(sizes, expected);
    assert_eq!(
        problems,
        [format!(
            "the pad_to values of a response add up to at most {MAX_PAD_TOTAL}"
        )]
    );
    // A pad_to of the file's own size counts nothing toward the total.
    let mut noop: Vec<_> = (0..fit).map(|_| body(Some(cap))).collect();
    noop.insert(0, body(Some(1)));
    let (sizes, problems) = scripted_bodies(&noop, &vec![1; noop.len()], usize::MAX);
    assert_eq!(sizes[0], 1);
    assert!(sizes[1..].iter().all(|&size| size == cap));
    assert!(problems.is_empty(), "{problems:?}");
    // A body sent at its own size that way is still held to the allowance.
    let (_, problems) = scripted_bodies(&many, &lens, fit * cap);
    assert_eq!(
        problems,
        [
            format!("the pad_to values of a response add up to at most {MAX_PAD_TOTAL}"),
            unpadded_answer_over_allowance("a.crl", 1, 0).unwrap(),
            unpadded_answer_over_allowance("a.crl", 1, 0).unwrap(),
        ]
    );
    // The committed CRL-045 case passes the runner's own check.
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let case = suite
        .cases
        .iter()
        .find(|c| c.id == "crl-045-over-allowance-body-does-not-count-against-the-next")
        .unwrap();
    assert!(
        execute(case, &parent, &fixtures, prefix)
            .failures
            .is_empty()
    );
}

/// A changed case run without validation still has its scripted answer's
/// shape checked: an error beside bodies is named, not run as an error.
#[test]
fn specification_execute_names_a_misshapen_scripted_answer() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let case = suite
        .cases
        .iter_mut()
        .find(|c| c.id == "crl-045-body-over-the-size-cap-is-no-answer")
        .unwrap();
    let answers = case.crl_certificate_responses.as_mut().unwrap();
    let Some(spec_suite::CertificateAnswer::Scripted(script)) = answers.values_mut().next() else {
        panic!("the case scripts its answer");
    };
    script.error = Some(spec_suite::ScriptedFailure {
        kind: rssig_engine::domain::CrlSourceErrorKind::Failed,
        url: None,
    });
    let result = execute(case, &parent, &fixtures, prefix);
    assert!(
        result
            .failures
            .iter()
            .any(|f| f.contains("a scripted answer holds an error beside bodies or failures")),
        "{:?}",
        result.failures
    );
}

/// An answer with a problem is never sent: the source aborts, so the engine
/// runs no response other than the one the case scripts, while the runner
/// still names every problem of the answer.
#[test]
fn specification_an_answer_with_a_problem_is_never_sent() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let case = suite
        .cases
        .iter_mut()
        .find(|c| c.id == "crl-045-oversized-body-does-not-count-against-the-next")
        .unwrap();
    // Sent, the good body after the two oversized ones would settle the
    // status; the case expects that.
    assert!(
        execute(case, &parent, &fixtures, prefix)
            .failures
            .is_empty()
    );
    let answers = case.crl_certificate_responses.as_mut().unwrap();
    let Some(spec_suite::CertificateAnswer::Scripted(script)) = answers.values_mut().next() else {
        panic!("the case scripts its answer");
    };
    // Two problems, in the first body and the last.
    let bodies = script.crls.as_mut().unwrap();
    bodies[0].pad_to = Some(MAX_PAD_TO + 1);
    bodies.last_mut().unwrap().url = Some("http://stale.invalid/".into());
    let result = execute(case, &parent, &fixtures, prefix);
    for named in [
        format!("has a pad_to outside 1 to {MAX_PAD_TO}"),
        "scripted url http://stale.invalid/ is not a listed point".to_owned(),
    ] {
        assert!(
            result.failures.iter().any(|f| f.contains(&named)),
            "{named}: {:?}",
            result.failures
        );
    }
    // Nothing was sent: the source aborted, so the good body, which would
    // have settled the status had the answer gone out, settled nothing.
    assert!(
        result
            .failures
            .iter()
            .any(|f| f == "/results/0/ok: expected true, got false"),
        "{:?}",
        result.failures
    );
}

/// A test may run a changed case without validating it; a fixture name that
/// climbs out of the fixture directory still stops it.
#[test]
#[should_panic(expected = "a fixture name must stay in the fixture directory")]
fn specification_a_fixture_name_never_leaves_the_fixture_directory() {
    fixture_path(Path::new("fixtures"), "../cases.json");
}

/// The CRL-045 cases rest on the engine's caps: each pads its bodies to sizes
/// chosen against `MAX_CRL_BYTES` and `MAX_TOTAL_BYTES`. If a cap moves, the
/// case would pass without testing what it says, so this fails instead.
#[test]
fn specification_the_crl_045_cases_rest_on_the_engines_caps() {
    use rssig_engine::retrieval::{MAX_CRL_BYTES, MAX_TOTAL_BYTES};
    let suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let bodies_of = |id: &str| scripted_answer_bodies(&suite, id);
    let pads =
        |id: &str| -> Vec<Option<usize>> { bodies_of(id).iter().map(|c| c.pad_to).collect() };
    // One body over the per-body cap.
    let [Some(over)] = pads("crl-045-body-over-the-size-cap-is-no-answer")[..] else {
        panic!("one padded body");
    };
    assert!(over > MAX_CRL_BYTES);
    // Two bodies over the per-body cap that, if they counted, would spend the
    // whole allowance before the last.
    let [Some(a), Some(b), None] =
        pads("crl-045-oversized-body-does-not-count-against-the-next")[..]
    else {
        panic!("two padded bodies, then one unpadded");
    };
    assert!(a > MAX_CRL_BYTES && b > MAX_CRL_BYTES);
    assert!(a + b >= MAX_TOTAL_BYTES);
    // Bodies within the per-body cap: four fit the allowance, the fifth does
    // not, and the room the four leave still takes the last. The allowance
    // is what the supplied roots (`--roots`) leave of the total.
    let id = "crl-045-over-allowance-body-does-not-count-against-the-next";
    let bodies = pads(id);
    let [Some(size), .., None] = bodies[..] else {
        panic!("padded bodies, then one unpadded");
    };
    assert_eq!(bodies.len(), 6);
    assert!(bodies[..5].iter().all(|&pad| pad == Some(size)));
    assert!(size <= MAX_CRL_BYTES);
    let fixtures = suite_fixtures(&suite);
    let allowance = scripted_request_allowance(&suite, id);
    let last_file = bodies_of(id).pop().unwrap().file;
    let last = std::fs::metadata(fixtures.join(last_file)).unwrap().len() as usize;
    assert!(4 * size + last <= allowance && 5 * size > allowance);
}

/// The CRL-062 cases of a later over-cap body rest on the engine's caps: the
/// first two points' bodies are padded over the per-body cap (the first is the
/// one `fetch_each` keeps for the engine, the second the one it reads as it
/// passes), whatever the request's allowance, and the third is a plain fixture.
/// If the cap moved, the second would be a body within it, which the engine
/// loads, and the case would pass without testing what it says.
#[test]
fn specification_the_crl_062_later_over_cap_cases_rest_on_the_engines_caps() {
    use rssig_engine::retrieval::MAX_CRL_BYTES;
    let suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let mut seen = 0;
    for case in suite
        .cases
        .iter()
        .filter(|c| c.id.starts_with("crl-062-a-later-over-cap-body-"))
    {
        let pads = case.crl_response_pad_to.as_ref().unwrap();
        let responses = case.crl_responses.as_ref().unwrap();
        // The points of crl-leaf-crl-dp-multi.exe in the order it lists them.
        let urls = [
            "http://crl.invalid/sec10-c.crl",
            "http://crl.invalid/sec10-d.crl",
            "http://crl.invalid/sec10-e.crl",
        ];
        assert_eq!(
            responses
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            urls.into_iter().collect::<BTreeSet<_>>(),
            "{}",
            case.id
        );
        assert_eq!(
            case.expect.crl_requests.as_deref(),
            Some(&urls.map(str::to_owned)[..]),
            "{}",
            case.id
        );
        assert_eq!(pads.len(), 2, "{}", case.id);
        assert!(
            pads[urls[0]] > MAX_CRL_BYTES && pads[urls[1]] > MAX_CRL_BYTES,
            "{}",
            case.id
        );
        assert!(!pads.contains_key(urls[2]), "{}", case.id);
        seen += 1;
    }
    assert_eq!(seen, 3);
}

/// `crl_response_pad_to` pads the body a URL is fetched for, and the rules the
/// schema states for it are the runner's: it needs `crl_responses` and names
/// only URLs of it, each size is from 1 to the per-body limit, and the sizes
/// add up to at most the case total.
#[test]
fn specification_a_padded_url_response_is_held_to_the_rules_of_the_schema() {
    let suite = |case: Value| {
        let mut case = case;
        case["id"] = "one".into();
        case["command"] = serde_json::json!(["--help"]);
        case["expect"] = serde_json::json!({"exit_code": 0, "json": {"ok": true}});
        serde_json::from_value::<Suite>(
            serde_json::json!({"schema_version":1,"fixtures":"fixtures","cases":[case]}),
        )
        .unwrap()
        .validate()
    };
    let url = "http://crl.invalid/a.crl";
    assert!(
        suite(serde_json::json!({
            "crl_responses": {url: "a.crl"}, "crl_response_pad_to": {url: MAX_PAD_TO}
        }))
        .is_ok()
    );
    assert_eq!(
        suite(serde_json::json!({"crl_response_pad_to": {url: 10}})).unwrap_err(),
        "crl_response_pad_to requires crl_responses: one"
    );
    let outside = format!(
        "crl_response_pad_to maps a URL of crl_responses to a size from 1 to {MAX_PAD_TO}: one"
    );
    for pads in [
        serde_json::json!({}),
        serde_json::json!({"http://crl.invalid/b.crl": 10}),
        serde_json::json!({url: 0}),
        serde_json::json!({url: MAX_PAD_TO + 1}),
    ] {
        assert_eq!(
            suite(
                serde_json::json!({"crl_responses": {url: "a.crl"}, "crl_response_pad_to": pads})
            )
            .unwrap_err(),
            outside,
            "{pads}"
        );
    }
    // Together with the pads of scripted answers the total is bounded.
    let many: BTreeMap<String, usize> = (0..=MAX_PAD_TOTAL / MAX_PAD_TO)
        .map(|i| (format!("http://crl.invalid/{i}.crl"), MAX_PAD_TO))
        .collect();
    let responses: BTreeMap<&String, &str> = many.keys().map(|url| (url, "a.crl")).collect();
    assert_eq!(
        suite(serde_json::json!({"crl_responses": responses, "crl_response_pad_to": many}))
            .unwrap_err(),
        format!("the pad_to values of a case add up to at most {MAX_PAD_TOTAL}: one")
    );
}

/// The bodies of the one scripted answer case `id` holds.
fn scripted_answer_bodies(suite: &Suite, id: &str) -> Vec<spec_suite::ScriptedCrl> {
    let case = suite.cases.iter().find(|c| c.id == id).unwrap();
    let answers = case.crl_certificate_responses.as_ref().unwrap();
    let [spec_suite::CertificateAnswer::Scripted(script)] =
        answers.values().collect::<Vec<_>>()[..]
    else {
        panic!("{id} scripts one answer");
    };
    script.crls.clone().unwrap()
}

/// The directory the suite's fixtures are in.
fn suite_fixtures(suite: &Suite) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(&suite.fixtures)
}

/// The byte allowance of the one request case `id` scripts an answer for:
/// what the supplied roots (`--roots`) leave of `MAX_TOTAL_BYTES`. Panics
/// when anything else could spend it: OS roots, a supplied CRL, or an answer
/// by URL.
fn scripted_request_allowance(suite: &Suite, id: &str) -> usize {
    let fixtures = suite_fixtures(suite);
    let case = suite.cases.iter().find(|c| c.id == id).unwrap();
    let roots: usize = case
        .command
        .windows(2)
        .filter(|pair| pair[0] == "--roots")
        .map(|pair| {
            let prefix = format!("{}/", suite.fixtures);
            let name = pair[1]
                .strip_prefix(&prefix)
                .unwrap_or_else(|| panic!("{id}: root {} is not under {prefix}", pair[1]));
            // The engine counts a root's DER, which is the file only when the
            // file is DER: a PEM root would be measured wrong.
            let bytes = std::fs::read(fixtures.join(name)).unwrap();
            assert_eq!(bytes.first(), Some(&0x30), "{id}: root {name} is DER");
            bytes.len()
        })
        .sum();
    assert!(roots > 0, "{id} supplies its roots with --roots");
    // OS roots would spend the allowance uncounted.
    assert!(
        case.command.iter().any(|arg| arg == "--no-system-roots"),
        "{id} passes --no-system-roots"
    );
    // A root given as `--roots=<path>` would go uncounted.
    assert!(
        !case.command.iter().any(|arg| arg.starts_with("--roots=")),
        "{id} gives each root as a separate argument"
    );
    // A CRL an earlier request loaded would spend it too (the allowance is
    // what the store does not yet hold); only the one scripted answer
    // returns bodies, and nothing is answered by URL.
    assert!(
        case.crl_responses.as_ref().is_none_or(|r| r.is_empty()),
        "{id} answers nothing by URL"
    );
    let answers = case.crl_certificate_responses.as_ref().unwrap();
    assert_eq!(answers.len(), 1, "{id} scripts one answer");
    // Supplied CRLs would spend the allowance too; the case has none.
    assert!(
        !case
            .command
            .iter()
            .any(|arg| arg == "--crl" || arg.starts_with("--crl=")),
        "{id} supplies no CRL"
    );
    rssig_engine::retrieval::MAX_TOTAL_BYTES - roots
}

/// The CRL-046 cases for a spent allowance rest on the engine's caps: their
/// bodies, each within `MAX_CRL_BYTES`, add up to exactly the request's
/// allowance, or to one byte less. If a cap or the roots move, the first
/// would no longer spend the allowance, or the second would, and each would
/// test the other's point, so this fails instead.
#[test]
fn specification_the_crl_046_allowance_cases_rest_on_the_engines_caps() {
    use rssig_engine::retrieval::MAX_CRL_BYTES;
    let suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    for (id, short) in [
        (
            "crl-046-a-spent-byte-allowance-leaves-the-point-not-tried",
            0,
        ),
        (
            "crl-046-a-byte-short-of-the-allowance-leaves-the-point-to-the-last-body",
            1,
        ),
    ] {
        let pads: Vec<usize> = scripted_answer_bodies(&suite, id)
            .iter()
            .map(|c| c.pad_to.expect("every body is padded"))
            .collect();
        // Within the per-body cap, every body is accepted and spends bytes.
        // That no body loads as a CRL (CRL-034 would then leave the point
        // unused) is pinned by each case's four `invalid_crl` failures.
        assert!(pads.iter().all(|&pad| pad <= MAX_CRL_BYTES), "{id}");
        let allowance = scripted_request_allowance(&suite, id);
        assert_eq!(pads.iter().sum::<usize>() + short, allowance, "{id}");
    }
}

/// The CRL-062 case for a body over the request's allowance rests on the
/// engine's caps: four bodies within `MAX_CRL_BYTES` and the issuer's good CRL
/// fit the allowance (what `MAX_TOTAL_BYTES` leaves after the roots and CRLs
/// the case supplies), and the revoking CRL after them, as large as one of
/// them, does not. If a cap moves or a supplied file grows, the case would
/// pass without testing what it says (the good CRL would itself be past the
/// allowance, or the body would load or be over the per-body cap), so this
/// fails instead.
#[test]
fn specification_the_crl_062_allowance_case_rests_on_the_engines_caps() {
    use rssig_engine::retrieval::{MAX_CRL_BYTES, MAX_TOTAL_BYTES};
    let id = "crl-062-a-body-over-the-request-allowance-claiming-the-issuer-leaves-status-unknown";
    let suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = suite_fixtures(&suite);
    let case = suite.cases.iter().find(|c| c.id == id).unwrap();
    // The roots and CRLs the case supplies, counted as the store holds them
    // (DER; each is a file of its own size or less).
    let prefix = format!("{}/", suite.fixtures);
    let supplied: usize = case
        .command
        .windows(2)
        .filter(|pair| pair[0] == "--roots" || pair[0] == "--crl")
        .map(|pair| {
            let name = pair[1]
                .strip_prefix(&prefix)
                .unwrap_or_else(|| panic!("{id}: {} is not under {prefix}", pair[1]));
            std::fs::metadata(fixtures.join(name)).unwrap().len() as usize
        })
        .sum();
    assert!(supplied > 0);
    assert!(
        case.command.iter().any(|arg| arg == "--no-system-roots"),
        "{id} passes --no-system-roots"
    );
    let bodies = scripted_answer_bodies(&suite, id);
    let [a, b, c, d, good, last] = &bodies[..] else {
        panic!("four padded bodies, the good CRL, then the padded revoking CRL");
    };
    let size = a.pad_to.expect("padded");
    assert!([b, c, d, last].iter().all(|body| body.pad_to == Some(size)));
    assert!(good.pad_to.is_none());
    assert!(size <= MAX_CRL_BYTES, "within the per-body cap");
    let good_len = std::fs::metadata(fixtures.join(&good.file)).unwrap().len() as usize;
    // The four bodies and the good CRL fit what the supplied files leave; the
    // fifth body does not.
    assert!(supplied + 4 * size + good_len <= MAX_TOTAL_BYTES);
    assert!(supplied + 5 * size + good_len > MAX_TOTAL_BYTES);
}

/// The CRL-062 entry-bound cases script one answer of one body more than
/// `MAX_RESPONSE_ENTRIES` for the signer, and a shorter one for its issuer's
/// certificate. They rest on the bound: were it raised, the answer would be
/// loaded and the 'unknown' case would fail with `certificate_revoked`, since
/// its one revoking body (among 64 refused ones) would load.
#[test]
fn specification_the_crl_062_entry_bound_cases_rest_on_the_engines_bound() {
    use rssig_engine::retrieval::MAX_RESPONSE_ENTRIES;
    let suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let cases: Vec<_> = suite
        .cases
        .iter()
        .filter(|c| c.id.starts_with("crl-062-a-response-past-the-entry-bound-"))
        .collect();
    assert_eq!(cases.len(), 3);
    for case in cases {
        let answers = case.crl_certificate_responses.as_ref().unwrap();
        let mut sizes: Vec<usize> = answers
            .values()
            .map(|answer| match answer {
                spec_suite::CertificateAnswer::Scripted(script) => {
                    script.crls.as_ref().unwrap().len()
                }
                _ => panic!("{}: a scripted answer", case.id),
            })
            .collect();
        sizes.sort_unstable();
        assert!(sizes[0] <= MAX_RESPONSE_ENTRIES, "{}", case.id);
        assert_eq!(sizes[1], MAX_RESPONSE_ENTRIES + 1, "{}", case.id);
    }
}

/// The same for a body fetched by URL (`crl_response_pad_to`): a size under the
/// file's cuts it, one past the limit is not allocated, and either is named
/// as a problem of the case, which then does not pass.
#[test]
fn specification_a_url_pad_to_never_shrinks_a_file() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let mut case = suite
        .cases
        .iter()
        .find(|c| c.id == "crl-062-a-later-over-cap-body-claiming-the-issuer-beside-a-good-crl-leaves-status-unknown")
        .unwrap()
        .clone();
    assert!(
        execute(&case, &parent, &fixtures, prefix)
            .failures
            .is_empty()
    );
    let url = "http://crl.invalid/sec10-d.crl";
    for (size, expected) in [
        (
            10,
            "pad_to 10 for http://crl.invalid/sec10-d.crl is not from the size of",
        ),
        (usize::MAX, "is not from the size of"),
    ] {
        case.crl_response_pad_to
            .as_mut()
            .unwrap()
            .insert(url.to_owned(), size);
        let result = execute(&case, &parent, &fixtures, prefix);
        assert!(
            result.failures.iter().any(|f| f.contains(expected)),
            "{:?}",
            result.failures
        );
    }
}

/// `pad_to` only pads: a size under the file's own would cut it, and the case
/// would then test a truncated CRL without saying so.
#[test]
fn specification_pad_to_never_shrinks_a_file() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let case = suite
        .cases
        .iter_mut()
        .find(|c| c.id == "crl-045-body-over-the-size-cap-is-no-answer")
        .unwrap();
    assert!(
        execute(case, &parent, &fixtures, prefix)
            .failures
            .is_empty()
    );
    let answers = case.crl_certificate_responses.as_mut().unwrap();
    let Some(spec_suite::CertificateAnswer::Scripted(script)) = answers.values_mut().next() else {
        panic!("the case scripts its answer");
    };
    script.crls.as_mut().unwrap()[0].pad_to = Some(10);
    let result = execute(case, &parent, &fixtures, prefix);
    assert!(
        result
            .failures
            .iter()
            .any(|f| f.contains("pad_to 10 is shorter than good.crl")),
        "{:?}",
        result.failures
    );
    // Nor does an unvalidated pad_to over the limit allocate: it is named.
    let answers = case.crl_certificate_responses.as_mut().unwrap();
    let Some(spec_suite::CertificateAnswer::Scripted(script)) = answers.values_mut().next() else {
        panic!("the case scripts its answer");
    };
    script.crls.as_mut().unwrap()[0].pad_to = Some(usize::MAX);
    let result = execute(case, &parent, &fixtures, prefix);
    let expected = format!("has a pad_to outside 1 to {MAX_PAD_TO}");
    assert_eq!(
        result
            .failures
            .iter()
            .filter(|f| f.contains(&expected))
            .count(),
        1,
        "named once: {:?}",
        result.failures
    );
    // Nor do many bodies within the limit each: their total is bounded too.
    let answers = case.crl_certificate_responses.as_mut().unwrap();
    let Some(spec_suite::CertificateAnswer::Scripted(script)) = answers.values_mut().next() else {
        panic!("the case scripts its answer");
    };
    let body = script.crls.as_ref().unwrap()[0].clone();
    script.crls = Some(vec![
        spec_suite::ScriptedCrl {
            pad_to: Some(MAX_PAD_TO),
            ..body
        };
        MAX_PAD_TOTAL / MAX_PAD_TO + 2
    ]);
    // A body after the one past the total names a stale URL: it is still
    // checked.
    script.crls.as_mut().unwrap().last_mut().unwrap().url = Some("http://stale.invalid/".into());
    let result = execute(case, &parent, &fixtures, prefix);
    let expected = format!("the pad_to values of a response add up to at most {MAX_PAD_TOTAL}");
    assert!(
        result.failures.iter().any(|f| f.contains(&expected)),
        "{:?}",
        result.failures
    );
    assert!(
        result
            .failures
            .iter()
            .any(|f| f.contains("scripted url http://stale.invalid/ is not a listed point")),
        "{:?}",
        result.failures
    );
}

/// An answer keyed by a certificate nobody asks about is dead: the case would
/// go on to test the URL path, or nothing, and still look fine.
#[test]
fn specification_a_scripted_answer_nobody_asks_for_fails_the_case() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let case = suite
        .cases
        .iter_mut()
        .find(|c| c.id == "crl-026-url-less-denial-answers-the-listed-point")
        .unwrap();
    assert!(
        execute(case, &parent, &fixtures, prefix)
            .failures
            .is_empty()
    );
    let answers = case.crl_certificate_responses.as_mut().unwrap();
    let (_, answer) = answers.pop_first().unwrap();
    let stale = "0".repeat(64);
    answers.insert(stale.clone(), answer);
    let result = execute(case, &parent, &fixtures, prefix);
    assert!(
        result.failures.iter().any(|f| f.contains(&format!(
            "the injected answer for certificate {stale} was never requested"
        ))),
        "{:?}",
        result.failures
    );
}

#[test]
fn specification_reads_the_files_of_scripted_answers() {
    let key = "a".repeat(64);
    let case: Case = serde_json::from_value(serde_json::json!({
        "id": "one", "command": ["--help"], "crl_responses": {"http://x/": "u.crl"},
        "crl_certificate_responses": {
            key.clone(): {"crls": [{"file": "a.crl"}, {"file": "../b.crl"}], "failures": [{"kind": "denied"}]}
        },
        "expect": {"exit_code": 0, "json": {"ok": true}}
    }))
    .unwrap();
    let files = case.files_read(Path::new("fixtures"));
    // Response bodies must exist; one outside the fixture directory is flagged.
    assert!(files.contains(&spec_suite::CaseFile::ResponseBody("u.crl".into())));
    assert!(files.contains(&spec_suite::CaseFile::ResponseBody("a.crl".into())));
    assert!(files.contains(&spec_suite::CaseFile::Outside("../b.crl".into())));
}

#[test]
fn specification_comparison_escapes_json_pointers() {
    let mut failures = Vec::new();
    compare(
        &serde_json::json!({"a/b":{"~key":1}}),
        &serde_json::json!({"a/b":{}}),
        "",
        &mut failures,
    );
    assert_eq!(failures, ["/a~1b/~0key: missing expected field"]);
}

#[test]
fn specification_rejects_duplicate_case_ids() {
    let case = serde_json::json!({"id":"duplicate","command":["--help"],"expect":{"exit_code":0,"json":{"ok":true}}});
    let suite: Suite = serde_json::from_value(
        serde_json::json!({"schema_version":1,"fixtures":"fixtures","cases":[case,case]}),
    )
    .unwrap();
    assert!(suite.validate().unwrap_err().contains("duplicate"));
}

#[test]
fn specification_inputs_are_plain_fixture_names() {
    for input in [
        "good-pe32.exe",
        "./good-pe32.exe",
        "sub/x.exe",
        "..",
        "/abs.exe",
        "",
    ] {
        let case = serde_json::json!({"id":"one","input":input,"command":["verify"],"expect":{"exit_code":0,"json":{"ok":true}}});
        let suite: Suite = serde_json::from_value(
            serde_json::json!({"schema_version":1,"fixtures":"fixtures","cases":[case]}),
        )
        .unwrap();
        let result = suite.validate();
        if input == "good-pe32.exe" {
            assert!(result.is_ok(), "{input}: {result:?}");
        } else {
            assert!(result.unwrap_err().contains("fixture file name"), "{input}");
        }
    }
}

#[test]
fn specification_crl_response_bodies_are_plain_fixture_names() {
    for body in ["good.crl", "sub/good.crl", "./good.crl", "/abs.crl", ""] {
        let case = serde_json::json!({"id":"one","input":"good-pe32.exe","crl_responses":{"http://crl.example.invalid/x":body},"command":["verify"],"expect":{"exit_code":0,"json":{"ok":true}}});
        let suite: Suite = serde_json::from_value(
            serde_json::json!({"schema_version":1,"fixtures":"fixtures","cases":[case]}),
        )
        .unwrap();
        let result = suite.validate();
        if body == "good.crl" {
            assert!(result.is_ok(), "{body}: {result:?}");
        } else {
            assert!(result.unwrap_err().contains("crl_responses body"), "{body}");
        }
    }
}

#[test]
fn specification_detects_incorrect_provider_request_expectations() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let case = suite
        .cases
        .iter_mut()
        .find(|c| c.id == "crl-048-fetch-injected-good")
        .unwrap();
    case.expect.crl_requests = Some(Vec::new());
    let result = execute(
        case,
        &parent,
        &parent.join(&suite.fixtures),
        Path::new(&suite.fixtures),
    );
    assert_eq!(result.exit_code, 0);
    assert!(result.failures.iter().any(|f| f.contains("/crl_requests")));
    case.crl_responses = None;
    assert!(
        suite
            .validate()
            .unwrap_err()
            .contains("requires an injected source")
    );
}

#[test]
fn specification_stderr_once_requires_text_stderr_and_counts_repeats() {
    let case = serde_json::json!({"id":"one","command":["--help"],"expect":{"exit_code":0,"json":{"ok":true},"stderr_once":["x"]}});
    let suite: Suite = serde_json::from_value(
        serde_json::json!({"schema_version":1,"fixtures":"fixtures","cases":[case]}),
    )
    .unwrap();
    assert_eq!(
        suite.validate().unwrap_err(),
        "stderr_once requires stderr_contains: one"
    );

    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let case = suite
        .cases
        .iter_mut()
        .find(|c| c.id == "trust-004-empty-roots")
        .unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    assert!(
        execute(case, &parent, &fixtures, prefix)
            .failures
            .is_empty()
    );
    // "e" occurs many times in the diagnostic, so an exactly-once check must fail.
    case.expect.stderr_once = vec!["e".into()];
    let result = execute(case, &parent, &fixtures, prefix);
    assert!(
        result.failures.iter().any(|f| f.contains("exactly once")),
        "{:?}",
        result.failures
    );
}

#[test]
fn specification_checks_case_decisions() {
    let case = serde_json::json!({
        "id": "crl-001-root-crl-no-next-update",
        "command": ["verify"],
        "expect": {"exit_code": 1, "json": {}},
        "decision": "CRL-001"
    });
    let mut suite = serde_json::json!({"schema_version":1,"fixtures":"fixtures","cases":[case]});
    let validate = |suite: &Value| {
        serde_json::from_value::<Suite>(suite.clone())
            .unwrap()
            .validate()
    };
    validate(&suite).unwrap();
    suite["cases"][0]["decision"] = "CRL-999".into();
    assert!(validate(&suite).unwrap_err().contains("no index"));
}

/// A case's ID starts with its decision's lowercase prefix, its number and a
/// hyphen (docs/decisions.md, "Cases"): a planted bad ID fails, whatever way
/// it differs from the rule.
#[test]
fn specification_checks_case_ids_start_with_their_decision() {
    let validate = |id: &str, decision: &str| {
        let suite = serde_json::json!({"schema_version":1,"fixtures":"fixtures","cases":[{
            "id": id,
            "command": ["verify"],
            "expect": {"exit_code": 1, "json": {}},
            "decision": decision
        }]});
        serde_json::from_value::<Suite>(suite).unwrap().validate()
    };
    validate("crl-001-a", "CRL-001").unwrap();
    for bad in [
        "crl-005-a",       // another number
        "path-001-a",      // another prefix
        "parse-crl-001-a", // a command before the decision
        "crl-0010-a",      // the number continues past its three digits
        "crl-001",         // no hyphen after the number
        "CRL-001-a",       // uppercase
        "a-crl-001",       // the decision is not first
    ] {
        let message = validate(bad, "CRL-001").unwrap_err();
        assert!(
            message.contains("its ID must start with crl-001-"),
            "{bad}: {message}"
        );
    }
}

#[test]
fn decision_index_rejects_malformed_entries() {
    let entry = |status: &str, by: &str, pins: &str| {
        format!(
            "# Index\n\n### CRL-001: A rule\n\nText.\n\n- **Status:** {status}\n- **Decided by:** {by}\n- **Pins:** {pins}\n"
        )
    };
    let parse = |text: String| parse_decisions([("docs/x.md".to_owned(), text)]);
    assert!(parse(entry("Decided", "owner, PR #1", "acceptance")).is_ok());
    assert_eq!(
        parse(entry("Observed", "—", "diagnostics")).unwrap()["CRL-001"],
        "diagnostics"
    );
    for (status, by, pins, error) in [
        ("Approved", "owner, PR #1", "acceptance", "status"),
        ("Decided", "—", "acceptance", "decided by"),
        ("Decided", "", "acceptance", "decided by"),
        ("Observed", "owner, PR #1", "acceptance", "decided by"),
        ("Decided", "owner, PR #1", "both", "pins"),
        // No tombstones: a dropped entry leaves its index in a reindex.
        ("Retired", "owner, PR #1", "acceptance", "status"),
        (
            "Superseded by CRL-002",
            "owner, PR #1",
            "acceptance",
            "status",
        ),
    ] {
        let err = parse(entry(status, by, pins)).err().unwrap_or_default();
        assert!(err.contains(error), "{status}/{by}/{pins}: {err}");
    }
    let mut two = entry("Decided", "owner, PR #1", "acceptance");
    two.push_str(&two.clone());
    assert!(parse(two).unwrap_err().contains("duplicate"));
    let missing = "### CRL-001: A rule\n\n- **Status:** Decided\n".to_owned();
    assert!(parse(missing).unwrap_err().contains("decided by"));
}

#[test]
fn a_decided_by_out_of_form_is_reported() {
    for by in [
        "owner, PR #1",
        "owner (delegated the call), PR #60; written argument",
        "owner, 2026-12-10 (Claude conversation; PR #244): \"a; b\"",
        "written argument, PR #40 (PATH-T001); narrowed by the owner on 2026-12-10",
        "references agree (OpenSSL, Bouncy Castle); the owner's approval (owner, PR #9)",
        "Microsoft documents",
        "review fix, PR #43; a choice",
        "Bouncy Castle followed (OpenSSL has none)",
        "\u{2014}",
    ] {
        assert_eq!(decided_by_problem(by), None, "{by}");
    }
    for (by, problem) in [
        ("the reviewer", "starts with no form"),
        ("review fix", "starts with no form"),
        ("webpki followed", "starts with no form"),
        ("Owner, PR #1", "starts with no form"),
        ("owner, 2026-12-10", "has no PR"),
        ("owner (delegated the call)", "has no PR"),
        ("owner, PR #", "has no PR"),
        ("owner, PR #1; owner, 2026-12-10 (PATH-T006)", "has no PR"),
        (
            "owner, 2026-12-15 (CRL-T127), replaced by owner, PR #319: refused",
            "has no PR",
        ),
        ("owner, 2026-12-10; carried out in PR #2", "has no PR"),
        (
            "references agree; owner, the pull request of CRL-T039",
            "has no PR",
        ),
        (
            "owner, 2026-12-10: a) x; written argument, PR #1",
            "has no PR",
        ),
        (
            "written argument, PR #1: read any OID; owner, 2026-12-10",
            "has no PR",
        ),
    ] {
        let found = decided_by_problem(by).unwrap_or_default();
        assert!(found.contains(problem), "{by}: {found:?}");
    }
}

/// The CRL-037 cases run the built-in source offline only because it refuses
/// every point they list before resolving it: a case that runs it (no
/// `crl_responses`) expects every point denied and nothing retrieved, each
/// URL it expects denied is refused by the URL policy alone, which resolves
/// nothing, and the names the paired good case requests pass it.
#[test]
fn specification_the_crl_037_cases_are_refused_before_resolving() {
    let suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let mut refused = 0;
    for case in suite
        .cases
        .iter()
        .filter(|c| c.decision.as_deref() == Some("CRL-037"))
    {
        let id = &case.id;
        let json = case.expect.json.as_ref().unwrap();
        let retrieval = json.pointer("/results/0/error/details/crl_retrieval");
        if case.crl_responses.is_none() {
            // The built-in source itself: every point denied, none fetched,
            // and the points denied are every point the fixture lists, so
            // none it lists is left to resolve.
            assert_eq!(case.expect.exit_code, 1, "{id}");
            let retrieval = retrieval.unwrap_or_else(|| panic!("{id}: no crl_retrieval"));
            assert_eq!(retrieval["artifacts"], serde_json::json!([]), "{id}");
            let denied: BTreeSet<&str> = retrieval["failures"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f["url"].as_str().unwrap())
                .collect();
            let input = case.input.as_ref().unwrap();
            let bytes = std::fs::read(suite_fixtures(&suite).join(input)).unwrap();
            let listed = listed_uris(&bytes);
            assert!(!listed.is_empty(), "{id}");
            assert_eq!(
                listed.iter().map(String::as_str).collect::<BTreeSet<_>>(),
                denied,
                "{id}"
            );
        }
        let failures = retrieval
            .and_then(|r| r.get("failures"))
            .and_then(Value::as_array);
        for failure in failures.into_iter().flatten() {
            let url = failure["url"]
                .as_str()
                .unwrap_or_else(|| panic!("{id}: a failure without a url"));
            assert_eq!(failure["code"], "crl_fetch_denied", "{id}");
            assert!(rssig::crl::check_public_http_url(url).is_err(), "{url}");
            refused += 1;
        }
        for url in case.expect.crl_requests.iter().flatten() {
            rssig::crl::check_public_http_url(url).unwrap();
        }
    }
    // Not vacuous: one https point, 2 single-label, 9 special-use, 7
    // private-use (twice), 5 addresses, a port and a fragment. A new CRL-037
    // case with denied points updates this total.
    assert_eq!(refused, 1 + 2 + 9 + 2 * 7 + 5 + 2);
}

/// A case that fetches with no `crl_responses` runs the built-in source on
/// the network, so it is offline only when the source refuses, before
/// resolving, every point its inputs list: whatever entry the case names.
#[test]
fn specification_no_case_runs_the_built_in_source_on_a_point_it_would_resolve() {
    let suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = suite_fixtures(&suite);
    let prefix = Path::new(&suite.fixtures);
    let mut cases = 0;
    for case in suite.cases.iter().filter(|c| {
        c.crl_responses.is_none() && c.command.iter().any(|a| a.starts_with("--fetch-crls"))
    }) {
        let problems = built_in_source_points_it_would_resolve(case, &fixtures, prefix);
        assert!(problems.is_empty(), "{}: {problems:?}", case.id);
        cases += 1;
    }
    // Not vacuous: CRL-026's loopback point, the integrity case and six
    // CRL-037 cases. A new case that runs the built-in source updates this.
    assert_eq!(cases, 8);
    // A file the command names, or no input at all, is not vouched for.
    let mut case = suite
        .cases
        .iter()
        .find(|c| c.id == "crl-037-fetch-builtin-source-denies-private-use-names")
        .unwrap()
        .clone();
    let input = case.input.take().unwrap();
    assert_eq!(
        built_in_source_points_it_would_resolve(&case, &fixtures, prefix),
        vec!["no input or inputs to scan".to_owned()]
    );
    case.command.push(format!("{}/{input}", suite.fixtures));
    assert!(
        built_in_source_points_it_would_resolve(&case, &fixtures, prefix)
            .iter()
            .any(|p| p.ends_with("a file named in the command"))
    );
}

/// Why `case` may not run the built-in CRL source (it fetches with no
/// `crl_responses`): each point its inputs list that the source's URL policy
/// passes, which it would resolve, and each input the scan reads no point
/// from, which it cannot vouch for. Empty when the case may run.
fn built_in_source_points_it_would_resolve(
    case: &Case,
    fixtures: &Path,
    fixture_prefix: &Path,
) -> Vec<String> {
    if case.crl_responses.is_some() || !case.command.iter().any(|a| a.starts_with("--fetch-crls")) {
        return Vec::new();
    }
    let mut problems = Vec::new();
    // Only `input` and `inputs` are scanned, so a file the command names
    // to verify (not a `--roots` or `--crl` value) is not vouched for.
    let arguments = spec_suite::classify(case.command.iter().map(String::as_str), fixture_prefix);
    let mut previous: Option<&str> = None;
    for (argument, raw) in arguments.iter().zip(&case.command) {
        let option_value = previous.is_some_and(|flag| spec_suite::PATH_OPTIONS.contains(&flag));
        match argument {
            Argument::Path(path) if !option_value => {
                problems.push(format!("{path}: a file named in the command"));
            }
            Argument::Positional(path) => {
                problems.push(format!("{path}: a file named in the command"));
            }
            _ => {}
        }
        previous = Some(raw);
    }
    if case.input.is_none() && case.inputs.is_none() {
        problems.push("no input or inputs to scan".into());
    }
    for input in case.input.iter().chain(case.inputs.iter().flatten()) {
        let listed = std::fs::read(fixture_path(fixtures, input))
            .map(|bytes| listed_uris(&bytes))
            .unwrap_or_default();
        if listed.is_empty() {
            problems.push(format!("{input}: no point found"));
        }
        problems.extend(
            listed
                .into_iter()
                .filter(|url| rssig::crl::check_public_http_url(url).is_ok())
                .map(|url| format!("{input}: {url} would be resolved")),
        );
    }
    problems
}

/// The URIs a fixture's certificates name as GeneralNames
/// (`uniformResourceIdentifier`, `[6]` IA5String with a length of up to two
/// bytes, as DER encodes any URI under 64 KiB) that parse as an absolute URL
/// in any scheme, as the engine requires of a point (`http:crl.example.com`
/// included): their distribution points, and any other URI a certificate
/// names (an authority information access URI; no CRL-037 fixture has one).
/// A byte scan of the whole file: where the file holds the certificates' DER
/// whole, as a PE does, it may report too many, never too few; in a format
/// that compresses or splits them (MSIX, MSI) it can find none.
fn listed_uris(bytes: &[u8]) -> BTreeSet<String> {
    (0..bytes.len())
        .filter(|&at| bytes[at] == 0x86)
        .filter_map(|at| {
            let (start, len) = match *bytes.get(at + 1..at + 4).unwrap_or(&[0xff; 3]) {
                [len, ..] if len < 0x80 => (at + 2, usize::from(len)),
                [0x81, len, _] => (at + 3, usize::from(len)),
                [0x82, high, low] => (at + 4, usize::from(u16::from_be_bytes([high, low]))),
                _ => return None,
            };
            bytes.get(start..start + len)
        })
        .filter(|uri| uri.is_ascii())
        .filter_map(|uri| std::str::from_utf8(uri).ok().map(str::to_owned))
        .filter(|uri| url::Url::parse(uri).is_ok())
        .collect()
}

#[test]
fn specification_the_public_http_check_is_what_leaves_a_refused_url_unrequested() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let id = "crl-037-fetch-public-http-check-denies-private-use-names";
    let case = suite.cases.iter_mut().find(|c| c.id == id).unwrap();
    // Every point is answered and none is requested.
    assert_eq!(case.crl_responses.as_ref().unwrap().len(), 7);
    assert_eq!(case.expect.crl_requests.as_deref(), Some(&[][..]));
    assert!(
        execute(case, &parent, &fixtures, prefix)
            .failures
            .is_empty()
    );
    // Without the check, the injected source requests each of them.
    case.crl_public_http_only = None;
    let failures = execute(case, &parent, &fixtures, prefix).failures;
    assert!(
        failures.iter().any(|f| f.starts_with("/crl_requests")),
        "{failures:?}"
    );
    // The field is `true` or absent, needs the responses it screens, and goes
    // with no injected error or answer by certificate it would leave unused.
    // (Responses for denied URLs are allowed: this case maps them so that,
    // without the field, they are requested.)
    let rejected = |change: &dyn Fn(&mut Case)| {
        let mut broken = suite.clone();
        let case = broken.cases.iter_mut().find(|c| c.id == id).unwrap();
        // Restored after the run without it above.
        case.crl_public_http_only = Some(true);
        change(case);
        broken.validate().unwrap_err()
    };
    assert!(rejected(&|c| c.crl_public_http_only = Some(false)).contains("must be true or absent"));
    assert!(
        rejected(&|c| {
            c.crl_responses = None;
            c.expect.crl_requests = None;
        })
        .contains("crl_public_http_only requires crl_responses")
    );
    // An injected error for a URL the screen denies would never be returned.
    assert!(
        rejected(&|c| {
            c.crl_errors = Some(BTreeMap::from([(
                "http://crl.lan/test.crl".to_owned(),
                rssig_engine::domain::CrlSourceErrorKind::Failed,
            )]))
        })
        .contains("which crl_public_http_only denies first")
    );
    // Nor does it screen answers by certificate.
    assert!(
        rejected(&|c| {
            c.crl_certificate_responses = Some(BTreeMap::from([(
                "0".repeat(64),
                spec_suite::CertificateAnswer::Fixture("good.crl".into()),
            )]))
        })
        .contains("does not screen crl_certificate_responses")
    );
}

/// A case's `input` and `inputs` are plain names in the fixture directory,
/// and every entry there is a regular file, so neither can name a directory or
/// a device. Inputs like that are pinned by named tests instead:
/// `inputs_that_are_not_readable_regular_files_are_read_failed_results` in
/// `tests/cli/input_files.rs` (`io_kind` `invalid_input` and no `os_error`,
/// LIB-T022; as CLI-T003 found). If the case format learns to name such an
/// input, this test fails, and those named tests should become cases. A bare
/// command argument such as `.` or `src` is still read from the CLI's working
/// directory without the runner flagging it (TEST-T040).
#[test]
fn specification_a_case_input_is_a_plain_fixture_file() {
    let schema: Value = serde_json::from_str(include_str!("cases.schema.json")).unwrap();
    let name = &schema["$defs"]["fixtureName"];
    assert_eq!(name["pattern"], r"^[^/\\]+$");
    assert_eq!(name["not"]["enum"], serde_json::json!([".", ".."]));
    assert_eq!(name["minLength"], 1);
    // The runner's own rule agrees with the schema.
    for name in ["", ".", "..", "a/b", r"a\b", "fixtures/"] {
        assert!(!spec_suite::is_fixture_name(name), "{name:?}");
    }
    for name in ["good-pe64.exe", "...", ".keep", "a.b.c"] {
        assert!(spec_suite::is_fixture_name(name), "{name:?}");
    }
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for entry in std::fs::read_dir(&fixtures).unwrap() {
        let entry = entry.unwrap();
        // `symlink_metadata`: no entry is a link either, since a link can
        // point at a directory or a device and could change what it names.
        let kind = std::fs::symlink_metadata(entry.path()).unwrap().file_type();
        assert!(kind.is_file(), "{}", entry.path().display());
    }
}

/// Pairs of repeated cases exempt from the guard below, as (kept, repeat)
/// pairs. Empty: a new repeat is dropped or given its own decision, not listed.
const TRACKED_REPEATS: [(&str, &str); 0] = [];

/// Pairs of case IDs that repeat each other: the same input, command,
/// expectation and decision (every field but `id`), so the second pins nothing
/// the first does not (TEST-T014). Two cases that pin different decisions on
/// one input are not repeats. A run is compared as the CLI receives it: `input`
/// is a one-element `inputs` (the runner appends both alike), and a long
/// option's `--option=value` reads as `--option value`.
fn repeated_cases(cases: &[Value]) -> Vec<(String, String)> {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut repeats = Vec::new();
    for case in cases {
        let mut body = case.as_object().unwrap().clone();
        let id = body.remove("id").unwrap().as_str().unwrap().to_owned();
        if let Some(input) = body.remove("input") {
            body.insert("inputs".to_owned(), Value::Array(vec![input]));
        }
        let mut positional_only = false;
        let mut command = Vec::new();
        for arg in body["command"].as_array().unwrap() {
            match arg.as_str().and_then(|a| a.split_once('=')) {
                Some((flag, value)) if flag.starts_with("--") && !positional_only => {
                    command.extend([Value::from(flag), Value::from(value)]);
                }
                _ => command.push(arg.clone()),
            }
            // After a bare `--` every argument is a file name, as the runner's
            // `classify` and Clap read it (`a_bare_double_dash_always_ends_the_options`
            // in src/cli.rs).
            positional_only |= arg == "--";
        }
        body.insert("command".to_owned(), Value::Array(command));
        let key = serde_json::to_string(&body).unwrap();
        if let Some(first) = seen.insert(key, id.clone()) {
            repeats.push((first, id));
        }
    }
    repeats
}

#[test]
fn no_two_cases_repeat_the_same_input_command_and_expectation() {
    let suite: Value = serde_json::from_str(include_str!("cases.json")).unwrap();
    let repeats = repeated_cases(suite["cases"].as_array().unwrap());
    let untracked: Vec<_> = repeats
        .iter()
        .filter(|(a, b)| !TRACKED_REPEATS.contains(&(a.as_str(), b.as_str())))
        .collect();
    assert!(
        untracked.is_empty(),
        "cases that repeat another: {untracked:?}"
    );
    let gone: Vec<_> = TRACKED_REPEATS
        .iter()
        .filter(|(a, b)| !repeats.contains(&(a.to_string(), b.to_string())))
        .collect();
    assert!(
        gone.is_empty(),
        "TRACKED_REPEATS lists a pair that no longer repeats: {gone:?}"
    );
}

#[test]
fn repeated_cases_ignores_only_the_id() {
    let case = |id: &str, decision: &str, exit: u8| serde_json::json!({"id":id,"decision":decision,"input":"a.exe","command":["verify"],"expect":{"exit_code":exit}});
    let cases = [
        case("one", "PE-001", 0),
        case("two", "PE-002", 0),
        case("three", "PE-001", 1),
        case("four", "PE-001", 0),
    ];
    assert_eq!(
        repeated_cases(&cases),
        [("one".to_owned(), "four".to_owned())]
    );
}

#[test]
fn repeated_cases_reads_input_inline_values_and_key_order_alike() {
    let one = serde_json::json!({"id":"one","input":"a.exe","command":["verify","--time","1800000000"],"expect":{"exit_code":0,"stdout":"x"}});
    let inputs = serde_json::json!({"id":"inputs","inputs":["a.exe"],"command":["verify","--time","1800000000"],"expect":{"exit_code":0,"stdout":"x"}});
    let inline = serde_json::json!({"id":"inline","input":"a.exe","command":["verify","--time=1800000000"],"expect":{"exit_code":0,"stdout":"x"}});
    let two = serde_json::json!({"id":"two","inputs":["a.exe","b.exe"],"command":["verify","--time","1800000000"],"expect":{"exit_code":0,"stdout":"x"}});
    // The same case with its keys, and its expectation's, written in another
    // order: the key must not depend on serde_json's map order.
    let reordered = serde_json::json!({"expect":{"stdout":"x","exit_code":0},"command":["verify","--time","1800000000"],"input":"a.exe","id":"reordered"});
    assert_eq!(
        repeated_cases(&[one, inputs, inline, two, reordered]),
        [
            ("one".to_owned(), "inputs".to_owned()),
            ("inputs".to_owned(), "inline".to_owned()),
            ("inline".to_owned(), "reordered".to_owned())
        ]
    );
    // Only a `--option=value` splits: a positional `x=y` is one file name, and
    // no short form takes a value (`no_option_takes_a_value_in_a_short_form`
    // in src/cli.rs), so no case needs one split.
    let case = |id: &str, command: &[&str]| serde_json::json!({"id":id,"input":"a.exe","command":command,"expect":{"exit_code":0}});
    let unsplit = [
        case("positional", &["verify", "x=y"]),
        case("split", &["verify", "x", "y"]),
        case("short", &["verify", "-x=y"]),
        case("short-split", &["verify", "-x", "y"]),
        // After `--` every argument is a file name, `--x=y` included.
        case("after-dashes", &["verify", "--", "--x=y"]),
        case("after-dashes-split", &["verify", "--", "--x", "y"]),
        case("after-dashes-later", &["verify", "--", "a", "--x=y"]),
        case(
            "after-dashes-later-split",
            &["verify", "--", "a", "--x", "y"],
        ),
    ];
    assert_eq!(repeated_cases(&unsplit), []);
}

/// LIB-T026: `execute` runs a case's logged run on another thread, so this
/// thread's differential counts (PATH-T028 and the others printed over
/// `tests/cases.json`) advance by the pinned run alone, as a run without a
/// logger advances them, not twice.
#[test]
fn a_cases_logged_run_leaves_the_differential_counts_to_the_pinned_run() {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let suite: Suite = serde_json::from_str(include_str!("cases.json")).unwrap();
    let fixtures = parent.join(&suite.fixtures);
    let prefix = Path::new(&suite.fixtures);
    let case = suite
        .cases
        .iter()
        .find(|c| c.id == "crl-007-self-issued-rollover-with-key-identified-crls-verifies")
        .unwrap();
    let accepted = || rssig_engine::path_differential_thread_counts().accepted;
    let before = accepted();
    let command = argv(case, &parent, &fixtures, prefix, &[]);
    cli::run_with_writers(&command, &mut Vec::new(), &mut Vec::new()).unwrap();
    let plain = accepted() - before;
    assert!(plain > 0, "the case searches no path");
    let before = accepted();
    assert!(
        execute(case, &parent, &fixtures, prefix)
            .failures
            .is_empty()
    );
    assert_eq!(accepted() - before, plain);
}
