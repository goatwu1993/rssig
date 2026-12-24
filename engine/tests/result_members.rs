//! What a `verify` case asserted of a member that `rssig verify` does not
//! print: a certificate's decoded fields, the certificates a signature
//! carries, the purpose and the lifetime-signing mark of a path, a CRL's
//! header. The library's result gives each of them, and the test here makes
//! every such assertion of it: the rows of `tests/moved-assertions.tsv` whose
//! home is this test, each with its case, the pointer the case asserted at
//! and the value. A row's case gives the file and the options; the pointer is
//! read in a document built from the library's objects and laid out as the
//! result the case asserted was. Of what the command does print, the library
//! gives the same.
#![cfg(feature = "verify")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::{
    CertificatePath, Include, RevocationPolicy, Signature, TrustStore, Verification,
    VerifiedSignature, VerifyOptions,
    domain::SignaturePolicy,
    inspect,
    x509::{Certificate, Crl},
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

const HOME: &str = "test:engine/tests/result_members.rs::\
                    the_library_gives_what_a_case_asserted_of_a_member_the_answer_leaves_out";

fn tree(path: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(path)
}

/// The bytes of what a case's argument names: a path under the fixture
/// directory, written `fixtures/<name>`.
fn fixture(argument: &str) -> Vec<u8> {
    let name = argument.strip_prefix("fixtures/").unwrap_or(argument);
    let path = tree("tests/fixtures").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The result of the library on a case's file under the case's options, as
/// `rssig verify` builds them from the same arguments. A case this cannot run
/// (an option not read here, more than one file, a CRL source) is a failure:
/// its rows need another home.
fn verification(case: &Value) -> Verification {
    let id = case["id"].as_str().unwrap();
    let input = case["input"]
        .as_str()
        .unwrap_or_else(|| panic!("{id}: not a case of one file"));
    assert!(case.get("crl_responses").is_none(), "{id}: a CRL source");
    let arguments: Vec<&str> = case["command"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    assert_eq!(arguments[0], "verify", "{id}");
    let mut store = TrustStore::default();
    let (mut time, mut integrity_only, mut revocation) = (None, false, RevocationPolicy::Required);
    let (mut signatures, mut allow_sha1) = (SignaturePolicy::All, false);
    let (mut critical_tsa_eku, mut countersignature_content_type) = (false, false);
    let mut rest = arguments[1..].iter();
    while let Some(argument) = rest.next() {
        let mut value = || *rest.next().unwrap_or_else(|| panic!("{id}: {argument}"));
        match *argument {
            "--no-system-roots" => {}
            "--roots" => store.add_roots(&fixture(value())).unwrap(),
            "--crl" => store.add_crl(&fixture(value())).unwrap(),
            "--time" => time = Some(value().parse::<u64>().unwrap()),
            "--integrity-only" => integrity_only = true,
            "--no-revocation" => revocation = RevocationPolicy::Disabled,
            "--allow-sha1" => allow_sha1 = true,
            "--require-critical-tsa-eku" => critical_tsa_eku = true,
            "--allow-countersignature-content-type" => countersignature_content_type = true,
            "--signatures" => {
                signatures = match value() {
                    "all" => SignaturePolicy::All,
                    "any" => SignaturePolicy::Any,
                    other => panic!("{id}: --signatures {other}"),
                }
            }
            // What the command prints beside the answer; the library's
            // result holds it either way.
            "--include" => {
                value();
            }
            other => panic!("{id}: the option {other} is not read here"),
        }
    }
    let time = time.unwrap_or_else(|| panic!("{id}: no --time"));
    let mut options = if integrity_only {
        VerifyOptions::integrity_only(time)
    } else {
        VerifyOptions::trusted_with_revocation(&store, time, revocation)
    };
    options.allow_sha1 = allow_sha1;
    options.require_critical_tsa_eku = critical_tsa_eku;
    options.allow_countersignature_content_type = countersignature_content_type;
    options.signatures = signatures;
    // The command's hint: the file's extension alone.
    let hint = input.rsplit_once('.').map(|(_, e)| format!("input.{e}"));
    rssig_engine::verify::verify_with_hint(&fixture(input), hint.as_deref(), &options)
        .unwrap_or_else(|rejection| panic!("{id}: rejected: {rejection}"))
}

fn certificate(certificate: &Certificate) -> Value {
    serde_json::to_value(inspect::certificate(certificate)).unwrap()
}

/// A path's own members, under the name `trust` in the document.
fn trust(path: &CertificatePath) -> Value {
    json!({
        "validation_time": path.validation_time(),
        "lifetime_signing": path.lifetime_signing(),
        "required_eku": path.required_eku(),
    })
}

/// One verified signature. A member the library gives none of (no
/// certificate choice of another kind, no path, no timestamp) is left out, so
/// that a row asserting it absent can fail.
fn signature(verified: &VerifiedSignature) -> Value {
    let mut members = Map::new();
    members.insert("certificate".into(), certificate(verified.signer()));
    let carried = verified.certificates().iter().map(certificate).collect();
    members.insert("embedded_certificates".into(), Value::Array(carried));
    let choices = verified.other_certificate_choices();
    if !choices.is_empty() {
        let choices = serde_json::to_value(choices).unwrap();
        members.insert("unverified_certificate_choices".into(), choices);
    }
    if let Some(path) = verified.path() {
        members.insert("trust".into(), trust(path));
    }
    if let Some(timestamp) = verified.timestamp() {
        let mut stamp = Map::new();
        stamp.insert("certificate".into(), certificate(timestamp.signer()));
        let choices = timestamp.other_certificate_choices();
        if !choices.is_empty() {
            let choices = serde_json::to_value(choices).unwrap();
            stamp.insert("unverified_certificate_choices".into(), choices);
        }
        if let Some(path) = timestamp.path() {
            stamp.insert("trust".into(), trust(path));
        }
        members.insert("timestamp_verification".into(), Value::Object(stamp));
    }
    Value::Object(members)
}

fn crl(crl: &Crl) -> Value {
    let mut members = Map::new();
    members.insert("sha256".into(), json!(crl.sha256()));
    members.insert("issuer".into(), json!(crl.issuer()));
    members.insert("this_update".into(), json!(crl.this_update()));
    if let Some(next_update) = crl.next_update() {
        members.insert("next_update".into(), json!(next_update));
    }
    let algorithm = json!(crl.signature_algorithm());
    members.insert("signature_algorithm".into(), algorithm);
    members.insert("extensions".into(), json!(crl.extensions()));
    Value::Object(members)
}

/// The document a row's pointer is read in: the verified signatures, in
/// their order, and the CRLs, as the first result of a command.
fn document(verification: &Verification) -> Value {
    let signatures: Vec<Value> = verification.verified().map(signature).collect();
    let crls: Vec<Value> = verification.crls().iter().map(crl).collect();
    json!({"results": [{"signatures": signatures, "crls": crls}]})
}

/// What is wrong with one row's assertion in `document`, if anything.
fn problem(document: &Value, kind: &str, pointer: &str, value: Option<&Value>) -> Option<String> {
    let found = document.pointer(pointer);
    let wanted = || value.expect("a row of this kind has a value");
    match kind {
        "json_absent" => {
            assert!(value.is_none(), "{pointer}: an absence has no value");
            let parent = pointer.rsplit_once('/').map_or("", |(parent, _)| parent);
            match (document.pointer(parent), found) {
                (Some(Value::Object(_)), None) => None,
                (Some(Value::Object(_)), Some(there)) => Some(format!("{there} is there")),
                _ => Some(format!("nothing holds an object at {parent}")),
            }
        }
        // An empty object in a case's expected document says that an object
        // is there, whatever it holds.
        "json" if wanted() == &json!({}) => match found {
            Some(Value::Object(_)) => None,
            other => Some(format!("no object: {other:?}")),
        },
        "json" => (found != Some(wanted())).then(|| format!("{found:?} is not {}", wanted())),
        "length" => {
            let length = found.and_then(Value::as_array).map(Vec::len);
            (length.map(|n| json!(n)).as_ref() != Some(wanted()))
                .then(|| format!("a list of {length:?}, not of {}", wanted()))
        }
        "contains" => {
            let fragment = wanted().as_str().expect("a fragment is text");
            let text = found.and_then(Value::as_str);
            (!text.is_some_and(|text| text.contains(fragment)))
                .then(|| format!("{text:?} does not contain {fragment:?}"))
        }
        other => panic!("{pointer}: `{other}` is no kind of assertion"),
    }
}

/// The rows of the table whose home is this test, by case:
/// `(kind, pointer, value)`.
type Rows = BTreeMap<String, Vec<(String, String, Option<Value>)>>;

fn rows(table: &str) -> Rows {
    let mut rows = Rows::new();
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.get(3) != Some(&HOME) {
            continue;
        }
        let value = fields.get(4).map(|text| {
            serde_json::from_str(text).unwrap_or_else(|e| panic!("{line}: the value: {e}"))
        });
        rows.entry(fields[0].to_owned()).or_default().push((
            fields[1].to_owned(),
            fields[2].to_owned(),
            value,
        ));
    }
    rows
}

#[test]
fn the_library_gives_what_a_case_asserted_of_a_member_the_answer_leaves_out() {
    let table = std::fs::read_to_string(tree("tests/moved-assertions.tsv")).unwrap();
    let cases = std::fs::read_to_string(tree("tests/cases.json")).unwrap();
    let cases: Value = serde_json::from_str(&cases).unwrap();
    let by_id: BTreeMap<&str, &Value> = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| (case["id"].as_str().unwrap(), case))
        .collect();
    let rows = rows(&table);
    assert!(!rows.is_empty(), "no row of the table names this test");
    let mut problems = Vec::new();
    for (id, assertions) in &rows {
        let case = by_id
            .get(id.as_str())
            .unwrap_or_else(|| panic!("{id}: no such case"));
        let document = document(&verification(case));
        for (kind, pointer, value) in assertions {
            if let Some(found) = problem(&document, kind, pointer, value.as_ref()) {
                problems.push(format!("{id}: {kind} at {pointer}: {found}"));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Each kind of row fails when the document does not hold what it says: a
/// row that could not fail would keep nothing.
#[test]
fn a_row_fails_when_the_library_gives_something_else() {
    let document = json!({"results": [{"crls": [{"issuer": {"rdns": [[{}], [{}]]}}],
        "signatures": [{"certificate": {"subject": {"display": "CN=a, O=b"}}}]}]});
    let check = |kind: &str, pointer: &str, value: Option<Value>| {
        problem(&document, kind, pointer, value.as_ref()).is_none()
    };
    let subject = "/results/0/signatures/0/certificate/subject";
    let display = format!("{subject}/display");
    let issuer = "/results/0/crls/0/issuer";
    for (kind, pointer, right, wrong) in [
        ("json", display.as_str(), json!("CN=a, O=b"), json!("CN=a")),
        ("json", subject, json!({}), json!({"display": "CN=a"})),
        ("contains", display.as_str(), json!("O=b"), json!("O=c")),
        (
            "length",
            "/results/0/crls/0/issuer/rdns",
            json!(2),
            json!(1),
        ),
    ] {
        assert!(check(kind, pointer, Some(right)), "{kind} at {pointer}");
        assert!(!check(kind, pointer, Some(wrong)), "{kind} at {pointer}");
    }
    // An object is not a list, and a list no object.
    assert!(!check("length", issuer, Some(json!(1))));
    assert!(!check("json", "/results/0/crls", Some(json!({}))));
    // An absence is of a member of an object that is there.
    assert!(check("json_absent", "/results/0/crls/0/next_update", None));
    assert!(!check("json_absent", "/results/0/crls/0/issuer", None));
    assert!(!check("json_absent", "/results/0/crls/1/next_update", None));
    // A row with another home, or a line of other columns, is not read.
    let table = format!(
        "case\tkind\tpointer\thome\tvalue\na\tjson\t/x\t{HOME}\t1\na\tjson_absent\t/y\t{HOME}\n\
         b\tjson\t/x\tcase:c:/x\nb\tjson\t/z\treason:one-role\n"
    );
    let rows = rows(&table);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows["a"],
        [
            ("json".to_owned(), "/x".to_owned(), Some(json!(1))),
            ("json_absent".to_owned(), "/y".to_owned(), None),
        ]
    );
}

/// The members of a signature's answer, read from the library's result.
fn answered(signature: &Signature) -> Value {
    let name = |certificate: &Certificate| {
        json!({
            "subject": certificate.subject().display,
            "sha256": certificate.sha256(),
        })
    };
    let path = |path: &CertificatePath| -> Value {
        assert_eq!(path.anchor(), path.certificates().last());
        path.certificates().iter().map(name).collect()
    };
    let mut members = Map::new();
    let mut give = |name: &str, value: Value| members.insert(name.into(), value);
    give("verified", json!(signature.is_verified()));
    give("nested_depth", json!(signature.nested_depth()));
    give("warnings", json!(signature.warnings()));
    if let Some(parent) = signature.parent() {
        give("parent", json!(parent));
    }
    let verified = match signature.result() {
        Ok(verified) => verified,
        Err(error) => {
            give("error", json!(error));
            return Value::Object(members);
        }
    };
    give("digest_algorithm", json!(verified.digest_algorithm()));
    // An RDP signature has none, and its answer no member.
    let digests = json!(verified.digests());
    if digests != json!({}) {
        give("digests", digests);
    }
    give("signer", name(verified.signer()));
    if let Some(judged) = verified.path() {
        give("path", path(judged));
        let time = json!({"at": judged.validation_time(), "from": judged.time_from()});
        assert_eq!(json!(verified.time()), time);
        give("time", time);
    }
    if let Some(timestamp) = verified.timestamp() {
        let mut stamp = json!({
            "kind": timestamp.kind(),
            "signing_time": timestamp.signing_time(),
            "signer": name(timestamp.signer()),
        });
        if let Some(fraction) = timestamp.fractional_seconds() {
            stamp["fractional_seconds"] = json!(fraction);
        }
        if let Some(judged) = timestamp.path() {
            stamp["path"] = path(judged);
        }
        give("timestamp", stamp);
    }
    Value::Object(members)
}

/// The library gives of a file what its answer prints, which the cases pin.
/// The answer is not read through these functions, so one that gives
/// something else fails here. The cases are chosen for the values they hold,
/// so that no member has one value in them all.
#[test]
fn the_library_gives_what_the_answer_prints() {
    let cases = std::fs::read_to_string(tree("tests/cases.json")).unwrap();
    let cases: Value = serde_json::from_str(&cases).unwrap();
    let mut seen: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for id in [
        "alg-001-rdp-sha1-allowed",
        "cab-006-sha384",
        "ps-007-sha512",
        "policy-009-pe-integrity-only",
        "cms-006-good-countersignature-content-type-data",
        "time-001-lifetime-valid",
        "time-003-expired-timestamped",
        "time-004-fraction-before-the-validation-second",
        "time-015-superseded-after-signing-stays-valid",
        "path-034-crl-without-next-update-with-a-universal-string-issuer-decides-good",
        "limit-004-depth-8-verifies",
        "cms-019-any-accepts-the-primary-beside-a-nested-signature-with-a-misplaced-attribute",
    ] {
        let mut cases = cases["cases"].as_array().unwrap().iter();
        let case = cases.find(|case| case["id"] == id);
        let verification = verification(case.unwrap_or_else(|| panic!("{id}: no such case")));
        let answer = serde_json::to_value(verification.answer(Include::none())).unwrap();
        for (member, given) in [
            ("format", json!(verification.format())),
            ("file_sha256", json!(verification.file_sha256())),
            ("policy", json!(verification.policy())),
            ("warnings", json!(verification.warnings())),
        ] {
            assert_eq!(answer[member], given, "{id}: {member}");
        }
        let given: Vec<Value> = verification.signatures().iter().map(answered).collect();
        assert_eq!(answer["signatures"], json!(given), "{id}");
        for signature in given {
            for (member, pointer) in [
                ("verified", "/verified"),
                ("nested_depth", "/nested_depth"),
                ("parent", "/parent"),
                ("algorithm", "/digest_algorithm"),
                ("time", "/time/from"),
                ("timestamp", "/timestamp/kind"),
            ] {
                let value = signature.pointer(pointer).into_iter();
                let values = seen.entry(member).or_default();
                values.extend(value.map(ToString::to_string));
            }
        }
    }
    let counts = seen.values().map(BTreeSet::len);
    assert_eq!(counts.collect::<Vec<_>>(), [4, 9, 8, 2, 2, 2], "{seen:?}");
}
