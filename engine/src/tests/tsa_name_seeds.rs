//! The seeds of the `match_tsa_name` fuzz target (TSA-T005), which drives
//! TSA-006's matcher of a TSTInfo `tsa` name (`check_tsa_name`) through
//! `verify::timestamp::fuzz_tsa_name`, and the tests that they reach it.
//!
//! A seed is the run of DER objects the target splits
//! (`engine/tests/common/tsa_name_input.rs`, which these tests include, as
//! the target does): the `tsa` field, the TSA certificate's subject, then its
//! subjectAltName extensions' `extnValue` OCTET STRINGs (any other object
//! passes as the value as it is). The generator takes one from every call
//! of the matcher that verifying a committed fixture makes, recorded at the
//! call (`record`) rather than parsed out again, so no fixture that reaches
//! the matcher is missed, in any format; then it adds edge seeds, built here,
//! for the GeneralNames and subjectAltNames the fixtures do not carry.
use super::generated_fixtures::{Generated, fixtures_dir};
use super::{oid, seq, tlv};
use crate::VerificationError;
use crate::verify::timestamp::fuzz_tsa_name;
use ::der::Encode;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::str::FromStr;

#[cfg(test)]
#[path = "../../tests/common/tsa_name_input.rs"]
mod input;

use input::{Call, Verdict};

/// Every seed's name starts with this, and ends with [`EXTENSION`].
pub(super) const PREFIX: &str = "fuzz-tsa-name-";

/// A seed taken from a fixture: then the call's index, `-` and the fixture's
/// name ([`seed_name`]).
const FIXTURE: &str = "fuzz-tsa-name-fixture-";

/// An edge seed built here: then its name in [`edge_seeds`].
const EDGE: &str = "fuzz-tsa-name-edge-";

/// The extension `fuzz/targets.txt` seeds `match_tsa_name` with.
const EXTENSION: &str = "tsaname";

/// The verification each fixture is run through: integrity only, which
/// matches the name as trusted verification does (TSA-006), with SHA-1
/// allowed, every signature checked, and a validation time after every
/// committed timestamp, so that no fixture stops before its matcher for a
/// reason that has nothing to do with it.
fn options() -> crate::VerifyOptions<'static> {
    let mut options = crate::VerifyOptions::integrity_only(4_102_444_800);
    options.allow_sha1 = true;
    options.signatures = crate::SignaturePolicy::Any;
    options
}

/// One call of the matcher: the seed it makes, and its verdict.
type Recorded = (Vec<u8>, Verdict);

thread_local! {
    /// The calls recorded on this thread, while [`calls_of`] records.
    static CALLS: RefCell<Option<Vec<Recorded>>> = const { RefCell::new(None) };
}

/// Called by `verify_timestamp` after each match of a `tsa` field against the
/// certificate that verified its token; records the call while [`calls_of`]
/// runs on this thread, and does nothing otherwise.
pub(crate) fn record(
    field: &[u8],
    cert: &crate::x509_model::Certificate,
    checked: &anyhow::Result<()>,
) {
    CALLS.with_borrow_mut(|calls| {
        let Some(calls) = calls else {
            return;
        };
        let verdict = match checked {
            Ok(()) => Verdict::Match,
            Err(error)
                if error
                    .downcast_ref::<VerificationError>()
                    .and_then(|e| e.details().get("reason"))
                    .and_then(|r| r.as_str())
                    == Some("tsa_name_mismatch") =>
            {
                Verdict::Mismatch
            }
            Err(_) => Verdict::Malformed,
        };
        calls.push((seed(field, cert), verdict));
    });
}

/// The seed of a call with `field` against `cert`: the field, the subject,
/// then each subjectAltName extension's `extnValue`, the OCTET STRING that
/// holds its value, in order.
fn seed(field: &[u8], cert: &crate::x509_model::Certificate) -> Vec<u8> {
    let tbs = &cert.tbs_certificate;
    let mut seed = [field, &tbs.subject.to_der().unwrap()].concat();
    for extension in tbs.extensions.iter().flatten() {
        if extension.extn_id
            == <x509_cert::ext::pkix::SubjectAltName as ::der::oid::AssociatedOid>::OID
        {
            seed.extend_from_slice(&extension.extn_value.to_der().unwrap());
        }
    }
    seed
}

/// The calls of the matcher that verifying `bytes`, named `name`, makes.
fn calls_of(name: &str, bytes: &[u8]) -> Vec<Recorded> {
    CALLS.with_borrow_mut(|calls| *calls = Some(Vec::new()));
    let _ = crate::verify::verify_with_hint(bytes, Some(name), &options());
    CALLS.with_borrow_mut(Option::take).unwrap()
}

/// The name of the `index`th seed, from 0, that `fixture` is the first
/// fixture (by name) to give: a call the matcher already made for a fixture
/// earlier by name has that fixture's seed, so `index` counts `fixture`'s
/// new seeds, not its calls. The index comes first and holds no `-`, so
/// [`source`] reads both back from any fixture name.
fn seed_name(fixture: &str, index: usize) -> String {
    format!("{FIXTURE}{index}-{fixture}.{EXTENSION}")
}

/// Every committed fixture: those the generators before this one build, then
/// those none builds.
fn fixtures(out: &Generated) -> Vec<(String, Vec<u8>)> {
    let mut fixtures: Vec<(String, Vec<u8>)> = out
        .earlier_names()
        .map(|name| (name.to_owned(), out.read(name)))
        .collect();
    for name in super::SIGNED_OUTSIDE.iter().chain(super::HAND_DERIVED) {
        fixtures.push(((*name).to_owned(), out.committed(name)));
    }
    fixtures.sort();
    fixtures
}

/// A Name of one commonName, `value`, of string type `tag`.
fn common_name(tag: u8, value: &str) -> Vec<u8> {
    seq(&[tlv(
        0x31,
        &seq(&[oid(&[85, 4, 3]), tlv(tag, value.as_bytes())]),
    )])
}

/// The edge seeds, by the name after [`EDGE`]: a GeneralName of each common
/// kind matching what the certificate carries, subjectAltNames that are
/// empty or past the DER reader's 16,384 elements, and a `tsa` field with no
/// GeneralName.
fn edge_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let field = |general_name: Vec<u8>| tlv(0xa0, &general_name);
    let subject = crate::x509_model::Name::from_str("CN=rssig fuzz TSA,O=rssig test")
        .unwrap()
        .to_der()
        .unwrap();
    let dns = |name: &str| tlv(0x82, name.as_bytes());
    // A subjectAltName's extnValue: its GeneralNames in an OCTET STRING.
    let alt_name = |names: &[Vec<u8>]| tlv(0x04, &seq(names));
    let email = tlv(0x81, b"tsa@example.invalid");
    // A user principal name, 1.3.6.1.4.1.311.20.2.3, as a UTF8String.
    let other_name = tlv(
        0xa0,
        &[
            oid(&[43, 6, 1, 4, 1, 130, 55, 20, 2, 3]),
            tlv(0xa0, &tlv(0x0c, b"tsa@example.invalid")),
        ]
        .concat(),
    );
    vec![
        // The subject, as a PrintableString in another ASCII case: OpenSSL's
        // name comparison (CRL-041's).
        (
            "directory-name-subject",
            [
                field(tlv(0xa4, &common_name(0x13, "RSSIG Fuzz TSA"))),
                common_name(0x0c, "rssig fuzz tsa"),
            ]
            .concat(),
        ),
        // Not the subject, but a subjectAltName directoryName by comparison.
        (
            "directory-name-alt-name",
            [
                field(tlv(0xa4, &common_name(0x13, "RSSIG Fuzz TSA"))),
                subject.clone(),
                alt_name(&[
                    dns("tsa.example.invalid"),
                    tlv(0xa4, &common_name(0x0c, "rssig fuzz tsa")),
                ]),
            ]
            .concat(),
        ),
        (
            "dns-name",
            [
                field(dns("tsa.example.invalid")),
                subject.clone(),
                alt_name(&[dns("other.example.invalid"), dns("tsa.example.invalid")]),
            ]
            .concat(),
        ),
        (
            "rfc822-name",
            [field(email.clone()), subject.clone(), alt_name(&[email])].concat(),
        ),
        (
            "other-name",
            [
                field(other_name.clone()),
                subject.clone(),
                alt_name(&[other_name]),
            ]
            .concat(),
        ),
        (
            "empty-alt-name",
            [
                field(dns("tsa.example.invalid")),
                subject.clone(),
                alt_name(&[]),
            ]
            .concat(),
        ),
        // 16,385 entries, each the field's own dNSName, so it would match at
        // any position: it decodes, and the DER reader the matcher
        // iterates with stops at 16,384 (TSA-T006).
        (
            "oversized-alt-name",
            [field(dns("a")), subject, alt_name(&vec![dns("a"); 16_385])].concat(),
        ),
        // PATH-040 (PATH-T057): a directoryName holding a BMPString of odd
        // length (no Unicode text), against a subject that decodes: OpenSSL
        // refuses to read such a name, and the matcher finds the field
        // malformed rather than comparing it.
        ("directory-name-no-unicode-text", {
            let name = seq(&[tlv(
                0x31,
                &seq(&[oid(&[85, 4, 3]), tlv(0x1e, &[0, b'A', 0])]),
            )]);
            let subject = seq(&[tlv(0x31, &seq(&[oid(&[85, 4, 3]), tlv(0x0c, b"A")]))]);
            [field(tlv(0xa4, &name)), subject].concat()
        }),
        // No GeneralName, against the empty Name and a one-entry
        // subjectAltName: built like the input on which the fuzzer found the
        // target's own harness panicking, before subjectAltName values were
        // framed (`an_empty_tsa_field_is_malformed_in_the_target`).
        (
            "empty-field",
            [
                field(Vec::new()),
                seq(&[]),
                alt_name(&[dns("tsa.example.invalid")]),
            ]
            .concat(),
        ),
    ]
}

/// The generator: one seed per distinct call of the matcher each committed
/// fixture makes, named after the first fixture (by name) that makes it,
/// then the edge seeds.
pub(super) fn write(out: &mut Generated) {
    let mut seen = std::collections::BTreeSet::<Vec<u8>>::new();
    for (fixture, bytes) in fixtures(out) {
        let mut index = 0;
        for (seed, _) in calls_of(&fixture, &bytes) {
            if seen.insert(seed.clone()) {
                out.put(seed_name(&fixture, index), seed);
                index += 1;
            }
        }
    }
    for (name, seed) in edge_seeds() {
        out.put(format!("{EDGE}{name}.{EXTENSION}"), seed);
    }
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_tsa_name_seeds() {
    super::regenerate("tsa_name_seeds::write");
}

/// This generator's committed seeds, by name, as the ordinary suite builds
/// them (`committed_fixtures_match_their_generators` checks that they are
/// the committed files).
fn seeds() -> &'static BTreeMap<String, Vec<u8>> {
    &super::cli_generator_files()
        .iter()
        .find(|(generator, _)| generator == "tsa_name_seeds::write")
        .expect("tsa_name_seeds::write is a listed generator")
        .1
}

/// The verdicts `match_tsa_name` reaches for `seed`, as it reaches them
/// (`input::run`), in order.
fn verdicts(seed: &[u8]) -> Vec<(Call, Verdict)> {
    let mut verdicts = Vec::new();
    input::run(seed, |call, verdict| verdicts.push((call, verdict)));
    verdicts
}

/// The verdict of `call` among `verdicts`, which must hold it once.
fn verdict_of(verdicts: &[(Call, Verdict)], call: Call) -> Verdict {
    let found: Vec<_> = verdicts.iter().filter(|(c, _)| *c == call).collect();
    assert_eq!(found.len(), 1, "{call:?} in {verdicts:?}");
    found[0].1
}

/// The fixture a fixture seed is named after and the index of its call
/// ([`seed_name`]); `None` for any other name.
fn source(name: &str) -> Option<(&str, usize)> {
    let (index, fixture) = name
        .strip_prefix(FIXTURE)?
        .strip_suffix(&format!(".{EXTENSION}"))?
        .split_once('-')?;
    Some((fixture, index.parse().ok()?))
}

/// Seed names are read back without ambiguity: two calls of one fixture,
/// and fixtures whose names end in a number or begin like an edge seed's,
/// give distinct names, each read back as its own fixture and call, and a
/// fixture seed is never taken for an edge seed.
#[test]
fn seed_names_name_one_call_of_one_fixture() {
    let calls = [
        ("a.exe", 1),
        ("a.exe.1", 0),
        ("a.exe", 0),
        ("edge-b.exe", 0),
        ("c-1.exe", 2),
    ];
    let names: std::collections::BTreeSet<String> =
        calls.iter().map(|(f, i)| seed_name(f, *i)).collect();
    assert_eq!(names.len(), calls.len(), "{names:?}");
    for (fixture, index) in calls {
        let name = seed_name(fixture, index);
        assert_eq!(source(&name), Some((fixture, index)), "{name}");
        assert!(!name.starts_with(EDGE), "{name}");
    }
    assert_eq!(source(&format!("{EDGE}dns-name.{EXTENSION}")), None);
}

/// Every seed reaches the matcher in the target: its subject decodes, so the
/// target's first call is a match, a mismatch or a malformed name, never no
/// call at all. A seed taken from a fixture gets in the target the verdict
/// the fixture's own verification got from the matcher, so the target starts
/// where the verifier does.
#[test]
fn every_seed_reaches_the_matcher_as_its_fixture_does() {
    assert!(!seeds().is_empty());
    for (name, seed) in seeds() {
        let found = verdict_of(&verdicts(seed), Call::Input);
        assert_ne!(found, Verdict::NoCertificate, "{name}");
        if name.starts_with(EDGE) {
            continue;
        }
        let (fixture, _) = source(name).unwrap_or_else(|| panic!("{name} names no fixture"));
        let bytes = std::fs::read(fixtures_dir().join(fixture)).unwrap();
        let calls = calls_of(fixture, &bytes);
        let recorded: Vec<Verdict> = calls
            .iter()
            .filter(|(s, _)| s == seed)
            .map(|(_, verdict)| *verdict)
            .collect();
        assert!(!recorded.is_empty(), "{fixture} makes no call {name} holds");
        assert!(
            recorded.iter().all(|v| *v == found),
            "{name}: {recorded:?} {found:?}"
        );
    }
}

/// The fixtures TSA-006's cases verify whose tokens carry a `tsa` field give
/// seeds, and `tsa-extensions.exe`, whose token carries TSTInfo extensions
/// and no `tsa` field, gives none: the generator finds them by verifying
/// every fixture, so one that stopped reaching the matcher would drop out of
/// the corpus here rather than unnoticed. Each call they make is some seed,
/// whichever fixture it is named after (an earlier fixture by name may make
/// the same call), and their verdicts are the cases' own.
#[test]
fn the_tsa_006_fixtures_are_seeds() {
    let reaching = [
        ("tsa-good-name.exe", Verdict::Match),
        ("tsa-good-name-case.exe", Verdict::Match),
        ("tsa-good-name-universal.exe", Verdict::Match),
        ("tsa-good-san.exe", Verdict::Match),
        ("tsa-good-san-registered-id-short.exe", Verdict::Match),
        ("tsa-good-san-directory-name-oid-short.exe", Verdict::Match),
        ("tsa-name-mismatch.exe", Verdict::Mismatch),
        ("tsa-name-universal-mismatch.exe", Verdict::Mismatch),
        ("tsa-name-non-ascii-space.exe", Verdict::Mismatch),
        ("tsa-san-mismatch.exe", Verdict::Mismatch),
        ("tsa-tsa.exe", Verdict::Mismatch),
    ];
    // TSA-006's other rule, TSTInfo extensions: its fixture's token has no
    // `tsa` field to match.
    let not_reaching = ["tsa-extensions.exe"];
    // Every `input` or `inputs` entry of a TSA-006 case is one of the two,
    // so a case added with a new fixture there is checked here too (a
    // fixture passed only in `command` is not read).
    let cases: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixtures_dir().join("../cases.json")).unwrap())
            .unwrap();
    let inputs: std::collections::BTreeSet<&str> = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["decision"] == "TSA-006")
        .flat_map(|case| {
            // A case reads one `input` or several `inputs`.
            let inputs = case["inputs"].as_array().into_iter().flatten();
            core::iter::once(&case["input"])
                .chain(inputs)
                .filter_map(serde_json::Value::as_str)
        })
        .collect();
    let listed: std::collections::BTreeSet<&str> = reaching
        .iter()
        .map(|(fixture, _)| *fixture)
        .chain(not_reaching)
        .collect();
    assert_eq!(inputs, listed, "the inputs of TSA-006's cases");
    for fixture in not_reaching {
        let bytes = std::fs::read(fixtures_dir().join(fixture)).unwrap();
        assert_eq!(calls_of(fixture, &bytes), Vec::new(), "{fixture}");
    }
    for (fixture, expected) in reaching {
        let bytes = std::fs::read(fixtures_dir().join(fixture)).unwrap();
        let calls = calls_of(fixture, &bytes);
        assert!(!calls.is_empty(), "{fixture} does not reach the matcher");
        for (seed, recorded) in calls {
            assert_eq!(recorded, expected, "{fixture}");
            let (name, _) = seeds()
                .iter()
                .find(|(_, s)| **s == seed)
                .unwrap_or_else(|| panic!("{fixture} makes a call no seed holds"));
            assert_eq!(
                verdict_of(&verdicts(&seed), Call::Input),
                expected,
                "{name}"
            );
        }
    }
}

/// The edge seeds reach what they are named for, and the properties the
/// target asserts are asked of them, not skipped: a directoryName is compared
/// with the subject it holds and swapped, every GeneralName with a
/// subjectAltName holding it, and the one-entry subjectAltNames of the
/// rfc822Name and otherName seeds swapped with the field.
#[test]
fn the_edge_seeds_reach_each_kind_of_name() {
    use Call::*;
    use Verdict::*;
    let expected: &[(&str, &[(Call, Verdict)])] = &[
        (
            "directory-name-subject",
            &[
                (Input, Match),
                (NameAsSubject, Match),
                (SwappedSubject, Match),
                (NameAsAltName, Match),
            ],
        ),
        (
            "directory-name-alt-name",
            &[
                (Input, Match),
                (NameAsSubject, Match),
                (SwappedSubject, Mismatch),
                (NameAsAltName, Match),
            ],
        ),
        ("dns-name", &[(Input, Match), (NameAsAltName, Match)]),
        (
            "rfc822-name",
            &[
                (Input, Match),
                (NameAsAltName, Match),
                (SwappedAltName, Match),
            ],
        ),
        (
            "other-name",
            &[
                (Input, Match),
                (NameAsAltName, Match),
                (SwappedAltName, Match),
            ],
        ),
        // An empty subjectAltName decodes and names nothing.
        (
            "empty-alt-name",
            &[(Input, Mismatch), (NameAsAltName, Match)],
        ),
        // Fails closed, though its first entry is the field's: TSA-T006.
        (
            "oversized-alt-name",
            &[(Input, Malformed), (NameAsAltName, Match)],
        ),
        // A name that is no Unicode text is refused, not compared, as the
        // field or in a subjectAltName, and no certificate holds it as its
        // subject (PATH-040).
        (
            "directory-name-no-unicode-text",
            &[
                (Input, Malformed),
                (NameAsSubject, NoCertificate),
                (SwappedSubject, NoCertificate),
                (NameAsAltName, Malformed),
            ],
        ),
        // No GeneralName: malformed both ways, and its swap a mismatch
        // (`an_empty_tsa_field_is_malformed_in_the_target`).
        (
            "empty-field",
            &[
                (Input, Malformed),
                (NameAsAltName, Malformed),
                (SwappedAltName, Mismatch),
            ],
        ),
    ];
    for (name, expected) in expected {
        let seed = &seeds()[&format!("{EDGE}{name}.{EXTENSION}")];
        assert_eq!(verdicts(seed), *expected, "{name}");
    }
    assert_eq!(
        seeds().keys().filter(|name| name.starts_with(EDGE)).count(),
        expected.len(),
        "an edge seed this test does not pin"
    );
}

/// The oversized edge seed is past the DER reader's cap and nothing else:
/// its subjectAltName value is the seed's last object, decodes
/// as PATH-013 decodes it, and the same value one entry shorter
/// matches, so its rejection is the 16,384-element cap TSA-T006 removes.
#[test]
fn the_oversized_seed_is_rejected_by_the_element_cap_alone() {
    let dns = tlv(0x82, b"a");
    let value = |entries: usize| seq(&vec![dns.clone(); entries]);
    let seed = &seeds()[&format!("{EDGE}oversized-alt-name.{EXTENSION}")];
    assert!(seed.ends_with(&tlv(0x04, &value(16_385))));
    assert!(crate::trust::subject_alt_name_decodes(&value(16_385)));
    let field = tlv(0xa0, &dns);
    let subject = seq(&[]);
    assert!(matches!(
        fuzz_tsa_name(&field, &subject, &[&value(16_384)]),
        Some(Ok(()))
    ));
    // Malformed, by the DER reader's own cap, not a mismatch.
    let error = fuzz_tsa_name(&field, &subject, &[&value(16_385)])
        .unwrap()
        .unwrap_err();
    assert_eq!(error.details().get("reason"), None, "{error:?}");
    assert!(
        error.causes.iter().any(|c| c == "too many DER elements"),
        "{error:?}"
    );
}

/// A `tsa` field with no GeneralName at all, beside a one-entry
/// subjectAltName, is a malformed field for the target, not a panic of its
/// own, as it was on the input the fuzzer found that broke it, which this
/// edge seed is built like (it predates the `extnValue` framing). Its swapped
/// call takes the subjectAltName's dNSName as the field, against an empty
/// subjectAltName (the field held no GeneralName), which names nothing; no
/// symmetry is asserted, as the forward call is malformed.
#[test]
fn an_empty_tsa_field_is_malformed_in_the_target() {
    use Call::*;
    use Verdict::*;
    let seed = &seeds()[&format!("{EDGE}empty-field.{EXTENSION}")];
    assert_eq!(
        verdicts(seed),
        [
            (Input, Malformed),
            (NameAsAltName, Malformed),
            (SwappedAltName, Mismatch)
        ]
    );
}

/// The seeds' generator reads the fixtures of the generators before it
/// (`fixtures`), so it covers every committed fixture only while it runs
/// last.
#[test]
fn the_seed_generator_runs_last() {
    assert_eq!(
        super::CLI_GENERATORS.last().map(|(name, _)| *name),
        Some("tsa_name_seeds::write")
    );
}

/// A subjectAltName value arrives in the OCTET STRING a certificate's
/// `extnValue` is, so it is one value whatever it holds: a well-formed one
/// is searched, and one with bytes after its GeneralNames is malformed, as
/// TSA-006 rejects it, not split into two values.
#[test]
fn a_subject_alt_name_value_is_its_octet_string() {
    use Call::*;
    use Verdict::*;
    let field = tlv(0xa0, &tlv(0x82, b"a"));
    let names = [seq(&[tlv(0x82, b"b")]), seq(&[tlv(0x82, b"a")])].concat();
    let seed = |value: &[u8]| [&field[..], &seq(&[]), &tlv(0x04, value)].concat();
    assert_eq!(verdict_of(&verdicts(&seed(&names[5..])), Input), Match);
    assert_eq!(verdict_of(&verdicts(&seed(&names)), Input), Malformed);
}

/// The seed tests above hold only while the `match_tsa_name` fuzz target
/// runs `run` from the file they share and nothing else: its code, outside
/// whole-line `//` comments, is exactly `TARGET`; the fuzz crate builds it
/// from that file, and `fuzz/targets.txt` seeds it with this generator's
/// extension.
#[test]
fn the_match_tsa_name_target_runs_the_shared_file_and_nothing_else() {
    // Split so that no line of this file is a `#[path]` attribute outside
    // a test-only `cfg`, which `no_production_module_names_webpki` forbids.
    const TARGET: &str = concat!(
        r#"#![no_main]
use libfuzzer_sys::fuzz_target;
use rssig_engine::{VerificationError, fuzz_tsa_name};
"#,
        "#[",
        r#"path = "../../engine/tests/common/tsa_name_input.rs"]
mod input;
fuzz_target!(|data: &[u8]| {
    input::run(data, |_, _| {});
});"#
    );
    let fuzz = fixtures_dir().join("../../fuzz");
    let read = |path: &str| {
        std::fs::read_to_string(fuzz.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
    };
    let source = read("fuzz_targets/match_tsa_name.rs");
    let code: Vec<&str> = source
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with("//"))
        .collect();
    assert_eq!(code.join("\n"), TARGET);
    let manifest = read("Cargo.toml");
    let bin = manifest
        .split("[[bin]]")
        .find(|bin| bin.lines().any(|l| l.trim() == "name = \"match_tsa_name\""))
        .expect("fuzz/Cargo.toml has a match_tsa_name [[bin]]");
    assert!(
        bin.lines()
            .any(|l| l.trim() == "path = \"fuzz_targets/match_tsa_name.rs\""),
        "the match_tsa_name [[bin]] builds another file"
    );
    let targets = read("targets.txt");
    let extensions: Vec<&str> = targets
        .lines()
        .map(|line| line.split('#').next().unwrap())
        .find_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("match_tsa_name")).then(|| words.collect())
        })
        .expect("fuzz/targets.txt lists match_tsa_name");
    assert_eq!(extensions, [EXTENSION]);
}
