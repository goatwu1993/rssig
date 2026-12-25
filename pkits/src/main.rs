//! PATH-T038: run every NIST PKITS test through rssig's own path builder
//! and webpki, with the path differential on, and through rssig's trust
//! step, and report agreement with PKITS's expected result.
//!
//! Usage: `rssig-pkits <corpus-dir> <output-dir> [--label <text>]
//! [--triaged <file>]`. The corpus directory holds `certs/<name>.crt` and
//! `crls/<name>.crl` as `PKITS_data.zip` does. The tests, their expected
//! results and their files are the committed table `pkits/expected.tsv`.
//! Writes `results.jsonl` (one line per test, in table order) and
//! `summary.md` to the output directory, and prints the totals. With
//! `--triaged`, every disagreement with PKITS, or with this harness's own
//! reading where neither PKITS nor a requirement it tests settles the
//! result for rssig (4.15.2 to 4.15.10), is compared with the triaged list
//! (`pkits/triaged.txt`). Exits 1 on a difference between the two
//! builders, a panic, a test the harness cannot read, a search that was not
//! compared, or a disagreement with the triaged list; 2 on a harness error
//! (bad arguments, an unreadable list, unwritable output).
//!
//! What each layer is asked is in docs/pkits.md.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};

use rssig_engine::domain::{Stage, VerificationError};
use rssig_engine::harness::{
    PathsCompared, PolicyInputs, Signatures, Usage, compare_paths_reported,
    verify_chain_without_signer_usage, verify_chain_without_signer_usage_with_policy_inputs,
};
use rssig_engine::{
    CrlDifferentialCounts, PathDifferentialCounts, TrustStore, crl_differential_thread_counts,
    path_differential_thread_counts,
};
use serde_json::{Value, json};

/// The committed table of PKITS tests: `pkits/expected.tsv`.
const EXPECTED: &str = include_str!("../expected.tsv");

/// The validation time of every test: 2026-12-03T00:00:00Z, the day of the
/// first triage. PKITS is written to be run at the current time, up to the
/// end of 2030: its ordinary certificates and CRLs are valid from 2010-01-01
/// to 2030-12-31, its expired ones ended by 2011-01-01 and its not yet valid
/// ones begin in 2047.
const NOW: u64 = 1_796_256_000;

/// How every message of the path differential begins
/// (`engine/src/trust/differential.rs`).
const DIFFERENCE: &str = "PATH-T028 path differential";

/// The layer of rssig's trust step that rejects a path: its path rules,
/// which reject without revocation too, or its revocation check, which
/// rejects only once the test's CRLs are asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layer {
    Path,
    Revocation,
}

/// Why PKITS expects a path to be rejected, as the table names it, with the
/// layer that must reject it and the rejections of rssig that are that
/// reason (`error_key`). A test rssig rejects in the other layer, or for
/// another reason, does not agree with PKITS: it needs triage.
const REASONS: &[(&str, Layer, &[&str])] = &[
    // A certificate's signature does not verify under its issuer's key.
    (
        "signature",
        Layer::Path,
        &["certificate_chain_invalid:invalid_signature"],
    ),
    ("not-yet-valid", Layer::Path, &["certificate_not_yet_valid"]),
    ("expired", Layer::Path, &["certificate_expired"]),
    // No issuer's subject is the certificate's issuer name.
    ("name-chaining", Layer::Path, &["untrusted_root"]),
    // An issuer is not a CA.
    (
        "not-a-ca",
        Layer::Path,
        &["certificate_chain_invalid:end_entity_used_as_ca"],
    ),
    (
        "path-length",
        Layer::Path,
        &["certificate_chain_invalid:path_length_constraint_violated"],
    ),
    // An issuer's keyUsage lacks keyCertSign.
    (
        "key-usage",
        Layer::Path,
        &["invalid_key_usage:certificate_chain"],
    ),
    (
        "name-constraints",
        Layer::Path,
        &["certificate_chain_invalid:name_constraint_violation"],
    ),
    (
        "unknown-critical-extension",
        Layer::Path,
        &[
            "certificate_chain_invalid:unknown_critical_extension",
            "certificate_chain_invalid:unsupported_critical_extension",
        ],
    ),
    // Certificate policy processing (PATH-027): no valid policy where one is
    // required, or a mapping of anyPolicy.
    (
        "policy",
        Layer::Path,
        &[
            "certificate_chain_invalid:no_valid_policy",
            "certificate_chain_invalid:any_policy_mapped",
        ],
    ),
    // A CRL that covers the certificate lists it.
    ("revoked", Layer::Revocation, &["certificate_revoked"]),
    // No CRL of the certificate's issuer is given.
    ("no-crl", Layer::Revocation, &["revocation_unknown"]),
    // The issuer's CRLs do not cover the certificate: another distribution
    // point, another kind of certificate, some reasons only, or a CRL issuer
    // the certificate does not name. rssig reports a CRL scoped to a point,
    // for a certificate that lists none, as an unusable CRL (CRL-009).
    (
        "crl-scope",
        Layer::Revocation,
        &["revocation_unknown", "invalid_crl:distribution_point_scope"],
    ),
    (
        "crl-signature",
        Layer::Revocation,
        &["invalid_crl_signature"],
    ),
    // The CRL's nextUpdate has passed.
    ("crl-stale", Layer::Revocation, &["crl_expired"]),
    // The CRL, or its entry for the certificate, has a critical extension
    // that is not processed: rssig reports a deltaCRLIndicator as an
    // unsupported delta CRL.
    (
        "crl-critical-extension",
        Layer::Revocation,
        &[
            "invalid_crl:unknown_critical_extension",
            "invalid_crl:delta_crl",
        ],
    ),
    // For an application without a capability of 4.14: the status cannot
    // be determined because a distribution point or CRL form needed for it
    // is one the application does not process. Which of rssig's rejections
    // that is depends on the capability the row lacks:
    // `CAPABILITY_REJECTIONS`, never this list.
    ("crl-unprocessable", Layer::Revocation, &[]),
    // The CRL's issuer may not sign CRLs (keyUsage without cRLSign).
    (
        "crl-sign",
        Layer::Revocation,
        &["invalid_key_usage:revocation"],
    ),
    // The certificate of the key that signed the CRL is revoked (CRL-068).
    (
        "crl-issuer-revoked",
        Layer::Revocation,
        &["invalid_crl:crl_signer_revoked"],
    ),
    // The only CRL is a delta CRL.
    (
        "delta-without-base",
        Layer::Revocation,
        &["invalid_crl:delta_crl"],
    ),
];

/// The inputs to path validation that a test may set (RFC 5280 section
/// 6.1.1 (c) to (g)). rssig fixes them (PATH-027); the test-only entry
/// `verify_chain_without_signer_usage_with_policy_inputs` takes each.
const INPUTS: &[&str] = &[
    "initial-policy-set",
    "initial-explicit-policy",
    "initial-policy-mapping-inhibit",
    "initial-inhibit-any-policy",
];

/// The capabilities on which PKITS makes a test's result depend, each with
/// whether rssig has it and where PKITS (`PKITS.pdf` 1.0.1) states the rule.
/// The expected result that applies to rssig is the one PKITS gives an
/// application with the capabilities rssig has and without the others.
const CAPABILITIES: &[(&str, bool, &str)] = &[
    // Section 4.8: "All of the tests in this section should validate
    // successfully if the explicit-policy-indicator is not set", and
    // 4.8.4 and the like: "If the application can not process the
    // policyConstraints extension, then the path should validate
    // successfully." For 4.9 to 4.12, which carry a critical policy
    // extension in every path, RFC 5280 section 4.2: a certificate with a
    // critical extension the application does not process must be rejected.
    // rssig processes policies since PATH-T039 (PATH-027).
    ("policy-processing", true, "4.8, 4.9 to 4.12"),
    // Section 4.13: "if a certificate includes a nameConstraints extension
    // that includes a permitted or excluded subtree for a name form for
    // which the application can not process name constraints, and a name of
    // that name form appears in the subject field or subjectAltName
    // extension or a subsequent certificate, then the application must
    // reject the path."
    ("directory-name-constraints", false, "4.13"),
    ("rfc822-name-constraints", false, "4.13"),
    ("uri-name-constraints", false, "4.13"),
    // Section 4.14: "If an application is unable to determine the status of
    // a certificate in one or more of the tests below as a result of being
    // unable to process all aspects of the cRLDistributionPoints extension
    // or issuingDistributionPoint extension, then the application must
    // reject the path or provide a warning to the user that it is unable to
    // determine the status of the certificate." rssig matches a
    // distribution point by every name RFC 5280 matches (CRL-010, CRL-T126),
    // one the CRL gives relative to its issuer included (CRL-T132), and uses
    // no reason-partitioned, indirect, role-only (alone) or attribute
    // certificate CRL (CRL-T006, CRL-056, CRL-013).
    ("crl-distribution-point-names", true, "4.14"),
    ("reason-partitioned-crls", false, "4.14"),
    ("indirect-crls", false, "4.14"),
    ("role-only-crls", false, "4.14"),
    ("attribute-certificate-crls", false, "4.14"),
    // Section 4.15: "Applications that can not process the
    // deltaCRLIndicator extension should reject the path in the first test
    // since the CRL issued by the intermediate CA includes a critical
    // extension that the application can not process. The remaining tests
    // in this section are only relevant to those applications that can
    // process the deltaCRLIndicator extension." So PKITS gives no result
    // for them without delta CRLs (NO_RESULT_WITHOUT). The harness's own
    // reading: the FreshestCRL extension is non-critical (RFC 5280 section
    // 5.2.6), so an application without delta CRLs ignores it and decides
    // by the complete CRL alone. PKITS says the same of any application:
    // "According to X.509, the application may decide based on local
    // policy whether to obtain and check" such a CRL.
    ("delta-crls", false, "4.15"),
];

/// The rejections of rssig that stand for "the status cannot be determined"
/// on a row of 4.14 that lacks each capability: the reason
/// `crl-unprocessable` accepts, on a row, only the keys of the capabilities
/// that row lacks.
const CAPABILITY_REJECTIONS: &[(&str, &[&str])] = &[
    // rssig has had this capability since CRL-T126 (CRL-010), so no row
    // lacks it; the entry stays for the capability table. Without it, a CRL
    // for a point named otherwise than by a URI is not the certificate's, so
    // no CRL decides (`revocation_unknown`); one whose
    // issuingDistributionPoint names its point relative to the issuer, a form
    // rssig used only since CRL-T132, alone keeps its own error (CRL-012); and
    // a CRL scoped to a
    // point, for a certificate that lists none, is unusable (CRL-009).
    (
        "crl-distribution-point-names",
        &[
            "revocation_unknown",
            "invalid_crl:issuing_distribution_point",
            "invalid_crl:distribution_point_scope",
        ],
    ),
    // A CRL with onlySomeReasons is one rssig does not use (CRL-T006);
    // alone it keeps its own error (CRL-012).
    (
        "reason-partitioned-crls",
        &["invalid_crl:revocation_reasons_partitioning"],
    ),
    // A CRL marked indirect is one rssig does not use (CRL-T006), and a
    // certificate whose cRLIssuer names another CA has no CRL of its own
    // issuer, so none applies (CRL-001).
    (
        "indirect-crls",
        &["invalid_crl:indirect_crl", "revocation_unknown"],
    ),
    // A role-only partition standing alone is unusable (CRL-056).
    (
        "role-only-crls",
        &["invalid_crl:issuing_distribution_point"],
    ),
    // webpki does not read onlyContainsAttributeCerts: the CRL is malformed
    // to rssig (CRL-013).
    (
        "attribute-certificate-crls",
        &["invalid_crl:malformed_extensions"],
    ),
];

/// The rejections of rssig that are `reason` on `row`: the reason's own
/// keys, or for `crl-unprocessable` those of the capabilities the row
/// lacks.
fn reason_keys(reason: &str, row: &Row) -> Vec<&'static str> {
    let own = REASONS
        .iter()
        .filter(|(known, ..)| *known == reason)
        .flat_map(|(_, _, keys)| keys.iter().copied());
    let lacking = CAPABILITY_REJECTIONS
        .iter()
        .filter(|(capability, _)| {
            reason == "crl-unprocessable" && row.lacking.iter().any(|l| l == capability)
        })
        .flat_map(|(_, keys)| keys.iter().copied());
    own.chain(lacking).collect()
}

/// What PKITS expects of a path, for one application.
#[derive(Clone, Debug, PartialEq)]
enum Expected {
    Valid,
    /// Rejected, for one of [`REASONS`].
    Invalid(String),
    /// The test does not apply to such an application.
    NotApplicable,
}

/// One row of `pkits/expected.tsv`: a PKITS test, or one numbered item of a
/// test's procedure.
#[derive(Clone, Debug, PartialEq)]
struct Row {
    /// The test's section in PKITS (`4.1.1`), with the item of its procedure
    /// as a fourth number when it has several (`4.8.1.2`).
    id: String,
    /// The expected result as the table writes it: `valid`, `invalid`, or
    /// one result for an application with the capabilities named and
    /// another for one without (`invalid|valid:policy-processing`); with a
    /// leading `~` when the result for rssig is this harness's reading, not
    /// PKITS's.
    pkits: String,
    /// The capabilities rssig lacks on which the row's result depends;
    /// empty when the result is PKITS's for every application.
    lacking: Vec<String>,
    /// Whether the path should validate for rssig: PKITS's result for an
    /// application with rssig's capabilities, or this harness's reading for
    /// a `~` row. False for a row that does not apply.
    valid: bool,
    /// Why not, one of [`REASONS`]; `None` for a valid path or a row that
    /// does not apply.
    reason: Option<String>,
    /// Whether the row applies to an application with rssig's
    /// capabilities.
    applies: bool,
    /// Whether the result for rssig is this harness's own reading, where
    /// PKITS gives none and no requirement PKITS tests settles it (4.15.2 to
    /// 4.15.10, [`NO_RESULT_WITHOUT`]; not 4.9 to 4.12, which RFC 5280
    /// section 4.2 settles and 4.16.2 tests): the row is judged, as a
    /// regression expectation, but never counted as agreement or
    /// disagreement with PKITS.
    local: bool,
    /// `default`, or the inputs the item sets.
    inputs: String,
    /// The trust anchor.
    anchor: String,
    /// The other certificates PKITS lists, without the end entity.
    candidates: Vec<String>,
    /// The end entity certificate.
    leaf: String,
    crls: Vec<String>,
    name: String,
}

impl Row {
    /// The PKITS section: `4.8` for `4.8.1.2`.
    fn section(&self) -> &str {
        section_of(&self.id)
    }

    /// A row that does not apply to rssig is not judged. One that sets
    /// inputs is judged with them, through the test-only entry that takes
    /// them, apart from the rows judged with rssig's own (PATH-027).
    fn scope(&self) -> Scope {
        if !self.applies {
            Scope::NotApplicable
        } else if self.inputs == "default" {
            Scope::Judged
        } else {
            Scope::Inputs
        }
    }

    /// The policy inputs the item sets, as the test-only entry takes them;
    /// `None` for `default` (the table's inputs are checked as they are
    /// read: [`parse_inputs`]).
    fn policy_inputs(&self) -> Option<PolicyInputs> {
        parse_inputs(&self.inputs).ok().flatten()
    }
}

/// The inputs a row of the table sets: `default`, or a `;`-separated list of
/// `initial-explicit-policy`, `initial-policy-mapping-inhibit`,
/// `initial-inhibit-any-policy` and `initial-policy-set=` with a
/// `,`-separated list of PKITS's `NIST-test-policy-N`
/// (2.16.840.1.101.3.2.1.48.N). Anything else is refused.
fn parse_inputs(text: &str) -> Result<Option<PolicyInputs>, ()> {
    if text == "default" {
        return Ok(None);
    }
    let mut inputs = PolicyInputs::default();
    for input in text.split(';') {
        if !INPUTS.contains(&input.split('=').next().unwrap_or("")) {
            return Err(());
        }
        match input.split_once('=') {
            // An input set twice is refused, not read as its last value.
            Some(("initial-policy-set", _)) if inputs.initial_policy_set.is_some() => {
                return Err(());
            }
            Some(("initial-policy-set", set)) => {
                let policy = |name: &str| {
                    let number = name.strip_prefix("NIST-test-policy-")?;
                    // Decimal digits, no leading zero, within an OID arc:
                    // as the test-only entry reads an arc.
                    let arc = (number.bytes().all(|b| b.is_ascii_digit())
                        && (number == "0" || !number.starts_with('0')))
                    .then(|| number.parse::<u64>().ok())
                    .flatten()?;
                    Some(format!("2.16.840.1.101.3.2.1.48.{arc}"))
                };
                let set = set.split(',').map(policy).collect::<Option<Vec<_>>>();
                inputs.initial_policy_set = Some(set.ok_or(())?);
            }
            Some(_) => return Err(()),
            None => match input {
                "initial-explicit-policy" if !inputs.explicit_policy => {
                    inputs.explicit_policy = true;
                }
                "initial-policy-mapping-inhibit" if !inputs.policy_mapping_inhibit => {
                    inputs.policy_mapping_inhibit = true;
                }
                "initial-inhibit-any-policy" if !inputs.any_policy_inhibit => {
                    inputs.any_policy_inhibit = true;
                }
                _ => return Err(()),
            },
        }
    }
    Ok(Some(inputs))
}

/// Whether rssig's verdict on a row is judged against its expected result
/// (PKITS's, or this harness's reading for a `~` row).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Scope {
    Judged,
    /// PKITS says the test applies only to an application with a capability
    /// rssig lacks.
    NotApplicable,
    /// The item sets inputs rssig fixes (PATH-027): judged with them,
    /// through the test-only entry, and counted apart from the rows judged
    /// as rssig runs.
    Inputs,
}

impl Scope {
    fn name(self) -> &'static str {
        match self {
            Self::Judged => "judged",
            Self::NotApplicable => "not judged: applies only with a capability rssig lacks",
            Self::Inputs => "judged with the inputs the test sets, through the test-only entry",
        }
    }
}

/// One expected result and its reason, as one branch of the table writes
/// them.
fn expected(result: &str, reason: &str) -> Result<Expected, &'static str> {
    match (result, reason) {
        ("valid", "-") => Ok(Expected::Valid),
        ("n/a", "-") => Ok(Expected::NotApplicable),
        ("invalid", reason) if REASONS.iter().any(|(known, ..)| *known == reason) => {
            Ok(Expected::Invalid(reason.to_string()))
        }
        ("valid" | "invalid" | "n/a", _) => Err("the reason does not fit the expected result"),
        _ => Err("the expected result is not `valid`, `invalid` or `n/a`"),
    }
}

/// The expected result that applies to rssig, and the capabilities it
/// lacks that decide it: from `valid` or `invalid` with a reason, or from
/// `<with>|<without>:<capability>[+<capability>...]` with the reasons
/// `<with>|<without>`. The result with the capabilities is never `n/a`, and
/// the two results differ.
fn resolve(result: &str, reason: &str) -> Result<(Expected, Vec<String>), &'static str> {
    let Some((with, rest)) = result.split_once('|') else {
        return match expected(result, reason)? {
            Expected::NotApplicable => Err("only a result without a capability may be `n/a`"),
            single => Ok((single, Vec::new())),
        };
    };
    let (without, capabilities) = rest
        .split_once(':')
        .ok_or("a conditional result names its capabilities after a colon")?;
    let (reason_with, reason_without) = reason
        .split_once('|')
        .ok_or("a conditional result has a reason for each branch")?;
    let with = expected(with, reason_with)?;
    let without = expected(without, reason_without)?;
    if with == Expected::NotApplicable {
        return Err("only a result without a capability may be `n/a`");
    }
    if with == without {
        return Err("a conditional result whose branches are the same");
    }
    let mut lacking = Vec::new();
    for capability in capabilities.split('+') {
        let Some((_, has, _)) = CAPABILITIES.iter().find(|(name, ..)| *name == capability) else {
            return Err("an unknown capability");
        };
        if !has {
            lacking.push(capability.to_string());
        }
    }
    Ok(if lacking.is_empty() {
        (with, lacking)
    } else {
        (without, lacking)
    })
}

/// A file name of the corpus without its extension: letters and digits only,
/// so no name leaves the corpus directory.
fn is_file_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// `4.N.M` or `4.N.M.K`, each a decimal number without a leading zero.
fn is_test_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split('.').collect();
    matches!(parts.len(), 3 | 4)
        && parts[0] == "4"
        && parts.iter().all(|part| {
            !part.is_empty() && !part.starts_with('0') && part.bytes().all(|b| b.is_ascii_digit())
        })
}

/// The table: one row per line, seven tab-separated fields (the ID, the
/// expected result, its reason, the inputs, the certificates from the trust
/// anchor to the end entity, the CRLs, the test's name; [`resolve`] reads
/// the result and reason); a line that starts with `#` is a comment.
fn parse_expected(text: &str) -> Result<Vec<Row>, String> {
    let mut rows: Vec<Row> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = number + 1;
        let fail = |what: &str| Err(format!("line {at}: {what}"));
        let [id, expected, reason, inputs, path, crls, name] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            return fail("expected seven tab-separated fields");
        };
        if !is_test_id(id) {
            return fail("the ID is not 4.N.M or 4.N.M.K");
        }
        if rows.iter().any(|row| row.id == id) {
            return fail("the ID is listed twice");
        }
        // A leading `~` marks the result for rssig as this harness's reading.
        let (local, expected) = match expected.strip_prefix('~') {
            Some(rest) => (true, rest),
            None => (false, expected),
        };
        let (for_rssig, lacking) = match resolve(expected, reason) {
            Ok(resolved) => resolved,
            Err(what) => return fail(what),
        };
        if local && for_rssig == Expected::NotApplicable {
            return fail("a result of this harness's own reading cannot be `n/a`");
        }
        // Only in the section of a capability rssig lacks without which
        // neither PKITS nor a requirement it tests settles the result; which
        // rows of it carry `~` is pinned by a
        // test of the pkits crate.
        if local && !reading_allowed(CAPABILITIES, section_of(id)) {
            return fail(
                "a result of this harness's own reading stands only in a section \
                 of a capability without which neither PKITS nor a requirement it tests \
                 settles the result",
            );
        }
        let (valid, reason, applies) = match for_rssig {
            Expected::Valid => (true, None, true),
            Expected::Invalid(reason) => (false, Some(reason), true),
            Expected::NotApplicable => (false, None, false),
        };
        if parse_inputs(inputs).is_err() {
            return fail("the inputs are not `default` or a `;`-separated list of known inputs");
        }
        let names = |list: &str| -> Option<Vec<String>> {
            if list.is_empty() {
                return Some(Vec::new());
            }
            list.split(',')
                .map(|name| is_file_name(name).then(|| name.to_string()))
                .collect()
        };
        let (Some(path), Some(crls)) = (names(path), names(crls)) else {
            return fail("a file name is not letters and digits");
        };
        let [anchor, candidates @ .., leaf] = &path[..] else {
            return fail("the path needs a trust anchor and an end entity");
        };
        if name.is_empty() {
            return fail("the test has no name");
        }
        rows.push(Row {
            id: id.to_string(),
            pkits: if local {
                format!("~{expected}")
            } else {
                expected.to_string()
            },
            lacking,
            valid,
            reason,
            applies,
            local,
            inputs: inputs.to_string(),
            anchor: anchor.clone(),
            candidates: candidates.to_vec(),
            leaf: leaf.clone(),
            crls,
            name: name.to_string(),
        });
        // Judged as rssig runs, with no input: the reading is the result for
        // rssig as it runs.
        if local && rows.last().is_some_and(|row| row.scope() != Scope::Judged) {
            return fail("a result of this harness's own reading must be judged");
        }
    }
    if rows.is_empty() {
        return Err("no test".into());
    }
    Ok(rows)
}

/// What one layer said of a path.
#[derive(Clone, Debug, PartialEq)]
enum Verdict {
    Accept,
    Reject {
        /// The rejection, as [`error_key`] names it.
        key: String,
        message: String,
        /// Whether it may come before any path search: a file that does not
        /// load or decode, a check of the signer alone (stage
        /// `certificate`, or an extension defect), or a signer neither
        /// builder reads.
        before_search: bool,
    },
    Panic(String),
}

impl Verdict {
    fn key(&self) -> &str {
        match self {
            Self::Accept => "accepted",
            Self::Reject { key, .. } => key,
            Self::Panic(_) => "panic",
        }
    }

    fn json(&self) -> Value {
        match self {
            Self::Accept => json!({"verdict": "accept"}),
            Self::Reject { key, message, .. } => {
                json!({"verdict": "reject", "key": key, "message": message})
            }
            Self::Panic(message) => json!({"verdict": "panic", "message": message}),
        }
    }
}

/// The message a signer that no builder reads begins with
/// (`PathBuilder::signer` in `engine/src/trust/rssig_path/mod.rs` and
/// `webpki_path.rs`): the engine gives it no typed error, since the caller's
/// tag decides its code and stage.
const SIGNER_MESSAGE: &str = "invalid signer certificate: ";

/// The failure a signer's words (`PathError::text`) name, for two of them:
/// the corpus reaches the first.
fn signer_failure(words: &str) -> Option<&'static str> {
    if words == "a certificate is not valid DER" {
        Some("bad_der")
    } else if words.starts_with("trailing data after ") {
        Some("trailing_data")
    } else {
        None
    }
}

/// A rejection by its stable parts: the error code, then `details.reason`
/// when the error has one, or else, for `certificate_chain_invalid` from a
/// path builder, `details.failure`, the builder's own failure (LIB-T021).
/// `invalid_key_usage` is named with its stage instead.
fn error_key(error: &VerificationError) -> String {
    let code = serde_json::to_value(error.code)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{:?}", error.code));
    if let Some(reason) = error.details.get("reason").and_then(Value::as_str) {
        return format!("{code}:{reason}");
    }
    // One code for three rules, told apart by the stage: the signer's
    // digitalSignature (`certificate`), an issuer's keyCertSign
    // (`certificate_chain`) and a CRL issuer's cRLSign (`revocation`).
    if code == "invalid_key_usage" {
        let stage = serde_json::to_value(error.stage)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_else(|| format!("{:?}", error.stage));
        return format!("{code}:{stage}");
    }
    let failure = match error.details.get("failure").and_then(Value::as_str) {
        Some(failure) => Some(failure),
        // A signer neither builder reads has no details: its words say which.
        None => error
            .message
            .strip_prefix(SIGNER_MESSAGE)
            .and_then(signer_failure),
    };
    match failure {
        Some(failure) if code == "certificate_chain_invalid" => format!("{code}:{failure}"),
        _ => code,
    }
}

fn rejection(error: &VerificationError) -> Verdict {
    Verdict::Reject {
        key: error_key(error),
        message: error.message.clone(),
        // An extension defect (PATH-006, PATH-013, PATH-014) is the signer's
        // before any search, or an issuer's during one: it names its
        // extension either way, so it is taken for the first.
        before_search: error.stage == Stage::Certificate
            || error.message.starts_with(SIGNER_MESSAGE)
            || error.details.contains_key("extension"),
    }
}

/// How rssig's verdict on a row stands against its expected result: PKITS's,
/// or this harness's reading for a `~` row, where "PKITS" below reads as
/// that reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    /// rssig accepts a valid path, or rejects an invalid one for the reason
    /// PKITS names.
    Agree,
    /// PKITS expects the path to be rejected and rssig accepts it.
    FailOpen,
    /// PKITS expects the path to validate and rssig rejects it.
    FailClosed,
    /// PKITS expects the path to be rejected, and rssig rejects it for
    /// another reason than PKITS names.
    OtherReason,
    NotJudged,
    /// The path differential panicked: the two builders differ.
    Difference,
    /// Any other panic.
    Panic,
    /// A file of the test is missing or unreadable.
    Unread,
}

impl Class {
    fn name(self) -> &'static str {
        match self {
            Self::Agree => "agree",
            Self::FailOpen => "fail-open",
            Self::FailClosed => "fail-closed",
            Self::OtherReason => "other-reason",
            Self::NotJudged => "not-judged",
            Self::Difference => "builders-differ",
            Self::Panic => "panic",
            Self::Unread => "unread",
        }
    }

    /// Whether the triaged list must name a row of this class.
    fn needs_triage(self) -> bool {
        matches!(self, Self::FailOpen | Self::FailClosed | Self::OtherReason)
    }
}

/// One row, asked and judged.
#[derive(Clone, Debug, PartialEq)]
struct Outcome {
    row: Row,
    /// The two builders alone, on the files as given: every path they build
    /// passes.
    builders: Verdict,
    /// rssig's trust step without revocation.
    path: Verdict,
    /// rssig's trust step with revocation against the test's CRLs: rssig's
    /// verdict on the test.
    rssig: Verdict,
    class: Class,
    /// What the path differential compared for this row.
    compared: Compared,
    /// What the CRL differential (CRL-T093) compared for this row: every
    /// CRL rssig's reader read, read by webpki too.
    crls: CrlDifferentialCounts,
    /// Why the row is unread, or how a search went uncompared.
    problem: Option<String>,
}

/// What the path differential compared while one row was asked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Compared {
    accepted: usize,
    rejected: usize,
    skipped: usize,
    /// Searches with a predicted difference, compared with the prediction: a
    /// certificate with a critical policy extension or a unique identifier,
    /// which webpki rejects by design (PATH-027, PATH-045), or a signer, candidate or root that meets a
    /// name-constraint rule of rssig's search webpki lacks (PATH-022,
    /// PATH-023, PATH-036), or a signer or candidate that meets its
    /// key-identifier rule (PATH-039), or names that are the same as rssig
    /// compares names and not the same bytes (PATH-037), or a candidate that
    /// does not read, which webpki counts at every step (PATH-044).
    predicted: usize,
    /// Of `predicted`, the searches in which rssig's builder accepted.
    predicted_accepted: usize,
    /// Signers with a critical policy extension or a unique identifier, read
    /// as predicted: no search to compare (PATH-027, PATH-045). A signer that only meets a
    /// name-constraint rule reads alike and is counted in `predicted`.
    predicted_signers: usize,
    /// Of `predicted_signers`, those whose search rssig's builder accepted.
    predicted_signers_accepted: usize,
    /// Signer readings compared: both builders read it, or both refused.
    signers: usize,
    /// Sets of configured roots read by both builders for a search.
    anchors: usize,
    /// Configured roots read by both builders as they were loaded (PATH-T029).
    roots: usize,
}

impl Compared {
    fn since(before: PathDifferentialCounts) -> Self {
        let now = path_differential_thread_counts();
        Self {
            accepted: now.accepted - before.accepted,
            rejected: now.rejected - before.rejected,
            skipped: now.skipped - before.skipped,
            predicted: now.predicted - before.predicted,
            predicted_accepted: now.predicted_accepted - before.predicted_accepted,
            predicted_signers: now.predicted_signers - before.predicted_signers,
            predicted_signers_accepted: now.predicted_signers_accepted
                - before.predicted_signers_accepted,
            signers: now.signers - before.signers,
            anchors: now.anchors - before.anchors,
            roots: now.roots - before.roots,
        }
    }

    /// The predicted differences (PATH-027, PATH-045) the differential compared:
    /// searches with the prediction, and signers with one, whose reading is
    /// compared and which have no search.
    fn predicted_differences(&self) -> usize {
        self.predicted + self.predicted_signers
    }

    fn add(&mut self, other: Self) {
        self.accepted += other.accepted;
        self.rejected += other.rejected;
        self.skipped += other.skipped;
        self.predicted += other.predicted;
        self.predicted_accepted += other.predicted_accepted;
        self.predicted_signers += other.predicted_signers;
        self.predicted_signers_accepted += other.predicted_signers_accepted;
        self.signers += other.signers;
        self.anchors += other.anchors;
        self.roots += other.roots;
    }
}

/// The files of one row.
struct Files {
    anchor: Vec<u8>,
    candidates: Vec<Vec<u8>>,
    leaf: Vec<u8>,
    crls: Vec<Vec<u8>>,
}

fn read_files(corpus: &str, row: &Row) -> Result<Files, String> {
    let read = |directory: &str, name: &str, extension: &str| {
        let path = format!("{corpus}/{directory}/{name}.{extension}");
        std::fs::read(&path).map_err(|e| format!("{path}: {e}"))
    };
    let certificate = |name: &String| read("certs", name, "crt");
    Ok(Files {
        anchor: certificate(&row.anchor)?,
        candidates: row
            .candidates
            .iter()
            .map(certificate)
            .collect::<Result<_, _>>()?,
        leaf: certificate(&row.leaf)?,
        crls: row
            .crls
            .iter()
            .map(|name| read("crls", name, "crl"))
            .collect::<Result<_, _>>()?,
    })
}

/// A caught panic's message; where it happened is on stderr, from std's
/// panic hook.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic".into())
}

/// Run `f`, with a panic as its verdict, and what the path differential
/// compared meanwhile.
fn asked<T>(f: impl FnOnce() -> T, panicked: impl FnOnce(String) -> T) -> (T, Compared) {
    let before = path_differential_thread_counts();
    let result = catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|payload| panicked(panic_message(&*payload)));
    (result, Compared::since(before))
}

/// What the CRL differential (CRL-T093) compared on this thread since
/// `before`.
fn crls_since(before: CrlDifferentialCounts) -> CrlDifferentialCounts {
    let now = crl_differential_thread_counts();
    CrlDifferentialCounts {
        admitted: now.admitted - before.admitted,
        rejected: now.rejected - before.rejected,
    }
}

/// The two builders alone (`harness::compare_paths_reported`): the end
/// entity, the other certificates as candidates and the trust anchor as the
/// one root, as given, with every path the builders build passed. What was
/// compared comes with the verdict; `None` after a panic.
fn ask_builders(files: &Files, now: u64) -> (Verdict, Option<PathsCompared>) {
    let candidates: Vec<&[u8]> = files.candidates.iter().map(Vec::as_slice).collect();
    let (compared, failure) = compare_paths_reported(
        &files.leaf,
        &candidates,
        &[&files.anchor],
        now,
        Usage::CodeSigning,
        Signatures::Verified,
        &[],
    );
    let verdict = match &failure {
        None => Verdict::Accept,
        Some(error) => rejection(error),
    };
    (verdict, Some(compared))
}

/// rssig's trust step (`harness::verify_chain_without_signer_usage`): the
/// trust anchor a configured root, the test's CRLs loaded when `revocation`
/// is asked.
fn ask_trust(files: &Files, revocation: bool, now: u64, inputs: Option<&PolicyInputs>) -> Verdict {
    let mut store = TrustStore::default();
    let crls: &[Vec<u8>] = if revocation { &files.crls } else { &[] };
    let loaded = store
        .add_roots(&files.anchor)
        .and_then(|()| crls.iter().try_for_each(|crl| store.add_crl(crl)));
    if let Err(error) = loaded {
        return Verdict::Reject {
            key: format!("trust_load:{:?}:{:?}", error.kind(), error.code()),
            message: format!("{error:#}"),
            before_search: true,
        };
    }
    let candidates: Vec<&[u8]> = files.candidates.iter().map(Vec::as_slice).collect();
    let verified = match inputs {
        None => {
            verify_chain_without_signer_usage(&store, &files.leaf, &candidates, now, revocation)
        }
        Some(inputs) => verify_chain_without_signer_usage_with_policy_inputs(
            &store,
            &files.leaf,
            &candidates,
            now,
            revocation,
            inputs,
        ),
    };
    match verified {
        Ok(_) => Verdict::Accept,
        Err(error) => rejection(&error),
    }
}

/// rssig's verdict on `row` against its expected result (PKITS's, or this
/// harness's reading for a `~` row).
fn classify(row: &Row, verdicts: [&Verdict; 3]) -> Class {
    if let Some(Verdict::Panic(message)) = verdicts.iter().find(|v| matches!(v, Verdict::Panic(_)))
    {
        return if message.contains(DIFFERENCE) {
            Class::Difference
        } else {
            Class::Panic
        };
    }
    if row.scope() == Scope::NotApplicable {
        return Class::NotJudged;
    }
    match (row.valid, verdicts[2]) {
        (true, Verdict::Accept) => Class::Agree,
        (true, _) => Class::FailClosed,
        (false, Verdict::Accept) => Class::FailOpen,
        (false, rejected) => {
            let reason = row.reason.as_deref().unwrap_or("");
            // The trust step without CRLs rejects exactly what the path
            // rules reject: a path reason is one that step gives too, and a
            // revocation reason one it does not.
            let without_crls = verdicts[1];
            let keys = reason_keys(reason, row);
            let fits = REASONS.iter().any(|(known, layer, _)| {
                *known == reason
                    && keys.contains(&rejected.key())
                    && match layer {
                        Layer::Path => keys.contains(&without_crls.key()),
                        Layer::Revocation => *without_crls == Verdict::Accept,
                    }
            });
            if fits {
                Class::Agree
            } else {
                Class::OtherReason
            }
        }
    }
}

/// How the differential failed to compare what the row's layers searched,
/// if it did: the proof that the run ran with it.
fn uncompared(
    raw: Option<PathsCompared>,
    layers: [(&Verdict, Compared); 3],
    total: Compared,
) -> Option<String> {
    if total.skipped != 0 {
        return Some(format!(
            "the path differential skipped {} search(es)",
            total.skipped
        ));
    }
    if raw == Some(PathsCompared::Skipped) {
        return Some("the builders' search was not compared".into());
    }
    let names = ["the builders", "the trust step", "the trust step with CRLs"];
    for (name, (verdict, compared)) in names.iter().zip(layers) {
        // A predicted search counts only if rssig's builder accepted in it,
        // and a predicted signer only if rssig's builder accepted its search: it
        // has no search to compare, and its reading is all the differential
        // can compare (PATH-027, PATH-045).
        if *verdict == Verdict::Accept
            && compared.accepted + compared.predicted_accepted + compared.predicted_signers_accepted
                == 0
        {
            return Some(format!(
                "{name} accepted the path and the path differential compared no accepted search"
            ));
        }
    }
    // The builders' layer is the differential itself: it compares a search
    // or, when neither builder reads the signer, the readings.
    let (_, builders) = layers[0];
    if builders.accepted + builders.rejected + builders.predicted_differences() == 0
        && raw != Some(PathsCompared::Readings)
    {
        return Some("the path differential compared no search of the builders".into());
    }
    // A trust step that rejects after a search rejects a search the
    // differential compared. Whether it searched is read from its verdict,
    // not from the differential's own counts.
    for (name, (verdict, compared)) in names.iter().zip(layers).skip(1) {
        let searched = matches!(
            verdict,
            Verdict::Reject {
                before_search: false,
                ..
            }
        );
        let none = compared.accepted + compared.rejected + compared.predicted_differences() == 0;
        if searched && none {
            return Some(format!(
                "{name} rejected the path after a search and the path differential compared \
                 none"
            ));
        }
        // The differential's own evidence, beside the verdict's: a signer
        // it compared is followed by a search, unless neither builder
        // reads it.
        let unread = matches!(
            verdict,
            Verdict::Reject { message, .. } if message.starts_with(SIGNER_MESSAGE)
        );
        if compared.signers != 0 && none && !unread {
            return Some(format!(
                "{name} gave the builders its signer and the path differential compared no \
                 search"
            ));
        }
    }
    None
}

/// Ask every layer about `row` at `now` and judge rssig's verdict.
fn evaluate(corpus: &str, row: &Row, now: u64) -> Outcome {
    let files = match read_files(corpus, row) {
        Ok(files) => files,
        Err(problem) => {
            let unread = || Verdict::Reject {
                key: "unread".into(),
                message: problem.clone(),
                before_search: true,
            };
            return Outcome {
                row: row.clone(),
                builders: unread(),
                path: unread(),
                rssig: unread(),
                class: Class::Unread,
                compared: Compared::default(),
                crls: CrlDifferentialCounts::default(),
                problem: Some(problem),
            };
        }
    };
    let crls_before = crl_differential_thread_counts();
    let ((builders, raw), compared_builders) =
        asked(|| ask_builders(&files, now), |m| (Verdict::Panic(m), None));
    let inputs = row.policy_inputs();
    let (path, compared_path) = asked(
        || ask_trust(&files, false, now, inputs.as_ref()),
        Verdict::Panic,
    );
    let (rssig, compared_rssig) = asked(
        || ask_trust(&files, true, now, inputs.as_ref()),
        Verdict::Panic,
    );
    let crls = crls_since(crls_before);
    let mut compared = compared_builders;
    compared.add(compared_path);
    compared.add(compared_rssig);
    let class = classify(row, [&builders, &path, &rssig]);
    let problem = if matches!(class, Class::Difference | Class::Panic) {
        None
    } else {
        uncompared(
            raw,
            [
                (&builders, compared_builders),
                (&path, compared_path),
                (&rssig, compared_rssig),
            ],
            compared,
        )
    };
    Outcome {
        row: row.clone(),
        builders,
        path,
        rssig,
        class,
        compared,
        crls,
        problem,
    }
}

/// One line of `pkits/triaged.txt`: the class and rejection the run must
/// show for a test, and the decision entries or tasks that explain it.
#[derive(Clone, Debug, PartialEq)]
struct Triaged {
    class: Class,
    key: String,
    references: Vec<String>,
}

type Triage = BTreeMap<String, Triaged>;

/// A decision entry (`PATH-006`) or a task (`PATH-T040`); a scope is
/// uppercase letters and digits (`P7S`).
fn is_reference(text: &str) -> bool {
    let Some((scope, number)) = text.split_once('-') else {
        return false;
    };
    let number = number.strip_prefix('T').unwrap_or(number);
    !scope.is_empty()
        && scope.starts_with(|c: char| c.is_ascii_uppercase())
        && scope
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && number.len() == 3
        && number.bytes().all(|b| b.is_ascii_digit())
}

/// One `<test id> <class> <rssig's verdict> <references>` per line; `#`
/// starts a comment. The class is `fail-open`, `fail-closed` or
/// `other-reason`; the verdict is `accepted` or the rejection's key; the
/// references are decision entries or tasks, separated by commas.
fn parse_triaged(text: &str) -> Result<Triage, String> {
    let mut triage = Triage::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let at = number + 1;
        let [id, class, key, references] = line.split_whitespace().collect::<Vec<_>>()[..] else {
            return Err(format!(
                "line {at}: expected `<test id> <class> <rssig's verdict> <references>`"
            ));
        };
        if !is_test_id(id) {
            return Err(format!("line {at}: {id} is not a test ID"));
        }
        let class = match class {
            "fail-open" => Class::FailOpen,
            "fail-closed" => Class::FailClosed,
            "other-reason" => Class::OtherReason,
            other => {
                return Err(format!(
                    "line {at}: class {other}, expected fail-open, fail-closed or other-reason"
                ));
            }
        };
        if (class == Class::FailOpen) != (key == "accepted") {
            return Err(format!(
                "line {at}: a fail-open test is `accepted`, and no other is"
            ));
        }
        let references: Vec<String> = references.split(',').map(str::to_string).collect();
        if let Some(bad) = references.iter().find(|r| !is_reference(r)) {
            return Err(format!(
                "line {at}: {bad} is not a decision entry or a task"
            ));
        }
        let triaged = Triaged {
            class,
            key: key.to_string(),
            references,
        };
        if triage.insert(id.to_string(), triaged).is_some() {
            return Err(format!("line {at}: {id} listed twice"));
        }
    }
    Ok(triage)
}

/// Every way this run and the triaged list disagree, one line each, in ID
/// order; any one fails the run. The list is exact: it names every test
/// that disagrees with its expected result (PKITS's, or this harness's
/// reading for a `~` row), with its class and rssig's verdict, and no
/// other, so a line cannot stay as a standing allowance.
fn triage_problems(outcomes: &[Outcome], triage: &Triage) -> Vec<String> {
    let by_id: BTreeMap<&str, &Outcome> = outcomes.iter().map(|o| (o.row.id.as_str(), o)).collect();
    let mut problems = BTreeMap::new();
    for outcome in outcomes.iter().filter(|o| o.class.needs_triage()) {
        if !triage.contains_key(&outcome.row.id) {
            problems.insert(
                outcome.row.id.as_str(),
                format!(
                    "is `{}` (rssig: `{}`) and is not triaged",
                    outcome.class.name(),
                    outcome.rssig.key()
                ),
            );
        }
    }
    for (id, triaged) in triage {
        let listed = format!("listed `{} {}`", triaged.class.name(), triaged.key);
        let problem = match by_id.get(id.as_str()) {
            None => format!("{listed} but is not in the table"),
            // A row with no verdict is a run problem (`run_problems`), and
            // says nothing of its line.
            Some(outcome)
                if matches!(
                    outcome.class,
                    Class::Difference | Class::Panic | Class::Unread
                ) =>
            {
                continue;
            }
            Some(outcome) if !outcome.class.needs_triage() => format!(
                "{listed} but is now `{}`: remove it from the list and from docs/pkits.md",
                outcome.class.name()
            ),
            Some(outcome)
                if outcome.class != triaged.class || outcome.rssig.key() != triaged.key =>
            {
                format!(
                    "{listed} but is `{} {}`",
                    outcome.class.name(),
                    outcome.rssig.key()
                )
            }
            Some(_) => continue,
        };
        problems.insert(id.as_str(), problem);
    }
    problems
        .into_iter()
        .map(|(id, problem)| format!("`{id}`: {problem}"))
        .collect()
}

/// The summary's section on the triaged list.
fn triage_report(list: &str, listed: usize, problems: &[String]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "\n## Against the triage (`{list}`)\n");
    let _ = writeln!(
        out,
        "| | Tests |\n| --- | ---: |\n\
         | Listed | {listed} |\n\
         | Problems (each fails the run) | {} |",
        problems.len()
    );
    if !problems.is_empty() {
        out.push('\n');
        for problem in problems {
            let _ = writeln!(out, "- {problem}");
        }
    }
    out
}

/// Everything that fails the run whatever the triage says, one line each: a
/// difference between the builders, a panic (a CRL differential's difference
/// among them), an unread test, a search the differential did not compare,
/// and a run whose CRLs the CRL differential compared none of.
fn run_problems(outcomes: &[Outcome]) -> Vec<String> {
    let mut problems = Vec::new();
    for outcome in outcomes {
        let id = &outcome.row.id;
        let panic = [&outcome.builders, &outcome.path, &outcome.rssig]
            .into_iter()
            .find_map(|verdict| match verdict {
                Verdict::Panic(message) => Some(message.as_str()),
                _ => None,
            });
        match outcome.class {
            Class::Difference => problems.push(format!(
                "`{id}`: the two builders differ: {}",
                panic.unwrap_or("")
            )),
            Class::Panic => problems.push(format!("`{id}`: panic: {}", panic.unwrap_or(""))),
            Class::Unread => problems.push(format!(
                "`{id}`: not read: {}",
                outcome.problem.as_deref().unwrap_or("")
            )),
            _ => {
                if let Some(problem) = &outcome.problem {
                    problems.push(format!("`{id}`: {problem}"));
                }
            }
        }
    }
    // CRL-T093: rssig's reader reads each CRL of a row its trust step
    // loads for a verification (every CRL whose issuer names a root or a
    // supplied certificate, `crl_may_apply`), so a run with CRLs and no
    // compared CRL reading ran without the CRL differential.
    let with_crls = outcomes.iter().any(|o| !o.row.crls.is_empty());
    let read: usize = outcomes
        .iter()
        .map(|o| o.crls.admitted + o.crls.rejected)
        .sum();
    // A CRL differential's difference panics before it is counted, and is
    // reported as that row's panic above; only a row that carries CRLs can
    // have stopped a reading from being counted.
    let panicked = outcomes
        .iter()
        .any(|o| !o.row.crls.is_empty() && matches!(o.class, Class::Panic | Class::Difference));
    if with_crls && read == 0 && !panicked {
        problems.push("the CRL differential (CRL-T093) compared no CRL reading".into());
    }
    problems
}

/// A table cell: one line, with `|` escaped.
fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

fn results_line(outcome: &Outcome) -> String {
    let row = &outcome.row;
    json!({
        "id": row.id,
        "name": row.name,
        "section": row.section(),
        "pkits": row.pkits,
        "expected": match (row.applies, row.valid) {
            (false, _) => "n/a",
            (true, true) => "valid",
            (true, false) => "invalid",
        },
        "reason": row.reason,
        "lacking": row.lacking,
        "local": row.local,
        "inputs": row.inputs,
        "scope": match row.scope() {
            Scope::Judged if row.local => "judged against this harness's own reading",
            scope => scope.name(),
        },
        "class": outcome.class.name(),
        "builders": outcome.builders.json(),
        "path": outcome.path.json(),
        "rssig": outcome.rssig.json(),
        "compared": {
            "accepted": outcome.compared.accepted,
            "rejected": outcome.compared.rejected,
            "skipped": outcome.compared.skipped,
            "predicted": outcome.compared.predicted,
            "predicted_accepted": outcome.compared.predicted_accepted,
            "predicted_signers": outcome.compared.predicted_signers,
            "predicted_signers_accepted": outcome.compared.predicted_signers_accepted,
            "signers": outcome.compared.signers,
        },
        "crls": {
            "admitted": outcome.crls.admitted,
            "rejected": outcome.crls.rejected,
        },
        "problem": outcome.problem,
    })
    .to_string()
}

/// The expected result of a row for rssig, for a report: `valid` or
/// `invalid: <reason>`, followed by the capabilities rssig lacks that make
/// it so, and by a note when it is this harness's reading, not PKITS's.
fn expected_text(row: &Row) -> String {
    let result = match &row.reason {
        None => "valid".to_string(),
        Some(reason) => format!("invalid: {reason}"),
    };
    let result = if row.lacking.is_empty() {
        result
    } else {
        format!("{result} (without {})", row.lacking.join(", "))
    };
    if row.local {
        format!("{result}, this harness's reading")
    } else {
        result
    }
}

/// The sections of `outcomes`, in PKITS's order.
fn sections(outcomes: &[Outcome]) -> Vec<&str> {
    let mut sections: Vec<&str> = Vec::new();
    for outcome in outcomes {
        if !sections.contains(&outcome.row.section()) {
            sections.push(outcome.row.section());
        }
    }
    sections
}

/// The PKITS section of a test ID: `4.8` for `4.8.1.2`; empty for an ID
/// without one.
fn section_of(id: &str) -> &str {
    let end = id.match_indices('.').nth(1).map_or(0, |(at, _)| at);
    &id[..end]
}

/// The capabilities without which PKITS gives no result for a section's
/// tests and no requirement it tests settles one: "The remaining tests in
/// this section are only relevant to those applications that can process
/// the deltaCRLIndicator extension" (4.15). Policy processing is not one:
/// RFC 5280 section 4.2 settles 4.9 to 4.12 for an application without it,
/// and PKITS 4.16.2 tests that requirement.
const NO_RESULT_WITHOUT: &[&str] = &["delta-crls"];

/// Whether the harness may give its own reading of a result in `section`:
/// only where the section's tests rest on a capability that `capabilities`
/// (as `CAPABILITIES` writes them) says rssig lacks and without which
/// neither PKITS nor a requirement it tests settles the result
/// ([`NO_RESULT_WITHOUT`]; not policy processing, whose absence RFC 5280
/// section 4.2 settles). Once rssig has every such
/// capability, PKITS's result is rssig's and the reading must go.
fn reading_allowed(capabilities: &[(&str, bool, &str)], section: &str) -> bool {
    capabilities.iter().any(|(name, has, sections)| {
        !has && NO_RESULT_WITHOUT.contains(name) && covers(sections, section)
    })
}

/// Whether `sections`, as `CAPABILITIES` writes them (`4.8, 4.9 to 4.12`),
/// include `section` (`4.10`).
fn covers(sections: &str, section: &str) -> bool {
    let number = |s: &str| s.trim().trim_start_matches("4.").parse::<u32>().ok();
    let Some(section) = number(section) else {
        return false;
    };
    sections.split(", ").any(|part| {
        let mut ends = part.split(" to ").map(number);
        match (ends.next().flatten(), ends.next()) {
            (Some(first), None) => first == section,
            (Some(first), Some(Some(last))) => first <= section && section <= last,
            _ => false,
        }
    })
}

/// Whether a class is a judgement of rssig's verdict against an expected
/// result.
fn judged_class(class: Class) -> bool {
    matches!(
        class,
        Class::Agree | Class::FailOpen | Class::FailClosed | Class::OtherReason
    )
}

/// Whether an outcome is counted with PKITS's results: every outcome but a
/// judgement against this harness's own reading, which is counted on its
/// own. A builder difference, a panic or an unread row counts wherever it
/// happens.
fn conformance(outcome: &Outcome) -> bool {
    !((outcome.row.local || outcome.row.scope() == Scope::Inputs) && judged_class(outcome.class))
}

fn summary(outcomes: &[Outcome], label: &str) -> String {
    let mut out = String::new();
    // Every class, judged or not, apart from the judgements against the
    // harness's own reading, which are counted on their own.
    let count = |class: Class| {
        outcomes
            .iter()
            .filter(|o| o.class == class && conformance(o))
            .count()
    };
    let local = |class: Class| {
        outcomes
            .iter()
            .filter(|o| o.class == class && o.row.local)
            .count()
    };
    let scoped = |scope: Scope| {
        outcomes
            .iter()
            .filter(|o| o.class == Class::NotJudged && o.row.scope() == scope)
            .count()
    };
    let judged = outcomes
        .iter()
        .filter(|o| judged_class(o.class) && conformance(o))
        .count();
    let local_judged = outcomes
        .iter()
        .filter(|o| judged_class(o.class) && o.row.local)
        .count();
    let with_inputs = |class: Class| {
        outcomes
            .iter()
            .filter(|o| o.class == class && o.row.scope() == Scope::Inputs)
            .count()
    };
    let inputs_judged = outcomes
        .iter()
        .filter(|o| judged_class(o.class) && o.row.scope() == Scope::Inputs)
        .count();
    let mut total = Compared::default();
    for outcome in outcomes {
        total.add(outcome.compared);
    }
    let _ = writeln!(out, "# NIST PKITS through rssig (PATH-T038)\n");
    let _ = writeln!(out, "Corpus: {label}\n");
    let _ = writeln!(
        out,
        "Validation time: {NOW} (2026-12-03T00:00:00Z). What each layer is asked \
         is in docs/pkits.md.\n"
    );
    let _ = writeln!(out, "| | Tests |\n| --- | ---: |");
    let _ = writeln!(out, "| Rows of the table | {} |", outcomes.len());
    let _ = writeln!(
        out,
        "| Judged for rssig against PKITS's results | {judged} |"
    );
    let _ = writeln!(out, "| rssig agrees with PKITS | {} |", count(Class::Agree));
    let _ = writeln!(
        out,
        "| of them, only because rssig lacks a capability | {} |",
        outcomes
            .iter()
            .filter(|o| o.class == Class::Agree && conformance(o) && !o.row.lacking.is_empty())
            .count()
    );
    let _ = writeln!(out, "| rssig fail-open | {} |", count(Class::FailOpen));
    let _ = writeln!(out, "| rssig fail-closed | {} |", count(Class::FailClosed));
    let _ = writeln!(
        out,
        "| rssig rejects for another reason than PKITS names | {} |",
        count(Class::OtherReason)
    );
    let _ = writeln!(
        out,
        "| Judged against this harness's own reading, not PKITS's | {local_judged} |"
    );
    let _ = writeln!(
        out,
        "| of them: agree, fail-open, fail-closed, other reason | {}, {}, {}, {} |",
        local(Class::Agree),
        local(Class::FailOpen),
        local(Class::FailClosed),
        local(Class::OtherReason)
    );
    let _ = writeln!(
        out,
        "| Not judged: applies only with a capability rssig lacks | {} |",
        scoped(Scope::NotApplicable)
    );
    let _ = writeln!(
        out,
        "| Judged with the inputs the test sets, through the test-only entry | {inputs_judged} |"
    );
    let _ = writeln!(
        out,
        "| of them: agree, fail-open, fail-closed, other reason | {}, {}, {}, {} |",
        with_inputs(Class::Agree),
        with_inputs(Class::FailOpen),
        with_inputs(Class::FailClosed),
        with_inputs(Class::OtherReason)
    );
    let _ = writeln!(
        out,
        "| The two builders differ | {} |",
        count(Class::Difference)
    );
    let _ = writeln!(out, "| Panics | {} |", count(Class::Panic));
    let _ = writeln!(
        out,
        "| Not read by the harness | {} |",
        count(Class::Unread)
    );
    let _ = writeln!(
        out,
        "\n## Path differential (PATH-T028)\n\n\
         webpki ran beside rssig's own path builder, the one rssig uses, on \
         every search of every row, judged or not; any difference panics and \
         fails the run.\n\n\
         | | Count |\n| --- | ---: |\n\
         | Searches compared: accepted | {} |\n\
         | Searches compared: rejected | {} |\n\
         | Searches skipped: a budget refused a charge | {} |\n\
         | Searches compared with the prediction where a certificate, a root or the search's names have a predicted difference (PATH-022, PATH-023, PATH-027, PATH-036, PATH-037, PATH-039, PATH-044, PATH-045) | {} |\n\
         | of them, rssig's builder accepted | {} |\n\
         | Signers with a predicted difference, read as predicted (PATH-027, PATH-045) | {} |\n\
         | of them, rssig's builder accepted | {} |\n\
         | Signers compared | {} |\n\
         | Root sets compared | {} |\n\
         | Roots compared as loaded | {} |",
        total.accepted,
        total.rejected,
        total.skipped,
        total.predicted,
        total.predicted_accepted,
        total.predicted_signers,
        total.predicted_signers_accepted,
        total.signers,
        total.anchors,
        total.roots
    );
    let crls = outcomes.iter().fold((0, 0), |(admitted, rejected), o| {
        (admitted + o.crls.admitted, rejected + o.crls.rejected)
    });
    let _ = writeln!(
        out,
        "\n## CRL differential (CRL-T093)\n\n\
         webpki read every CRL rssig's own CRL reader read, on every row, \
         judged or not; any difference panics and fails the run. None is \
         skipped.\n\n\
         | | Count |\n| --- | ---: |\n\
         | CRL readings compared: admitted | {} |\n\
         | CRL readings compared: rejected | {} |",
        crls.0, crls.1
    );
    let _ = writeln!(
        out,
        "\n## Per section\n\n\
         Judged against PKITS's results; `Own reading` counts the rows judged \
         against this harness's own reading instead, and `With inputs` the rows \
         judged with the inputs the test sets.\n\n\
         | Section | Tests | Judged | Agree | Fail-open | Fail-closed | Other reason | Own reading | With inputs | Not judged |\n\
         | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for section in sections(outcomes) {
        let of: Vec<&Outcome> = outcomes
            .iter()
            .filter(|o| o.row.section() == section)
            .collect();
        let n = |class: Class| {
            of.iter()
                .filter(|o| o.class == class && conformance(o))
                .count()
        };
        let judged =
            n(Class::Agree) + n(Class::FailOpen) + n(Class::FailClosed) + n(Class::OtherReason);
        let own = of
            .iter()
            .filter(|o| judged_class(o.class) && o.row.local)
            .count();
        let inputs = of
            .iter()
            .filter(|o| judged_class(o.class) && o.row.scope() == Scope::Inputs)
            .count();
        let _ = writeln!(
            out,
            "| {section} | {} | {judged} | {} | {} | {} | {} | {own} | {inputs} | {} |",
            of.len(),
            n(Class::Agree),
            n(Class::FailOpen),
            n(Class::FailClosed),
            n(Class::OtherReason),
            n(Class::NotJudged),
        );
    }
    let _ = writeln!(
        out,
        "\n## Verdicts per section\n\n\
         Every judged row by its expected result and reason (PKITS's, or \
         this harness's reading where it says so) and by rssig's verdict, \
         with the layer that decided it: `path` when the trust step rejects \
         without revocation too, `revocation` when only the CRLs reject \
         it.\n\n\
         | Section | Expected | rssig | Decided by | Class | Tests |\n\
         | --- | --- | --- | --- | --- | ---: |"
    );
    let mut verdicts: BTreeMap<(usize, String, String, &str, Class), usize> = BTreeMap::new();
    let order = sections(outcomes);
    for outcome in outcomes.iter().filter(|o| o.row.scope() == Scope::Judged) {
        let section = order
            .iter()
            .position(|s| *s == outcome.row.section())
            .unwrap_or(0);
        let expected = expected_text(&outcome.row);
        let decided = match (&outcome.path, &outcome.rssig) {
            (_, Verdict::Accept) => "",
            (Verdict::Accept, _) => "revocation",
            _ => "path",
        };
        *verdicts
            .entry((
                section,
                expected,
                outcome.rssig.key().to_string(),
                decided,
                outcome.class,
            ))
            .or_default() += 1;
    }
    for ((section, expected, key, decided, class), tests) in &verdicts {
        let _ = writeln!(
            out,
            "| {} | {expected} | `{key}` | {decided} | {} | {tests} |",
            order[*section],
            class.name()
        );
    }
    let _ = writeln!(
        out,
        "\n## Not judged\n\n\
         Each row still ran through every layer under the path differential.\n\n\
         | Section | Why | Expected | rssig | Tests |\n| --- | --- | --- | --- | ---: |"
    );
    let mut unjudged: BTreeMap<(usize, Scope, String, String), usize> = BTreeMap::new();
    for outcome in outcomes.iter().filter(|o| o.class == Class::NotJudged) {
        let section = order
            .iter()
            .position(|s| *s == outcome.row.section())
            .unwrap_or(0);
        *unjudged
            .entry((
                section,
                outcome.row.scope(),
                outcome.row.pkits.clone(),
                outcome.rssig.key().to_string(),
            ))
            .or_default() += 1;
    }
    for ((section, scope, pkits, key), tests) in &unjudged {
        let _ = writeln!(
            out,
            "| {} | {} | `{}` | `{key}` | {tests} |",
            order[*section],
            scope.name().trim_start_matches("not judged: "),
            cell(pkits),
        );
    }
    for (class, title) in [
        (Class::FailOpen, "Fail-open"),
        (Class::FailClosed, "Fail-closed"),
        (Class::OtherReason, "Rejected for another reason"),
    ] {
        let _ = writeln!(
            out,
            "\n## {title}\n\n| Test | Name | PKITS | Builders | Trust step | With CRLs |\n\
             | --- | --- | --- | --- | --- | --- |"
        );
        for outcome in outcomes
            .iter()
            .filter(|o| o.class == class && conformance(o))
        {
            let expected = expected_text(&outcome.row);
            let _ = writeln!(
                out,
                "| `{}` | {} | {expected} | `{}` | `{}` | `{}` |",
                outcome.row.id,
                cell(&outcome.row.name),
                outcome.builders.key(),
                outcome.path.key(),
                outcome.rssig.key(),
            );
        }
    }
    for (title, text, of_scope) in [
        (
            "Against this harness's own reading",
            "The rows that differ from this harness's reading, where neither \
             PKITS nor a requirement it tests settles the result for rssig, and \
             are not counted in the lists above.",
            false,
        ),
        (
            "With the inputs the test sets",
            "The rows judged with the inputs the test sets, through the test-only \
             entry (rssig itself fixes them, PATH-027), that differ from PKITS, and \
             are not counted in the lists above.",
            true,
        ),
    ] {
        let _ = writeln!(
            out,
            "\n## {title}\n\n{text}\n\n\
             | Test | Name | Class | Expected | Builders | Trust step | With CRLs |\n\
             | --- | --- | --- | --- | --- | --- | --- |"
        );
        for outcome in outcomes.iter().filter(|o| {
            !conformance(o)
                && o.class != Class::Agree
                && (o.row.scope() == Scope::Inputs) == of_scope
        }) {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | `{}` | `{}` | `{}` |",
                outcome.row.id,
                cell(&outcome.row.name),
                outcome.class.name(),
                expected_text(&outcome.row),
                outcome.builders.key(),
                outcome.path.key(),
                outcome.rssig.key(),
            );
        }
    }
    let problems = run_problems(outcomes);
    let _ = writeln!(
        out,
        "\n## Run problems\n\n{} (each fails the run).",
        problems.len()
    );
    if !problems.is_empty() {
        out.push('\n');
        for problem in &problems {
            let _ = writeln!(out, "- {}", cell(problem));
        }
    }
    out
}

const USAGE: &str =
    "usage: rssig-pkits <corpus-dir> <output-dir> [--label <text>] [--triaged <file>]";

/// The command line.
#[derive(Debug, PartialEq)]
struct Args {
    corpus: String,
    out: String,
    label: Option<String>,
    triaged: Option<String>,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut positional = Vec::new();
    let (mut label, mut triaged) = (None, None);
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let slot = match arg.as_str() {
            "--label" => &mut label,
            "--triaged" => &mut triaged,
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            _ => {
                positional.push(arg.clone());
                continue;
            }
        };
        let value = rest.next().ok_or_else(|| format!("{arg} needs a value"))?;
        if slot.replace(value.clone()).is_some() {
            return Err(format!("{arg} given twice"));
        }
    }
    match <[String; 2]>::try_from(positional) {
        Ok([corpus, out]) => Ok(Args {
            corpus,
            out,
            label,
            triaged,
        }),
        Err(_) => Err("expected a corpus directory and an output directory".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = parse_args(&args).unwrap_or_else(|message| {
        eprintln!("rssig-pkits: {message}\n{USAGE}");
        std::process::exit(2);
    });
    match run(&args, EXPECTED) {
        Ok(fails) => std::process::exit(i32::from(fails)),
        Err(message) => {
            eprintln!("rssig-pkits: {message}");
            std::process::exit(2);
        }
    }
}

/// Run every row of `expected` against the corpus and write the report;
/// whether the run fails.
fn run(args: &Args, expected: &str) -> Result<bool, String> {
    let triage = match &args.triaged {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            Some(parse_triaged(&text).map_err(|e| format!("{path}: {e}"))?)
        }
        None => None,
    };
    let rows = parse_expected(expected).map_err(|e| format!("the table of tests: {e}"))?;
    // Panics are caught per layer; std's own hook still prints each one,
    // with its location, on stderr.
    let crosscheck_before = rssig_engine::revocation_crosscheck_counts();
    let outcomes: Vec<Outcome> = rows
        .iter()
        .map(|row| evaluate(&args.corpus, row, NOW))
        .collect();
    let crosscheck_problem = crosscheck_since(
        crosscheck_before,
        outcomes
            .iter()
            .any(|o| !o.row.crls.is_empty() && o.rssig == Verdict::Accept),
    );
    let fails = report(args, triage.as_ref(), &outcomes)?;
    match crosscheck_problem {
        Some(problem) => Err(problem),
        None => Ok(fails),
    }
}

/// CRL-T100: what the revocation cross-check compared over the run, printed
/// with the totals; the problem if it compared none (or found none it
/// cannot read by design, PATH-027 and PATH-045) though `with_crls`. The run takes a build with debug assertions
/// (`[profile.release]` in `Cargo.toml`), where the cross-check is compiled.
fn crosscheck_since(
    before: rssig_engine::RevocationCrosscheckCounts,
    with_crls: bool,
) -> Option<String> {
    let now = rssig_engine::revocation_crosscheck_counts();
    let delta = |field: fn(&rssig_engine::RevocationCrosscheckCounts) -> usize| {
        field(&now) - field(&before)
    };
    println!(
        "Revocation cross-check (CRL-T100): {} paths, {} certificates confirmed, {} predicted \
         (no nextUpdate), {} predicted (relative point), {} predicted (issuer encoding), {} predicted (removeFromCRL), {} predicted (issuer name spelling), {} predicted (scope name), {} predicted (another key, CRL-007), {} predicted (revoked after signing, TIME-015, TIME-017), {} paths with a certificate webpki cannot \
         read (PATH-027, PATH-045), {} ambiguous-key rejections webpki cannot show.",
        delta(|c| c.paths),
        delta(|c| c.confirmed),
        delta(|c| c.without_next_update),
        delta(|c| c.issuer_relative_point),
        delta(|c| c.issuer_encoding),
        delta(|c| c.remove_from_crl),
        delta(|c| c.issuer_name_spelling),
        delta(|c| c.scope_name),
        delta(|c| c.another_key),
        delta(|c| c.revoked_after_signing),
        delta(|c| c.unreadable_paths),
        delta(|c| c.unconfirmed_rejections),
    );
    (with_crls && delta(|c| c.paths) + delta(|c| c.unreadable_paths) == 0)
        .then(|| "the revocation cross-check (CRL-T100) compared no path".into())
}

/// Write the run's report and print its totals; whether the run fails.
fn report(args: &Args, triage: Option<&Triage>, outcomes: &[Outcome]) -> Result<bool, String> {
    let out = args.out.as_str();
    std::fs::create_dir_all(out).map_err(|e| format!("{out}: {e}"))?;
    let mut lines = String::new();
    for outcome in outcomes {
        lines.push_str(&results_line(outcome));
        lines.push('\n');
    }
    let results = format!("{out}/results.jsonl");
    std::fs::write(&results, lines).map_err(|e| format!("{results}: {e}"))?;
    let mut summary = summary(outcomes, args.label.as_deref().unwrap_or(&args.corpus));
    let problems = match (triage, &args.triaged) {
        (Some(triage), Some(list)) => {
            let problems = triage_problems(outcomes, triage);
            summary.push_str(&triage_report(list, triage.len(), &problems));
            problems
        }
        _ => Vec::new(),
    };
    let path = format!("{out}/summary.md");
    std::fs::write(&path, &summary).map_err(|e| format!("{path}: {e}"))?;
    // The totals, the differential and the per-section table, then every
    // problem, so a failing run's log names the tests.
    let totals = summary
        .split("\n## Verdicts per section")
        .next()
        .unwrap_or("");
    println!("{totals}");
    let run_problems = run_problems(outcomes);
    for problem in &run_problems {
        println!("run problem: {problem}");
    }
    if let Some(triage) = triage {
        println!(
            "Triage: {} tests listed, {} problems.",
            triage.len(),
            problems.len()
        );
        for problem in &problems {
            println!("triage problem: {problem}");
        }
    }
    println!("\nFull report: {path}\nPer test: {results}");
    Ok(!run_problems.is_empty() || !problems.is_empty())
}

#[cfg(test)]
mod tests;
