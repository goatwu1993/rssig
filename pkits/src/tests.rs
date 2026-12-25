//! Tests of the harness's own parsing, judging and triage. None needs the
//! PKITS corpus.
use super::*;
use rssig_engine::domain::{ErrorCode, Stage};

fn repository() -> String {
    format!("{}/..", env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &str) -> String {
    let path = format!("{}/{path}", repository());
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn table() -> Vec<Row> {
    parse_expected(EXPECTED).unwrap()
}

/// The table as PKITS has it: 249 rows over sections 4.1 to 4.16, of which
/// 215 are judged as rssig runs (206 against PKITS's results, 9 against this
/// harness's own reading) and 34 set inputs and are judged with them,
/// through the test-only entry (PATH-027).
#[test]
fn the_committed_table_holds_every_pkits_test() {
    let rows = table();
    assert_eq!(rows.len(), 249);
    let per_section = |section: &str| rows.iter().filter(|r| r.section() == section).count();
    let expected = [
        ("4.1", 6),
        ("4.2", 8),
        ("4.3", 11),
        ("4.4", 21),
        ("4.5", 8),
        ("4.6", 17),
        ("4.7", 5),
        ("4.8", 35),
        ("4.9", 8),
        ("4.10", 23),
        ("4.11", 11),
        ("4.12", 11),
        ("4.13", 38),
        ("4.14", 35),
        ("4.15", 10),
        ("4.16", 2),
    ];
    for (section, tests) in expected {
        assert_eq!(per_section(section), tests, "{section}");
    }
    let scoped = |scope: Scope| rows.iter().filter(|r| r.scope() == scope).count();
    assert_eq!(scoped(Scope::Judged), 215);
    let judged = |local: bool| {
        rows.iter()
            .filter(|r| r.scope() == Scope::Judged && r.local == local)
            .count()
    };
    assert_eq!((judged(false), judged(true)), (206, 9));
    assert_eq!(scoped(Scope::NotApplicable), 0);
    assert_eq!(scoped(Scope::Inputs), 34);
    // A result depends on a capability only in the sections whose text sets
    // the rule, and every capability rssig lacks is used; one it has
    // (policy processing) leaves no row lacking it.
    for (capability, has, sections) in CAPABILITIES {
        let used: Vec<&Row> = rows
            .iter()
            .filter(|r| r.lacking.iter().any(|c| c == capability))
            .collect();
        assert_eq!(used.is_empty(), *has, "{capability}");
        for row in used {
            assert!(
                covers(sections, row.section()),
                "{} depends on {capability}",
                row.id
            );
        }
    }
    // Every row of 4.9 to 4.12 is judged, as rssig runs or with its inputs,
    // against PKITS's result for an application that processes policies.
    for row in rows
        .iter()
        .filter(|r| matches!(r.section(), "4.9" | "4.10" | "4.11" | "4.12"))
    {
        assert_ne!(row.scope(), Scope::NotApplicable, "{}", row.id);
        assert!(row.lacking.is_empty(), "{}", row.id);
        assert!(
            matches!(row.reason.as_deref(), None | Some("policy")),
            "{}",
            row.id
        );
    }
    // Every test has the one trust anchor, and its CRL first when it has
    // any CRL.
    for row in &rows {
        assert_eq!(row.anchor, "TrustAnchorRootCertificate", "{}", row.id);
        assert!(
            row.crls.first().is_none_or(|c| c == "TrustAnchorRootCRL"),
            "{}",
            row.id
        );
    }
    // Every reason the harness knows is one the table uses, in a result
    // for rssig or for an application with a capability it lacks.
    let reasons: Vec<&str> = EXPECTED
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .flat_map(|l| l.split('\t').nth(2).unwrap_or("").split('|'))
        .collect();
    for (reason, ..) in REASONS {
        assert!(reasons.contains(reason), "{reason}");
    }
    // Only a policy section, or 4.8, sets an input.
    for row in rows.iter().filter(|r| r.inputs != "default") {
        assert!(
            matches!(row.section(), "4.8" | "4.10" | "4.12"),
            "{}",
            row.id
        );
    }
    // A row that sets an input is judged with it, and sets only the
    // policy inputs the test-only entry takes.
    for row in rows.iter().filter(|r| r.inputs != "default") {
        assert_eq!(row.scope(), Scope::Inputs, "{}", row.id);
        assert!(
            row.inputs
                .split(';')
                .all(|input| INPUTS.contains(&input.split('=').next().unwrap_or(""))),
            "{}",
            row.id
        );
        assert!(row.policy_inputs().is_some(), "{}", row.id);
    }
    // Section 4.8 for rssig, which processes policies: the rows whose
    // requireExplicitPolicy leaves no valid policy (4.8.4, 4.8.5, 4.8.7,
    // 4.8.8, 4.8.9 and 4.8.12, PKITS's result with policy processing) and
    // the items that set inputs that leave none are invalid, for `policy`.
    for row in rows.iter().filter(|r| r.section() == "4.8") {
        assert!(row.lacking.is_empty(), "{}", row.id);
        assert_eq!(row.valid, row.reason.is_none(), "{}", row.id);
        if !row.valid {
            assert_eq!(row.reason.as_deref(), Some("policy"), "{}", row.id);
        }
    }
    let invalid_by_default: Vec<&str> = rows
        .iter()
        .filter(|r| r.section() == "4.8" && r.inputs == "default" && !r.valid)
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(
        invalid_by_default,
        ["4.8.4", "4.8.5", "4.8.7", "4.8.8", "4.8.9", "4.8.12"]
    );
}

/// `pkits/corpus.sha256` pins every file the table names, so no test reads
/// a file whose digest `pkits/run.sh` did not check.
#[test]
fn every_file_the_table_names_has_a_pinned_digest() {
    let pinned = read("pkits/corpus.sha256");
    let mut files = std::collections::BTreeSet::new();
    for line in pinned.lines() {
        let (digest, file) = line.split_once("  ").expect("`<sha256>  <file>`");
        assert!(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "{line}"
        );
        let name = file
            .strip_prefix("certs/")
            .and_then(|f| f.strip_suffix(".crt"))
            .or_else(|| {
                file.strip_prefix("crls/")
                    .and_then(|f| f.strip_suffix(".crl"))
            })
            .unwrap_or_else(|| panic!("{file} is not certs/<name>.crt or crls/<name>.crl"));
        assert!(is_file_name(name), "{file}");
        assert!(files.insert(file.to_string()), "{file} twice");
    }
    // PKITS_data.zip 1.0.1 holds 405 certificates and 173 CRLs.
    assert_eq!(
        files.iter().filter(|f| f.starts_with("certs/")).count(),
        405
    );
    assert_eq!(files.iter().filter(|f| f.starts_with("crls/")).count(), 173);
    for row in table() {
        let certificates = std::iter::once(&row.anchor)
            .chain(&row.candidates)
            .chain(std::iter::once(&row.leaf));
        for name in certificates {
            assert!(files.contains(&format!("certs/{name}.crt")), "{name}");
        }
        for name in &row.crls {
            assert!(files.contains(&format!("crls/{name}.crl")), "{name}");
        }
    }
}

#[test]
fn a_row_parses_into_its_parts() {
    let rows = parse_expected(
        "# a comment\n\n\
         4.1.1\tvalid\t-\tdefault\tRoot,CA,EE\tRootCRL,CACRL\tValid Signatures Test1\n\
         4.8.1.2\tinvalid\tpolicy\tinitial-policy-set=NIST-test-policy-1;initial-explicit-policy\tRoot,EE\t\tSome Test\n",
    )
    .unwrap();
    assert_eq!(
        rows[0],
        Row {
            id: "4.1.1".into(),
            pkits: "valid".into(),
            lacking: Vec::new(),
            valid: true,
            reason: None,
            applies: true,
            local: false,
            inputs: "default".into(),
            anchor: "Root".into(),
            candidates: vec!["CA".into()],
            leaf: "EE".into(),
            crls: vec!["RootCRL".into(), "CACRL".into()],
            name: "Valid Signatures Test1".into(),
        }
    );
    assert_eq!(rows[0].section(), "4.1");
    assert_eq!(rows[0].scope(), Scope::Judged);
    assert_eq!(rows[1].id, "4.8.1.2");
    assert_eq!(rows[1].section(), "4.8");
    assert_eq!(rows[1].reason.as_deref(), Some("policy"));
    assert!(rows[1].candidates.is_empty() && rows[1].crls.is_empty());
    assert_eq!(rows[1].scope(), Scope::Inputs);
    assert_eq!(
        rows[1].policy_inputs(),
        Some(PolicyInputs {
            initial_policy_set: Some(vec!["2.16.840.1.101.3.2.1.48.1".into()]),
            explicit_policy: true,
            ..PolicyInputs::default()
        })
    );
    assert_eq!(rows[0].policy_inputs(), None);
}

/// A result PKITS makes depend on a capability is the one for rssig's
/// capabilities: with policy processing, which rssig has (PATH-027), and
/// without the others; an item that sets inputs is judged with them.
#[test]
fn a_conditional_result_resolves_to_the_one_for_rssigs_capabilities() {
    let row = |id: &str, expected: &str, reason: &str, inputs: &str| {
        parse_expected(&format!(
            "{id}\t{expected}\t{reason}\t{inputs}\tRoot,EE\t\tName\n"
        ))
        .unwrap()
        .remove(0)
    };
    // 4.8.4: invalid with policy processing, valid without.
    let policy = row(
        "4.8.4",
        "invalid|valid:policy-processing",
        "policy|-",
        "default",
    );
    assert!(!policy.valid && policy.applies);
    assert_eq!(policy.reason.as_deref(), Some("policy"));
    assert!(policy.lacking.is_empty());
    assert_eq!(policy.pkits, "invalid|valid:policy-processing");
    assert_eq!(policy.scope(), Scope::Judged);
    // 4.10.1.2: with its inputs.
    let mapped = row(
        "4.10.1.2",
        "invalid|invalid:policy-processing",
        "policy|unknown-critical-extension",
        "initial-policy-set=NIST-test-policy-2",
    );
    assert!(!mapped.valid);
    assert_eq!(mapped.reason.as_deref(), Some("policy"));
    assert_eq!(mapped.scope(), Scope::Inputs);
    // 4.13.27: two name forms; lacking either rejects, and since PATH-T074
    // rssig lacks only the first.
    let forms = row(
        "4.13.27",
        "valid|invalid:directory-name-constraints+rfc822-name-constraints",
        "-|name-constraints",
        "default",
    );
    assert_eq!(forms.lacking, ["directory-name-constraints"]);
    assert_eq!(forms.reason.as_deref(), Some("name-constraints"));
    // 4.15.5: not applicable without delta CRLs.
    let delta = row("4.15.5", "valid|n/a:delta-crls", "-|-", "default");
    assert!(!delta.applies && !delta.valid && delta.reason.is_none());
    assert_eq!(delta.scope(), Scope::NotApplicable);
    // Any input is judged with it; each reads as the test-only entry takes
    // it.
    for (inputs, expected) in [
        (
            "initial-explicit-policy",
            PolicyInputs {
                explicit_policy: true,
                ..PolicyInputs::default()
            },
        ),
        (
            "initial-policy-mapping-inhibit",
            PolicyInputs {
                policy_mapping_inhibit: true,
                ..PolicyInputs::default()
            },
        ),
        (
            "initial-inhibit-any-policy;initial-policy-set=NIST-test-policy-2,NIST-test-policy-6",
            PolicyInputs {
                any_policy_inhibit: true,
                initial_policy_set: Some(vec![
                    "2.16.840.1.101.3.2.1.48.2".into(),
                    "2.16.840.1.101.3.2.1.48.6".into(),
                ]),
                ..PolicyInputs::default()
            },
        ),
    ] {
        let row = row("4.8.1", "valid", "-", inputs);
        assert_eq!(row.scope(), Scope::Inputs, "{inputs}");
        assert_eq!(row.policy_inputs(), Some(expected), "{inputs}");
    }
    assert_eq!(row("4.8.1", "valid", "-", "default").scope(), Scope::Judged);
    // An input written otherwise is refused as the table is read, not run
    // as another.
    for inputs in [
        "initial-explicit-policy=1",
        "initial-policy-set",
        "initial-policy-set=NIST-test-policy-",
        "initial-policy-set=other-policy-1",
        "initial-policy-set=NIST-test-policy-01",
        "initial-policy-set=NIST-test-policy-1;initial-policy-set=NIST-test-policy-2",
        "initial-explicit-policy;initial-explicit-policy",
        "initial-policy-mapping-inhibit;initial-policy-mapping-inhibit",
        "initial-inhibit-any-policy;initial-inhibit-any-policy",
        "initial-policy-set=NIST-test-policy-+1",
        "initial-policy-set=NIST-test-policy-99999999999999999999",
        "initial-inhibit-any",
        "initial-explicit-policy;",
    ] {
        assert!(
            parse_expected(&format!("4.8.1\tvalid\t-\t{inputs}\tRoot,EE\t\tName\n")).is_err(),
            "{inputs}"
        );
    }
}

/// The conditional form is read exactly.
#[test]
fn a_malformed_conditional_result_is_refused() {
    for (expected, reason, problem) in [
        ("valid|invalid", "-|name-constraints", "after a colon"),
        (
            "valid|invalid:no-such-capability",
            "-|name-constraints",
            "unknown capability",
        ),
        (
            "valid|invalid:delta-crls+",
            "-|name-constraints",
            "unknown capability",
        ),
        ("valid|invalid:delta-crls", "-", "a reason for each branch"),
        ("valid|invalid:delta-crls", "-|-", "does not fit"),
        (
            "valid|invalid:delta-crls",
            "policy|name-constraints",
            "does not fit",
        ),
        ("valid|valid:delta-crls", "-|-", "branches are the same"),
        ("n/a|valid:delta-crls", "-|-", "may be `n/a`"),
        ("n/a", "-", "may be `n/a`"),
        (
            "valid|maybe:delta-crls",
            "-|-",
            "not `valid`, `invalid` or `n/a`",
        ),
    ] {
        let line = format!("4.15.2\t{expected}\t{reason}\tdefault\tRoot,EE\t\tName\n");
        let error = parse_expected(&line).unwrap_err();
        assert!(error.contains(problem), "{expected} {reason}: {error}");
    }
}

/// The review of PR #166: a path of 4.9 to 4.12 that both builders start to
/// accept fails the gate. 4.9.3 is invalid in PKITS: its requireExplicitPolicy
/// leaves no valid policy (PATH-027).
#[test]
fn an_accepted_path_with_a_critical_policy_extension_fails_the_gate() {
    let row = table().into_iter().find(|r| r.id == "4.9.3").unwrap();
    assert_eq!(row.scope(), Scope::Judged);
    let accept = Verdict::Accept;
    assert_eq!(classify(&row, [&accept, &accept, &accept]), Class::FailOpen);
    let outcome = Outcome {
        builders: accept.clone(),
        path: accept.clone(),
        rssig: accept.clone(),
        class: Class::FailOpen,
        compared: Compared {
            accepted: 3,
            rejected: 0,
            skipped: 0,
            predicted: 0,
            predicted_accepted: 0,
            predicted_signers: 0,
            predicted_signers_accepted: 0,
            signers: 3,
            anchors: 3,
            roots: 1,
        },
        crls: Default::default(),
        problem: None,
        row,
    };
    // The committed list allows no acceptance of 4.9.3: checked against it,
    // the outcome is a problem, which fails the run. (Its other lines are
    // problems here only because this run holds no other row.)
    let triage = parse_triaged(&read("pkits/triaged.txt")).unwrap();
    assert!(!triage.contains_key("4.9.3"));
    let problems = triage_problems(&[outcome], &triage);
    let ours: Vec<&String> = problems
        .iter()
        .filter(|p| p.starts_with("`4.9.3`"))
        .collect();
    assert_eq!(
        ours,
        ["`4.9.3`: is `fail-open` (rssig: `accepted`) and is not triaged"]
    );
}

#[test]
fn a_malformed_row_is_refused_with_its_line() {
    let good = "4.2.1\tvalid\t-\tdefault\tRoot,EE\tRootCRL\tName";
    assert!(parse_expected(good).is_ok());
    for (line, problem) in [
        ("4.1.1\tvalid\t-\tdefault\tRoot,EE\tRootCRL", "seven"),
        (
            "4.1.1\tvalid\t-\tdefault\tRoot,EE\tRootCRL\tName\tmore",
            "seven",
        ),
        ("5.1.1\tvalid\t-\tdefault\tRoot,EE\t\tName", "ID"),
        ("4.1\tvalid\t-\tdefault\tRoot,EE\t\tName", "ID"),
        ("4.1.01\tvalid\t-\tdefault\tRoot,EE\t\tName", "ID"),
        ("4.1.1.1.1\tvalid\t-\tdefault\tRoot,EE\t\tName", "ID"),
        (
            "4.1.1\tgood\t-\tdefault\tRoot,EE\t\tName",
            "expected result",
        ),
        ("4.1.1\tvalid\tpolicy\tdefault\tRoot,EE\t\tName", "reason"),
        ("4.1.1\tinvalid\t-\tdefault\tRoot,EE\t\tName", "reason"),
        (
            "4.1.1\tinvalid\tunheard-of\tdefault\tRoot,EE\t\tName",
            "reason",
        ),
        ("4.1.1\tvalid\t-\tsome-input\tRoot,EE\t\tName", "inputs"),
        ("4.1.1\tvalid\t-\t\tRoot,EE\t\tName", "inputs"),
        ("4.1.1\tvalid\t-\tdefault\tRoot\t\tName", "trust anchor"),
        ("4.1.1\tvalid\t-\tdefault\t\t\tName", "trust anchor"),
        ("4.1.1\tvalid\t-\tdefault\tRoot,../EE\t\tName", "file name"),
        (
            "4.1.1\tvalid\t-\tdefault\tRoot,EE\tsub/CRL\tName",
            "file name",
        ),
        ("4.1.1\tvalid\t-\tdefault\tRoot,,EE\t\tName", "file name"),
        ("4.1.1\tvalid\t-\tdefault\tRoot,EE\t\t", "name"),
    ] {
        let error = parse_expected(&format!("{good}\n{line}\n")).unwrap_err();
        // The first line is the good one, or, for a repeat, the second.
        assert!(
            error.starts_with("line 2: ") && error.contains(problem),
            "{line:?}: {error}"
        );
    }
    let error = parse_expected(&format!("{good}\n{good}\n")).unwrap_err();
    assert_eq!(error, "line 2: the ID is listed twice");
    assert_eq!(parse_expected("# nothing\n").unwrap_err(), "no test");
}

#[test]
fn a_rejection_is_named_by_its_code_and_reason() {
    let chain = |message: &str| {
        VerificationError::new(
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            message,
        )
    };
    // The builder's failure, when the builder reports it (LIB-T021): by
    // `details.failure`, never by the words of the message.
    assert_eq!(
        error_key(
            &chain("certificate chain validation failed: a certificate's name violates a name constraint")
                .detail("failure", "name_constraint_violation")
        ),
        "certificate_chain_invalid:name_constraint_violation"
    );
    // `details.reason` wins.
    assert_eq!(
        error_key(
            &chain("certificate chain validation failed: a certificate is not valid DER")
                .detail("failure", "bad_der")
                .detail("reason", "some_reason")
        ),
        "certificate_chain_invalid:some_reason"
    );
    // A failure is named only under `certificate_chain_invalid`; its message
    // names nothing.
    assert_eq!(
        error_key(&chain(
            "certificate chain validation failed: a certificate is not valid DER"
        )),
        "certificate_chain_invalid"
    );
    assert_eq!(
        error_key(
            &VerificationError::new(
                ErrorCode::InvalidEku,
                Stage::CertificateChain,
                "certificate chain validation failed: a certificate's extKeyUsage lists no purpose",
            )
            .detail("failure", "empty_eku_extension")
        ),
        "invalid_eku"
    );
    // `invalid_key_usage` is three rules, told apart by the stage.
    for (stage, key) in [
        (Stage::Certificate, "invalid_key_usage:certificate"),
        (
            Stage::CertificateChain,
            "invalid_key_usage:certificate_chain",
        ),
        (Stage::Revocation, "invalid_key_usage:revocation"),
    ] {
        let error = VerificationError::new(ErrorCode::InvalidKeyUsage, stage, "lacks a usage");
        assert_eq!(error_key(&error), key);
    }
    // A signer neither builder reads is untyped: its words say which.
    for (words, key) in [
        (
            "trailing data after a certificate's extensions",
            "certificate_chain_invalid:trailing_data",
        ),
        (
            "a certificate is not valid DER",
            "certificate_chain_invalid:bad_der",
        ),
        (
            "a certificate has a time that is not valid",
            "certificate_chain_invalid",
        ),
    ] {
        assert_eq!(
            error_key(&chain(&format!("invalid signer certificate: {words}"))),
            key
        );
    }
    assert_eq!(
        error_key(&VerificationError::new(
            ErrorCode::UntrustedRoot,
            Stage::CertificateChain,
            "certificate chain validation failed: no issuer chains the signer certificate to a configured trust anchor",
        )),
        "untrusted_root"
    );
    assert_eq!(
        error_key(
            &VerificationError::new(ErrorCode::InvalidCrl, Stage::Revocation, "unusable")
                .detail("reason", "delta_crl")
        ),
        "invalid_crl:delta_crl"
    );
}

/// Whether a rejection comes before any search is read from the error: a
/// check of the signer alone has the stage `certificate`, and a signer
/// neither builder reads has its own message.
#[test]
fn a_rejection_knows_whether_it_followed_a_search() {
    let before = |error: &VerificationError| {
        matches!(
            rejection(error),
            Verdict::Reject {
                before_search: true,
                ..
            }
        )
    };
    let chain = |message: &str| {
        VerificationError::new(
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            message,
        )
    };
    assert!(!before(&chain(
        "certificate chain validation failed: no issuer chains the signer certificate to a configured trust anchor"
    )));
    assert!(before(&chain(
        "invalid signer certificate: a certificate is not valid DER"
    )));
    assert!(before(&VerificationError::new(
        ErrorCode::InvalidKeyUsage,
        Stage::Certificate,
        "signer KeyUsage lacks digitalSignature",
    )));
    // An extension defect may be the signer's own.
    assert!(before(
        &chain("certificate extension 1.2.3 is critical and rssig does not process it")
            .detail("reason", "unknown_critical_extension")
            .detail("extension", "1.2.3")
    ));
    assert!(!before(&VerificationError::new(
        ErrorCode::RevocationUnknown,
        Stage::Revocation,
        "no usable CRL",
    )));
}

/// A row of the committed table.
fn committed(id: &str) -> Row {
    table()
        .into_iter()
        .find(|r| r.id == id)
        .unwrap_or_else(|| panic!("{id} is not in the table"))
}

/// A row built for a test. One that names a row of the committed table must
/// agree with it on what rssig is expected to do, so that no test passes on
/// a row that behaves otherwise in the real table; a row PKITS has no such
/// result for is named `4.99.N`, which no test of PKITS has.
fn row(id: &str, reason: Option<&str>) -> Row {
    if let Some(committed) = table().into_iter().find(|r| r.id == id) {
        assert!(
            committed.valid == reason.is_none()
                && committed.reason.as_deref() == reason
                && committed.lacking.is_empty()
                && committed.applies
                && !committed.local
                && committed.inputs == "default",
            "the test row {id} differs from the committed one: use `committed(\"{id}\")`, \
             or an ID of 4.99"
        );
    }
    Row {
        id: id.into(),
        pkits: if reason.is_none() { "valid" } else { "invalid" }.into(),
        lacking: Vec::new(),
        valid: reason.is_none(),
        reason: reason.map(str::to_string),
        applies: true,
        local: false,
        inputs: "default".into(),
        anchor: "Root".into(),
        candidates: Vec::new(),
        leaf: "EE".into(),
        crls: Vec::new(),
        name: "A Test".into(),
    }
}

fn rejects(key: &str) -> Verdict {
    Verdict::Reject {
        key: key.into(),
        message: "why".into(),
        before_search: false,
    }
}

#[test]
fn a_verdict_is_judged_against_the_expected_result_and_its_reason() {
    // A rejection the CRLs alone decide: the trust step without them accepts.
    let judge =
        |row: &Row, rssig: &Verdict| classify(row, [&Verdict::Accept, &Verdict::Accept, rssig]);
    // A rejection the path rules decide: both trust steps reject alike.
    let judge_path = |row: &Row, rssig: &Verdict| classify(row, [&Verdict::Accept, rssig, rssig]);
    let valid = row("4.1.1", None);
    assert_eq!(judge(&valid, &Verdict::Accept), Class::Agree);
    assert_eq!(judge(&valid, &rejects("untrusted_root")), Class::FailClosed);
    let revoked = row("4.4.2", Some("revoked"));
    assert_eq!(judge(&revoked, &Verdict::Accept), Class::FailOpen);
    assert_eq!(
        judge(&revoked, &rejects("certificate_revoked")),
        Class::Agree
    );
    // Rejected, but not for the reason PKITS names.
    assert_eq!(
        judge(&revoked, &rejects("revocation_unknown")),
        Class::OtherReason
    );
    // No rejection of rssig's is policy processing.
    let policy = row("4.99.1", Some("policy"));
    assert_eq!(
        judge(
            &policy,
            &rejects("certificate_chain_invalid:CaUsedAsEndEntity")
        ),
        Class::OtherReason
    );
    // The layer counts: one code may be two rules. A CA without
    // keyCertSign is rejected by the path rules, one without cRLSign by the
    // revocation check, both as `invalid_key_usage`.
    let key_usage = row("4.7.1", Some("key-usage"));
    let crl_sign = row("4.7.4", Some("crl-sign"));
    let rejected = rejects("invalid_key_usage:certificate_chain");
    let by_crl = rejects("invalid_key_usage:revocation");
    assert_eq!(judge_path(&key_usage, &rejected), Class::Agree);
    assert_eq!(judge(&key_usage, &rejected), Class::OtherReason);
    assert_eq!(judge(&crl_sign, &by_crl), Class::Agree);
    assert_eq!(judge_path(&crl_sign, &by_crl), Class::OtherReason);
    // The signer's own digitalSignature is neither rule.
    let signer = rejects("invalid_key_usage:certificate");
    assert_eq!(judge_path(&key_usage, &signer), Class::OtherReason);
    assert_eq!(judge(&crl_sign, &signer), Class::OtherReason);
    assert_eq!(judge_path(&key_usage, &by_crl), Class::OtherReason);
    // The path rules must reject for the reason itself: a path they reject
    // for another rule, which the CRLs then reject for this one, is no
    // agreement.
    assert_eq!(
        classify(
            &key_usage,
            [
                &Verdict::Accept,
                &rejects("certificate_chain_invalid:InvalidSignatureForPublicKey"),
                &rejected
            ]
        ),
        Class::OtherReason
    );
    // A CRL that does not cover the certificate: no usable CRL, or a CRL
    // scoped to a point for a certificate that lists none (CRL-009), for an
    // application that processes every distribution point and CRL form.
    let scope = row("4.99.2", Some("crl-scope"));
    for key in ["revocation_unknown", "invalid_crl:distribution_point_scope"] {
        assert_eq!(judge(&scope, &rejects(key)), Class::Agree, "{key}");
    }
    assert_eq!(
        judge(&scope, &rejects("invalid_crl:indirect_crl")),
        Class::OtherReason
    );
    // A revocation the path rules report is not the CRL's.
    assert_eq!(
        judge_path(&revoked, &rejects("certificate_revoked")),
        Class::OtherReason
    );
    let expired = row("4.2.5", Some("expired"));
    assert_eq!(
        judge_path(&expired, &rejects("certificate_expired")),
        Class::Agree
    );
    assert_eq!(
        judge(&expired, &rejects("certificate_expired")),
        Class::OtherReason
    );
    // Only the trust step with CRLs is rssig's verdict.
    assert_eq!(
        classify(&valid, [&rejects("x"), &rejects("y"), &Verdict::Accept]),
        Class::Agree
    );
    // A row outside what is judged has no class but that, whatever rssig
    // says.
    let not_applicable = |id: &str| Row {
        applies: false,
        valid: false,
        ..row(id, None)
    };
    for unjudged in [not_applicable("4.99.3"), not_applicable("4.99.4")] {
        assert_eq!(judge(&unjudged, &Verdict::Accept), Class::NotJudged);
        assert_eq!(judge(&unjudged, &rejects("x")), Class::NotJudged);
    }
    // A row with inputs is judged, with them.
    let inputs = committed("4.8.1.1");
    assert_eq!(inputs.scope(), Scope::Inputs);
    assert_eq!(judge(&inputs, &rejects("x")), Class::FailClosed);
}

/// A panic in any layer is the row's class, judged or not, and a panic of
/// the path differential is a difference between the builders.
#[test]
fn a_panic_is_never_a_verdict() {
    let difference = Verdict::Panic(format!(
        "{DIFFERENCE}: webpki differs from rssig's builder: it accepts, rssig's builder fails"
    ));
    let other = Verdict::Panic("index out of bounds".into());
    let accept = Verdict::Accept;
    for row in [
        row("4.1.1", None),
        committed("4.9.1"),
        row("4.4.2", Some("revoked")),
    ] {
        for at in 0..3 {
            let mut verdicts = [&accept; 3];
            verdicts[at] = &difference;
            assert_eq!(classify(&row, verdicts), Class::Difference);
            verdicts[at] = &other;
            assert_eq!(classify(&row, verdicts), Class::Panic);
        }
    }
    let outcome = |class: Class, rssig: Verdict| Outcome {
        row: row("4.1.1", None),
        builders: Verdict::Accept,
        path: Verdict::Accept,
        rssig,
        class,
        compared: Compared::default(),
        crls: Default::default(),
        problem: None,
    };
    let problems = run_problems(&[
        outcome(Class::Agree, Verdict::Accept),
        outcome(Class::Difference, difference),
        outcome(Class::Panic, other),
    ]);
    assert_eq!(problems.len(), 2);
    assert!(problems[0].starts_with("`4.1.1`: the two builders differ: PATH-T028"));
    assert_eq!(problems[1], "`4.1.1`: panic: index out of bounds");
}

/// The marker the harness reads a difference by is the one the path
/// differential panics with.
#[test]
fn the_differential_panics_with_the_message_the_harness_looks_for() {
    let source = read("engine/src/trust/differential.rs");
    assert!(source.contains(&format!("const DIFFERENCE: &str = \"{DIFFERENCE}: ")));
}

/// `error_key` reads a builder's failure from `details.failure`, which both
/// builders' reports write, and a signer neither reads, which has none, from
/// its words: the strings here are the ones there.
#[test]
fn the_builders_failure_is_read_from_the_details_the_engine_writes() {
    let source = read("engine/src/trust/rssig_path/error.rs");
    assert!(source.contains("\"failure\": self.failure()"));
    let source = read("engine/src/trust/webpki_path.rs");
    assert!(source.contains("json!({ \"failure\": name })"));
    // A signer neither builder reads has the same words from both.
    for file in [
        "engine/src/trust/webpki_path.rs",
        "engine/src/trust/rssig_path/error.rs",
    ] {
        assert!(
            read(file).contains(&format!("anyhow::anyhow!(\"{SIGNER_MESSAGE}{{}}\"")),
            "{file}"
        );
    }
    let source = read("engine/src/trust/rssig_path/error.rs");
    assert!(source.contains("\"a certificate is not valid DER\""));
    assert!(source.contains("\"trailing data after {}\""));
}

/// The proof that a run ran with the path differential: a search that was
/// not compared is a problem, which fails the run.
#[test]
fn a_search_the_differential_did_not_compare_is_a_problem() {
    let compared = |accepted, rejected| Compared {
        accepted,
        rejected,
        skipped: 0,
        predicted: 0,
        predicted_accepted: 0,
        predicted_signers: 0,
        predicted_signers_accepted: 0,
        signers: 1,
        anchors: 1,
        roots: 1,
    };
    let sum = |layers: [(&Verdict, Compared); 3]| {
        let mut total = Compared::default();
        for (_, compared) in layers {
            total.add(compared);
        }
        total
    };
    let accept = Verdict::Accept;
    let reject = rejects("untrusted_root");
    let early = Verdict::Reject {
        key: "invalid_certificate".into(),
        message: "why".into(),
        before_search: true,
    };
    // Every layer accepted and compared an accepted search.
    let layers = [(&accept, compared(1, 0)); 3];
    assert_eq!(
        uncompared(Some(PathsCompared::Accepted), layers, sum(layers)),
        None
    );
    // Every layer rejected after a search of its own.
    let layers = [(&reject, compared(0, 1)); 3];
    assert_eq!(
        uncompared(Some(PathsCompared::Rejected), layers, sum(layers)),
        None
    );
    // A layer that accepted without a compared accepted search.
    for at in 0..3 {
        let mut layers = [(&accept, compared(1, 0)); 3];
        layers[at].1 = compared(0, 1);
        let problem = uncompared(Some(PathsCompared::Accepted), layers, sum(layers)).unwrap();
        assert!(problem.contains("compared no accepted search"), "{problem}");
    }
    // A predicted search, a predicted signer's included (PATH-027), is a
    // compared one; it is an accepted one only if rssig's builder accepted
    // in it, and a signer with a predicted difference, which has no search,
    // only if rssig's builder accepted its search.
    let predicted = Compared {
        predicted: 1,
        ..compared(0, 0)
    };
    let accepted_predicted = Compared {
        predicted_accepted: 1,
        ..predicted
    };
    let signer = Compared {
        predicted_signers: 1,
        ..compared(0, 0)
    };
    let accepted_signer = Compared {
        predicted_signers_accepted: 1,
        ..signer
    };
    for counts in [accepted_predicted, accepted_signer] {
        for verdict in [&accept, &reject] {
            let layers = [(verdict, counts); 3];
            assert_eq!(
                uncompared(Some(PathsCompared::Predicted), layers, sum(layers)),
                None
            );
        }
    }
    for counts in [predicted, signer] {
        let layers = [(&accept, counts); 3];
        let problem = uncompared(Some(PathsCompared::Predicted), layers, sum(layers)).unwrap();
        assert!(problem.contains("compared no accepted search"), "{problem}");
        let layers = [(&reject, counts); 3];
        assert_eq!(
            uncompared(Some(PathsCompared::Predicted), layers, sum(layers)),
            None
        );
    }
    // The builders compared no search.
    let layers = [(&reject, Compared::default()); 3];
    assert_eq!(
        uncompared(Some(PathsCompared::Rejected), layers, sum(layers)).unwrap(),
        "the path differential compared no search of the builders"
    );
    // Unless neither builder read the signer: then no layer searches.
    let layers = [(&early, Compared::default()); 3];
    assert_eq!(
        uncompared(Some(PathsCompared::Readings), layers, sum(layers)),
        None
    );
    // A trust step that rejected after a search the differential did not
    // compare, whatever the differential counted for it.
    for at in 1..3 {
        for counted in [Compared::default(), compared(0, 0)] {
            let mut layers = [(&reject, compared(0, 1)); 3];
            layers[at].1 = counted;
            let problem = uncompared(Some(PathsCompared::Rejected), layers, sum(layers)).unwrap();
            assert!(
                problem.ends_with(
                    "rejected the path after a search and the path differential compared none"
                ),
                "{problem}"
            );
            // A step that rejected before any search, with no signer
            // given to the builders, has none to compare.
            layers[at] = (&early, Compared::default());
            assert_eq!(
                uncompared(Some(PathsCompared::Rejected), layers, sum(layers)),
                None
            );
        }
    }
    // A trust step whose signer the differential compared, and no search
    // after it, though its rejection reads as one before the search.
    let read_only = Compared {
        signers: 1,
        ..Compared::default()
    };
    let mut layers = [(&reject, compared(0, 1)); 3];
    layers[2] = (&early, read_only);
    let problem = uncompared(Some(PathsCompared::Rejected), layers, sum(layers)).unwrap();
    assert!(
        problem
            .ends_with("gave the builders its signer and the path differential compared no search"),
        "{problem}"
    );
    // Unless neither builder reads that signer.
    let unread = Verdict::Reject {
        key: "certificate_chain_invalid".into(),
        message: "invalid signer certificate: a certificate is not valid DER".into(),
        before_search: true,
    };
    layers[2].0 = &unread;
    assert_eq!(
        uncompared(Some(PathsCompared::Rejected), layers, sum(layers)),
        None
    );
    // A skipped search, as the differential counts it or as the builders'
    // comparison returns it.
    let mut skipped = [(&reject, compared(0, 1)); 3];
    skipped[1].1.skipped = 1;
    assert_eq!(
        uncompared(Some(PathsCompared::Rejected), skipped, sum(skipped)).unwrap(),
        "the path differential skipped 1 search(es)"
    );
    let layers = [(&reject, compared(0, 1)); 3];
    assert_eq!(
        uncompared(Some(PathsCompared::Skipped), layers, sum(layers)).unwrap(),
        "the builders' search was not compared"
    );
}

#[test]
fn the_triaged_list_parses_classes_verdicts_and_references() {
    let triage = parse_triaged(
        "# a comment\n\
         4.8.4 fail-open accepted PATH-006,PATH-T039 # why\n\n\
         4.1.4 fail-closed certificate_chain_invalid:unsupported_signature_algorithm ALG-T002\n\
         4.4.20 other-reason revocation_unknown CRL-042\n\
         4.1.5 fail-closed untrusted_root P7S-T001,P7S-001\n",
    )
    .unwrap();
    assert_eq!(triage.len(), 4);
    assert_eq!(triage["4.1.5"].references, ["P7S-T001", "P7S-001"]);
    assert_eq!(
        triage["4.8.4"],
        Triaged {
            class: Class::FailOpen,
            key: "accepted".into(),
            references: vec!["PATH-006".into(), "PATH-T039".into()],
        }
    );
    assert_eq!(triage["4.4.20"].class, Class::OtherReason);
    for (text, problem) in [
        ("4.8.4 fail-open accepted", "expected"),
        ("4.8.4 fail-open accepted PATH-006 more", "expected"),
        ("limbo::case fail-open accepted PATH-006", "not a test ID"),
        ("4.8.4 agree accepted PATH-006", "class agree"),
        ("4.8.4 fail-open untrusted_root PATH-006", "`accepted`"),
        ("4.8.4 fail-closed accepted PATH-006", "`accepted`"),
        ("4.8.4 other-reason accepted PATH-006", "`accepted`"),
        ("4.8.4 fail-open accepted PATH-6", "not a decision entry"),
        ("4.8.4 fail-open accepted path-006", "not a decision entry"),
        ("4.8.4 fail-open accepted PATH-006,", "not a decision entry"),
        (
            "4.8.4 fail-open accepted docs/path.md",
            "not a decision entry",
        ),
        (
            "4.8.4 fail-open accepted PATH-T0391",
            "not a decision entry",
        ),
        ("4.8.4 fail-open accepted 7ZIP-001", "not a decision entry"),
        ("4.8.4 fail-open accepted -001", "not a decision entry"),
        (
            "4.8.4 fail-open accepted PATH-006\n4.8.4 fail-open accepted PATH-006",
            "listed twice",
        ),
    ] {
        let error = parse_triaged(text).unwrap_err();
        assert!(error.contains(problem), "{text:?}: {error}");
    }
}

fn outcome(id: &str, reason: Option<&str>, rssig: Verdict) -> Outcome {
    let row = row(id, reason);
    let class = classify(&row, [&Verdict::Accept, &Verdict::Accept, &rssig]);
    Outcome {
        row,
        builders: Verdict::Accept,
        path: Verdict::Accept,
        rssig,
        class,
        compared: Compared::default(),
        crls: Default::default(),
        problem: None,
    }
}

/// The list is exact in both directions, down to the class and rssig's
/// verdict.
#[test]
fn every_disagreement_with_the_triaged_list_is_a_problem() {
    let outcomes = [
        outcome("4.1.1", None, Verdict::Accept),
        outcome("4.1.4", None, rejects("untrusted_root")),
        outcome("4.4.2", Some("revoked"), Verdict::Accept),
        outcome("4.4.3", Some("revoked"), rejects("revocation_unknown")),
        {
            let mut unjudged = outcome("4.99.5", None, Verdict::Accept);
            unjudged.row.applies = false;
            unjudged.class = classify(
                &unjudged.row,
                [&Verdict::Accept, &Verdict::Accept, &Verdict::Accept],
            );
            assert_eq!(unjudged.class, Class::NotJudged);
            unjudged
        },
    ];
    let exact = "4.1.4 fail-closed untrusted_root PATH-002\n\
                 4.4.2 fail-open accepted CRL-001\n\
                 4.4.3 other-reason revocation_unknown CRL-001\n";
    assert_eq!(
        triage_problems(&outcomes, &parse_triaged(exact).unwrap()),
        Vec::<String>::new()
    );
    // Nothing listed: each disagreement is named, and nothing else.
    assert_eq!(
        triage_problems(&outcomes, &Triage::new()),
        [
            "`4.1.4`: is `fail-closed` (rssig: `untrusted_root`) and is not triaged",
            "`4.4.2`: is `fail-open` (rssig: `accepted`) and is not triaged",
            "`4.4.3`: is `other-reason` (rssig: `revocation_unknown`) and is not triaged",
        ]
    );
    // A line for a test that agrees, is not judged, or is not in the table.
    let stale = format!(
        "{exact}4.1.1 fail-closed untrusted_root PATH-002\n\
         4.99.5 fail-open accepted PATH-006\n\
         4.16.9 fail-open accepted PATH-006\n"
    );
    assert_eq!(
        triage_problems(&outcomes, &parse_triaged(&stale).unwrap()),
        [
            "`4.1.1`: listed `fail-closed untrusted_root` but is now `agree`: remove it from \
             the list and from docs/pkits.md",
            "`4.16.9`: listed `fail-open accepted` but is not in the table",
            "`4.99.5`: listed `fail-open accepted` but is now `not-judged`: remove it from the \
             list and from docs/pkits.md",
        ]
    );
    // A listed test with no verdict (a missing file, a panic, a difference
    // between the builders) is the run's problem, not a stale line.
    for class in [Class::Unread, Class::Panic, Class::Difference] {
        let mut broken = outcomes.clone();
        broken[1].class = class;
        assert_eq!(
            triage_problems(&broken, &parse_triaged(exact).unwrap()),
            Vec::<String>::new(),
            "{class:?}"
        );
    }
    // Another verdict, or another class, than the one triaged.
    let moved = "4.1.4 fail-closed certificate_expired PATH-002\n\
                 4.4.2 fail-open accepted CRL-001\n\
                 4.4.3 fail-closed revocation_unknown CRL-001\n";
    assert_eq!(
        triage_problems(&outcomes, &parse_triaged(moved).unwrap()),
        [
            "`4.1.4`: listed `fail-closed certificate_expired` but is `fail-closed \
             untrusted_root`",
            "`4.4.3`: listed `fail-closed revocation_unknown` but is `other-reason \
             revocation_unknown`",
        ]
    );
}

/// The committed list names real tests of the table, and every reference
/// is a decision entry with a heading under docs/ or an open task in
/// TODO.md.
#[test]
fn the_triaged_list_names_tests_entries_and_tasks_that_exist() {
    let triage = parse_triaged(&read("pkits/triaged.txt")).unwrap();
    assert!(!triage.is_empty());
    let rows = table();
    let todo = read("TODO.md");
    let docs: String = std::fs::read_dir(format!("{}/docs", repository()))
        .unwrap()
        .filter_map(|entry| {
            let path = entry.unwrap().path();
            (path.extension()? == "md").then(|| std::fs::read_to_string(path).unwrap())
        })
        .collect();
    for (id, triaged) in &triage {
        let row = rows
            .iter()
            .find(|row| row.id == *id)
            .unwrap_or_else(|| panic!("{id} is not in the table"));
        assert_ne!(row.scope(), Scope::NotApplicable, "{id}");
        assert_eq!(
            row.valid,
            triaged.class == Class::FailClosed,
            "{id}: only a valid path fails closed"
        );
        for reference in &triaged.references {
            let exists = if reference.contains("-T") {
                todo.contains(&format!("- [ ] **{reference}** "))
            } else {
                docs.contains(&format!("\n### {reference}: "))
            };
            assert!(exists, "{id}: {reference} is no open task and no entry");
        }
    }
}

/// docs/pkits.md triages every line of the list, and nothing else: each row
/// of its three tables against PKITS's results is `| test | rssig's verdict |
/// references | why |`, and each of its table against this harness's own
/// reading is `| test | class | rssig's verdict | references | why |`.
#[test]
fn the_triaged_list_matches_the_documented_triage() {
    let triage = parse_triaged(&read("pkits/triaged.txt")).unwrap();
    let doc = read("docs/pkits.md");
    let mut documented = Triage::new();
    let rows_of = |heading: &str| -> Vec<String> {
        let table = doc
            .split(heading)
            .nth(1)
            .and_then(|rest| rest.split("\n## ").next())
            .and_then(|rest| rest.split("\n### ").next())
            .unwrap_or_else(|| panic!("docs/pkits.md has no {heading:?} section"));
        table
            .lines()
            .filter(|l| l.starts_with("| `4."))
            .map(str::to_string)
            .collect()
    };
    // The rows of the harness's own reading, with their class in a column
    // of their own.
    let local: BTreeMap<String, Triaged> = rows_of("\n### Against this harness's own reading\n")
        .iter()
        .flat_map(|row| {
            let cells: Vec<&str> = row.split(" | ").collect();
            assert!(cells.len() >= 5, "{row}");
            let class = match cells[1] {
                "fail-open" => Class::FailOpen,
                "fail-closed" => Class::FailClosed,
                "other-reason" => Class::OtherReason,
                other => panic!("{row}: class {other}"),
            };
            let triaged = Triaged {
                class,
                key: cells[2].trim_matches('`').to_string(),
                references: cells[3].split(", ").map(str::to_string).collect(),
            };
            cells[0]
                .trim_start_matches("| ")
                .split(", ")
                .map(|id| (id.trim_matches('`').to_string(), triaged.clone()))
                .collect::<Vec<_>>()
        })
        .collect();
    let all = table();
    for id in local.keys() {
        let row = all.iter().find(|r| &r.id == id).unwrap();
        assert!(
            row.local,
            "{id} is in the table of the harness's own reading"
        );
    }
    for (id, triaged) in &local {
        assert!(
            documented.insert(id.clone(), triaged.clone()).is_none(),
            "{id}"
        );
    }
    for (heading, class) in [
        ("\n### Fail-open\n", Class::FailOpen),
        ("\n### Fail-closed\n", Class::FailClosed),
        ("\n### Rejected for another reason\n", Class::OtherReason),
    ] {
        let table = doc
            .split(heading)
            .nth(1)
            .and_then(|rest| rest.split("\n## ").next())
            .and_then(|rest| rest.split("\n### ").next())
            .unwrap_or_else(|| panic!("docs/pkits.md has no {heading:?} section"));
        // The table is there, though it may have no row (fail-open has
        // none): its rows are compared with the list below.
        assert!(
            table.contains("\n| Test | rssig | Entry or task | Why |\n"),
            "{heading:?}"
        );
        let rows: Vec<&str> = table.lines().filter(|l| l.starts_with("| `4.")).collect();
        for row in rows {
            let cells: Vec<&str> = row.split(" | ").collect();
            assert!(cells.len() >= 4, "{row}");
            let ids = cells[0].trim_start_matches("| ");
            let key = cells[1].trim_matches('`');
            let references: Vec<String> = cells[2].split(", ").map(str::to_string).collect();
            for id in ids.split(", ") {
                let id = id.trim_matches('`');
                let row = all.iter().find(|r| r.id == id).unwrap();
                assert!(!row.local, "{id} is the harness's own reading");
                let triaged = Triaged {
                    class,
                    key: key.to_string(),
                    references: references.clone(),
                };
                assert!(documented.insert(id.to_string(), triaged).is_none(), "{id}");
            }
        }
    }
    for (id, triaged) in &triage {
        assert_eq!(documented.get(id), Some(triaged), "{id}");
    }
    assert_eq!(triage.len(), documented.len());
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn arguments_parse_in_any_order() {
    let expected = Args {
        corpus: "corpus".into(),
        out: "out".into(),
        label: Some("a label".into()),
        triaged: Some("list".into()),
    };
    for args in [
        ["corpus", "out", "--label", "a label", "--triaged", "list"],
        ["--triaged", "list", "corpus", "--label", "a label", "out"],
    ] {
        assert_eq!(parse_args(&strings(&args)).unwrap(), expected);
    }
    assert_eq!(
        parse_args(&strings(&["corpus", "out"])).unwrap(),
        Args {
            corpus: "corpus".into(),
            out: "out".into(),
            label: None,
            triaged: None,
        }
    );
    for (args, problem) in [
        (&["corpus"][..], "expected a corpus"),
        (&["corpus", "out", "more"][..], "expected a corpus"),
        (&["corpus", "out", "--label"][..], "--label needs a value"),
        (
            &["corpus", "out", "--what", "x"][..],
            "unknown option --what",
        ),
        (
            &["corpus", "out", "--label", "a", "--label", "b"][..],
            "--label given twice",
        ),
    ] {
        assert!(
            parse_args(&strings(args)).unwrap_err().contains(problem),
            "{args:?}"
        );
    }
}

/// A scratch directory for one test, removed when dropped.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let path = std::env::temp_dir().join(format!("rssig-pkits-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_string()
    }

    /// A corpus of the repository's own path fixtures under PKITS's layout.
    fn corpus(&self) -> String {
        let fixtures = format!("{}/tests/fixtures", repository());
        for (directory, name, fixture) in [
            ("certs", "Root.crt", "path-root.der"),
            ("certs", "CA.crt", "path-ca-good-eku.der"),
            ("certs", "EE.crt", "path-leaf.der"),
            ("crls", "RootCRL.crl", "path-root.crl"),
        ] {
            let directory = self.0.join("corpus").join(directory);
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::copy(format!("{fixtures}/{fixture}"), directory.join(name)).unwrap();
        }
        self.path("corpus")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `path-leaf.der` is valid on 2027-01-15 only, so at the harness's time it
/// is not yet valid: every layer rejects it after a compared search.
const MINIATURE: &str = "4.2.1\tinvalid\tnot-yet-valid\tdefault\tRoot,CA,EE\tRootCRL\tNot Yet Valid\n\
     4.1.1\tvalid\t-\tdefault\tRoot,CA,EE\tRootCRL\tStill Not Yet Valid\n\
     4.15.2\tvalid|n/a:delta-crls\t-|-\tdefault\tRoot,CA,EE\tRootCRL\tNot Judged\n\
     4.1.2\tvalid\t-\tdefault\tRoot,Missing,EE\tRootCRL\tA Missing File\n";

/// A run over a miniature corpus asks every layer, counts what the
/// differential compared, writes both reports, applies the triaged list and
/// fails on a file it cannot read.
#[test]
fn a_run_asks_every_layer_and_writes_its_report() {
    let scratch = Scratch::new("run");
    let list = scratch.path("triaged.txt");
    std::fs::write(
        &list,
        "4.1.1 fail-closed certificate_not_yet_valid TIME-006\n",
    )
    .unwrap();
    let args = Args {
        corpus: scratch.corpus(),
        out: scratch.path("out"),
        label: Some("a miniature".into()),
        triaged: Some(list.clone()),
    };
    // The unread row fails the run.
    assert_eq!(run(&args, MINIATURE), Ok(true));
    let results = std::fs::read_to_string(scratch.path("out/results.jsonl")).unwrap();
    let lines: Vec<Value> = results
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);
    let classes: Vec<&str> = lines.iter().map(|l| l["class"].as_str().unwrap()).collect();
    assert_eq!(classes, ["agree", "fail-closed", "not-judged", "unread"]);
    for line in &lines[..3] {
        for layer in ["builders", "path", "rssig"] {
            assert_eq!(line[layer]["key"], "certificate_not_yet_valid", "{layer}");
        }
        // One search by the builders alone and one by each trust step.
        assert_eq!(line["compared"]["rejected"], 3);
        assert_eq!(line["compared"]["accepted"], 0);
        assert_eq!(line["compared"]["skipped"], 0);
        assert_eq!(line["compared"]["predicted_accepted"], 0);
        assert_eq!(line["compared"]["predicted_signers_accepted"], 0);
        assert_eq!(line["problem"], Value::Null);
    }
    assert!(
        lines[3]["problem"]
            .as_str()
            .unwrap()
            .contains("certs/Missing.crt")
    );
    let summary = std::fs::read_to_string(scratch.path("out/summary.md")).unwrap();
    for text in [
        "Corpus: a miniature",
        "| Rows of the table | 4 |",
        "| Judged for rssig against PKITS's results | 2 |",
        "| rssig fail-closed | 1 |",
        "| Not read by the harness | 1 |",
        "| Searches compared: rejected | 9 |",
        "| 4.2 | invalid: not-yet-valid | `certificate_not_yet_valid` | path | agree | 1 |",
        "| 4.15 | applies only with a capability rssig lacks | `valid\\|n/a:delta-crls` | \
         `certificate_not_yet_valid` | 1 |",
        "- `4.1.2`: not read: ",
        "| Problems (each fails the run) | 0 |",
    ] {
        assert!(summary.contains(text), "{text}\n{summary}");
    }
    // PATH-T029: the root sets and the roots loaded were compared too.
    for row in ["| Root sets compared | ", "| Roots compared as loaded | "] {
        let count: usize = summary
            .lines()
            .find_map(|line| line.strip_prefix(row)?.strip_suffix(" |"))
            .unwrap_or_else(|| panic!("{row}\n{summary}"))
            .parse()
            .unwrap();
        assert!(count > 0, "{row}{count}");
    }
    // Without the unread row the run passes, and without the list's line
    // it fails on the triage.
    let readable = MINIATURE.rsplit_once("4.1.2").unwrap().0;
    assert_eq!(run(&args, readable), Ok(false));
    std::fs::write(&list, "").unwrap();
    assert_eq!(run(&args, readable), Ok(true));
    let summary = std::fs::read_to_string(scratch.path("out/summary.md")).unwrap();
    assert!(summary.contains(
        "- `4.1.1`: is `fail-closed` (rssig: `certificate_not_yet_valid`) and is not triaged"
    ));
    // With no list nothing is triaged, and the run passes.
    let untriaged = Args {
        triaged: None,
        ..args
    };
    assert_eq!(run(&untriaged, readable), Ok(false));
}

/// The harness's own errors are not verdicts: a list or a table that does
/// not parse ends the run before anything is asked.
#[test]
fn a_run_refuses_a_list_or_a_table_it_cannot_read() {
    let scratch = Scratch::new("refuse");
    let list = scratch.path("triaged.txt");
    std::fs::write(&list, "4.1.1 fail-closed\n").unwrap();
    let mut args = Args {
        corpus: scratch.corpus(),
        out: scratch.path("out"),
        label: None,
        triaged: Some(list),
    };
    assert!(
        run(&args, MINIATURE)
            .unwrap_err()
            .contains("line 1: expected")
    );
    args.triaged = Some(scratch.path("no-such-list"));
    assert!(run(&args, MINIATURE).unwrap_err().contains("no-such-list"));
    args.triaged = None;
    assert_eq!(
        run(&args, "4.1.1\tvalid\n").unwrap_err(),
        "the table of tests: line 1: expected seven tab-separated fields"
    );
    assert!(!std::path::Path::new(&scratch.path("out")).exists());
}

/// At the harness's own time `path-leaf.der` is not yet valid and every
/// layer rejects it alike; a root or CRL that does not load is a rejection
/// of rssig's, named as one.
#[test]
fn the_layers_are_asked_as_documented() {
    let scratch = Scratch::new("layers");
    let corpus = scratch.corpus();
    let row = parse_expected("4.1.1\tvalid\t-\tdefault\tRoot,CA,EE\tRootCRL\tName\n")
        .unwrap()
        .remove(0);
    let files = read_files(&corpus, &row).unwrap();
    assert_eq!(files.candidates.len(), 1);
    assert_eq!(files.crls.len(), 1);
    for verdict in [
        ask_builders(&files, NOW).0,
        ask_trust(&files, false, NOW, None),
        ask_trust(&files, true, NOW, None),
    ] {
        assert_eq!(verdict.key(), "certificate_not_yet_valid");
    }
    assert_eq!(ask_builders(&files, NOW).1, Some(PathsCompared::Rejected));
    let mut unloadable = read_files(&corpus, &row).unwrap();
    unloadable.anchor = b"not a certificate".to_vec();
    assert_eq!(
        ask_trust(&unloadable, false, NOW, None).key(),
        "trust_load:Roots:InvalidEncoding"
    );
    let mut unloadable = read_files(&corpus, &row).unwrap();
    unloadable.crls = vec![b"not a CRL".to_vec()];
    assert_eq!(
        ask_trust(&unloadable, false, NOW, None).key(),
        "certificate_not_yet_valid"
    );
    assert_eq!(
        ask_trust(&unloadable, true, NOW, None).key(),
        "trust_load:Crl:InvalidEncoding"
    );
}

/// Inside the validity of `path-leaf.der`: the builders alone accept its
/// path, counted as an accepted search, and the trust step, which searches
/// for anyExtendedKeyUsage, rejects its codeSigning-only extKeyUsage after a
/// rejected search. So the row fails closed, with nothing uncompared.
#[test]
fn an_accepted_path_is_an_accepted_search_of_the_layer_that_accepted_it() {
    let scratch = Scratch::new("accepted");
    let corpus = scratch.corpus();
    let row = parse_expected("4.1.1\tvalid\t-\tdefault\tRoot,CA,EE\tRootCRL\tName\n")
        .unwrap()
        .remove(0);
    let valid_at = 1_800_000_000;
    let files = read_files(&corpus, &row).unwrap();
    let ((verdict, raw), compared) = asked(
        || ask_builders(&files, valid_at),
        |message| (Verdict::Panic(message), None),
    );
    assert_eq!(verdict, Verdict::Accept);
    assert_eq!(raw, Some(PathsCompared::Accepted));
    assert_eq!(
        (compared.accepted, compared.rejected, compared.skipped),
        (1, 0, 0)
    );
    let (verdict, compared) = asked(|| ask_trust(&files, false, valid_at, None), Verdict::Panic);
    assert_eq!(verdict.key(), "invalid_eku");
    assert_eq!(
        (compared.accepted, compared.rejected, compared.skipped),
        (0, 1, 0)
    );
    let outcome = evaluate(&corpus, &row, valid_at);
    assert_eq!(outcome.builders, Verdict::Accept);
    assert_eq!(outcome.class, Class::FailClosed);
    assert_eq!(outcome.compared.accepted, 1);
    assert_eq!(outcome.compared.rejected, 2);
    assert_eq!(outcome.problem, None);
}

/// Every run of octets in `file` that may be a certificate: a SEQUENCE with
/// a two-octet length that starts with another.
fn embedded_sequences(file: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    let mut at = 0;
    while at + 8 <= file.len() {
        let len = 4 + usize::from(u16::from_be_bytes([file[at + 2], file[at + 3]]));
        let nested = file[at..at + 2] == [0x30, 0x82] && file[at + 4..at + 6] == [0x30, 0x82];
        match file.get(at..at + len) {
            Some(der) if nested => {
                found.push(der.to_vec());
                at += len;
            }
            _ => at += 1,
        }
    }
    found
}

/// The trust step accepts a path, counted as an accepted search of its own:
/// the signer of `good-path-leaf-no-eku.exe` carries no extKeyUsage, as a
/// PKITS end entity does, and chains through the CA embedded beside it to
/// `path-root.der`. With CRLs asked it has none (`path-root.crl` covers the
/// CA only), so the revocation check alone rejects it.
#[test]
fn the_trust_step_accepts_a_signer_without_an_eku_after_an_accepted_search() {
    let scratch = Scratch::new("trust-accepts");
    let corpus = scratch.corpus();
    let row = parse_expected("4.4.1\tinvalid\tno-crl\tdefault\tRoot,CA,EE\tRootCRL\tName\n")
        .unwrap()
        .remove(0);
    let exe = format!("{}/tests/fixtures/good-path-leaf-no-eku.exe", repository());
    let embedded = embedded_sequences(&std::fs::read(exe).unwrap());
    let valid_at = 1_800_000_000;
    // The signer is the embedded certificate the trust step accepts with
    // the others as its candidates.
    let accepted: Vec<Files> = (0..embedded.len())
        .map(|leaf| {
            let mut files = read_files(&corpus, &row).unwrap();
            files.leaf = embedded[leaf].clone();
            files.candidates = embedded.clone();
            files.candidates.remove(leaf);
            files
        })
        .filter(|files| ask_trust(files, false, valid_at, None) == Verdict::Accept)
        .collect();
    assert_eq!(accepted.len(), 1);
    let files = &accepted[0];
    let (verdict, compared) = asked(|| ask_trust(files, false, valid_at, None), Verdict::Panic);
    assert_eq!(verdict, Verdict::Accept);
    assert_eq!(
        (compared.accepted, compared.rejected, compared.skipped),
        (1, 0, 0)
    );
    let (verdict, compared) = asked(|| ask_trust(files, true, valid_at, None), Verdict::Panic);
    assert_eq!(verdict.key(), "revocation_unknown");
    assert_eq!(compared.skipped, 0);
    // Judged as PKITS's missing CRL is: the path rules accept and the
    // revocation check rejects.
    assert_eq!(
        classify(&row, [&Verdict::Accept, &Verdict::Accept, &verdict]),
        Class::Agree
    );
}

/// The rejections that come before a search, from the engine itself: an
/// end entity that does not decode is refused by the harness's decode (stage
/// `certificate`) and read by neither builder, and a signer whose keyUsage
/// lacks digitalSignature is refused by the signer check. Neither row has a
/// search to compare in its trust steps, and neither is a problem.
#[test]
fn a_rejection_before_the_search_has_no_search_to_compare() {
    let scratch = Scratch::new("before-search");
    let corpus = scratch.corpus();
    std::fs::write(format!("{corpus}/certs/Broken.crt"), [0x30, 0x00]).unwrap();
    let row = |path: &str| {
        parse_expected(&format!(
            "4.1.1\tvalid\t-\tdefault\t{path}\tRootCRL\tName\n"
        ))
        .unwrap()
        .remove(0)
    };
    let before = |verdict: &Verdict| {
        matches!(
            verdict,
            Verdict::Reject {
                before_search: true,
                ..
            }
        )
    };
    let outcome = evaluate(&corpus, &row("Root,CA,Broken"), 1_800_000_000);
    assert_eq!(outcome.path.key(), "invalid_certificate");
    assert!(before(&outcome.path) && before(&outcome.rssig) && before(&outcome.builders));
    assert_eq!(outcome.compared.accepted + outcome.compared.rejected, 0);
    assert_eq!(outcome.problem, None);
    // The CA as the signer: its keyUsage has no digitalSignature.
    let outcome = evaluate(&corpus, &row("Root,CA"), 1_800_000_000);
    assert_eq!(outcome.path.key(), "invalid_key_usage:certificate");
    assert!(before(&outcome.path) && before(&outcome.rssig));
    // Only the builders searched.
    assert_eq!(outcome.compared.accepted + outcome.compared.rejected, 1);
    assert_eq!(outcome.problem, None);
}

/// `pkits/run.sh` ends with status 2 and names what is wrong, whatever a
/// tool it calls returns, before anything is built or run: for a directory
/// without the pinned files, for an archive that does not unpack, and for
/// a path that does not exist.
#[test]
fn the_script_refuses_a_corpus_that_fails_its_digests() {
    let scratch = Scratch::new("script");
    let corpus = scratch.corpus();
    // The scratch corpus holds none of PKITS's files: the first the list
    // pins is named.
    let archive = scratch.path("truncated.zip");
    std::fs::write(&archive, b"PK\x03\x04 not an archive").unwrap();
    let run = |source: &str| {
        let output = std::process::Command::new("sh")
            .arg(format!("{}/pkits/run.sh", repository()))
            .arg(source)
            .env("PKITS_OUT", scratch.path("out"))
            .env("CARGO", "false")
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let (status, stderr) = run(&corpus);
    assert_eq!(status, Some(2), "{stderr}");
    assert!(
        stderr.contains("does not hold certs/ and crls/ with the digests"),
        "{stderr}"
    );
    assert!(
        stderr.contains("certs/AllCertificatesNoPoliciesTest2EE.crt"),
        "{stderr}"
    );
    let (status, stderr) = run(&archive);
    assert_eq!(status, Some(2), "{stderr}");
    assert!(
        stderr.contains("has no certs/ or no crls/ directory"),
        "{stderr}"
    );
    let (status, stderr) = run(&scratch.path("no-such-corpus"));
    assert_eq!(status, Some(2), "{stderr}");
    assert!(stderr.contains("no corpus at"), "{stderr}");
}

/// An extension defect of the signer comes before the search, and the
/// engine names it by the `extension` detail the harness reads: the signer
/// of `bad-path-leaf-critical.exe` marks an extension rssig does not process
/// critical, so the trust step refuses it in the signer check and compares
/// no search of its own.
#[test]
fn a_signers_extension_defect_is_read_as_before_the_search() {
    let scratch = Scratch::new("extension");
    let corpus = scratch.corpus();
    let exe = format!("{}/tests/fixtures/bad-path-leaf-critical.exe", repository());
    let embedded = embedded_sequences(&std::fs::read(exe).unwrap());
    let row = parse_expected(
        "4.16.2\tinvalid\tunknown-critical-extension\tdefault\tRoot,CA,EE\tRootCRL\tName\n",
    )
    .unwrap()
    .remove(0);
    let defects: Vec<Verdict> = (0..embedded.len())
        .map(|leaf| {
            let mut files = read_files(&corpus, &row).unwrap();
            files.leaf = embedded[leaf].clone();
            files.candidates = embedded.clone();
            files.candidates.remove(leaf);
            asked(
                || ask_trust(&files, false, 1_800_000_000, None),
                Verdict::Panic,
            )
        })
        .filter(|(verdict, _)| {
            verdict.key() == "certificate_chain_invalid:unknown_critical_extension"
        })
        .map(|(verdict, compared)| {
            assert_eq!(compared.accepted + compared.rejected, 0);
            verdict
        })
        .collect();
    assert_eq!(defects.len(), 1);
    assert!(matches!(
        defects[0],
        Verdict::Reject {
            before_search: true,
            ..
        }
    ));
}

/// The totals and the per-section table of docs/pkits.md follow from the
/// table of tests and the triaged list: a line that moves without them
/// fails here.
#[test]
fn the_documented_counts_follow_from_the_table_and_the_triaged_list() {
    let rows = table();
    let triage = parse_triaged(&read("pkits/triaged.txt")).unwrap();
    let doc = read("docs/pkits.md");
    let judged = |row: &Row| row.scope() == Scope::Judged;
    // Rows of the triage in `section`, of `class`, judged as rssig runs
    // against PKITS's results or the harness's own reading (`local`); the
    // rows judged with their inputs are counted by `with_inputs`.
    let count = |section: Option<&str>, class: Class, local: bool| {
        triage
            .iter()
            .filter(|(id, triaged)| {
                let row = rows.iter().find(|row| row.id == **id).unwrap();
                triaged.class == class
                    && judged(row)
                    && row.local == local
                    && section.is_none_or(|s| row.section() == s)
            })
            .count()
    };
    let with_inputs = |class: Class| {
        triage
            .iter()
            .filter(|(id, triaged)| {
                let row = rows.iter().find(|row| row.id == **id).unwrap();
                triaged.class == class && row.scope() == Scope::Inputs
            })
            .count()
    };
    let line = |name: &str, section: Option<&str>| {
        let of: Vec<&Row> = rows
            .iter()
            .filter(|row| section.is_none_or(|s| row.section() == s))
            .collect();
        let tests = of.len();
        let conformance = of.iter().filter(|r| judged(r) && !r.local).count();
        let own = of.iter().filter(|r| judged(r) && r.local).count();
        let inputs = of.iter().filter(|r| r.scope() == Scope::Inputs).count();
        let (open, closed, other) = (
            count(section, Class::FailOpen, false),
            count(section, Class::FailClosed, false),
            count(section, Class::OtherReason, false),
        );
        format!(
            "| {name} | {tests} | {conformance} | {} | {open} | {closed} | {other} | {own} | \
             {inputs} | {} |",
            conformance - open - closed - other,
            tests - conformance - own - inputs
        )
    };
    let mut sections: Vec<&str> = Vec::new();
    for row in &rows {
        if !sections.contains(&row.section()) {
            sections.push(row.section());
        }
    }
    for section in sections {
        let documented = doc
            .lines()
            .find(|l| l.starts_with(&format!("| {section} ")))
            .unwrap_or_else(|| panic!("docs/pkits.md has no row for {section}"));
        // The row's first cell is the section with its title.
        let title = documented
            .split(" | ")
            .next()
            .unwrap()
            .trim_start_matches("| ");
        assert_eq!(documented, line(title, Some(section)));
    }
    assert!(doc.contains(&format!("\n{}\n", line("Total", None))));
    let conformance = rows.iter().filter(|r| judged(r) && !r.local).count();
    let own = rows.iter().filter(|r| judged(r) && r.local).count();
    let inputs = rows.iter().filter(|r| r.scope() == Scope::Inputs).count();
    let triaged = |local: bool| {
        count(None, Class::FailOpen, local)
            + count(None, Class::FailClosed, local)
            + count(None, Class::OtherReason, local)
    };
    for total in [
        format!("| Rows of the table | {} |", rows.len()),
        format!("| Judged for rssig against PKITS's results | {conformance} |"),
        format!(
            "| rssig agrees with PKITS | {} |",
            conformance - triaged(false)
        ),
        format!(
            "| of them, only because rssig lacks a capability | {} |",
            rows.iter()
                .filter(|r| judged(r)
                    && !r.local
                    && !r.lacking.is_empty()
                    && !triage.contains_key(&r.id))
                .count()
        ),
        format!(
            "| rssig fail-open | {} |",
            count(None, Class::FailOpen, false)
        ),
        format!(
            "| rssig fail-closed | {} |",
            count(None, Class::FailClosed, false)
        ),
        format!(
            "| rssig rejects for another reason than PKITS names | {} |",
            count(None, Class::OtherReason, false)
        ),
        format!("| Judged against this harness's own reading, not PKITS's | {own} |"),
        format!(
            "| Judged with the inputs the test sets, through the test-only entry | {} |",
            inputs
        ),
        format!(
            "| of them: agree, fail-open, fail-closed, other reason | {}, {}, {}, {} |",
            inputs
                - with_inputs(Class::FailOpen)
                - with_inputs(Class::FailClosed)
                - with_inputs(Class::OtherReason),
            with_inputs(Class::FailOpen),
            with_inputs(Class::FailClosed),
            with_inputs(Class::OtherReason)
        ),
        format!(
            "| of them: agree, fail-open, fail-closed, other reason | {}, {}, {}, {} |",
            own - triaged(true),
            count(None, Class::FailOpen, true),
            count(None, Class::FailClosed, true),
            count(None, Class::OtherReason, true)
        ),
    ] {
        assert!(doc.contains(&total), "{total}");
    }
    // The same counts where the prose repeats them, in docs/pkits.md and
    // docs/security-review.md, read with their line breaks as spaces.
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let doc = flat(&doc);
    let review = flat(&read("docs/security-review.md"));
    let agree = conformance - triaged(false);
    let capability_only = |sections: &[&str]| {
        rows.iter()
            .filter(|r| {
                judged(r)
                    && !r.local
                    && !r.lacking.is_empty()
                    && !triage.contains_key(&r.id)
                    && sections.contains(&r.section())
            })
            .count()
    };
    let all: Vec<&str> = rows.iter().map(|r| r.section()).collect();
    let capability = capability_only(&all);
    let of_4_15: Vec<&str> = rows
        .iter()
        .filter(|r| {
            judged(r)
                && !r.local
                && !r.lacking.is_empty()
                && !triage.contains_key(&r.id)
                && r.section() == "4.15"
        })
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(of_4_15, ["4.15.1"], "docs/pkits.md names 4.15.1 alone");
    // rssig processes policies: no row of 4.8 to 4.12 agrees only for
    // lacking a capability, as docs/pkits.md says.
    assert_eq!(
        capability_only(&["4.8", "4.9", "4.10", "4.11", "4.12"]),
        0,
        "docs/pkits.md counts no policy row among the capability-only ones"
    );
    let (open, closed, other) = (
        count(None, Class::FailOpen, false),
        count(None, Class::FailClosed, false),
        count(None, Class::OtherReason, false),
    );
    assert_eq!(
        (open, count(None, Class::FailOpen, true)),
        (0, 0),
        "the prose says none is fail-open"
    );
    for (text, documented) in [
        (
            format!("{capability} of the {agree} agreeing rows agree only because"),
            &doc,
        ),
        (format!("{} of 4.14 (", capability_only(&["4.14"])), &doc),
        (
            format!("**Judged against PKITS's results** ({conformance} rows)"),
            &doc,
        ),
        (
            format!("**Judged against this harness's own reading** ({own} rows)"),
            &doc,
        ),
        (
            format!("**Judged with the inputs the test sets** ({inputs} rows)"),
            &doc,
        ),
        (format!("{} of 4.13 (", capability_only(&["4.13"])), &doc),
        (
            format!("The other {} are the suite's core", agree - capability),
            &doc,
        ),
        (
            format!(
                "judged {conformance} rows against PKITS's results: rssig agrees with \
                 PKITS on {agree}, for the reason PKITS names; none is fail-open; \
                 {closed} are fail-closed; {other} are rejected for another reason"
            ),
            &review,
        ),
        (
            format!("{capability} of the agreeing rows agree only because"),
            &review,
        ),
        (
            format!(
                "the harness judges those {own} rows against its own reading, as \
                 regression expectations counted apart from PKITS's totals ({} agree, \
                 {} fail-closed, {} other reason)",
                own - triaged(true),
                count(None, Class::FailClosed, true),
                count(None, Class::OtherReason, true)
            ),
            &review,
        ),
        (
            format!(
                "agreed with PKITS on {agree} of the {conformance} rows it judges against \
                 PKITS's results ({capability} of them only because it lacks a capability)"
            ),
            &review,
        ),
    ] {
        assert!(documented.contains(&text), "{text}");
    }
}

/// The review of PR #166 (TEST-T038): a row of 4.14 that lacks a
/// capability accepts only the rejections that capability's absence
/// produces. 4.14.15 lacks only `reason-partitioned-crls`: its rejection
/// agrees, and a rejection for an indirect or attribute certificate CRL, or
/// a status left unknown, does not, though all are "the status cannot be
/// determined". Since CRL-T126 rssig has `crl-distribution-point-names`, so
/// no committed row lacks two capabilities; one built for the test does.
#[test]
fn a_status_rssig_cannot_determine_agrees_only_for_the_capability_the_row_lacks() {
    let judge =
        |row: &Row, key: &str| classify(row, [&Verdict::Accept, &Verdict::Accept, &rejects(key)]);
    let reasons = committed("4.14.15");
    assert_eq!(reasons.reason.as_deref(), Some("crl-unprocessable"));
    assert_eq!(reasons.lacking, ["reason-partitioned-crls"]);
    assert_eq!(
        judge(&reasons, "invalid_crl:revocation_reasons_partitioning"),
        Class::Agree
    );
    for key in [
        "invalid_crl:indirect_crl",
        "invalid_crl:malformed_extensions",
        "revocation_unknown",
    ] {
        assert_eq!(judge(&reasons, key), Class::OtherReason, "{key}");
    }
    // A row that once lacked two capabilities lacks the one rssig still
    // lacks.
    assert_eq!(committed("4.14.20").lacking, ["reason-partitioned-crls"]);
    // A row that lacks two capabilities accepts the keys of both.
    let both = Row {
        id: "4.99.1".into(),
        lacking: vec!["indirect-crls".into(), "reason-partitioned-crls".into()],
        ..committed("4.14.20")
    };
    for key in [
        "invalid_crl:revocation_reasons_partitioning",
        "invalid_crl:indirect_crl",
        "revocation_unknown",
    ] {
        assert_eq!(judge(&both, key), Class::Agree, "{key}");
    }
    assert_eq!(
        judge(&both, "invalid_crl:malformed_extensions"),
        Class::OtherReason
    );
    // Every committed row of the reason, against every key of the
    // capabilities it does not lack: none that is not its own agrees.
    let rows = table();
    let unprocessable: Vec<&Row> = rows
        .iter()
        .filter(|r| r.reason.as_deref() == Some("crl-unprocessable"))
        .collect();
    assert_eq!(unprocessable.len(), 25);
    for row in unprocessable {
        let own = reason_keys("crl-unprocessable", row);
        assert!(!own.is_empty(), "{}", row.id);
        for (_, keys) in CAPABILITY_REJECTIONS {
            for key in keys.iter().filter(|k| !own.contains(k)) {
                assert_eq!(judge(row, key), Class::OtherReason, "{} {key}", row.id);
            }
        }
    }
}

/// Every capability of 4.14 names the rejections its absence produces, and
/// only those capabilities do; `crl-unprocessable` has no keys of its own.
#[test]
fn every_capability_of_4_14_names_its_rejections() {
    let of_4_14: Vec<&str> = CAPABILITIES
        .iter()
        .filter(|(_, _, sections)| *sections == "4.14")
        .map(|(name, ..)| *name)
        .collect();
    let named: Vec<&str> = CAPABILITY_REJECTIONS
        .iter()
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(named, of_4_14);
    for (name, keys) in CAPABILITY_REJECTIONS {
        assert!(!keys.is_empty(), "{name}");
    }
    let own = REASONS
        .iter()
        .find(|(reason, ..)| *reason == "crl-unprocessable")
        .unwrap();
    assert!(own.2.is_empty());
    // docs/pkits.md lists the same rejections, capability by capability.
    let docs = read("docs/pkits.md");
    let line = docs
        .lines()
        .find(|l| l.starts_with("| `crl-unprocessable` |"))
        .expect("docs/pkits.md has a row for crl-unprocessable");
    let listed = line
        .split("per capability: ")
        .nth(1)
        .expect("the row lists the rejections per capability")
        .trim_end_matches(" |");
    let documented: Vec<(String, Vec<String>)> = listed
        .split("; ")
        .map(|part| {
            let (name, keys) = part.split_once(": ").unwrap();
            let unquote = |s: &str| s.trim_matches('`').to_string();
            (unquote(name), keys.split(", ").map(unquote).collect())
        })
        .collect();
    let committed: Vec<(String, Vec<String>)> = CAPABILITY_REJECTIONS
        .iter()
        .map(|(name, keys)| {
            (
                name.to_string(),
                keys.iter().map(|k| k.to_string()).collect(),
            )
        })
        .collect();
    assert_eq!(documented, committed);
}

/// The review of PR #166 (TEST-T038): the results PKITS does not give, the
/// harness's own reading for 4.15.2 to 4.15.10, are judged but never
/// counted in PKITS's totals.
#[test]
fn a_result_of_the_harness_own_reading_never_counts_as_conformance() {
    let rows = table();
    let local: Vec<&str> = rows
        .iter()
        .filter(|r| r.local)
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(
        local,
        (2..=10).map(|n| format!("4.15.{n}")).collect::<Vec<_>>()
    );
    for row in rows.iter().filter(|r| r.local) {
        assert_eq!(row.scope(), Scope::Judged, "{}", row.id);
    }
    // A run with one row of PKITS's results and one of the harness's
    // reading, each failing closed.
    let outcome = |row: Row| {
        let rssig = rejects("certificate_revoked");
        let class = classify(&row, [&Verdict::Accept, &Verdict::Accept, &rssig]);
        assert_eq!(class, Class::FailClosed, "{}", row.id);
        Outcome {
            row,
            builders: Verdict::Accept,
            path: Verdict::Accept,
            rssig,
            class,
            compared: Compared::default(),
            crls: Default::default(),
            problem: None,
        }
    };
    let agreeing = {
        let row = committed("4.15.2");
        let class = classify(&row, [&Verdict::Accept, &Verdict::Accept, &Verdict::Accept]);
        assert_eq!(class, Class::Agree);
        Outcome {
            row,
            builders: Verdict::Accept,
            path: Verdict::Accept,
            rssig: Verdict::Accept,
            class,
            compared: Compared::default(),
            crls: Default::default(),
            problem: None,
        }
    };
    let summary = summary(
        &[
            outcome(committed("4.15.7")),
            outcome(row("4.1.1", None)),
            agreeing,
        ],
        "x",
    );
    for text in [
        "| Judged for rssig against PKITS's results | 1 |",
        "| rssig fail-closed | 1 |",
        "| Judged against this harness's own reading, not PKITS's | 2 |",
        "| of them: agree, fail-open, fail-closed, other reason | 1, 0, 1, 0 |",
        "| 4.15 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 |",
        // The table of verdicts names no column after PKITS: some results
        // are the harness's.
        "| Section | Expected | rssig | Decided by | Class | Tests |",
    ] {
        assert!(summary.contains(text), "{text}\n{summary}");
    }
    // The fail-closed list holds only PKITS's row; the harness's row is
    // listed on its own.
    let section = |title: &str| {
        let start = summary.find(&format!("\n## {title}\n")).unwrap();
        let rest = &summary[start + 1..];
        rest[..rest[3..].find("\n## ").map_or(rest.len(), |e| e + 3)].to_string()
    };
    assert!(section("Fail-closed").contains("`4.1.1`"));
    assert!(!section("Fail-closed").contains("`4.15.7`"), "{summary}");
    assert!(
        section("Against this harness's own reading").contains("| `4.15.7` |"),
        "{summary}"
    );
    // An agreeing row of the harness's reading is no difference to list.
    assert!(
        !section("Against this harness's own reading").contains("`4.15.2`"),
        "{summary}"
    );
    // What fails a run counts whatever row it happens on.
    let mut differs = outcome(committed("4.15.7"));
    differs.class = Class::Difference;
    let mut unread = outcome(committed("4.15.4"));
    unread.class = Class::Unread;
    let summary = super::summary(&[differs, unread], "x");
    for text in [
        "| The two builders differ | 1 |",
        "| Not read by the harness | 1 |",
        "| Judged against this harness's own reading, not PKITS's | 0 |",
    ] {
        assert!(summary.contains(text), "{text}\n{summary}");
    }
    // The report says the result is the harness's, not PKITS's.
    let line = results_line(&outcome(committed("4.15.4")));
    assert!(
        line.contains("\"pkits\":\"~invalid|valid:delta-crls\""),
        "{line}"
    );
    assert!(
        line.contains("\"scope\":\"judged against this harness's own reading\""),
        "{line}"
    );
    // The marker is read from the table, and is no result of its own.
    let parsed = parse_expected("4.15.3\t~invalid\trevoked\tdefault\tRoot,EE\t\tName\n").unwrap();
    assert!(parsed[0].local && !parsed[0].valid);
    assert_eq!(parsed[0].pkits, "~invalid");
    // Only where nothing settles the result for rssig: not in 4.9 to 4.12,
    // which a requirement PKITS tests settles though rssig lacks policy
    // processing.
    assert!(
        parse_expected("4.10.1\t~invalid\trevoked\tdefault\tRoot,EE\t\tName\n")
            .unwrap_err()
            .contains("without which neither PKITS nor a requirement it tests")
    );
    assert!(
        parse_expected("4.1.1\t~valid\t-\tdefault\tRoot,EE\t\tName\n")
            .unwrap_err()
            .contains("without which neither PKITS nor a requirement it tests")
    );
    assert!(
        parse_expected("4.15.3\t~valid|n/a:delta-crls\t-|-\tdefault\tRoot,EE\t\tName\n")
            .unwrap_err()
            .contains("cannot be `n/a`")
    );
}

/// A test row may not stand in for a committed row that sets an input: the
/// committed one is not judged, the test row would be.
#[test]
#[should_panic(expected = "differs from the committed one")]
fn a_test_row_cannot_stand_in_for_a_row_that_sets_an_input() {
    let committed = table()
        .into_iter()
        .find(|r| r.inputs != "default" && r.lacking.is_empty() && r.applies && !r.local)
        .expect("a committed row that sets an input and depends on no capability");
    assert_ne!(committed.scope(), Scope::Judged);
    row(&committed.id, committed.reason.as_deref());
}

/// How `CAPABILITIES` writes the sections a capability covers, and every
/// entry is written so.
#[test]
fn a_capability_covers_its_sections_and_ranges() {
    for (capability, _, sections) in CAPABILITIES {
        for part in sections.split(", ") {
            let ends: Vec<&str> = part.split(" to ").collect();
            assert!(
                ends.len() <= 2
                    && ends.iter().all(|end| {
                        end.strip_prefix("4.")
                            .is_some_and(|n| n.parse::<u32>().is_ok_and(|n| (1..=16).contains(&n)))
                    }),
                "{capability}: {part}"
            );
        }
    }
    assert!(covers("4.8, 4.9 to 4.12", "4.8"));
    assert!(covers("4.8, 4.9 to 4.12", "4.10"));
    assert!(covers("4.8, 4.9 to 4.12", "4.12"));
    assert!(!covers("4.8, 4.9 to 4.12", "4.13"));
    assert!(!covers("4.8, 4.9 to 4.12", "4.1"));
    assert!(covers("4.15", "4.15"));
    assert!(!covers("4.15", "4.1"));
    assert!(!covers("4.15", "x"));
}

/// The harness's own reading stands only while rssig lacks a capability
/// without which neither PKITS nor a requirement it tests settles the
/// result for the row's section, and only on a judged row.
#[test]
fn a_reading_of_the_harness_needs_a_section_nothing_settles_for_rssig() {
    assert!(reading_allowed(CAPABILITIES, "4.15"));
    assert!(!reading_allowed(CAPABILITIES, "4.1"));
    // A capability rssig lacks is not enough: in 4.9 to 4.12 RFC 5280
    // section 4.2, which PKITS 4.16.2 tests, settles the result without
    // it.
    for section in ["4.8", "4.9", "4.10", "4.11", "4.12", "4.13", "4.14"] {
        assert!(!reading_allowed(CAPABILITIES, section), "{section}");
    }
    // Once rssig processes delta CRLs, PKITS's results for 4.15 are its
    // own, and a `~` there is refused.
    let with_delta: Vec<(&str, bool, &str)> = CAPABILITIES
        .iter()
        .map(|&(name, has, sections)| (name, has || name == "delta-crls", sections))
        .collect();
    assert!(!reading_allowed(&with_delta, "4.15"));
    // A `~` row that sets an input is judged with it, not as rssig runs, so
    // it is refused.
    assert!(
        parse_expected("4.15.2\t~valid\t-\tinitial-explicit-policy\tRoot,EE\t\tName\n")
            .unwrap_err()
            .contains("must be judged")
    );
    // Nor is a conditional one, though a capability it lacks would judge it
    // whatever its inputs.
    assert!(
        parse_expected(
            "4.15.4\t~invalid|valid:delta-crls\trevoked|-\tinitial-explicit-policy\tRoot,EE\t\tName\n"
        )
        .unwrap_err()
        .contains("must be judged")
    );
}

/// docs/pkits.md's table of reasons lists exactly the rejections `REASONS`
/// accepts, reason by reason in order, and nothing else; `crl-unprocessable`
/// takes its own from `CAPABILITY_REJECTIONS`, checked on its own.
#[test]
fn the_documented_reasons_name_every_rejection_the_harness_accepts() {
    let doc = read("docs/pkits.md");
    let table: Vec<&str> = doc
        .lines()
        .skip_while(|l| !l.starts_with("| PKITS's reason |"))
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .collect();
    // The backquoted words of a cell, outside its parentheses.
    let quoted = |cell: &str| -> Vec<String> {
        let mut depth = 0;
        let mut outside = String::new();
        for c in cell.chars() {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ if depth == 0 => outside.push(c),
                _ => {}
            }
        }
        outside
            .split('`')
            .skip(1)
            .step_by(2)
            .map(str::to_string)
            .collect()
    };
    let mut documented: Vec<String> = Vec::new();
    for line in table {
        let cells: Vec<&str> = line.trim_matches('|').split(" | ").collect();
        let [reasons, _, rejections] = cells[..] else {
            panic!("{line}");
        };
        let reasons = quoted(reasons);
        if reasons == ["crl-unprocessable"] {
            documented.extend(reasons);
            continue;
        }
        let accepted: Vec<String> = reasons
            .iter()
            .flat_map(|reason| {
                let (.., keys) = REASONS
                    .iter()
                    .find(|(r, ..)| r == reason)
                    .unwrap_or_else(|| panic!("{reason} is not in REASONS"));
                keys.iter().map(|k| k.to_string())
            })
            .collect();
        assert_eq!(quoted(rejections), accepted, "{line}");
        documented.extend(reasons);
    }
    let mut known: Vec<String> = REASONS.iter().map(|(r, ..)| r.to_string()).collect();
    documented.sort();
    known.sort();
    assert_eq!(documented, known);
}

/// CRL-T093: a run whose rows carry CRLs and whose CRL differential compared
/// none of them fails; one that compared a reading does not, and the summary
/// shows what was compared.
#[test]
fn a_run_whose_crls_the_crl_differential_did_not_compare_is_a_problem() {
    let mut with_crls = outcome("4.1.1", None, Verdict::Accept);
    with_crls.row.crls = vec!["TrustAnchorRootCRL".into()];
    let problem = "the CRL differential (CRL-T093) compared no CRL reading".to_string();
    assert!(run_problems(std::slice::from_ref(&with_crls)).contains(&problem));
    // A panic in a row without CRLs does not hide that no reading was
    // compared.
    let mut panicked = outcome("4.99.7", None, Verdict::Panic("other".into()));
    panicked.class = Class::Panic;
    assert!(run_problems(&[with_crls.clone(), panicked]).contains(&problem));
    // A run without CRLs need not have compared one.
    let without = outcome("4.1.1", None, Verdict::Accept);
    assert!(!run_problems(&[without]).contains(&problem));
    with_crls.crls = CrlDifferentialCounts {
        admitted: 2,
        rejected: 1,
    };
    assert!(!run_problems(std::slice::from_ref(&with_crls)).contains(&problem));
    let line = results_line(&with_crls);
    assert!(
        line.contains("\"crls\":{\"admitted\":2,\"rejected\":1}"),
        "{line}"
    );
    let text = summary(&[with_crls], "label");
    assert!(text.contains("## CRL differential (CRL-T093)"), "{text}");
    assert!(
        text.contains("| CRL readings compared: admitted | 2 |"),
        "{text}"
    );
    assert!(
        text.contains("| CRL readings compared: rejected | 1 |"),
        "{text}"
    );
}

/// A CRL differential's difference, which panics in the trust step with
/// CRLs, is a panic of the row: it fails the run and the problem names it.
/// The message is the one the engine panics with.
#[test]
fn a_crl_differential_difference_fails_the_run() {
    let source = read("engine/src/trust/crl_differential.rs");
    let marker = "CRL-T093 CRL differential: webpki differs from rssig's reader";
    assert!(source.contains(&format!("const DIFFERENCE: &str = \"{marker}\";")));
    let row = row("4.1.1", None);
    let panic = Verdict::Panic(format!("{marker}: rssig's reader Admitted"));
    let class = classify(&row, [&Verdict::Accept, &Verdict::Accept, &panic]);
    assert_eq!(class, Class::Panic);
    // The row carries a CRL, which the panic stopped from being counted:
    // the panic is the one problem, not also a differential that compared
    // nothing.
    let mut outcome = outcome("4.1.1", None, panic);
    outcome.row.crls = vec!["TrustAnchorRootCRL".into()];
    outcome.class = class;
    assert_eq!(
        run_problems(&[outcome]),
        [format!("`4.1.1`: panic: {marker}: rssig's reader Admitted")]
    );
}
