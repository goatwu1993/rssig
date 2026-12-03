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
/// 176 are judged, 53 are in the policy sections and 20 set an input.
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
    assert_eq!(scoped(Scope::Judged), 176);
    assert_eq!(scoped(Scope::NoPolicyTree), 53);
    assert_eq!(scoped(Scope::OtherInputs), 20);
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
    // Every reason the harness knows is one the table uses.
    for (reason, ..) in REASONS {
        assert!(
            rows.iter().any(|r| r.reason.as_deref() == Some(reason)),
            "{reason}"
        );
    }
    // Only a policy section, or 4.8, sets an input.
    for row in rows.iter().filter(|r| r.inputs != "default") {
        assert!(
            matches!(row.section(), "4.8" | "4.10" | "4.12"),
            "{}",
            row.id
        );
    }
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
            valid: true,
            reason: None,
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
    assert_eq!(rows[1].scope(), Scope::OtherInputs);
}

#[test]
fn a_policy_section_is_not_judged_whatever_its_inputs() {
    let row = |id: &str, inputs: &str| {
        parse_expected(&format!("{id}\tvalid\t-\t{inputs}\tRoot,EE\t\tName\n"))
            .unwrap()
            .remove(0)
    };
    for section in ["4.9", "4.10", "4.11", "4.12"] {
        assert_eq!(
            row(&format!("{section}.1"), "default").scope(),
            Scope::NoPolicyTree
        );
    }
    assert_eq!(
        row("4.10.1.2", "initial-policy-set=NIST-test-policy-2").scope(),
        Scope::NoPolicyTree
    );
    for section in ["4.1", "4.8", "4.13", "4.16"] {
        let id = format!("{section}.1");
        assert_eq!(row(&id, "default").scope(), Scope::Judged);
        assert_eq!(
            row(&id, "initial-explicit-policy").scope(),
            Scope::OtherInputs
        );
    }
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
    // The builder's error, when the builder reports it.
    assert_eq!(
        error_key(&chain(
            "certificate chain validation failed: NameConstraintViolation"
        )),
        "certificate_chain_invalid:NameConstraintViolation"
    );
    assert_eq!(
        error_key(&chain(
            "certificate chain validation failed: CertExpired { time: 1, not_after: 0 }"
        )),
        "certificate_chain_invalid:CertExpired"
    );
    // `details.reason` wins.
    assert_eq!(
        error_key(
            &chain("certificate chain validation failed: BadDer").detail("reason", "some_reason")
        ),
        "certificate_chain_invalid:some_reason"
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
    // A signer neither builder reads.
    assert_eq!(
        error_key(&chain(
            "invalid signer certificate: TrailingData(CertificateExtensions)"
        )),
        "certificate_chain_invalid:TrailingData"
    );
    // Any other message, or another code, is the code alone.
    assert_eq!(
        error_key(&chain("the chain is invalid: BadDer")),
        "certificate_chain_invalid"
    );
    assert_eq!(
        error_key(&VerificationError::new(
            ErrorCode::UntrustedRoot,
            Stage::CertificateChain,
            "certificate chain validation failed: UnknownIssuer",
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
        "certificate chain validation failed: UnknownIssuer"
    )));
    assert!(before(&chain("invalid signer certificate: BadDer")));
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

fn row(id: &str, reason: Option<&str>) -> Row {
    Row {
        id: id.into(),
        valid: reason.is_none(),
        reason: reason.map(str::to_string),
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
    let policy = row("4.8.4", Some("policy"));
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
    for unjudged in [row("4.9.1", None), row("4.10.2", Some("policy"))] {
        assert_eq!(judge(&unjudged, &Verdict::Accept), Class::NotJudged);
        assert_eq!(judge(&unjudged, &rejects("x")), Class::NotJudged);
    }
    let mut inputs = row("4.8.1.1", None);
    inputs.inputs = "initial-explicit-policy".into();
    assert_eq!(judge(&inputs, &rejects("x")), Class::NotJudged);
}

/// A panic in any layer is the row's class, judged or not, and a panic of
/// the path differential is a difference between the builders.
#[test]
fn a_panic_is_never_a_verdict() {
    let difference = Verdict::Panic(format!(
        "{DIFFERENCE}: rssig's builder differs from webpki: it accepts, webpki fails"
    ));
    let other = Verdict::Panic("index out of bounds".into());
    let accept = Verdict::Accept;
    for row in [
        row("4.1.1", None),
        row("4.9.1", None),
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

/// `error_key` reads a builder's error from the message the engine writes,
/// since the error carries it in no field: the prefixes here are the ones
/// there.
#[test]
fn the_builders_error_is_read_from_the_messages_the_engine_writes() {
    let [search, signer] = BUILDER_MESSAGES;
    let source = read("engine/src/trust/error.rs");
    assert!(source.contains(&format!("format!(\"{search}{{error:?}}\")")));
    for file in [
        "engine/src/trust/webpki_path.rs",
        "engine/src/trust/rssig_path/mod.rs",
    ] {
        assert!(
            read(file).contains(&format!("anyhow::anyhow!(\"{signer}{{e:?}}\")")),
            "{file}"
        );
    }
}

/// The proof that a run ran with the path differential: a search that was
/// not compared is a problem, which fails the run.
#[test]
fn a_search_the_differential_did_not_compare_is_a_problem() {
    let compared = |accepted, rejected| Compared {
        accepted,
        rejected,
        skipped: 0,
        signers: 1,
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
        key: "certificate_chain_invalid:BadDer".into(),
        message: "invalid signer certificate: BadDer".into(),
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
         4.1.4 fail-closed certificate_chain_invalid:UnsupportedSignatureAlgorithmContext ALG-T002\n\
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
        outcome("4.9.1", Some("policy"), Verdict::Accept),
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
         4.9.1 fail-open accepted PATH-006\n\
         4.16.9 fail-open accepted PATH-006\n"
    );
    assert_eq!(
        triage_problems(&outcomes, &parse_triaged(&stale).unwrap()),
        [
            "`4.1.1`: listed `fail-closed untrusted_root` but is now `agree`: remove it from \
             the list and from docs/pkits.md",
            "`4.16.9`: listed `fail-open accepted` but is not in the table",
            "`4.9.1`: listed `fail-open accepted` but is now `not-judged`: remove it from the \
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
        assert_eq!(row.scope(), Scope::Judged, "{id}");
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
/// of its three tables is `| test | rssig's verdict | references | why |`.
#[test]
fn the_triaged_list_matches_the_documented_triage() {
    let triage = parse_triaged(&read("pkits/triaged.txt")).unwrap();
    let doc = read("docs/pkits.md");
    let mut documented = Triage::new();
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
        let rows: Vec<&str> = table.lines().filter(|l| l.starts_with("| `4.")).collect();
        assert!(!rows.is_empty(), "{heading:?}");
        for row in rows {
            let cells: Vec<&str> = row.split(" | ").collect();
            assert!(cells.len() >= 4, "{row}");
            let ids = cells[0].trim_start_matches("| ");
            let key = cells[1].trim_matches('`');
            let references: Vec<String> = cells[2].split(", ").map(str::to_string).collect();
            for id in ids.split(", ") {
                let id = id.trim_matches('`');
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
     4.9.1\tvalid\t-\tdefault\tRoot,CA,EE\tRootCRL\tNot Judged\n\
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
        "| Judged for rssig | 2 |",
        "| rssig fail-closed | 1 |",
        "| Not read by the harness | 1 |",
        "| Searches compared: rejected | 9 |",
        "| 4.2 | invalid: not-yet-valid | `certificate_not_yet_valid` | path | agree | 1 |",
        "| 4.9 | no policy tree | valid | `certificate_not_yet_valid` | 1 |",
        "- `4.1.2`: not read: ",
        "| Problems (each fails the run) | 0 |",
    ] {
        assert!(summary.contains(text), "{text}\n{summary}");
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
        ask_trust(&files, false, NOW),
        ask_trust(&files, true, NOW),
    ] {
        assert_eq!(verdict.key(), "certificate_not_yet_valid");
    }
    assert_eq!(ask_builders(&files, NOW).1, Some(PathsCompared::Rejected));
    let mut unloadable = read_files(&corpus, &row).unwrap();
    unloadable.anchor = b"not a certificate".to_vec();
    assert_eq!(
        ask_trust(&unloadable, false, NOW).key(),
        "trust_load:Roots:InvalidEncoding"
    );
    let mut unloadable = read_files(&corpus, &row).unwrap();
    unloadable.crls = vec![b"not a CRL".to_vec()];
    assert_eq!(
        ask_trust(&unloadable, false, NOW).key(),
        "certificate_not_yet_valid"
    );
    assert_eq!(
        ask_trust(&unloadable, true, NOW).key(),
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
    let (verdict, compared) = asked(|| ask_trust(&files, false, valid_at), Verdict::Panic);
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
/// the signer of `bad-path-leaf-no-eku.exe` carries no extKeyUsage, as a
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
    let exe = format!("{}/tests/fixtures/bad-path-leaf-no-eku.exe", repository());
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
        .filter(|files| ask_trust(files, false, valid_at) == Verdict::Accept)
        .collect();
    assert_eq!(accepted.len(), 1);
    let files = &accepted[0];
    let (verdict, compared) = asked(|| ask_trust(files, false, valid_at), Verdict::Panic);
    assert_eq!(verdict, Verdict::Accept);
    assert_eq!(
        (compared.accepted, compared.rejected, compared.skipped),
        (1, 0, 0)
    );
    let (verdict, compared) = asked(|| ask_trust(files, true, valid_at), Verdict::Panic);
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
            asked(|| ask_trust(&files, false, 1_800_000_000), Verdict::Panic)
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
    let count = |section: Option<&str>, class: Class| {
        triage
            .iter()
            .filter(|(id, triaged)| {
                let row = rows.iter().find(|row| row.id == **id).unwrap();
                triaged.class == class && section.is_none_or(|s| row.section() == s)
            })
            .count()
    };
    let line = |name: &str, section: Option<&str>| {
        let of = |scope: Option<Scope>| {
            rows.iter()
                .filter(|row| section.is_none_or(|s| row.section() == s))
                .filter(|row| {
                    scope.is_none_or(|scope| {
                        (row.scope() == Scope::Judged) == (scope == Scope::Judged)
                    })
                })
                .count()
        };
        let (tests, judged) = (of(None), of(Some(Scope::Judged)));
        let (open, closed, other) = (
            count(section, Class::FailOpen),
            count(section, Class::FailClosed),
            count(section, Class::OtherReason),
        );
        format!(
            "| {name} | {tests} | {judged} | {} | {open} | {closed} | {other} | {} |",
            judged - open - closed - other,
            tests - judged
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
    let judged = rows.iter().filter(|r| r.scope() == Scope::Judged).count();
    let agree = judged - triage.len();
    for total in [
        format!("| Rows of the table | {} |", rows.len()),
        format!("| Judged for rssig | {judged} |"),
        format!("| rssig agrees with PKITS | {agree} |"),
        format!("| rssig fail-open | {} |", count(None, Class::FailOpen)),
        format!("| rssig fail-closed | {} |", count(None, Class::FailClosed)),
        format!(
            "| rssig rejects for another reason than PKITS names | {} |",
            count(None, Class::OtherReason)
        ),
    ] {
        assert!(doc.contains(&total), "{total}");
    }
}
