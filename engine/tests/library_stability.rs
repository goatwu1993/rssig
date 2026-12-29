#![cfg(feature = "verify")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
#[path = "common/whole.rs"]
mod whole;
use rssig_engine::{
    Include, TrustLoadError, TrustLoadErrorCode, TrustLoadErrorKind, TrustStore, Verification,
    VerifyOptions, parse::Pe,
};
use std::error::Error;
use whole::Whole;

// Pins the trust-loading signatures to `TrustLoadError`. It guards these three
// loaders only (the application's OS adapter feeds `from_system_roots`); docs/architecture.md states the crate-wide rule that `anyhow` stays internal.
#[test]
fn trust_loading_signatures_return_trust_load_error() {
    let _: fn(&mut TrustStore, &[u8]) -> Result<(), TrustLoadError> = TrustStore::add_roots;
    let _: fn(&mut TrustStore, &[u8]) -> Result<(), TrustLoadError> = TrustStore::add_crl;
    type FromSystemRoots =
        fn(Vec<Vec<u8>>, Vec<std::io::Error>) -> Result<TrustStore, TrustLoadError>;
    let _: FromSystemRoots = TrustStore::from_system_roots::<Vec<Vec<u8>>, Vec<u8>, std::io::Error>;
}

/// `{}` names the failure, `source()` walks its causes, and `{:#}` is exactly
/// `{}` followed by each cause once.
fn assert_causes_once(error: &dyn Error, alternate: &str) {
    let mut walked = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        walked.push_str(&format!(": {next}"));
        cause = next.source();
    }
    assert_eq!(walked, alternate);
}

#[test]
fn typed_load_errors_preserve_causes() {
    let mut store = TrustStore::default();
    let bad = include_bytes!("../../tests/fixtures/good-pe64.exe");
    for (kind, summary, error) in [
        (
            TrustLoadErrorKind::Roots,
            "invalid root encoding in trust input entry 1",
            store.add_roots(bad).unwrap_err(),
        ),
        (
            TrustLoadErrorKind::Crl,
            "invalid CRL encoding in trust input entry 1",
            store.add_crl(bad).unwrap_err(),
        ),
    ] {
        assert_eq!(error.kind(), kind);
        assert_eq!(error.code(), TrustLoadErrorCode::InvalidEncoding);
        assert_eq!(error.entry_index(), Some(1));
        assert_eq!(error.to_string(), summary);
        let chain = format!("{error:#}");
        // The DER decoder's cause survives below the summary, exactly once.
        assert!(chain.starts_with(&format!("{summary}: ")), "{chain}");
        assert!(chain.contains("ASN.1"), "{chain}");
        assert_eq!(chain.matches("trust input entry").count(), 1, "{chain}");
        assert_causes_once(&error, &chain);
        // The CLI converts with `?` and `.with_context`; that path keeps the type.
        let wrapped = anyhow::Error::from(error).context("loading");
        assert_eq!(format!("{wrapped:#}"), format!("loading: {chain}"));
        assert_eq!(
            wrapped.downcast_ref::<TrustLoadError>().unwrap().kind(),
            kind
        );
    }
    let error = store.add_roots(b"").unwrap_err();
    assert_eq!(error.code(), TrustLoadErrorCode::EmptyInput);
    assert_eq!(format!("{error:#}"), "empty trust input");
    assert!(error.source().is_none());
    // Loading failures must not discard previously supplied good evidence.
    store
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    store
        .add_crl(include_bytes!("../../tests/fixtures/good.crl"))
        .unwrap();
    assert!(store.add_roots(bad).is_err());
    assert!(store.add_crl(bad).is_err());
    rssig_engine::verify(bad, &VerifyOptions::trusted(&store, 1800000000)).unwrap();
}

#[test]
fn verification_can_repeat_after_success_and_policy_failure() {
    let bytes = include_bytes!("../../tests/fixtures/good-pe64.exe");
    let parsed = Pe::parse(bytes).unwrap();
    let original_signature = parsed.signature().unwrap();
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    let trusted = VerifyOptions::trusted(&store, 1800000000);
    let integrity = VerifyOptions::integrity_only(1800000000);
    let first = rssig_engine::verify(bytes, &integrity).unwrap().whole();
    assert_eq!(
        rssig_engine::verify(bytes, &trusted)
            .unwrap_err()
            .error()
            .code,
        rssig_engine::domain::ErrorCode::RevocationUnknown
    );
    assert_eq!(
        rssig_engine::verify(bytes, &integrity).unwrap().whole(),
        first
    );
    assert_eq!(parsed.signature().unwrap(), original_signature);
    let (answer, _) = first;
    assert_eq!(answer["policy"]["trust"], "none");
    assert_eq!(answer["signatures"][0]["verified"], true);
    assert!(answer["signatures"][0].get("path").is_none());
}

#[test]
fn reusable_package_adapters_recover_after_policy_failure() {
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    let trusted = VerifyOptions::trusted(&store, 1800000000);
    let integrity = VerifyOptions::integrity_only(1800000000);
    let mut msi =
        rssig_engine::parse::Msi::parse(include_bytes!("../../tests/fixtures/msi-good-pe64.msi"))
            .unwrap();
    let msi_signature = msi.signature().to_vec();
    let first = rssig_engine::verify_parsed_msi(&mut msi, &integrity)
        .unwrap()
        .whole();
    assert_eq!(
        rssig_engine::verify_parsed_msi(&mut msi, &trusted)
            .unwrap_err()
            .error()
            .code,
        rssig_engine::domain::ErrorCode::RevocationUnknown
    );
    assert_eq!(
        rssig_engine::verify_parsed_msi(&mut msi, &integrity)
            .unwrap()
            .whole(),
        first
    );
    assert_eq!(msi.signature(), msi_signature);
    let appx =
        rssig_engine::parse::Appx::parse(include_bytes!("../../tests/fixtures/good.msix")).unwrap();
    let signature_pointer = appx.signature().as_ptr();
    let first = rssig_engine::verify_parsed_appx(&appx, &integrity)
        .unwrap()
        .whole();
    assert_eq!(
        rssig_engine::verify_parsed_appx(&appx, &trusted)
            .unwrap_err()
            .error()
            .code,
        rssig_engine::domain::ErrorCode::RevocationUnknown
    );
    assert_eq!(
        rssig_engine::verify_parsed_appx(&appx, &integrity)
            .unwrap()
            .whole(),
        first
    );
    assert_eq!(appx.signature().as_ptr(), signature_pointer);
}

/// LIB-T015: a digest algorithm serializes as its documented lowercase name,
/// in both directions, and the `Debug` spelling it replaced is not read back.
#[test]
fn digest_algorithm_serializes_as_its_documented_name() {
    use rssig_engine::domain::DigestAlgorithm;
    for (algorithm, name) in [
        (DigestAlgorithm::Sha1, "sha1"),
        (DigestAlgorithm::Sha256, "sha256"),
        (DigestAlgorithm::Sha384, "sha384"),
        (DigestAlgorithm::Sha512, "sha512"),
    ] {
        assert_eq!(serde_json::to_value(algorithm).unwrap(), name);
        assert_eq!(algorithm.as_str(), name);
        assert_eq!(algorithm.to_string(), name);
        assert_eq!(
            serde_json::from_value::<DigestAlgorithm>(name.into()).unwrap(),
            algorithm
        );
        let debug = format!("{algorithm:?}");
        assert!(serde_json::from_value::<DigestAlgorithm>(debug.into()).is_err());
    }
}

/// LIB-T012: a certificate report, or what a failure holds of a CRL, leaves
/// out a value it does not have, never writing `null`, and the library reads
/// its own output back; a CRL an answer lists has no value to leave out.
#[test]
fn absent_certificate_and_crl_values_are_omitted_and_read_back() {
    use rssig_engine::domain::{
        BasicConstraintsReport, CertificateReport, DistinguishedName, FailureCrlReport,
        IncludedCrl, OidReport,
    };
    // The report structs are `#[non_exhaustive]` (LIB-T014), so a consumer
    // builds one by reading its JSON, not with a struct literal.
    let name: DistinguishedName = serde_json::from_value(serde_json::json!({
        "display": "",
        "common_names": [],
        "organizations": [],
        "organizational_units": [],
        "countries": [],
        "rdns": [[{
            "oid": "2.5.4.5",
            "asn1_tag": "teletex_string",
            "raw_value_hex": "37"
        }]]
    }))
    .unwrap();
    let unnamed: OidReport = serde_json::from_value(serde_json::json!({"oid": "1.2.3"})).unwrap();
    let certificate: CertificateReport = serde_json::from_value(serde_json::json!({
        "sha256": "",
        "der_hex": "",
        "serial_number": "01",
        "version": 3,
        "subject": name,
        "issuer": name,
        "not_before": 0,
        "not_after": 1,
        "public_key_algorithm": unnamed,
        "signature_algorithm": unnamed,
        "undecoded_extensions": [],
        "extensions": []
    }))
    .unwrap();
    let json = serde_json::to_value(&certificate).unwrap();
    for field in ["extended_key_usage", "key_usage", "basic_constraints"] {
        assert!(json.get(field).is_none(), "{field}: {json}");
    }
    let attribute = &json["subject"]["rdns"][0][0];
    assert!(attribute.get("name").is_none(), "{attribute}");
    assert!(attribute.get("value").is_none(), "{attribute}");
    assert!(json["signature_algorithm"].get("name").is_none(), "{json}");
    let back: CertificateReport = serde_json::from_value(json.clone()).unwrap();
    assert!(back.extended_key_usage.is_none() && back.key_usage.is_none());
    assert!(back.basic_constraints.is_none());
    assert!(back.subject.rdns[0][0].name.is_none() && back.subject.rdns[0][0].value.is_none());
    assert!(back.signature_algorithm.name.is_none());
    assert_eq!(serde_json::to_value(&back).unwrap(), json);

    let constraints: BasicConstraintsReport =
        serde_json::from_value(serde_json::json!({"critical": true, "ca": false})).unwrap();
    let json = serde_json::to_value(&constraints).unwrap();
    assert!(json.get("path_length").is_none(), "{json}");
    let back: BasicConstraintsReport = serde_json::from_value(json).unwrap();
    assert!(back.path_length.is_none());

    let crl: FailureCrlReport = serde_json::from_value(serde_json::json!({
        "sha256": "",
        "issuer": name,
        "this_update": 0,
        "signature_algorithm": unnamed,
        "role": "supplied",
        "extensions": []
    }))
    .unwrap();
    let json = serde_json::to_value(&crl).unwrap();
    assert!(json.get("next_update").is_none(), "{json}");
    let back: FailureCrlReport = serde_json::from_value(json.clone()).unwrap();
    assert!(back.next_update.is_none());
    assert_eq!(serde_json::to_value(&back).unwrap(), json);

    // A CRL object reads `None` for a nextUpdate the CRL does not have.
    let without = include_bytes!("../../tests/fixtures/crl-root-no-next-update.crl");
    let without = rssig_engine::x509::Crl::from_der(without).unwrap();
    assert!(without.next_update().is_none());
    // An answer's entry of a CRL has both its members, and reads back.
    let listed = serde_json::json!({"sha256": without.sha256(), "pem": without.to_pem()});
    let back: IncludedCrl = serde_json::from_value(listed.clone()).unwrap();
    assert_eq!(serde_json::to_value(&back).unwrap(), listed);
    for member in ["sha256", "pem"] {
        let mut lacking = listed.clone();
        lacking.as_object_mut().unwrap().remove(member);
        assert!(serde_json::from_value::<IncludedCrl>(lacking).is_err());
    }
}

/// CRL-065: what a failure holds of a CRL reads back whether it is whole or
/// cut.
#[test]
fn a_failures_crl_and_entries_read_back_whole_or_cut() {
    use rssig_engine::domain::{FailureCrlReport, RevokedCertificateReport};
    let crl = |issuer: &str, value: &str| {
        let json = format!(
            r#"{{"sha256": "aa", {issuer}, "this_update": 0, "role": "supplied",
                "signature_algorithm": {{"oid": "1.2.3"}},
                "extensions": [{{"oid": "1.2.3", "critical": false, {value}}}]}}"#
        );
        serde_json::from_str::<serde_json::Value>(&json).unwrap()
    };
    let whole = crl(
        r#""issuer": {"display": "", "common_names": [], "organizations": [],
            "organizational_units": [], "countries": [], "rdns": []}"#,
        r#""value_der_hex": "00""#,
    );
    let mut cut = crl(
        r#""issuer_length": 257, "issuer_sha256": "bb""#,
        r#""value_length": 257, "value_sha256": "cc""#,
    );
    cut["extensions_omitted"] = 1.into();
    for json in [&whole, &cut] {
        let back: FailureCrlReport = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(&serde_json::to_value(&back).unwrap(), json);
        let entry = serde_json::json!({
            "serial_number": "02",
            "revocation_time": 0,
            "extensions": json["extensions"],
            "extensions_omitted": 2,
        });
        let back: RevokedCertificateReport = serde_json::from_value(entry.clone()).unwrap();
        assert_eq!(serde_json::to_value(&back).unwrap(), entry);
    }
}

/// LIB-T013: a signature or a timestamp of an answer leaves out a value it
/// does not have, and the library's own types read that output back; a
/// path's revocation has no method when it was not checked.
#[test]
fn absent_signature_timestamp_and_revocation_values_are_omitted_and_read_back() {
    use rssig_engine::domain::{Answer, PolicyRevocation, RevocationStatus};
    let read_back = |json: &serde_json::Value| {
        let back: Answer = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(&serde_json::to_value(&back).unwrap(), json);
        back
    };

    // Untimestamped, trusted, revocation not checked: no timestamp, no page
    // hashes, no revocation method.
    let bytes = include_bytes!("../../tests/fixtures/good-pe64.exe");
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    let mut options = VerifyOptions::trusted(&store, 1800000000);
    options.check_revocation = false;
    let verification = rssig_engine::verify(bytes, &options).unwrap();
    let json = serde_json::to_value(verification.answer(Include::none())).unwrap();
    let signature = &json["signatures"][0];
    assert!(signature.get("timestamp").is_none(), "timestamp is written");
    assert!(signature["digests"]["image"].is_object(), "{signature}");
    let digests = signature["digests"].as_object().unwrap();
    assert!(
        !digests.contains_key("page_hashes"),
        "page_hashes is written"
    );
    assert_eq!(json["policy"]["revocation"], "none");
    assert!(!json.to_string().contains("null"), "{json}");
    let back = read_back(&json);
    let signature = &back.signatures[0];
    assert!(signature.timestamp.is_none());
    assert!(signature.digests.as_ref().unwrap().page_hashes.is_none());
    assert_eq!(back.policy.revocation, PolicyRevocation::None);
    let verified = verification.signatures()[0].result().unwrap();
    assert!(verified.timestamp().is_none() && verified.digests().page_hashes.is_none());
    let revocation = verified.path().unwrap().revocation();
    assert!(matches!(revocation.status, RevocationStatus::NotChecked));
    assert!(revocation.method.is_none());

    // Timestamped, integrity only: no trust for the signature or its timestamp.
    let bytes = include_bytes!("../../tests/fixtures/tsa-good.exe");
    let integrity = VerifyOptions::integrity_only(1800000000);
    let verification = rssig_engine::verify(bytes, &integrity).unwrap();
    let json = serde_json::to_value(verification.answer(Include::none())).unwrap();
    let signature = &json["signatures"][0];
    for field in ["path", "time"] {
        assert!(signature.get(field).is_none(), "{field}: {signature}");
    }
    let timestamp = &signature["timestamp"];
    assert_eq!(timestamp["kind"], "rfc3161");
    assert!(timestamp.get("path").is_none(), "{timestamp}");
    assert!(!json.to_string().contains("null"), "{json}");
    let back = read_back(&json);
    let signature = &back.signatures[0];
    assert!(signature.path.is_empty() && signature.time.is_none());
    assert!(signature.timestamp.as_ref().unwrap().path.is_empty());
    let verified = verification.signatures()[0].result().unwrap();
    assert!(verified.path().is_none() && verified.time().is_none());
    assert!(verified.timestamp().unwrap().path().is_none());

    // A timestamp in the future without a fraction leaves the fraction out.
    let bytes = include_bytes!("../../tests/fixtures/bad-future-timestamp.exe");
    let error = rssig_engine::verify(bytes, &integrity)
        .unwrap_err()
        .into_error();
    assert_eq!(
        error.code,
        rssig_engine::domain::ErrorCode::TimestampInFuture
    );
    assert!(error.details.contains_key("signing_time"));
    assert!(
        !error.details.contains_key("fractional_seconds"),
        "{:?}",
        error.details
    );
}

/// The SHA-256 of each distinct certificate `verification` gives, in the
/// order [`Verification::answer`] documents for `certificates`: of each
/// verified signature in turn the signer, the certificates its SignedData
/// carries, its path with the configured root, its timestamp's signer, that
/// path and the certificates an RFC 3161 token carries; then, with
/// `members`, the same of each bundle member. A signature that failed is
/// refused: what its error names is not read here.
fn documented_order(verification: &Verification, members: bool) -> Vec<String> {
    fn list(verification: &Verification, members: bool, listed: &mut Vec<String>) {
        let mut add = |certificate: &rssig_engine::x509::Certificate| {
            let sha256 = certificate.sha256().to_owned();
            if !listed.contains(&sha256) {
                listed.push(sha256);
            }
        };
        for signature in verification.signatures() {
            let signature = signature.result().expect("every signature verified");
            add(signature.signer());
            signature.certificates().iter().for_each(&mut add);
            let path = signature.path().into_iter();
            path.flat_map(|path| path.certificates()).for_each(&mut add);
            if let Some(timestamp) = signature.timestamp() {
                add(timestamp.signer());
                let path = timestamp.path().into_iter();
                path.flat_map(|path| path.certificates()).for_each(&mut add);
                timestamp.certificates().iter().for_each(&mut add);
            }
        }
        if members {
            for member in verification.bundle_members() {
                list(member, members, listed);
            }
        }
    }
    let mut listed = Vec::new();
    list(verification, members, &mut listed);
    listed
}

/// The SHA-256 of each certificate an answer of `verification` lists when
/// asked for them, in the answer's order.
fn listed_certificates(verification: &Verification) -> Vec<String> {
    let answer = verification.answer(Include::none().certificates(true));
    let listed = answer.certificates.into_iter();
    listed.map(|certificate| certificate.sha256).collect()
}

/// CLI-T021: a verified signature and timestamp name their path in `path`,
/// left out without a path; an answer asked for them (`Include`) lists
/// `certificates` and `crls`, left out until asked; all are read back. The
/// list is made of the objects the result holds, in the documented order,
/// each once.
#[test]
fn a_path_included_certificates_and_crl_pem_are_left_out_when_absent_and_read_back() {
    use rssig_engine::domain::Answer;
    let read_back = |json: &serde_json::Value| {
        let back: Answer = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(&serde_json::to_value(&back).unwrap(), json);
        back
    };
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    store
        .add_crl(include_bytes!("../../tests/fixtures/good.crl"))
        .unwrap();
    let options = VerifyOptions::trusted(&store, 1800000000);
    let bytes = include_bytes!("../../tests/fixtures/tsa-good.exe");
    let with_certificates = Include::none().certificates(true);
    let everything = with_certificates.crls(true);

    // Not asked: no `certificates`, no `crls`, and a path of each.
    let verification = rssig_engine::verify(bytes, &options).unwrap();
    let plain = serde_json::to_value(verification.answer(Include::none())).unwrap();
    assert!(plain.get("certificates").is_none(), "{plain}");
    assert!(plain.get("crls").is_none(), "{plain}");
    let signature = &plain["signatures"][0];
    assert_eq!(signature["path"][1]["subject"], "CN=rssig test root");
    let timestamp = &signature["timestamp"];
    assert_eq!(timestamp["path"][0]["subject"], "CN=rssig test TSA");
    let back = read_back(&plain);
    assert!(back.certificates.is_empty() && back.crls.is_empty());
    assert_eq!(back.signatures[0].path.len(), 2);
    assert_eq!(
        back.signatures[0].path[0].subject.as_deref(),
        Some("CN=rssig test publisher")
    );
    let stamp = back.signatures[0].timestamp.as_ref().unwrap();
    assert_eq!(stamp.path.len(), 2);

    // Asked: both are written and read back, and a second answer lists the
    // same.
    let included = verification.answer(everything);
    let listed = included.certificates.clone();
    assert_eq!(listed.len(), 3);
    assert_eq!(verification.answer(everything).certificates, listed);
    let with = serde_json::to_value(&included).unwrap();
    assert_eq!(with["certificates"].as_array().unwrap().len(), 3);
    let pem = with["crls"][0]["pem"].as_str().unwrap();
    assert!(pem.starts_with("-----BEGIN X509 CRL-----\n"), "{pem}");
    // The CRL is the one the result holds, written as its PEM each time.
    assert_eq!(verification.crls().len(), 1);
    assert_eq!(with["crls"][0]["sha256"], verification.crls()[0].sha256());
    assert_eq!(pem, verification.crls()[0].to_pem());
    assert_eq!(verification.answer(everything).crls, included.crls);
    let back = read_back(&with);
    assert_eq!(back.certificates, listed);
    assert_eq!(back.crls[0].pem, pem);
    // Each is asked for alone.
    let alone = verification.answer(with_certificates);
    assert!(alone.certificates == listed && alone.crls.is_empty());
    let alone = verification.answer(Include::none().crls(true));
    assert!(alone.certificates.is_empty() && alone.crls == included.crls);
    // Each entry is a certificate the result gives, as its PEM.
    let signer = verification.signatures()[0].result().unwrap().signer();
    assert_eq!(
        (listed[0].sha256.as_str(), &listed[0].pem),
        (signer.sha256(), &signer.to_pem())
    );

    // The certificate only a timestamp token carried is held by the
    // verification's result, which lists it after the TSA's path: the
    // signer, its root, the TSA, whose path ends at the same root, and the
    // token's other.
    let token = include_bytes!("../../tests/fixtures/good-rfc3161-token-unused-certificate.msix");
    let made = rssig_engine::verify(token, &options).unwrap();
    let before = listed_certificates(&made);
    assert_eq!(before.len(), 4);
    let signature = made.signatures()[0].result().unwrap();
    let stamp = signature.timestamp().unwrap();
    let chain = stamp.path().unwrap().certificates();
    assert_eq!((chain.len(), chain[1].sha256()), (2, before[1].as_str()));
    let path = signature.path().unwrap();
    assert_eq!(before[0], signature.signer().sha256());
    assert_eq!(before[1], path.anchor().unwrap().sha256());
    assert_eq!(before[2], stamp.signer().sha256());
    // The token carries the TSA's own too, which the list has from above.
    let carried = stamp.certificates();
    let names = carried.iter().map(|c| c.subject().display.clone());
    assert_eq!(
        names.collect::<Vec<_>>(),
        ["CN=rssig test TSA", "CN=another"]
    );
    let gives = |certificates: &[rssig_engine::x509::Certificate]| {
        let mut certificates = certificates.iter();
        certificates.any(|certificate| certificate.sha256() == before[3])
    };
    assert!(gives(&stamp.certificates()));
    assert!(!gives(signature.certificates()) && !gives(path.certificates()) && !gives(chain));
    assert_eq!(before, documented_order(&made, true));
    // Written with it, an answer read back keeps it.
    let written = made.answer(with_certificates);
    let kept = read_back(&serde_json::to_value(&written).unwrap());
    assert_eq!(kept.certificates, written.certificates);
    assert_eq!(kept.certificates.len(), 4);

    // A timestamp's signer is listed where nothing else of the result holds
    // it: without trust there is no path, while this file's signature does
    // not carry it.
    let unchained = VerifyOptions::integrity_only(1800000000);
    let unchained = rssig_engine::verify(token, &unchained).unwrap();
    let signature = unchained.signatures()[0].result().unwrap();
    let stamp = signature.timestamp().unwrap();
    assert!(signature.path().is_none() && stamp.path().is_none());
    let tsa = stamp.signer().sha256();
    let mut carried = signature.certificates().iter();
    assert!(!carried.any(|certificate| certificate.sha256() == tsa));
    let digests = listed_certificates(&unchained);
    assert_eq!(digests[..2], [signature.signer().sha256(), tsa]);
    assert_eq!(digests, documented_order(&unchained, true));

    // Integrity only: no trust, so no path; the certificates are listed.
    let integrity = VerifyOptions::integrity_only(1800000000);
    let unchained = rssig_engine::verify(bytes, &integrity).unwrap();
    let json = serde_json::to_value(unchained.answer(everything)).unwrap();
    let signature = &json["signatures"][0];
    assert!(signature.get("path").is_none(), "{signature}");
    let timestamp = &signature["timestamp"];
    assert!(timestamp.get("path").is_none(), "{timestamp}");
    assert!(json.get("crls").is_none());
    assert_eq!(json["certificates"].as_array().unwrap().len(), 3);
    let back = read_back(&json);
    assert!(back.signatures[0].path.is_empty());

    // Each signature in turn: what a second signature alone gives is listed
    // after everything the first gives, and not before it.
    let nested = include_bytes!("../../tests/fixtures/good-nested-signer-eku.exe");
    let two = rssig_engine::verify(nested, &integrity).unwrap();
    let signatures: Vec<_> = two.verified().collect();
    assert_eq!(signatures.len(), 2);
    let digests = listed_certificates(&two);
    let at = |sha256: &str| digests.iter().position(|digest| digest == sha256).unwrap();
    let first = signatures[0].certificates().iter();
    let last_of_first = first.map(|certificate| at(certificate.sha256())).max();
    assert_eq!(at(signatures[0].signer().sha256()), 0);
    let mut first = signatures[0].certificates().iter();
    let second = signatures[1].signer();
    assert!(!first.any(|certificate| certificate == second));
    assert!(Some(at(second.sha256())) > last_of_first);
    assert_eq!(digests, documented_order(&two, true));

    // A certificate of another form is not listed, a signature's or a
    // timestamp token's: each entry is a certificate one of the objects
    // gives, and each of those once.
    let sha256 = |hex: &str| {
        use sha2::Digest;
        let octets = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
        let der: Vec<u8> = (0..hex.len()).step_by(2).map(octets).collect();
        format!("{:x}", sha2::Sha256::digest(der))
    };
    let choices: [(&[u8], bool); 2] = [
        (
            include_bytes!("../../tests/fixtures/good-pe-certificate-choice.exe"),
            false,
        ),
        (
            include_bytes!("../../tests/fixtures/good-rfc3161-certificate-choice.exe"),
            true,
        ),
    ];
    for (file, of_timestamp) in choices {
        let made = rssig_engine::verify(file, &options).unwrap();
        let signature = made.signatures()[0].result().unwrap();
        let others = match signature.timestamp() {
            Some(timestamp) if of_timestamp => timestamp.other_certificate_choices(),
            _ => signature.other_certificate_choices(),
        };
        assert!(!others.is_empty(), "{of_timestamp}");
        let mut held = listed_certificates(&made);
        for other in others {
            assert!(!held.contains(&sha256(&other.der)), "{of_timestamp}");
        }
        let mut given = documented_order(&made, true);
        held.sort();
        given.sort();
        assert_eq!(held, given, "{of_timestamp}");
    }

    // A bundle member's certificates are listed in the bundle's result, after
    // the bundle's own, and the member's answer lists none: here a member's
    // nested signature has a signer the bundle's signature does not hold.
    let bundle = include_bytes!(
        "../../tests/fixtures/policy-appxbundle-member-nested-signer-beside-primary.msixbundle"
    );
    let made = rssig_engine::verify(bundle, &integrity).unwrap();
    let digests = listed_certificates(&made);
    let own = documented_order(&made, false);
    assert_eq!(
        digests[0],
        made.signatures()[0].result().unwrap().signer().sha256()
    );
    assert_eq!(digests[..own.len()], own);
    assert!(digests.len() > own.len());
    assert_eq!(digests, documented_order(&made, true));
    let lists_none = |answer: &Answer| {
        let members = answer.appx.as_ref().unwrap().bundle_packages.as_ref();
        let mut members = members.unwrap().iter();
        members.all(|member| member.verification.certificates.is_empty())
    };
    assert!(lists_none(&made.answer(everything)));
    // The same of each member, in turn, of a bundle of two.
    let bundle = include_bytes!("../../tests/fixtures/good-appxbundle-multi.msixbundle");
    let made = rssig_engine::verify(bundle, &options).unwrap();
    // The members come in the order of the packages the answer lists: the two
    // packages differ, so their digests tell which is which.
    let packages = made.appx().unwrap().bundle_packages.as_ref().unwrap();
    let listed: Vec<_> = packages
        .iter()
        .map(|package| package.verification.file_sha256.as_str())
        .collect();
    let members: Vec<_> = made
        .bundle_members()
        .iter()
        .map(|member| member.file_sha256())
        .collect();
    assert_eq!(members, listed);
    assert_eq!(listed.len(), 2);
    assert_ne!(listed[0], listed[1]);
    assert_eq!(listed_certificates(&made), documented_order(&made, true));
    let answer = made.answer(everything);
    assert!(lists_none(&answer));
    // The bundle's answer lists the store's CRLs, and no member's does.
    assert_eq!(answer.crls.len(), 1);
    let members = answer.appx.as_ref().unwrap().bundle_packages.as_ref();
    let mut members = members.unwrap().iter();
    assert!(members.all(|member| member.verification.crls.is_empty()));
}

/// CLI-T021: an answer asked for the certificates lists, after those of the
/// verified signatures, those that the error of each signature that failed
/// names, from the DER the error holds, and an answer read back keeps them.
#[test]
fn include_certificates_lists_what_the_error_of_a_failed_entry_names() {
    use rssig_engine::domain::{Answer, SignaturePolicy};
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    store
        .add_crl(include_bytes!("../../tests/fixtures/good.crl"))
        .unwrap();
    let mut options = VerifyOptions::trusted(&store, 1800000000);
    options.signatures = SignaturePolicy::Any;
    let file = include_bytes!("../../tests/fixtures/good-nested-signer-eku.exe");
    let result = rssig_engine::verify(file, &options).unwrap();
    let plain = serde_json::to_value(result.answer(Include::none())).unwrap();
    let error = result.signatures()[1].result().unwrap_err();
    let named = error.details["certificate"]["sha256"].as_str().unwrap();
    let (named, der) = (named.to_owned(), error.certificate_der(named).unwrap());
    let pem = rssig_engine::x509::Certificate::from_der(der)
        .unwrap()
        .to_pem();
    // Nothing of the verified signature holds it: the signature's own two
    // come first.
    assert_eq!(plain["signatures"][0]["verified"], true);
    assert!(!plain["signatures"][0].to_string().contains(&named));
    assert!(plain.get("certificates").is_none(), "{plain}");
    let verified = result.signatures()[0].result().unwrap();
    let mut carried = verified.certificates().iter();
    assert!(carried.all(|certificate| certificate.sha256() != named));
    let with = result.answer(Include::none().certificates(true));
    let listed: Vec<_> = with.certificates.iter().map(|c| &*c.sha256).collect();
    let path: Vec<_> = verified
        .path()
        .unwrap()
        .certificates()
        .iter()
        .map(|c| c.sha256())
        .collect();
    assert_eq!(listed, [path[0], path[1], &named]);
    assert_eq!(with.certificates[2].pem, pem);

    // Read back, an answer keeps the error's.
    let written = serde_json::to_value(&with).unwrap();
    let kept: Answer = serde_json::from_value(written.clone()).unwrap();
    assert_eq!(kept.certificates, with.certificates);
    assert_eq!(serde_json::to_value(&kept).unwrap(), written);
}

/// A path gives its own warnings: the signer's path's and then the
/// timestamp's path's are the signature's, for each kind of warning on each
/// kind of path.
#[test]
fn a_paths_warnings_are_those_its_signature_gives() {
    use rssig_engine::domain::{WarnedPath, Warning};
    const ROOT: &[u8] = include_bytes!("../../tests/fixtures/root.der");
    /// A file, its root, its CRLs, and the path and code of its warning.
    type Warned<'a> = (&'a str, &'a [u8], &'a [&'a [u8]], WarnedPath, &'a str);
    let cases: [Warned<'_>; 4] = [
        (
            "good-intermediate-explicit-false.exe",
            include_bytes!("../../tests/fixtures/root-explicit-false.der"),
            &[
                include_bytes!("../../tests/fixtures/crl-root-no-next-update-aki.crl"),
                include_bytes!("../../tests/fixtures/good-intermediate.crl"),
            ],
            WarnedPath::Signer,
            "decided_without_next_update",
        ),
        (
            "good-countersignature.exe",
            ROOT,
            &[include_bytes!(
                "../../tests/fixtures/crl-root-issuer-universal-no-next-update.crl"
            )],
            WarnedPath::Timestamp,
            "decided_without_next_update",
        ),
        (
            "time-expired-timestamped.exe",
            ROOT,
            &[include_bytes!(
                "../../tests/fixtures/time-root-revoked-leaf-superseded-after.crl"
            )],
            WarnedPath::Signer,
            "revoked_after_signing",
        ),
        (
            "time-expired-timestamped.exe",
            ROOT,
            &[include_bytes!(
                "../../tests/fixtures/time-root-revoked-tsa-superseded-after.crl"
            )],
            WarnedPath::Timestamp,
            "revoked_after_signing",
        ),
    ];
    for (input, root, crls, warned, code) in cases {
        let bytes = std::fs::read(format!("../tests/fixtures/{input}")).unwrap();
        let mut store = TrustStore::default();
        store.add_roots(root).unwrap();
        for crl in crls {
            store.add_crl(crl).unwrap();
        }
        let options = VerifyOptions::trusted(&store, 1_800_000_000);
        let verification = rssig_engine::verify(&bytes, &options).unwrap();
        let signature = verification.verified().next().unwrap();
        let signer = signature.path().unwrap().warnings(WarnedPath::Signer);
        let timestamp = signature
            .timestamp()
            .and_then(|timestamp| timestamp.path())
            .map(|path| path.warnings(WarnedPath::Timestamp))
            .unwrap_or_default();
        let of_path = match warned {
            WarnedPath::Signer => &signer,
            _ => &timestamp,
        };
        let written = serde_json::to_value(of_path).unwrap();
        assert_eq!(written[0]["code"], code, "{input}");
        assert!(
            of_path.iter().all(|warning| matches!(
                warning,
                Warning::DecidedWithoutNextUpdate { path, .. }
                | Warning::RevokedAfterSigning { path, .. } if *path == warned
            )),
            "{input}"
        );
        let both: Vec<_> = signer.iter().chain(&timestamp).cloned().collect();
        assert!(!both.is_empty(), "{input}");
        assert_eq!(both, signature.warnings(), "{input}");
    }
}

/// LIMIT-T043: the results, their parts, the certificate and CRL objects
/// and the answers are shareable across threads.
#[test]
fn the_results_and_their_objects_are_send_and_sync() {
    fn shareable<T: Send + Sync>() {}
    shareable::<Verification>();
    shareable::<rssig_engine::Rejection>();
    shareable::<rssig_engine::Signature>();
    shareable::<rssig_engine::VerifiedSignature>();
    shareable::<rssig_engine::CertificatePath>();
    shareable::<rssig_engine::Timestamp>();
    shareable::<rssig_engine::Revocation>();
    shareable::<Include>();
    shareable::<rssig_engine::x509::Certificate>();
    shareable::<rssig_engine::x509::Crl>();
    shareable::<rssig_engine::domain::Answer>();
    shareable::<rssig_engine::domain::RejectedAnswer>();
}

/// LIMIT-T043: a rejected file is never a value that reads as success. For
/// a file rejected under `all` whose first signature verified, the `Err` is
/// a `Rejection` whose `signatures` gives that verified signature and whose
/// `error` is the second signature's; its answer prints of the verified one
/// `verified` and where it is, and nothing to rely on; and `Rejection` has
/// no method that returns a `Verification`, which the scan of
/// `engine/src/result.rs` holds.
#[test]
fn a_rejection_gives_its_signatures_and_no_verification() {
    use rssig_engine::domain::{ErrorCode, SignaturePolicy, VerificationError};
    let file = include_bytes!("../../tests/fixtures/bad-nested-signature.exe");
    let options = VerifyOptions::integrity_only(1800000000);
    assert_eq!(options.signatures, SignaturePolicy::All);
    let result: Result<Verification, rssig_engine::Rejection> =
        rssig_engine::verify(file, &options);
    let rejection = result.unwrap_err();
    assert_eq!(rejection.error().code, ErrorCode::InvalidSignature);
    assert_eq!(rejection.policy().signatures, SignaturePolicy::All);
    let signatures = rejection.signatures();
    assert_eq!(signatures.len(), 2);
    let verified = signatures[0].result().unwrap();
    assert!(signatures[0].is_verified());
    assert_eq!(
        (signatures[0].nested_depth(), signatures[0].parent()),
        (0, None)
    );
    assert!(!verified.signer().sha256().is_empty());
    let failed = signatures[1].result().unwrap_err();
    assert!(!signatures[1].is_verified());
    assert_eq!(
        (signatures[1].nested_depth(), signatures[1].parent()),
        (1, Some(0))
    );
    assert_eq!(
        serde_json::to_value(failed).unwrap(),
        serde_json::to_value(rejection.error()).unwrap()
    );
    let answer = serde_json::to_value(rejection.answer()).unwrap();
    assert_eq!(
        answer["signatures"][0],
        serde_json::json!({"verified": true, "nested_depth": 0})
    );
    assert_eq!(answer["signatures"][1]["verified"], false);
    assert_eq!(answer["signatures"][1]["error"], answer["error"]);
    assert_eq!(
        serde_json::to_value(rejection.clone().into_error()).unwrap(),
        answer["error"]
    );
    // A caller's `?` turns it into that error.
    let converted = VerificationError::from(rejection.clone());
    assert_eq!(serde_json::to_value(converted).unwrap(), answer["error"]);

    // No function of `impl Rejection` names `Verification` in what it
    // returns, and nothing converts a `Rejection` into one.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/result.rs");
    let source = std::fs::read_to_string(path).unwrap();
    let (_, rest) = source.split_once("\nimpl Rejection {").unwrap();
    let (body, _) = rest.split_once("\n}\n").unwrap();
    let returns: Vec<&str> = body
        .split("fn ")
        .skip(1)
        .map(|function| {
            let (signature, _) = function.split_once('{').unwrap();
            let (_, returned) = signature.split_once("->").unwrap_or((signature, ""));
            returned.trim()
        })
        .collect();
    assert!(returns.len() >= 6, "{returns:?}");
    assert!(returns.contains(&"&VerificationError") && returns.contains(&"RejectedAnswer"));
    for returned in returns {
        let mut names = returned.split(|c: char| !c.is_alphanumeric() && c != '_');
        assert!(names.all(|name| name != "Verification"), "{returned}");
    }
    let compact: String = source.split_whitespace().collect();
    assert!(!compact.contains("From<Rejection>forVerification{"));
    assert!(!compact.contains("From<&Rejection>forVerification{"));
    assert!(!compact.contains("forRejection{typeTarget"));
}

/// LIB-T023: `VerificationError::detail` takes a value that converts to JSON
/// infallibly, so a value whose serialization could fail is converted, and
/// its failure handled, by the caller; the `compile_fail` example on
/// `detail` shows such a value refused. The rssig domain types it takes
/// convert to the JSON `serde_json::to_value` gives.
#[test]
fn detail_takes_values_that_convert_to_json_infallibly() {
    use rssig_engine::domain::{ErrorCode, Stage, VerificationError};
    use serde_json::Value;
    let _: fn(VerificationError, &str, Value) -> VerificationError = VerificationError::detail;
    let error = VerificationError::new(ErrorCode::InternalError, Stage::Input, "x")
        .detail("original_code", ErrorCode::CrlExpired)
        .detail("original_stage", Stage::Revocation);
    assert_eq!(error.details["original_code"], "crl_expired");
    assert_eq!(error.details["original_stage"], "revocation");
}

/// LIB-T028: a detail is never `null`. `detail` refuses an `Option`, a `Vec`
/// of them and `()` by type (the `compile_fail` examples on `detail` and in
/// `rssig_engine::detail` fail to compile only while that holds), and
/// `detail_if_some` leaves the member out for `None`.
#[test]
fn an_absent_detail_is_omitted_never_null() {
    use rssig_engine::domain::{ErrorCode, Stage, VerificationError};
    let error = VerificationError::new(ErrorCode::InternalError, Stage::Input, "x")
        .detail_if_some("present", Some("a"))
        .detail_if_some("absent", None::<&str>)
        .detail_if_some("count", Some(3usize))
        .detail_if_some("stage", None::<Stage>);
    assert_eq!(error.details["present"], "a");
    assert_eq!(error.details["count"], 3);
    assert!(!error.details.contains_key("absent"));
    assert!(!error.details.contains_key("stage"));
    assert!(!serde_json::to_string(&error).unwrap().contains("null"));
}

/// LIB-T031: a `Value` detail never carries `null`. `detail` is infallible, so
/// it strips what the type check cannot see: a top-level `null` leaves the
/// member out (as `detail_if_some(None)` does, and without replacing a member
/// already there), and an object member or array element that is `null`, at any
/// depth, is dropped. Planted through each accepted spelling of JSON
/// (`Value`, `Map<String, Value>`, `Vec<Value>`, `&[Value]`) on both errors.
#[test]
fn a_value_detail_holding_null_is_stripped_never_written() {
    use rssig_engine::domain::{ErrorCode, Stage, VerificationError};
    use serde_json::{Value, json};
    let nested = || json!({"keep": 1, "gone": null, "deep": {"x": [1, null, {"y": null, "z": "z"}], "n": null}});
    let stripped = json!({"keep": 1, "deep": {"x": [1, {"z": "z"}]}});
    let Value::Object(map) = nested() else {
        unreachable!()
    };
    let error = VerificationError::new(ErrorCode::InternalError, Stage::Input, "x")
        .detail("kept", "before")
        .detail("kept", Value::Null)
        .detail("top", Value::Null)
        .detail("object", nested())
        .detail("map", map.clone())
        .detail("vec", vec![nested(), Value::Null, json!(null)])
        .detail("slice", [Value::Null, json!([null])].as_slice())
        .detail("scalar", Value::from(2));
    assert_eq!(
        error.details["kept"], "before",
        "a null does not replace a member"
    );
    assert!(!error.details.contains_key("top"));
    assert_eq!(error.details["object"], stripped);
    assert_eq!(error.details["map"], stripped);
    assert_eq!(error.details["vec"], json!([stripped]));
    assert_eq!(error.details["slice"], json!([[]]));
    assert_eq!(error.details["scalar"], 2);
    assert!(!serde_json::to_string(&error).unwrap().contains("null"));

    #[cfg(feature = "retrieval")]
    {
        use rssig_engine::retrieval::{CrlSourceError, CrlSourceErrorKind};
        let error = CrlSourceError::new(CrlSourceErrorKind::Failed, "x")
            .detail("kept", "before")
            .detail("kept", Value::Null)
            .detail("top", Value::Null)
            .detail("object", nested())
            .detail("map", map)
            .detail("vec", vec![nested(), Value::Null]);
        assert_eq!(error.details["kept"], "before");
        assert!(!error.details.contains_key("top"));
        assert_eq!(error.details["object"], stripped);
        assert_eq!(error.details["map"], stripped);
        assert_eq!(error.details["vec"], json!([stripped]));
    }
}

/// LIB-T031: stripping `null` takes no stack per level of nesting. `detail` is
/// infallible, so a `Value` nested deeper than the stack allows (built by a
/// caller, not parsed: the parser stops at 128) must not abort it. The value
/// is never dropped because dropping a `Value` recurses, which is
/// `serde_json`'s and the caller's own.
#[test]
fn stripping_null_from_a_deeply_nested_value_detail_does_not_recurse() {
    use rssig_engine::domain::{ErrorCode, Stage, VerificationError};
    use serde_json::Value;
    let mut deep = Value::Array(vec![Value::Null]);
    for _ in 0..1_000_000 {
        deep = Value::Array(vec![deep, Value::Null]);
    }
    // Never dropped, not even while a failed assertion unwinds: that drop
    // would overflow the stack and lose the message.
    let error = std::mem::ManuallyDrop::new(
        VerificationError::new(ErrorCode::InternalError, Stage::Input, "x").detail("deep", deep),
    );
    let mut depth = 0usize;
    let mut at = &error.details["deep"];
    while let Value::Array(items) = at {
        match items.as_slice() {
            [next] => at = next,
            [] => break,
            other => panic!("a null was kept: {} elements at depth {depth}", other.len()),
        }
        depth += 1;
    }
    assert_eq!(depth, 1_000_000);
}

/// LIB-T028: the exact set `detail` accepts, checked by whether each type
/// implements `DetailValue`, which (unlike a `compile_fail` doctest on stable)
/// cannot pass because of an unrelated compile error. Method resolution picks
/// the by-value impl when the bound holds and the by-reference fallback when
/// it does not.
#[test]
fn detail_accepts_exactly_the_non_null_types() {
    use rssig_engine::detail::DetailValue;
    use std::marker::PhantomData;
    struct Probe<T>(PhantomData<T>);
    trait Yes {
        fn accepted(&self) -> bool {
            true
        }
    }
    impl<T: DetailValue> Yes for Probe<T> {}
    trait No {
        fn accepted(&self) -> bool {
            false
        }
    }
    impl<T> No for &Probe<T> {}
    macro_rules! accepted {
        ($t:ty) => {
            (&Probe::<$t>(PhantomData)).accepted()
        };
    }
    use rssig_engine::domain::{
        CertificateReport, CrlRetrievalReport, DigestReport, DistinguishedName, ErrorCode,
        NamedCertificate, Stage, VerificationError,
    };
    use serde_json::{Map, Number, Value};
    use std::borrow::Cow;
    assert!(accepted!(&str));
    assert!(accepted!(String));
    assert!(accepted!(Cow<'static, str>));
    assert!(accepted!(bool));
    assert!(accepted!(i8) && accepted!(i16) && accepted!(i32) && accepted!(i64));
    assert!(accepted!(isize) && accepted!(u8) && accepted!(u16) && accepted!(u32));
    assert!(accepted!(u64) && accepted!(usize));
    assert!(accepted!(Value) && accepted!(Map<String, Value>) && accepted!(Number));
    assert!(accepted!(Vec<String>) && accepted!(&[u32]) && accepted!(Vec<Vec<u8>>));
    assert!(accepted!(ErrorCode) && accepted!(&ErrorCode) && accepted!(Stage) && accepted!(&Stage));
    assert!(accepted!(NamedCertificate) && accepted!(&NamedCertificate));
    assert!(accepted!(Vec<NamedCertificate>));
    assert!(accepted!(DigestReport) && accepted!(&DigestReport));
    assert!(accepted!(CrlRetrievalReport) && accepted!(&CrlRetrievalReport));
    assert!(accepted!(VerificationError) && accepted!(&VerificationError));
    // PATH-042: an error names a certificate, and holds no report of one nor a
    // name as its parts.
    assert!(!accepted!(CertificateReport) && !accepted!(&CertificateReport));
    assert!(!accepted!(DistinguishedName) && !accepted!(&DistinguishedName));
    assert!(!accepted!(Option<Value>));
    assert!(!accepted!([u8; 1]));
    assert!(!accepted!(&u64));
    assert!(!accepted!(u128));
    assert!(!accepted!(Option<&str>));
    assert!(!accepted!(Option<String>));
    assert!(!accepted!(()));
    assert!(!accepted!(f64));
    assert!(!accepted!(f32));
    assert!(!accepted!(Vec<Option<&str>>));
    assert!(!accepted!(Vec<f64>));
    assert!(!accepted!(&[f64]));
}

/// An absent parse-report value is a missing member, never `null` (INSPECT-T002).
/// Indexing a missing member of a `serde_json::Value` yields `Null`, so each
/// check asks `get` and `contains_key`, which tell the two apart.
#[test]
fn absent_parse_report_values_are_omitted_and_read_back() {
    use rssig_engine::domain::ParseReport;
    let read_back = |report: &ParseReport| {
        let json = serde_json::to_value(report).unwrap();
        let back: ParseReport = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(&back).unwrap(), json);
        // The old shape, with each absent member written as `null`, still reads.
        fn nulled(value: &mut serde_json::Value) {
            match value {
                serde_json::Value::Object(map) => {
                    for key in [
                        "content_der",
                        "parameters_der",
                        "certificate",
                        "tst_info",
                        "cms",
                        "countersigner",
                        "parsed_time",
                        "fractional_seconds",
                    ] {
                        map.entry(key).or_insert(serde_json::Value::Null);
                    }
                    map.values_mut().for_each(nulled);
                }
                serde_json::Value::Array(items) => items.iter_mut().for_each(nulled),
                _ => {}
            }
        }
        let mut old = json.clone();
        nulled(&mut old);
        let from_old: ParseReport = serde_json::from_value(old).unwrap();
        assert_eq!(serde_json::to_value(&from_old).unwrap(), json);
        (json, back)
    };
    let absent = |value: &serde_json::Value, field: &str| {
        assert!(
            value.as_object().unwrap().get(field).is_none(),
            "{field} is written in {value}"
        );
    };

    // A detached CMS holding nested ones: no content, no algorithm parameters,
    // no TSTInfo, and a nested child without a countersigner or a time.
    let bytes = include_bytes!("../../tests/fixtures/parse-nested.der");
    let (json, back) = read_back(&rssig_engine::inspect::cms(bytes).unwrap().report_with_der());
    let cms = &json["signatures"][0];
    absent(&cms["inspection"], "tst_info");
    let child = &cms["inspection"]["signers"][0]["children"][0];
    assert_eq!(child["kind"], "nested");
    assert!(child["cms"].is_object());
    absent(child, "countersigner");
    absent(child, "parsed_time");
    let inspection = &back.signatures[0].inspection;
    assert!(inspection.tst_info.is_none());
    let child = &inspection.signers[0].children[0];
    assert!(child.cms.is_some() && child.countersigner.is_none() && child.parsed_time.is_none());

    let bytes = include_bytes!("../../tests/fixtures/parse-nested-depth8.der");
    let (json, back) = read_back(&rssig_engine::inspect::cms(bytes).unwrap().report_with_der());
    let cms = &json["signatures"][0];
    absent(cms, "content_der");
    absent(&cms["digest_algorithms"][0], "parameters_der");
    assert!(back.signatures[0].content_der.is_none());
    assert!(
        back.signatures[0].digest_algorithms[0]
            .parameters_der
            .is_none()
    );

    // An RFC 3161 timestamp: a time without a fraction, a TSTInfo, no cms child
    // of a countersignature.
    let bytes = include_bytes!("../../tests/fixtures/parse-rfc3161.der");
    let (json, back) = read_back(&rssig_engine::inspect::cms(bytes).unwrap().report_with_der());
    let child = &json["signatures"][0]["inspection"]["signers"][0]["children"][0];
    assert_eq!(child["kind"], "rfc3161");
    absent(&child["parsed_time"], "fractional_seconds");
    absent(child, "countersigner");
    let tst = &child["cms"]["inspection"]["tst_info"];
    assert!(tst.is_object(), "{tst}");
    absent(&tst["parsed_time"], "fractional_seconds");
    let time = back.signatures[0].inspection.signers[0].children[0]
        .parsed_time
        .as_ref()
        .unwrap();
    assert!(time.fractional_seconds.is_none());

    let bytes = include_bytes!("../../tests/fixtures/parse-countersignature.der");
    let (json, back) = read_back(&rssig_engine::inspect::cms(bytes).unwrap().report_with_der());
    let child = &json["signatures"][0]["inspection"]["signers"][0]["children"][0];
    assert_eq!(child["kind"], "pkcs9_countersignature");
    absent(child, "cms");
    assert!(child["countersigner"].is_object());
    assert!(
        back.signatures[0].inspection.signers[0].children[0]
            .cms
            .is_none()
    );

    // A certificate choice that is not X.509 has no decoded certificate.
    let bytes = include_bytes!("../../tests/fixtures/good-pe-certificate-choice.exe");
    let (json, back) = read_back(&rssig_engine::inspect::pe(bytes).unwrap().report_with_der());
    let choices = &json["signatures"][0]["certificate_choices"];
    assert_eq!(choices[2]["tag"], 161);
    absent(&choices[2], "certificate");
    assert!(choices[0]["certificate"].is_object());
    assert!(
        back.signatures[0].certificate_choices[2]
            .certificate
            .is_none()
    );
}

/// APPX-T004: an AppX report leaves out an architecture it does not have, a
/// missing member is not `null`, and the library's own types read the output
/// back.
#[test]
fn absent_appx_architectures_are_omitted_and_read_back() {
    use rssig_engine::domain::Answer;
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    let mut options = VerifyOptions::trusted(&store, 1800000000);
    options.check_revocation = false;
    let verified = |bytes: &[u8]| {
        let verification = rssig_engine::verify(bytes, &options).unwrap();
        serde_json::to_value(verification.answer(Include::none())).unwrap()
    };
    let read_back = |json: &serde_json::Value| {
        let back: Answer = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(&serde_json::to_value(&back).unwrap(), json);
        back
    };

    // A manifest Identity without ProcessorArchitecture: the member is
    // missing (`get` is `None`, which `Null` would not be), and it reads back
    // as `None`.
    let json = verified(include_bytes!(
        "../../tests/fixtures/good-appx-no-architecture.msix"
    ));
    let identity = json["appx"]["identity"].as_object().unwrap();
    assert!(
        !identity.contains_key("processor_architecture"),
        "{identity:?}"
    );
    let back = read_back(&json);
    assert!(
        back.appx
            .as_ref()
            .unwrap()
            .identity
            .processor_architecture
            .is_none()
    );

    // With the attribute, it is written.
    let json = verified(include_bytes!("../../tests/fixtures/good.msix"));
    assert_eq!(
        json["appx"]["identity"]["processor_architecture"],
        "neutral"
    );
    let back = read_back(&json);
    assert_eq!(
        back.appx.as_ref().unwrap().identity.processor_architecture,
        Some(rssig_engine::domain::AppxArchitecture::Neutral)
    );

    // A bundle package entry always has an effective architecture (a missing
    // `Architecture` attribute is `neutral`), so no verification writes it
    // absent; this fails if that stops being true (the fixture's entry has no
    // `Architecture`), and the type still leaves a missing one out and reads
    // that back.
    let mut json = verified(include_bytes!(
        "../../tests/fixtures/good-appxbundle-no-architecture.msixbundle"
    ));
    let packages = json["appx"]["bundle_packages"].as_array().unwrap();
    assert!(!packages.is_empty());
    for package in packages {
        assert_eq!(package["architecture"], "neutral", "{package}");
    }
    read_back(&json);
    let package = json["appx"]["bundle_packages"][0].as_object_mut().unwrap();
    assert!(package.remove("architecture").is_some());
    let back = read_back(&json);
    let package = &back
        .appx
        .as_ref()
        .unwrap()
        .bundle_packages
        .as_ref()
        .unwrap()[0];
    assert!(package.architecture.is_none());
    assert!(
        serde_json::to_value(package)
            .unwrap()
            .get("architecture")
            .is_none()
    );
}

/// LIB-T014: a command document built with `CommandReport::new` is ok exactly
/// when it has no root problem, so it never has `ok: true` beside RFC 9457
/// members or a failure without them (its public fields can still be assigned).
#[test]
fn a_command_report_is_ok_exactly_when_it_has_no_problem() {
    use rssig_engine::domain::{CommandName, CommandReport, ErrorCode, Stage, VerificationError};
    let clean = CommandReport::<u8>::new(CommandName::Verify, None, vec![1]);
    assert!(clean.ok);
    let json = serde_json::to_value(&clean).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["schema_version"], 2);
    assert!(json.get("error").is_none(), "{json}");
    assert!(json.get("type").is_none(), "{json}");

    let error = VerificationError::new(ErrorCode::ReadFailed, Stage::Input, "reading");
    let problem = error.problem.as_ref().clone();
    let failed = CommandReport::<u8>::new(CommandName::Verify, Some(problem), vec![]);
    assert!(!failed.ok);
    let json = serde_json::to_value(&failed).unwrap();
    assert_eq!(json["ok"], false);
    assert!(json.get("type").is_some(), "{json}");
    assert!(json.get("error").is_none(), "{json}");
}

/// LIB-T017: the codes and stages kept only for historical reports are gone,
/// so a report that names one no longer deserializes, and the code and stage
/// vocabularies that remain still do.
#[test]
fn historical_codes_and_stages_are_retired() {
    use rssig_engine::domain::{ErrorCode, Stage};
    for code in [
        "invalid_arguments",
        "invalid_test_suite",
        "test_assertion_failed",
    ] {
        assert!(
            serde_json::from_value::<ErrorCode>(code.into()).is_err(),
            "{code}"
        );
    }
    for stage in ["arguments", "test_suite"] {
        assert!(
            serde_json::from_value::<Stage>(stage.into()).is_err(),
            "{stage}"
        );
    }
    for code in ["configuration", "internal_error"] {
        assert!(
            serde_json::from_value::<ErrorCode>(code.into()).is_ok(),
            "{code}"
        );
    }
    assert!(serde_json::from_value::<Stage>("configuration".into()).is_ok());
    // A root `error` member of a command document is an unknown member.
    use rssig_engine::domain::CommandReport;
    let historical = serde_json::json!({
        "schema_version": 1, "command": "verify", "ok": false, "results": [],
        "type": "t", "title": "t", "detail": "d",
        "error": {"code": "invalid_arguments", "stage": "arguments", "message": "d"},
    });
    let report: CommandReport<u8> = serde_json::from_value(historical).unwrap();
    assert!(
        serde_json::to_value(&report)
            .unwrap()
            .get("error")
            .is_none()
    );
}

/// LIB-T030: `CrlSourceError::detail` and `detail_if_some` are bounded by
/// `DetailValue`, as `VerificationError::detail` is. Calling them with a
/// generic `DetailValue` fails to compile if the bound is widened to something
/// `DetailValue` does not imply, such as `impl Serialize`. Widening it to
/// `impl Into<Value>` (which accepts an `Option`) still compiles here; the
/// `compile_fail` doctest on `detail` is the guard for that.
#[cfg(feature = "retrieval")]
#[test]
fn crl_source_error_detail_takes_a_detail_value() {
    use rssig_engine::retrieval::{CrlSourceError, CrlSourceErrorKind};
    // `V` is only a `DetailValue`, not `Serialize`, so these compile only
    // while the methods ask no more than that.
    fn bound<V: rssig_engine::detail::DetailValue>(error: CrlSourceError, value: V) {
        let _ = error.detail("k", value);
    }
    fn bound_if_some<V: rssig_engine::detail::DetailValue>(error: CrlSourceError, v: Option<V>) {
        let _ = error.detail_if_some("k", v);
    }
    let _ = bound_if_some::<String>;
    let _ = bound::<String>;
    let error =
        CrlSourceError::new(CrlSourceErrorKind::Failed, "x").detail_if_some("a", None::<u8>);
    assert!(error.details.is_empty());
}
