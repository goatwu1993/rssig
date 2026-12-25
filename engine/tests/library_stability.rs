#![cfg(feature = "verify")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::{
    TrustLoadError, TrustLoadErrorCode, TrustLoadErrorKind, TrustStore, VerifyOptions, parse::Pe,
};
use std::error::Error;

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
    let first = serde_json::to_value(rssig_engine::verify(bytes, &integrity).unwrap()).unwrap();
    assert_eq!(
        rssig_engine::verify(bytes, &trusted).unwrap_err().code,
        rssig_engine::domain::ErrorCode::RevocationUnknown
    );
    assert_eq!(
        serde_json::to_value(rssig_engine::verify(bytes, &integrity).unwrap()).unwrap(),
        first
    );
    assert_eq!(parsed.signature().unwrap(), original_signature);
    assert_eq!(first["signatures"][0]["chain_trusted"], false);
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
    let first =
        serde_json::to_value(rssig_engine::verify_parsed_msi(&mut msi, &integrity).unwrap())
            .unwrap();
    assert_eq!(
        rssig_engine::verify_parsed_msi(&mut msi, &trusted)
            .unwrap_err()
            .code,
        rssig_engine::domain::ErrorCode::RevocationUnknown
    );
    assert_eq!(
        serde_json::to_value(rssig_engine::verify_parsed_msi(&mut msi, &integrity).unwrap())
            .unwrap(),
        first
    );
    assert_eq!(msi.signature(), msi_signature);
    let appx =
        rssig_engine::parse::Appx::parse(include_bytes!("../../tests/fixtures/good.msix")).unwrap();
    let signature_pointer = appx.signature().as_ptr();
    let first =
        serde_json::to_value(rssig_engine::verify_parsed_appx(&appx, &integrity).unwrap()).unwrap();
    assert_eq!(
        rssig_engine::verify_parsed_appx(&appx, &trusted)
            .unwrap_err()
            .code,
        rssig_engine::domain::ErrorCode::RevocationUnknown
    );
    assert_eq!(
        serde_json::to_value(rssig_engine::verify_parsed_appx(&appx, &integrity).unwrap()).unwrap(),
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

/// LIB-T012: a certificate or CRL report leaves out a value it does not have,
/// never writing `null`, and the library reads its own output back.
#[test]
fn absent_certificate_and_crl_values_are_omitted_and_read_back() {
    use rssig_engine::domain::{
        BasicConstraintsReport, CertificateReport, CrlReport, DistinguishedName, OidReport,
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

    let crl: CrlReport = serde_json::from_value(serde_json::json!({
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
    let back: CrlReport = serde_json::from_value(json.clone()).unwrap();
    assert!(back.next_update.is_none());
    assert_eq!(serde_json::to_value(&back).unwrap(), json);
}

/// CRL-065: what a failure holds of a CRL reads back whether it is whole or
/// cut, and a whole one is a `CrlReport` too.
#[test]
fn a_failures_crl_and_entries_read_back_whole_or_cut() {
    use rssig_engine::domain::{CrlReport, FailureCrlReport, RevokedCertificateReport};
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
    let back: CrlReport = serde_json::from_value(whole.clone()).unwrap();
    assert_eq!(serde_json::to_value(&back).unwrap(), whole);
    assert!(serde_json::from_value::<CrlReport>(cut).is_err());
}

/// LIB-T013: a signature, timestamp or revocation report leaves out a value it
/// does not have, and the library's own types read that output back.
#[test]
fn absent_signature_timestamp_and_revocation_values_are_omitted_and_read_back() {
    use rssig_engine::domain::{RevocationStatus, VerificationBundle};
    let read_back = |json: &serde_json::Value| {
        let back: VerificationBundle = serde_json::from_value(json.clone()).unwrap();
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
    let json = serde_json::to_value(rssig_engine::verify(bytes, &options).unwrap()).unwrap();
    let signature = &json["signatures"][0];
    for field in ["timestamp", "timestamp_verification", "page_hashes"] {
        assert!(signature.get(field).is_none(), "{field} is written");
    }
    let revocation = &signature["trust"]["revocation"];
    assert_eq!(revocation["status"], "not_checked");
    assert!(revocation.get("method").is_none(), "{revocation}");
    let back = read_back(&json);
    let signature = &back.signatures[0];
    assert!(signature.timestamp.is_none() && signature.timestamp_verification.is_none());
    assert!(signature.page_hashes.is_none());
    let revocation = &signature.trust.as_ref().unwrap().revocation;
    assert!(matches!(revocation.status, RevocationStatus::NotChecked));
    assert!(revocation.method.is_none());

    // Timestamped, integrity only: no trust for the signature or its timestamp.
    let bytes = include_bytes!("../../tests/fixtures/tsa-good.exe");
    let integrity = VerifyOptions::integrity_only(1800000000);
    let json = serde_json::to_value(rssig_engine::verify(bytes, &integrity).unwrap()).unwrap();
    let signature = &json["signatures"][0];
    assert!(signature.get("trust").is_none(), "{signature}");
    let timestamp = &signature["timestamp_verification"];
    assert_eq!(timestamp["kind"], "rfc3161");
    assert!(timestamp.get("trust").is_none(), "{timestamp}");
    let back = read_back(&json);
    let signature = &back.signatures[0];
    assert!(signature.trust.is_none());
    assert!(signature.timestamp.is_some());
    assert!(
        signature
            .timestamp_verification
            .as_ref()
            .unwrap()
            .trust
            .is_none()
    );

    // A timestamp in the future without a fraction leaves the fraction out.
    let bytes = include_bytes!("../../tests/fixtures/bad-future-timestamp.exe");
    let error = rssig_engine::verify(bytes, &integrity).unwrap_err();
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

/// CLI-T021: a verified signature and timestamp name their path in `path`,
/// left out without `trust`; `include_certificates` and `include_crls` add
/// `certificates` and each CRL's `pem`, left out until asked; all are read
/// back. A result read back holds the reports alone: no CRL's octets, and no
/// certificate that only a timestamp token carried.
#[test]
fn a_path_included_certificates_and_crl_pem_are_left_out_when_absent_and_read_back() {
    use rssig_engine::domain::{ErrorCode, Stage, VerificationBundle};
    let read_back = |json: &serde_json::Value| {
        let back: VerificationBundle = serde_json::from_value(json.clone()).unwrap();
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

    // Not asked: no `certificates`, no `pem`, and a path of each.
    let plain = serde_json::to_value(rssig_engine::verify(bytes, &options).unwrap()).unwrap();
    assert!(plain.get("certificates").is_none(), "{plain}");
    assert!(plain["crls"][0].get("pem").is_none(), "{plain}");
    let signature = &plain["signatures"][0];
    assert_eq!(signature["path"][1]["subject"], "CN=rssig test root");
    let timestamp = &signature["timestamp_verification"];
    assert_eq!(timestamp["path"][0]["subject"], "CN=rssig test TSA");
    let back = read_back(&plain);
    assert!(back.certificates.is_empty() && back.crls[0].pem.is_none());
    assert_eq!(back.signatures[0].path.len(), 2);
    assert_eq!(
        back.signatures[0].path[0].subject.as_deref(),
        Some("CN=rssig test publisher")
    );
    let stamp = back.signatures[0].timestamp_verification.as_ref().unwrap();
    assert_eq!(stamp.path.len(), 2);

    // Asked: both are written and read back, and a second call lists the same.
    let mut included = rssig_engine::verify(bytes, &options).unwrap();
    included.include_certificates().unwrap();
    included.include_crls();
    let listed = included.certificates.clone();
    assert_eq!(listed.len(), 3);
    included.include_certificates().unwrap();
    assert_eq!(included.certificates, listed);
    let with = serde_json::to_value(&included).unwrap();
    assert_eq!(with["certificates"].as_array().unwrap().len(), 3);
    let pem = with["crls"][0]["pem"].as_str().unwrap();
    assert!(pem.starts_with("-----BEGIN X509 CRL-----\n"), "{pem}");
    // A second call writes no CRL again: the text is the one it was, where
    // a new one would be held beside it while it was written.
    let written = included.crls[0].pem.as_ref().unwrap().as_ptr();
    included.include_crls();
    let again = included.crls[0].pem.as_ref().unwrap();
    assert!(core::ptr::eq(written, again.as_ptr()) && again == pem);
    let mut back = read_back(&with);
    assert_eq!(back.certificates, listed);
    assert_eq!(back.crls[0].pem.as_deref(), Some(pem));
    // Read back, an entry holds no DER, and keeps the PEM it has.
    back.include_crls();
    assert_eq!(back.crls[0].pem.as_deref(), Some(pem));

    // A result read back: its reports give the certificates, nothing gives
    // a CRL's octets.
    let mut read = read_back(&plain);
    read.include_crls();
    assert!(read.crls[0].pem.is_none());
    read.include_certificates().unwrap();
    assert_eq!(read.certificates, listed);

    // The certificate only a timestamp token carried is held by the
    // verification's result, and by none read back.
    let token = include_bytes!("../../tests/fixtures/good-rfc3161-token-unused-certificate.msix");
    let mut made = rssig_engine::verify(token, &options).unwrap();
    let mut read = read_back(&serde_json::to_value(&made).unwrap());
    made.include_certificates().unwrap();
    read.include_certificates().unwrap();
    assert_eq!(made.certificates.len(), 4);
    assert_eq!(read.certificates, made.certificates[..3]);
    // Written with it, a result read back keeps it: another call adds what
    // the list lacks and takes nothing out.
    let mut again = read_back(&serde_json::to_value(&made).unwrap());
    again.include_certificates().unwrap();
    assert_eq!(again.certificates, made.certificates);
    // And one that lacks an entry in the middle gains it at the end.
    again.certificates.remove(1);
    again.include_certificates().unwrap();
    let order = |at: &[usize]| -> Vec<_> { at.iter().map(|n| &made.certificates[*n]).collect() };
    assert_eq!(
        again.certificates.iter().collect::<Vec<_>>(),
        order(&[0, 2, 3, 1])
    );

    // The TSA's path is listed after the TSA: here its root is given the
    // report of a certificate nothing else of the result holds, as a TSA
    // under a root of its own has it.
    let elsewhere = VerifyOptions::integrity_only(1800000000);
    let elsewhere = rssig_engine::verify(
        include_bytes!("../../tests/fixtures/good-path-basic.exe"),
        &elsewhere,
    );
    let elsewhere = elsewhere.unwrap().signatures.remove(0).certificate;
    // And before what the token carries on no path: asked of the result the
    // verification made, which holds the token's certificates.
    let mut made = rssig_engine::verify(token, &options).unwrap();
    made.include_certificates().unwrap();
    let before: Vec<_> = made.certificates.drain(..).map(|c| c.sha256).collect();
    let stamp = made.signatures[0].timestamp_verification.as_mut().unwrap();
    let chain = &mut stamp.trust.as_mut().unwrap().chain;
    assert_eq!(
        (chain.len(), chain[1].sha256.as_str()),
        (2, before[1].as_str())
    );
    chain[1] = elsewhere.clone();
    made.include_certificates().unwrap();
    let digests: Vec<_> = made.certificates.iter().map(|c| &c.sha256).collect();
    // The signer, its root, the TSA, the TSA's new root, the token's other.
    let expected = [
        &before[0],
        &before[1],
        &before[2],
        &elsewhere.sha256,
        &before[3],
    ];
    assert_eq!(digests, expected);
    let other = serde_json::to_value(&elsewhere).unwrap();
    assert!(
        listed
            .iter()
            .all(|entry| other["sha256"] != entry.sha256.as_str())
    );
    let mut stamped = plain.clone();
    let chain = &mut stamped["signatures"][0]["timestamp_verification"]["trust"]["chain"];
    assert_eq!(chain.as_array().unwrap().len(), 2);
    chain[1] = other.clone();
    let mut read: VerificationBundle = serde_json::from_value(stamped).unwrap();
    read.include_certificates().unwrap();
    let digests: Vec<_> = read
        .certificates
        .iter()
        .map(|c| c.sha256.as_str())
        .collect();
    let tsa = plain["signatures"][0]["timestamp_verification"]["certificate"]["sha256"].as_str();
    assert_eq!(digests.len(), 4);
    assert_eq!(
        digests[2..],
        [tsa.unwrap(), other["sha256"].as_str().unwrap()]
    );

    // A timestamp's signer is listed where nothing else of the result holds
    // it: without trust there is no path, and read back there are no
    // token's certificates, while this file's signature does not carry it.
    let unchained = VerifyOptions::integrity_only(1800000000);
    let unchained = rssig_engine::verify(token, &unchained).unwrap();
    let tsa = unchained.signatures[0].timestamp_verification.as_ref();
    let tsa = tsa.unwrap().certificate.sha256.clone();
    let mut read = read_back(&serde_json::to_value(&unchained).unwrap());
    read.include_certificates().unwrap();
    let digests: Vec<_> = read.certificates.iter().map(|c| &c.sha256).collect();
    assert_eq!(digests, [&unchained.signatures[0].certificate.sha256, &tsa]);

    // Integrity only: no trust, so no path; the certificates are listed.
    let integrity = VerifyOptions::integrity_only(1800000000);
    let mut unchained = rssig_engine::verify(bytes, &integrity).unwrap();
    unchained.include_certificates().unwrap();
    unchained.include_crls();
    let json = serde_json::to_value(&unchained).unwrap();
    let signature = &json["signatures"][0];
    assert!(signature.get("path").is_none(), "{signature}");
    let timestamp = &signature["timestamp_verification"];
    assert!(timestamp.get("path").is_none(), "{timestamp}");
    assert!(json.get("crls").is_none());
    assert_eq!(json["certificates"].as_array().unwrap().len(), 3);
    let back = read_back(&json);
    assert!(back.signatures[0].path.is_empty());

    // A `der_hex` that is not hexadecimal: an error, and nothing listed.
    for not_hex in ["zz", "abc", "30 82"] {
        let mut broken = plain.clone();
        // The signer's report is the first met.
        broken["signatures"][0]["certificate"]["der_hex"] = not_hex.into();
        let mut read: VerificationBundle = serde_json::from_value(broken).unwrap();
        let error = read.include_certificates().unwrap_err();
        assert_eq!(error.code, ErrorCode::InternalError, "{not_hex}");
        // The error names the report by the `sha256` it gives.
        assert_eq!(error.stage, Stage::Certificate, "{not_hex}");
        let named = &plain["signatures"][0]["certificate"]["sha256"];
        assert_eq!(error.details.get("sha256"), Some(named), "{not_hex}");
        assert!(read.certificates.is_empty(), "{not_hex}");
    }
    // Nor is one that is another certificate's octets: an entry's `sha256`
    // is of what its `pem` holds. The list is left as it was, without the
    // signer the call had added before it met the report: here it had the
    // last entry alone.
    let mut swapped = serde_json::to_value(&included).unwrap();
    let signer = plain["signatures"][0]["certificate"].clone();
    let carried = swapped["signatures"][0]["embedded_certificates"].as_array_mut();
    let carried = carried.unwrap().iter_mut();
    let mut others = carried.filter(|report| report["sha256"] != signer["sha256"]);
    let other_report = others.next().unwrap();
    other_report["der_hex"] = signer["der_hex"].clone();
    let named = other_report["sha256"].clone();
    swapped["certificates"].as_array_mut().unwrap().drain(..2);
    let mut read: VerificationBundle = serde_json::from_value(swapped).unwrap();
    let error = read.include_certificates().unwrap_err();
    assert_eq!(error.code, ErrorCode::InternalError);
    assert!(error.message.contains("sha256 names"), "{}", error.message);
    assert_eq!(error.stage, Stage::Certificate);
    assert_eq!(error.details.get("sha256"), Some(&named));
    assert_eq!(read.certificates, listed[2..]);
    // The report of a certificate the list already has is not read: a
    // result that has its whole list is left as it was, whatever the
    // `der_hex` of the first report met.
    let mut whole = serde_json::to_value(&included).unwrap();
    whole["signatures"][0]["certificate"]["der_hex"] = "zz".into();
    let mut read: VerificationBundle = serde_json::from_value(whole).unwrap();
    read.include_certificates().unwrap();
    assert_eq!(read.certificates, listed);

    // Each entry of `signatures` in turn: what a second entry alone names is
    // listed after the first entry's timestamp, whose signer nothing before
    // it in this file gives, and not before it.
    let mut two = serde_json::to_value(rssig_engine::verify(token, &options).unwrap()).unwrap();
    let mut second = two["signatures"][0].clone();
    second["certificate"] = other.clone();
    two["signatures"].as_array_mut().unwrap().push(second);
    let mut read: VerificationBundle = serde_json::from_value(two).unwrap();
    read.include_certificates().unwrap();
    let digests: Vec<_> = read.certificates.iter().map(|c| &c.sha256).collect();
    let expected = [&before[0], &before[1], &before[2], &elsewhere.sha256];
    assert_eq!(digests, expected);

    // A certificate of another form is not listed, a signature's or a
    // timestamp token's: each entry is a certificate one of the reports
    // gives, and each of those once.
    fn reported(value: &serde_json::Value, found: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(members) => {
                if let (Some(digest), Some(_)) = (members.get("sha256"), members.get("der_hex")) {
                    let digest = digest.as_str().unwrap().to_owned();
                    if !found.contains(&digest) {
                        found.push(digest);
                    }
                }
                members.values().for_each(|member| reported(member, found));
            }
            serde_json::Value::Array(elements) => {
                elements.iter().for_each(|element| reported(element, found));
            }
            _ => {}
        }
    }
    let choices: [(&[u8], &str); 2] = [
        (
            include_bytes!("../../tests/fixtures/good-pe-certificate-choice.exe"),
            "/signatures/0/unverified_certificate_choices/0/der",
        ),
        (
            include_bytes!("../../tests/fixtures/good-rfc3161-certificate-choice.exe"),
            "/signatures/0/timestamp_verification/unverified_certificate_choices/0/der",
        ),
    ];
    for (file, choice) in choices {
        let mut made = rssig_engine::verify(file, &options).unwrap();
        made.include_certificates().unwrap();
        let json = serde_json::to_value(&made).unwrap();
        assert!(json.pointer(choice).is_some(), "{choice}");
        let mut given = Vec::new();
        reported(&json["signatures"], &mut given);
        let mut held: Vec<_> = made.certificates.iter().map(|c| c.sha256.clone()).collect();
        held.sort();
        given.sort();
        assert_eq!(held, given, "{choice}");
    }

    // A bundle member's certificates are listed in the bundle's result, after
    // the bundle's own, and the member's result lists none: here a member is
    // given the report of a certificate the bundle's signature does not hold.
    let bundle = include_bytes!("../../tests/fixtures/good-appxbundle-multi.msixbundle");
    let mut json = serde_json::to_value(rssig_engine::verify(bundle, &options).unwrap()).unwrap();
    let other = plain["signatures"][0]["timestamp_verification"]["certificate"].clone();
    let own = json["signatures"][0]["certificate"]["sha256"].clone();
    assert_ne!(other["sha256"], own);
    let member = &mut json["appx"]["bundle_packages"][1]["verification"];
    member["signatures"][0]["certificate"] = other.clone();
    let mut read: VerificationBundle = serde_json::from_value(json).unwrap();
    read.include_certificates().unwrap();
    assert_eq!(read.certificates[0].sha256, own.as_str().unwrap());
    let last = read.certificates.last().unwrap();
    assert_eq!(last.sha256, other["sha256"].as_str().unwrap());
    let members = read
        .appx
        .as_ref()
        .unwrap()
        .bundle_packages
        .as_ref()
        .unwrap();
    assert!(
        members
            .iter()
            .all(|member| member.verification.certificates.is_empty())
    );

    // The same of each member, in turn: here the first member's result is
    // the one of a file whose timestamp token carries a certificate on no
    // path, and the second's one of a file under another signer. The
    // bundle's result lists its own certificates, then what the first
    // member's result would list of itself, then the second's.
    let listed_alone = |mut result: VerificationBundle| {
        result.include_certificates().unwrap();
        let digests: Vec<_> = result.certificates.drain(..).map(|c| c.sha256).collect();
        (result, digests)
    };
    let (own, mut expected) = listed_alone(rssig_engine::verify(bundle, &options).unwrap());
    let (first, of_first) = listed_alone(rssig_engine::verify(token, &options).unwrap());
    let (second, of_second) = listed_alone(
        rssig_engine::verify(
            include_bytes!("../../tests/fixtures/good-path-basic.exe"),
            &VerifyOptions::integrity_only(1800000000),
        )
        .unwrap(),
    );
    assert_eq!(of_first, before);
    for digest in of_first.iter().chain(&of_second) {
        if !expected.contains(digest) {
            expected.push(digest.clone());
        }
    }
    // The token's certificate on no path is the first member's last, and the
    // second member gives at least its signer after it.
    let unused = expected.iter().position(|digest| *digest == before[3]);
    assert_eq!(unused, Some(expected.len() - 1 - of_second.len()));
    let mut made = own;
    let members = made
        .appx
        .as_mut()
        .unwrap()
        .bundle_packages
        .as_mut()
        .unwrap();
    assert_eq!(members.len(), 2);
    *members[0].verification = first;
    *members[1].verification = second;
    made.include_certificates().unwrap();
    let digests: Vec<_> = made.certificates.iter().map(|c| c.sha256.clone()).collect();
    assert_eq!(digests, expected);
}

/// CLI-T021: `include_certificates` lists, after the certificates of
/// `signatures`, those that the error of each entry that failed names, from
/// the DER the error holds. A result read back holds no error's DER: it
/// lists none of them anew, and keeps those it was written with. An error of
/// a bundle member's report is the bundle's, which keeps its list.
#[test]
fn include_certificates_lists_what_the_error_of_a_failed_entry_names() {
    use rssig_engine::domain::{ErrorCode, SignaturePolicy, VerificationBundle};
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
    let mut result = rssig_engine::verify(file, &options).unwrap();
    let plain = serde_json::to_value(&result).unwrap();
    let error = result.signature_outcomes[1].error.as_ref().unwrap();
    let named = error.details["certificate"]["sha256"].as_str().unwrap();
    let (named, der) = (named.to_owned(), error.certificate_der(named).unwrap());
    let pem = rssig_engine::x509::Certificate::from_der(der)
        .unwrap()
        .to_pem();
    // No report of the result holds it: the signature's own two come first.
    assert!(!plain["signatures"].to_string().contains(&named));
    result.include_certificates().unwrap();
    let listed: Vec<_> = result.certificates.iter().map(|c| &*c.sha256).collect();
    let path: Vec<_> = result.signatures[0]
        .path
        .iter()
        .map(|c| &*c.sha256)
        .collect();
    assert_eq!(listed, [path[0], path[1], &named]);
    assert_eq!(result.certificates[2].pem, pem);

    // Read back without its certificates, it lists those of its reports
    // alone; read back with them, it keeps the error's.
    let read = |json: &serde_json::Value| -> VerificationBundle {
        serde_json::from_value(json.clone()).unwrap()
    };
    let mut back = read(&plain);
    back.include_certificates().unwrap();
    assert_eq!(back.certificates, result.certificates[..2]);
    let mut kept = read(&serde_json::to_value(&result).unwrap());
    kept.include_certificates().unwrap();
    assert_eq!(kept.certificates, result.certificates);

    // A bundle member's report that cannot be read fails the bundle's call,
    // which leaves the bundle's list as it was.
    let bundle = include_bytes!("../../tests/fixtures/good-appxbundle-multi.msixbundle");
    let options = VerifyOptions::trusted(&store, 1800000000);
    let mut json = serde_json::to_value(rssig_engine::verify(bundle, &options).unwrap()).unwrap();
    let member = &mut json["appx"]["bundle_packages"][1]["verification"];
    member["signatures"][0]["certificate"]["sha256"] = "00".repeat(32).into();
    let mut broken = read(&json);
    let error = broken.include_certificates().unwrap_err();
    assert_eq!(error.code, ErrorCode::InternalError);
    assert!(broken.certificates.is_empty());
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
    let (json, back) = read_back(&rssig_engine::inspect::cms(bytes).unwrap());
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
    let (json, back) = read_back(&rssig_engine::inspect::cms(bytes).unwrap());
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
    let (json, back) = read_back(&rssig_engine::inspect::cms(bytes).unwrap());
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
    let (json, back) = read_back(&rssig_engine::inspect::cms(bytes).unwrap());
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
    let (json, back) = read_back(&rssig_engine::inspect::pe(bytes).unwrap());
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
    use rssig_engine::domain::VerificationBundle;
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../tests/fixtures/root.der"))
        .unwrap();
    let mut options = VerifyOptions::trusted(&store, 1800000000);
    options.check_revocation = false;
    let verified = |bytes: &[u8]| {
        serde_json::to_value(rssig_engine::verify(bytes, &options).unwrap()).unwrap()
    };
    let read_back = |json: &serde_json::Value| {
        let back: VerificationBundle = serde_json::from_value(json.clone()).unwrap();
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
    assert_eq!(json["schema_version"], 1);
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
