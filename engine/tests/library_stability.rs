#![cfg(feature = "verify")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::{
    TrustLoadError, TrustLoadErrorCode, TrustLoadErrorKind, TrustStore, VerifyOptions, parse::Pe,
};
use std::error::Error;

// Pins the trust-loading signatures to `TrustLoadError`. It guards these three
// loaders only (the application's OS adapter feeds `from_system_roots`); AGENTS.md states the crate-wide rule that `anyhow` stays internal.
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
