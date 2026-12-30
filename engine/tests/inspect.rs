//! The engine's public interfaces that the application builds on, without the
//! CLI: unverified inspection reports, the trust store's size accessors, and
//! a caller-built log record. Inspection authenticates nothing.
#![cfg(feature = "verify-core")]
#[path = "common/crosscheck.rs"]
mod crosscheck;
use rssig_engine::{
    TrustStore, VerifyOptions,
    domain::{ErrorCode, Stage},
    inspect,
    log::{Level, Record},
    parse::Pe,
    verify_cab, verify_pe,
};

const PE: &[u8] = include_bytes!("../../tests/fixtures/good-pe64.exe");
const CAB: &[u8] = include_bytes!("../../tests/fixtures/good.cab");
const NAVX: &[u8] = include_bytes!("../../tests/fixtures/good.navx");

#[test]
fn inspection_reports_each_format_without_verifying() {
    let cms = Pe::parse(PE).unwrap().signature().unwrap();
    for (report, format) in [
        (inspect::pe(PE), "pe"),
        (inspect::cms(cms), "cms"),
        (inspect::cab(CAB), "cab"),
        (inspect::navx(NAVX), "navx"),
    ] {
        let inspection = report.unwrap();
        assert_eq!(inspection.format().as_str(), format);
        let report = inspection.report();
        assert_eq!(report.format.as_str(), format);
        assert!(!report.verification_performed);
        assert_eq!(report.signatures.len(), 1, "{format}");
    }
    // A tampered image still inspects: nothing is hashed or authenticated.
    let tampered = inspect::pe(include_bytes!("../../tests/fixtures/bad-image-digest.exe"))
        .unwrap()
        .report();
    assert!(!tampered.verification_performed);
    assert_eq!(tampered.signatures.len(), 1);
}

#[test]
fn inspection_rejects_other_formats_and_malformed_cms() {
    // INSPECT-007: the error is the one of the format that was asked for.
    for (error, code, stage) in [
        (inspect::pe(CAB), ErrorCode::InvalidPe, Stage::Pe),
        (inspect::cab(PE), ErrorCode::InvalidCab, Stage::Cab),
        (inspect::navx(CAB), ErrorCode::InvalidNavx, Stage::Navx),
        (inspect::cms(PE), ErrorCode::MalformedCms, Stage::Cms),
    ] {
        let error = error.unwrap_err();
        assert_eq!((error.code, error.stage), (code, stage), "{error:?}");
    }
    let error = inspect::cab(include_bytes!(
        "../../tests/fixtures/bad-cab-malformed-cms.cab"
    ))
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::MalformedCms);
    assert_eq!(error.stage, Stage::Cms);
}

/// INSPECT-007: the one container fault inspection and verification name
/// differently. A PE payload that does not start with a DER object, here one
/// whose length runs past the payload, is the certificate table's fault to
/// inspection (PE-004) and the CMS envelope's to verification (CMS-015).
#[test]
fn a_pe_payload_that_is_no_der_object_is_a_certificate_table_fault() {
    let cms = Pe::parse(PE).unwrap().signature().unwrap();
    let start = cms.as_ptr() as usize - PE.as_ptr() as usize;
    // A SEQUENCE with a two-byte length.
    assert_eq!(&PE[start..start + 2], &[0x30, 0x82]);
    let mut bad = PE.to_vec();
    bad[start + 2] = 0xff;
    let error = inspect::pe(&bad).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidCertificateTable);
    assert_eq!(error.stage, Stage::CertificateTable);
    let error = verify_pe(&bad, &VerifyOptions::integrity_only(1_800_000_000)).unwrap_err();
    assert_eq!(error.error().code, ErrorCode::MalformedCms);
    assert_eq!(error.error().stage, Stage::Cms);
}

/// CAB permits up to seven zero bytes after its CMS object; NAVX permits no
/// trailing data. Inspection applies each container's rule.
#[test]
fn inspection_applies_each_containers_cms_padding_rule() {
    // The committed cabinet ends in zero padding after its CMS object.
    assert_eq!(CAB.last(), Some(&0));
    assert!(inspect::cab(CAB).is_ok());
    let mut nonzero = CAB.to_vec();
    *nonzero.last_mut().unwrap() = 1;
    let error = inspect::cab(&nonzero).unwrap_err();
    assert_eq!(error.code, ErrorCode::MalformedCms);
    assert_eq!(error.stage, Stage::Cms);
    let error = inspect::navx(include_bytes!(
        "../../tests/fixtures/bad-navx-cms-trailing.navx"
    ))
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::MalformedCms);
    assert_eq!(error.stage, Stage::Cms);
}

/// CAB-005: verification and inspection take seven zero bytes after a CAB's
/// CMS object, and refuse an eighth, though it is zero and counted in the
/// signature's size.
#[test]
fn a_cab_signature_takes_seven_zero_bytes_after_its_cms_and_no_eighth() {
    let end = u32::from_le_bytes(CAB[8..12].try_into().unwrap()) as usize;
    // The CMS object's own length: a SEQUENCE with a two-byte length.
    assert_eq!(&CAB[end..end + 2], &[0x30, 0x82]);
    let cms = 4 + usize::from(u16::from_be_bytes([CAB[end + 2], CAB[end + 3]]));
    let padded = |zeros: usize| {
        let mut cab = CAB[..end + cms].to_vec();
        cab.resize(end + cms + zeros, 0);
        // The signature's size, in the reserve, which the hash leaves out.
        cab[48..52].copy_from_slice(&((cms + zeros) as u32).to_le_bytes());
        cab
    };
    let options = VerifyOptions::integrity_only(1_800_000_000);
    for zeros in 0..=7 {
        assert!(verify_cab(&padded(zeros), &options).is_ok(), "{zeros}");
        assert!(inspect::cab(&padded(zeros)).is_ok(), "{zeros}");
    }
    for error in [
        verify_cab(&padded(8), &options).unwrap_err().into_error(),
        inspect::cab(&padded(8)).unwrap_err(),
    ] {
        assert_eq!(error.code, ErrorCode::MalformedCms);
        assert_eq!(error.stage, Stage::Cms);
    }
}

#[test]
fn a_trust_store_reports_what_it_holds() {
    let root = include_bytes!("../../tests/fixtures/root.der");
    let crl = include_bytes!("../../tests/fixtures/good.crl");
    let mut store = TrustStore::default();
    assert_eq!(
        (store.root_count(), store.crl_count(), store.encoded_len()),
        (0, 0, 0)
    );
    store.add_roots(root).unwrap();
    store.add_crl(crl).unwrap();
    // Exact duplicates are kept once and counted once.
    store.add_roots(root).unwrap();
    store.add_crl(crl).unwrap();
    assert_eq!(store.root_count(), 1);
    assert_eq!(store.crl_count(), 1);
    assert_eq!(store.encoded_len(), root.len() + crl.len());
}

#[test]
fn an_application_builds_its_own_log_record() {
    fn check(record: &Record<'_>) {
        assert_eq!(record.level, Level::Debug);
        assert_eq!(record.stage, Stage::Input);
        assert_eq!(record.message.to_string(), "reading 3 bytes");
    }
    let bytes = 3;
    // Built and used in one statement, as a logger call does: the formatted
    // arguments borrow temporaries.
    check(&Record::new(
        Level::Debug,
        Stage::Input,
        format_args!("reading {bytes} bytes"),
    ));
}

#[cfg(feature = "retrieval")]
#[test]
fn a_retrieval_limit_error_has_the_details_every_limit_reports() {
    let error = rssig_engine::retrieval::limit("crl_http_requests", 16, 16, 1);
    assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(error.stage, Stage::Revocation);
    assert_eq!(error.details()["resource"], "crl_http_requests");
    assert_eq!(error.details()["limit"], 16);
    assert_eq!(error.details()["used"], 16);
    assert_eq!(error.details()["requested"], 1);
}
