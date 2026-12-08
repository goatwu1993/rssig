use super::*;
use crate::trust::crl_reading::CrlDefect;
use alloc::vec::Vec;

/// A CRL with nextUpdate that both readers admit.
fn admitted() -> Vec<u8> {
    let mut crl = <x509_cert::crl::CertificateList as ::der::Decode>::from_der(include_bytes!(
        "../../../../tests/fixtures/crl-root-no-next-update-revoked.crl"
    ))
    .unwrap();
    crl.tbs_cert_list.next_update = Some(crl.tbs_cert_list.this_update);
    ::der::Encode::to_der(&crl).unwrap()
}

/// A planted difference in the reading panics: one reader admits what the
/// other rejects.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_admission_panics() {
    compare_readings(
        &admitted(),
        &CrlReading::Admitted,
        &CrlReading::Rejected(CrlDefect::DeltaCrl),
    );
}

/// A planted difference in the defect panics.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_defect_panics() {
    compare_readings(
        &[0x30, 0x00],
        &CrlReading::Rejected(CrlDefect::IndirectCrl),
        &CrlReading::Rejected(CrlDefect::DeltaCrl),
    );
}

/// A planted difference in the name a malformed CRL is reported with panics:
/// the report text is compared, not only the reason.
#[test]
#[should_panic(expected = "TrailingData(RevokedCertEntry)")]
fn a_planted_name_panics() {
    compare_readings(
        &[0x30, 0x00],
        &CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed("BadDer".into())),
        &CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(
            "TrailingData(RevokedCertEntry)".into(),
        )),
    );
}

/// A planted difference between a reading and no reading panics.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_unjudged_reading_panics() {
    compare_readings(&admitted(), &CrlReading::NotJudged, &CrlReading::Admitted);
}

/// The panic names the CRL's octets, all of them, however long.
#[test]
fn the_crl_is_named_in_hexadecimal() {
    assert_eq!(hex(&[0x30, 0x00]), "3000");
    let long = hex(&[0xab; 600]);
    assert_eq!(long.len(), 1200);
    assert!(long.chars().all(|c| c == 'a' || c == 'b'));
}

/// Each reading both readers agree on is counted as what it is, on this
/// thread and in the process; the real readers agree on a real CRL, and on
/// octets that are no CRL at all.
#[cfg(feature = "std")]
#[test]
fn every_agreed_reading_is_counted() {
    let before = thread_counts();
    let process = counts();
    compare(&admitted(), &CrlReading::Admitted);
    compare(
        &[0x30, 0x00],
        &CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed("BadDer".into())),
    );
    let after = thread_counts();
    assert_eq!(after.admitted, before.admitted + 1);
    assert_eq!(after.rejected, before.rejected + 1);
    assert!(counts().admitted > process.admitted);
    assert!(counts().rejected > process.rejected);
}

/// The fuzz target's entry compares raw octets, and the stand-in copy of a
/// CRL without nextUpdate: each a reading on this thread.
#[cfg(feature = "std")]
#[test]
fn raw_octets_are_compared_as_they_are_and_as_a_stand_in() {
    let before = thread_counts();
    compare_raw(include_bytes!(
        "../../../../tests/fixtures/crl-root-no-next-update-revoked.crl"
    ));
    let after = thread_counts();
    // Rejected as it is (webpki requires nextUpdate); admitted as a stand-in.
    assert_eq!(after.rejected, before.rejected + 1);
    assert_eq!(after.admitted, before.admitted + 1);
    compare_raw(&[0xff]);
    assert_eq!(thread_counts().rejected, after.rejected + 1);
    // A CRL with nextUpdate is read once, as it is.
    let before = thread_counts();
    compare_raw(&admitted());
    let after = thread_counts();
    assert_eq!(after.admitted, before.admitted + 1);
    assert_eq!(after.rejected, before.rejected);
}
