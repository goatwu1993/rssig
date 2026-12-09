use super::*;
use crate::trust::crl_reading::{CrlDefect, Malformation, Unjudged};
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
#[should_panic(expected = "revoked_certificate_entry")]
fn a_planted_name_panics() {
    compare_readings(
        &[0x30, 0x00],
        &CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(
            Malformation::from_webpki_name("BadDer"),
        )),
        &CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(
            Malformation::from_webpki_name("TrailingData(RevokedCertEntry)"),
        )),
    );
}

/// A planted difference between a reading and no reading panics.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_unjudged_reading_panics() {
    compare_readings(
        &admitted(),
        &CrlReading::NotJudged(Unjudged::NotCanonical),
        &CrlReading::Admitted,
    );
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
        &CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(
            Malformation::from_webpki_name("BadDer"),
        )),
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

/// A CRL without nextUpdate, with its own octets.
fn without_next_update() -> Vec<u8> {
    include_bytes!("../../../../tests/fixtures/crl-root-no-next-update-revoked.crl").to_vec()
}

/// What webpki reports for a CRL without nextUpdate: `TrailingData(Time)`,
/// where nextUpdate should be.
fn no_next_update() -> CrlReading {
    CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(
        Malformation::from_webpki_name("TrailingData(Time)"),
    ))
}

/// CRL-T094: the difference's prediction holds for the real readers on a CRL
/// without nextUpdate: webpki rejects its own octets as rssig's reader does,
/// for the missing nextUpdate. `read` predicts a difference for a real input in
/// `a_crl_too_large_for_its_stand_in_is_not_judged_for_that`
/// (`rssig_crl/tests.rs`), where a wrong prediction would panic.
#[test]
fn the_stand_in_difference_is_predicted() {
    let difference = PredictedDifference::StandInDoesNotEncode;
    let small = without_next_update();
    assert_eq!(difference.predicted(&small), no_next_update());
    expect_predicted(
        &small,
        &CrlReading::NotJudged(Unjudged::StandInDoesNotEncode),
        difference,
    );
}

/// A planted difference that is not the one declared panics: rssig's reading
/// must be exactly the difference's.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_other_unjudged_reading_panics() {
    check_predicted(
        &without_next_update(),
        &CrlReading::NotJudged(Unjudged::NotCanonical),
        PredictedDifference::StandInDoesNotEncode,
        &no_next_update(),
        &no_next_update(),
    );
}

/// webpki reporting other than predicted panics: another name.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_unpredicted_name_panics() {
    check_predicted(
        &without_next_update(),
        &CrlReading::NotJudged(Unjudged::StandInDoesNotEncode),
        PredictedDifference::StandInDoesNotEncode,
        &no_next_update(),
        &CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(
            Malformation::from_webpki_name("BadDer"),
        )),
    );
}

/// webpki admitting the octets panics, as does a prediction of admission.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_unpredicted_admission_panics() {
    check_predicted(
        &without_next_update(),
        &CrlReading::NotJudged(Unjudged::StandInDoesNotEncode),
        PredictedDifference::StandInDoesNotEncode,
        &no_next_update(),
        &CrlReading::Admitted,
    );
}

#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_admitting_prediction_panics() {
    check_predicted(
        &without_next_update(),
        &CrlReading::NotJudged(Unjudged::StandInDoesNotEncode),
        PredictedDifference::StandInDoesNotEncode,
        &CrlReading::Admitted,
        &CrlReading::Admitted,
    );
}
