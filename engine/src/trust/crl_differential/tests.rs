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

/// CRL-060: a CRL that repeats an extension webpki reads past (its cRLNumber)
/// is `Rejected(RepeatedExtension)` for rssig's reader and admitted by webpki,
/// which the differential predicts, so `compare` does not panic; it does not
/// count the comparison.
#[test]
fn a_repeat_webpki_admits_is_a_predicted_difference() {
    let der = include_bytes!("../../../../tests/fixtures/crl-root-repeated-crl-number.crl");
    let difference = PredictedDifference::RepeatedExtension;
    let ours = super::super::rssig_crl::reading(der);
    assert_eq!(ours, difference.ours());
    assert_eq!(difference.predicted(der), CrlReading::Admitted);
    assert_eq!(webpki_crl::verdict(der), CrlReading::Admitted);
    #[cfg(feature = "std")]
    let before = thread_counts();
    compare(der, &ours);
    expect_predicted(der, &ours, difference);
    #[cfg(feature = "std")]
    assert_eq!(thread_counts(), before);
    // The same CRL without the second cRLNumber is read alike by both.
    let once = include_bytes!("../../../../tests/fixtures/crl-root-extensions-once.crl");
    let reading = super::super::rssig_crl::reading(once);
    assert_eq!(reading, CrlReading::Admitted);
    compare(once, &reading);
}

/// The entry's repeat and an unknown extension's are predicted alike.
#[test]
fn a_repeat_in_an_entry_or_of_an_unknown_extension_is_predicted() {
    for der in [
        &include_bytes!("../../../../tests/fixtures/crl-root-entry-repeated-extension.crl")[..],
        &include_bytes!("../../../../tests/fixtures/crl-root-repeated-extension.crl")[..],
        &include_bytes!("../../../../tests/fixtures/crl-root-repeated-aki.crl")[..],
    ] {
        let ours = super::super::rssig_crl::reading(der);
        assert_eq!(ours, PredictedDifference::RepeatedExtension.ours());
        compare(der, &ours);
    }
}

/// webpki reading a CRL with a repeat otherwise than predicted panics.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_unpredicted_reading_of_a_repeat_panics() {
    let der = include_bytes!("../../../../tests/fixtures/crl-root-repeated-crl-number.crl");
    check_predicted(
        der,
        &PredictedDifference::RepeatedExtension.ours(),
        PredictedDifference::RepeatedExtension,
        &CrlReading::Admitted,
        &CrlReading::Rejected(CrlDefect::DeltaCrl),
    );
}

/// A prediction that is not what webpki read panics, even when it is
/// the rule-free reading.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_wrong_prediction_of_a_repeat_panics() {
    let der = include_bytes!("../../../../tests/fixtures/crl-root-repeated-crl-number.crl");
    check_predicted(
        der,
        &PredictedDifference::RepeatedExtension.ours(),
        PredictedDifference::RepeatedExtension,
        &CrlReading::Rejected(CrlDefect::DeltaCrl),
        &CrlReading::Admitted,
    );
}

/// A reading of a repeat other than the difference's is compared as any
/// reading is, and panics (`compare` routes only the difference's own).
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_other_reading_of_a_repeat_panics() {
    let der = include_bytes!("../../../../tests/fixtures/crl-root-repeated-crl-number.crl");
    compare_readings(
        der,
        &CrlReading::Rejected(CrlDefect::DeltaCrl),
        &CrlReading::Admitted,
    );
}

/// CRL-067: a CRL whose issuingDistributionPoint has a field out of order or
/// repeated is `Rejected(MalformedExtensions)` for rssig's reader and admitted
/// by webpki, which the differential predicts, so `compare` does not panic.
#[test]
fn a_misordered_point_field_is_a_predicted_difference() {
    let difference = PredictedDifference::MisorderedPointField;
    for der in [
        &include_bytes!("../../../../tests/fixtures/crl-issuer-idp-point-after-role.crl")[..],
        &include_bytes!("../../../../tests/fixtures/crl-issuer-idp-role-repeated.crl")[..],
    ] {
        let ours = super::super::rssig_crl::reading(der);
        assert_eq!(ours, difference.ours());
        assert_eq!(difference.predicted(der), CrlReading::Admitted);
        assert_eq!(webpki_crl::verdict(der), CrlReading::Admitted);
        compare(der, &ours);
        expect_predicted(der, &ours, difference);
    }
}

/// webpki reading a CRL with a misordered field otherwise than predicted
/// panics.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_unpredicted_reading_of_a_misordered_field_panics() {
    let der = include_bytes!("../../../../tests/fixtures/crl-issuer-idp-point-after-role.crl");
    check_predicted(
        der,
        &PredictedDifference::MisorderedPointField.ours(),
        PredictedDifference::MisorderedPointField,
        &CrlReading::Admitted,
        &CrlReading::Rejected(CrlDefect::DeltaCrl),
    );
}

/// As above, for a prediction that is not what webpki read.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_wrong_prediction_of_a_misordered_field_panics() {
    let der = include_bytes!("../../../../tests/fixtures/crl-issuer-idp-point-after-role.crl");
    check_predicted(
        der,
        &PredictedDifference::MisorderedPointField.ours(),
        PredictedDifference::MisorderedPointField,
        &CrlReading::Rejected(CrlDefect::DeltaCrl),
        &CrlReading::Admitted,
    );
}
