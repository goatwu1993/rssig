use super::*;
use crate::trust::crl_reading::{CrlDefect, Malformation, Unjudged};
use alloc::vec::Vec;

/// A CRL with nextUpdate that both readers admit.
fn admitted() -> Vec<u8> {
    let mut crl = <crate::x509_model::CertificateList as ::der::Decode>::from_der(include_bytes!(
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
    assert_eq!(ours, difference.ours(der));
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

/// CRL-060: the entry's repeat and an unknown extension's are predicted alike.
#[test]
fn a_repeat_in_an_entry_or_of_an_unknown_extension_is_predicted() {
    for der in [
        &include_bytes!("../../../../tests/fixtures/crl-root-entry-repeated-extension.crl")[..],
        &include_bytes!("../../../../tests/fixtures/crl-root-repeated-extension.crl")[..],
        &include_bytes!("../../../../tests/fixtures/crl-root-repeated-aki.crl")[..],
    ] {
        let ours = super::super::rssig_crl::reading(der);
        assert_eq!(ours, PredictedDifference::RepeatedExtension.ours(der));
        compare(der, &ours);
    }
}

/// CRL-060: webpki reading a CRL with a repeat otherwise than predicted panics.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_unpredicted_reading_of_a_repeat_panics() {
    let der = include_bytes!("../../../../tests/fixtures/crl-root-repeated-crl-number.crl");
    check_predicted(
        der,
        &PredictedDifference::RepeatedExtension.ours(der),
        PredictedDifference::RepeatedExtension,
        &CrlReading::Admitted,
        &CrlReading::Rejected(CrlDefect::DeltaCrl),
    );
}

/// CRL-060: a prediction that is not what webpki read panics, even when it is
/// the rule-free reading.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_wrong_prediction_of_a_repeat_panics() {
    let der = include_bytes!("../../../../tests/fixtures/crl-root-repeated-crl-number.crl");
    check_predicted(
        der,
        &PredictedDifference::RepeatedExtension.ours(der),
        PredictedDifference::RepeatedExtension,
        &CrlReading::Rejected(CrlDefect::DeltaCrl),
        &CrlReading::Admitted,
    );
}

/// CRL-060: a reading of a repeat other than the difference's is compared as any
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
        assert_eq!(ours, difference.ours(der));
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
        &PredictedDifference::MisorderedPointField.ours(der),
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
        &PredictedDifference::MisorderedPointField.ours(der),
        PredictedDifference::MisorderedPointField,
        &CrlReading::Rejected(CrlDefect::DeltaCrl),
        &CrlReading::Admitted,
    );
}

const UTC_INVALIDITY: &[u8] =
    include_bytes!("../../../../tests/fixtures/crl-root-utctime-invalidity-date.crl");

/// CRL-071: a CRL whose entry's invalidityDate is a UTCTime is rejected by
/// rssig's reader and admitted by webpki, which the differential predicts; so
/// is one whose UTCTime is before 1970, once by its stand-in.
#[test]
fn a_utctime_invalidity_date_is_a_predicted_difference() {
    let difference = PredictedDifference::UtcInvalidityDate;
    let ours = super::super::rssig_crl::reading(UTC_INVALIDITY);
    assert_eq!(ours, difference.ours(UTC_INVALIDITY));
    assert_eq!(difference.predicted(UTC_INVALIDITY), CrlReading::Admitted);
    assert_eq!(webpki_crl::verdict(UTC_INVALIDITY), CrlReading::Admitted);
    compare(UTC_INVALIDITY, &ours);
    expect_predicted(UTC_INVALIDITY, &ours, difference);

    let mut early = UTC_INVALIDITY.to_vec();
    let date = early.windows(13).position(|at| at == b"260101000000Z");
    early[date.unwrap()..][..2].copy_from_slice(b"69");
    assert!(crate::early_time::crl_from_1970(&early).is_some());
    compare(&early, &super::super::rssig_crl::reading(&early));
}

#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_reading_that_is_not_the_predicted_differences_panics() {
    let difference = PredictedDifference::UtcInvalidityDate;
    expect_predicted(UTC_INVALIDITY, &CrlReading::Admitted, difference);
}

const RELATIVE: &[u8] = include_bytes!("../../../../tests/fixtures/crl-issuer-idp-relative.crl");

/// CRL-089: a CRL whose point is named relative to its issuer is read by rssig
/// and rejected by webpki, which the differential predicts; the rest of the
/// CRL is compared, and counted, as that of the same CRL named in full.
#[test]
fn a_point_relative_to_the_issuer_is_a_predicted_difference() {
    let difference = PredictedDifference::IssuerRelativePoint;
    let mut trailing = RELATIVE.to_vec();
    trailing.push(0);
    for (der, reading) in [
        (RELATIVE, CrlReading::Admitted),
        (
            &trailing,
            CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(
                Malformation::TrailingData("crl"),
            )),
        ),
    ] {
        let ours = super::super::rssig_crl::reading(der);
        assert_eq!(ours, reading);
        assert_eq!(ours, difference.ours(der));
        let theirs = CrlReading::Rejected(CrlDefect::IssuingDistributionPoint);
        assert_eq!(difference.predicted(der), theirs);
        assert_eq!(webpki_crl::verdict(der), theirs);
        #[cfg(feature = "std")]
        let before = thread_counts();
        compare(der, &ours);
        #[cfg(feature = "std")]
        assert_eq!(
            thread_counts().admitted + thread_counts().rejected,
            before.admitted + before.rejected + 1
        );
        expect_predicted(der, &ours, difference);
    }
}

/// CRL-089: rssig rejecting such a CRL as webpki does, as before CRL-T132, panics,
/// though the two readings are alike.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_relative_point_rssig_refuses_panics() {
    compare(
        RELATIVE,
        &CrlReading::Rejected(CrlDefect::IssuingDistributionPoint),
    );
}

/// CRL-089: so does any reading of such a CRL that is not rssig's own of the CRL named
/// in full.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_reading_of_a_crl_with_a_relative_point_panics() {
    compare(RELATIVE, &CrlReading::Rejected(CrlDefect::DeltaCrl));
}

/// CRL-089: webpki admitting such a CRL panics.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_admission_of_a_relative_point_panics() {
    let difference = PredictedDifference::IssuerRelativePoint;
    check_predicted(
        RELATIVE,
        &difference.ours(RELATIVE),
        difference,
        &difference.predicted(RELATIVE),
        &CrlReading::Admitted,
    );
}

/// CRL-056: `compare` asks webpki each time it says so, of an ordinary CRL, in each
/// predicted difference it finds and of a CRL with a relative point once named
/// in full: webpki reading the octets otherwise panics there too, not only in
/// `check_predicted` and `compare_readings`.
#[test]
fn an_unpredicted_reading_by_webpki_is_caught_where_a_crl_is_compared() {
    let other = CrlReading::Rejected(CrlDefect::DeltaCrl);
    let ordinary = admitted();
    let in_full = super::super::rssig_crl::named_in_full(RELATIVE).unwrap();
    let without_role = super::super::rssig_crl::without_role(ROLE_ALONE).unwrap();
    let repeated = include_bytes!("../../../../tests/fixtures/crl-root-repeated-crl-number.crl");
    let misordered =
        include_bytes!("../../../../tests/fixtures/crl-issuer-idp-point-after-role.crl");
    // The CRL compared, and the octets webpki reads otherwise with how.
    for (der, asked, planted) in [
        (&ordinary[..], &ordinary[..], &other),
        (RELATIVE, RELATIVE, &CrlReading::Admitted),
        (RELATIVE, RELATIVE, &other),
        (RELATIVE, &in_full, &other),
        (repeated, repeated, &other),
        (misordered, misordered, &other),
        (ROLE_ALONE, ROLE_ALONE, &CrlReading::Admitted),
        (ROLE_ALONE, &without_role, &other),
        (UTC_INVALIDITY, UTC_INVALIDITY, &other),
    ] {
        let ours = super::super::rssig_crl::reading(der);
        compare(der, &ours);
        let caught = webpki_crl::tests::with_planted(asked, planted.clone(), || {
            std::panic::catch_unwind(|| compare(der, &ours))
        });
        let panic = caught.expect_err("the differential catches it");
        let message = panic.downcast_ref::<alloc::string::String>().unwrap();
        assert!(message.starts_with(DIFFERENCE), "{message}");
        assert!(message.contains(&alloc::format!("webpki {planted:?}")));
    }
}

const ROLE_ALONE: &[u8] = include_bytes!("../../../../tests/fixtures/crl-issuer-idp-role-only.crl");

/// CRL-006: a CRL scoped by its role flag alone is read by rssig and refused by
/// webpki, which the differential predicts; the rest of it is compared and
/// counted.
#[test]
fn a_role_without_a_point_is_a_predicted_difference() {
    let difference = PredictedDifference::RoleWithoutPoint;
    let theirs = CrlReading::Rejected(CrlDefect::IssuingDistributionPoint);
    assert_eq!(difference.ours(ROLE_ALONE), CrlReading::Admitted);
    assert_eq!(difference.predicted(ROLE_ALONE), theirs);
    #[cfg(feature = "std")]
    let before = thread_counts();
    compare(ROLE_ALONE, &CrlReading::Admitted);
    #[cfg(feature = "std")]
    assert_eq!(thread_counts().admitted, before.admitted + 1);
}

/// rssig refusing such a CRL as webpki does, as before CRL-T153, panics.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_role_without_a_point_rssig_refuses_panics() {
    compare(
        ROLE_ALONE,
        &CrlReading::Rejected(CrlDefect::IssuingDistributionPoint),
    );
}

/// CRL-089: rssig admitting a CRL that names no point and has no role is no such
/// difference.
#[test]
#[should_panic(expected = "CRL-T093 CRL differential")]
fn a_planted_admission_of_a_crl_that_names_no_point_panics() {
    let der = include_bytes!("../../../../tests/fixtures/crl-issuer-idp-role-false.crl");
    assert_eq!(super::super::rssig_crl::named_in_full(der), None);
    assert_eq!(super::super::rssig_crl::without_role(der), None);
    compare(der, &CrlReading::Admitted);
}

/// CRL-071: a CRL with a date before 1970, whichever it is, is read by rssig and
/// refused by webpki, which the differential predicts; the rest of the CRL is
/// compared with the stand-in of each date, and counted. webpki admitting it, or
/// reading the copy otherwise, panics, and so does rssig refusing it.
#[test]
fn a_date_before_1970_is_a_predicted_difference() {
    let difference = PredictedDifference::EarlyDate;
    for der in [
        &include_bytes!("../../../../tests/fixtures/crl-issuer-issued-before-1970.crl")[..],
        include_bytes!("../../../../tests/fixtures/crl-issuer-next-update-before-1970.crl"),
        include_bytes!("../../../../tests/fixtures/crl-issuer-revoked-leaf-before-1970.crl"),
        include_bytes!(
            "../../../../tests/fixtures/crl-issuer-revoked-leaf-invalid-before-1970.crl"
        ),
    ] {
        let theirs =
            CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(Malformation::BadDerTime));
        assert_eq!(difference.ours(der), CrlReading::Admitted);
        assert_eq!(difference.predicted(der), theirs);
        #[cfg(feature = "std")]
        let before = thread_counts();
        compare(der, &super::super::rssig_crl::reading(der));
        #[cfg(feature = "std")]
        assert_eq!(thread_counts().admitted, before.admitted + 1);
        let later = crate::early_time::crl_from_1970(der).unwrap();
        assert!(crate::early_time::crl_from_1970(&later).is_none());
        for asked in [der, &later] {
            let planted = match asked == der {
                true => CrlReading::Admitted,
                false => theirs.clone(),
            };
            let caught = webpki_crl::tests::with_planted(asked, planted, || {
                std::panic::catch_unwind(|| compare(der, &CrlReading::Admitted))
            });
            assert!(caught.is_err());
        }
        assert!(std::panic::catch_unwind(|| compare(der, &theirs)).is_err());
    }
}

/// CRL-076: a CRL with a value longer than webpki takes is read by rssig and
/// refused by webpki, which the differential predicts. webpki admitting it or
/// refusing it for another defect panics, and so does a reading by rssig that is
/// not its reader's.
#[test]
fn a_long_value_is_a_predicted_difference() {
    let difference = PredictedDifference::LongValue;
    let malformed = CrlReading::Rejected(CrlDefect::MalformedExtensions);
    let critical = CrlReading::Rejected(CrlDefect::UnknownCriticalExtension);
    for (der, ours) in [
        (
            &include_bytes!("../../../../tests/fixtures/crl-issuer-long-extension.crl")[..],
            CrlReading::Admitted,
        ),
        (
            include_bytes!("../../../../tests/fixtures/crl-issuer-long-critical-extension.crl"),
            critical,
        ),
    ] {
        assert_eq!(super::super::rssig_crl::reading(der), ours);
        assert_eq!(difference.ours(der), ours);
        assert_eq!(difference.predicted(der), malformed);
        compare(der, &ours);
        for planted in [
            CrlReading::Admitted,
            CrlReading::Rejected(CrlDefect::DeltaCrl),
        ] {
            let caught = webpki_crl::tests::with_planted(der, planted, || {
                std::panic::catch_unwind(|| compare(der, &ours))
            });
            assert!(caught.is_err());
        }
        assert!(std::panic::catch_unwind(|| compare(der, &malformed)).is_err());
    }
}

/// CRL-077: a v1 CRL and one without extensions are read by rssig and refused
/// by webpki, which the differential predicts. webpki reading the CRL otherwise,
/// or the same CRL made v2 with an extension otherwise than rssig reads it,
/// panics, and so does a reading by rssig that is not its reader's.
#[test]
fn a_crl_without_extensions_is_a_predicted_difference() {
    let difference = PredictedDifference::WithoutExtensions;
    let version = CrlReading::Rejected(CrlDefect::Version);
    let bad_der = CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(Malformation::BadDer));
    macro_rules! fixture {
        ($name:literal) => {
            &include_bytes!(concat!("../../../../tests/fixtures/", $name))[..]
        };
    }
    for (der, ours, theirs) in [
        (
            fixture!("crl-root-v1.crl"),
            CrlReading::Admitted,
            bad_der.clone(),
        ),
        (
            fixture!("crl-root-v1-version-written.crl"),
            CrlReading::Admitted,
            version.clone(),
        ),
        (
            fixture!("crl-root-no-extensions.crl"),
            CrlReading::Admitted,
            CrlReading::Rejected(CrlDefect::MalformedExtensions),
        ),
        (
            fixture!("crl-root-empty-extensions.crl"),
            CrlReading::Admitted,
            CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(
                Malformation::TrailingData("crl_extension"),
            )),
        ),
        (
            fixture!("crl-root-v1-with-extensions.crl"),
            version.clone(),
            bad_der.clone(),
        ),
    ] {
        assert_eq!(super::super::rssig_crl::reading(der), ours);
        assert_eq!(difference.predicted(der), theirs);
        compare(der, &ours);
        let completed = super::super::rssig_crl::completed(der).unwrap();
        assert!(super::super::rssig_crl::completed(&completed).is_none());
        let delta = CrlReading::Rejected(CrlDefect::DeltaCrl);
        let planted = |der: &[u8], planted: CrlReading| {
            webpki_crl::tests::with_planted(der, planted, || {
                std::panic::catch_unwind(|| compare(der, &ours))
            })
        };
        assert!(planted(der, delta.clone()).is_err());
        // What rssig refuses for its version has no reading to compare.
        let caught = webpki_crl::tests::with_planted(&completed, delta.clone(), || {
            std::panic::catch_unwind(|| compare(der, &ours))
        });
        assert_eq!(caught.is_err(), ours == CrlReading::Admitted);
        assert!(std::panic::catch_unwind(|| compare(der, &delta)).is_err());
    }
}
