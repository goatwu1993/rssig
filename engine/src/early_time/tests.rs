use super::*;
use crate::trust::path_forge::{Cert, seq, tlv};
use alloc::{format, vec::Vec};

fn certificate(not_before: (u8, &str), not_after: (u8, &str)) -> Vec<u8> {
    let mut cert = Cert::leaf("signer", 3, "issuer", 2);
    cert.validity = seq(&[not_before, not_after].map(|(tag, text)| tlv(tag, text.as_bytes())));
    cert.der()
}

/// The dates of a certificate of these times, which also encodes to its own
/// octets; `None` when it does not decode.
fn read(not_before: (u8, &str), not_after: (u8, &str)) -> Option<[i64; 2]> {
    let der = certificate(not_before, not_after);
    let decoded = DecodedCertificate::decode(&der).ok()?;
    assert_eq!(
        crate::universal_string::read_certificate_der(&decoded, &der).unwrap(),
        der
    );
    let object = crate::x509::Certificate::from_der(&der).unwrap();
    let dates = [object.not_before(), object.not_after()];
    assert_eq!(super::dates(&decoded, &der), dates);
    assert_eq!(super::not_before(&decoded), dates[0]);
    assert_eq!(super::not_after(&decoded), dates[1]);
    Some(dates)
}

/// PATH-020: the first and last day of a year, and the days about the end of
/// February, counted on from 0000-01-01: in the years about each turn of a
/// century from 0 on, and in each from 1945 to 1970.
#[test]
fn a_date_before_1970_is_read_to_its_second() {
    let mut new_year = -719_528;
    for year in 0..=1970 {
        let leap = year % 4 == 0 && year % 100 != 0 || year % 400 == 0;
        let read_here = year >= 1945 || matches!(year % 100, 0 | 4 | 99);
        let days = [
            ("0101", Some(0)),
            ("0228", Some(58)),
            ("0229", leap.then_some(59)),
            ("0230", None),
            ("0301", Some(59 + i64::from(leap))),
            ("1231", Some(364 + i64::from(leap))),
        ];
        for (day, count) in days.into_iter().filter(|_| read_here) {
            let expected = count.map(|count| {
                let midnight = (new_year + count) * 86_400;
                [midnight + 86_399, midnight]
            });
            let long = [
                format!("{year:04}{day}235959Z"),
                format!("{year:04}{day}000000Z"),
            ];
            let [last, first] = [0, 1].map(|at| (0x18, long[at].as_str()));
            assert_eq!(read(last, first), expected, "{year:04}{day}");
            if year >= 1950 {
                let [last, first] = [0, 1].map(|at| (0x17, &long[at][2..]));
                assert_eq!(read(last, first), expected, "{year:04}{day}, UTCTime");
            }
        }
        new_year += 365 + i64::from(leap);
    }
    assert_eq!(new_year, 365);
}

/// Each date is told by its own octets: one before 1970 beside the date that
/// stands in for it, in either form.
#[test]
fn a_stand_in_is_not_the_date_it_stands_in_with() {
    for (tag, early, late, years) in [
        (0x17, "500101000000Z", "300101000000Z", UTC_DAYS),
        (0x18, "19690228000000Z", "39690228000000Z", GENERALIZED_DAYS),
    ] {
        let [before, after] = read((tag, early), (tag, late)).unwrap();
        assert_eq!(after - before, years * DAY);
        assert_eq!(read((tag, late), (tag, early)).unwrap(), [after, before]);
        // Two certificates that differ in this alone are two.
        let encoded = |cert: &DecodedCertificate| {
            crate::universal_string::read_certificate_der(cert, cert.der()).unwrap()
        };
        let [one, other] = [early, late].map(|text| {
            DecodedCertificate::decode(&certificate((tag, text), (0x18, "99991231235959Z")))
                .unwrap()
        });
        assert_eq!(one.tbs_certificate, other.tbs_certificate);
        assert_ne!(one, other);
        assert_ne!(encoded(&one), encoded(&other));
    }
}

/// A certificate is copied for a date before 1970 only.
#[test]
fn a_certificate_without_a_date_before_1970_is_not_copied() {
    for (tag, text, copied) in [
        (0x17, "691231235959Z", true),
        (0x17, "700101000000Z", false),
        (0x18, "19691231235959Z", true),
        (0x18, "19700101000000Z", false),
        (0x18, "19991231235959Z", false),
        (0x18, "20000101000000Z", false),
    ] {
        let der = certificate((tag, text), (0x17, "300101000000Z"));
        let mut readable = Cow::Borrowed(der.as_slice());
        put_stand_ins(&der, &mut readable);
        assert_eq!(matches!(readable, Cow::Owned(_)), copied, "{text}");
    }
}

/// A time that is no time is refused before 1970 as after it.
#[test]
fn a_malformed_date_before_1970_does_not_decode() {
    for (tag, text) in [
        (0x17, "501301000000Z"),
        (0x17, "500100000000Z"),
        (0x17, "500101240000Z"),
        (0x17, "500101000060Z"),
        (0x17, "5001010000Z"),
        (0x17, "500101000000+0000"),
        (0x17, "5a0101000000Z"),
        (0x18, "19501301000000Z"),
        (0x18, "19500101000000"),
        (0x18, "19500101000000.5Z"),
        (0x18, "1/500101000000Z"),
        (0x18, "0"),
        (0x18, "1"),
        (0x18, ""),
        (0x04, "19500101000000Z"),
    ] {
        assert_eq!(read((tag, text), (0x17, "300101000000Z")), None, "{text}");
        assert_eq!(read((0x17, "300101000000Z"), (tag, text)), None, "{text}");
    }
}

/// A CRL of these dates, whose entries list the serials from 1 on.
fn crl(this: (u8, &str), next: Option<(u8, &str)>, revoked: &[(u8, &str)]) -> Vec<u8> {
    let time = |(tag, text): (u8, &str)| tlv(tag, text.as_bytes());
    let algorithm = seq(&[tlv(6, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2])]);
    let entries: Vec<_> = (1u8..)
        .zip(revoked)
        .map(|(serial, &date)| seq(&[tlv(2, &[serial]), time(date)]))
        .collect();
    let tbs = seq(&[
        tlv(2, &[1]),
        algorithm.clone(),
        crate::trust::path_forge::name("issuer"),
        time(this),
        next.map(time).unwrap_or_default(),
        seq(&entries),
    ]);
    seq(&[tbs, algorithm, tlv(3, &[0, 0])])
}

/// CRL-071: each date of a CRL is told by its own octets, in either form,
/// beside the date that stands in for it, with a nextUpdate and without.
#[test]
fn a_crls_date_before_1970_is_read_to_its_second() {
    let (early, late) = ((0x17, "691231235959Z"), (0x17, "491231235959Z"));
    let (long, far) = ((0x18, "19691231235959Z"), (0x18, "39691231235959Z"));
    let value = |date| match date {
        _ if date == early || date == long => -1,
        _ if date == late => UTC_DAYS * DAY - 1,
        _ => GENERALIZED_DAYS * DAY - 1,
    };
    let all = [early, late, long, far];
    for this in all {
        for next in all.map(Some).into_iter().chain([None]) {
            let der = crl(this, next, &all);
            let tbs = crate::oid::crl_from_der(&der).unwrap().tbs_cert_list;
            let dates = crl_dates(&tbs, &der);
            assert_eq!(dates.this_update, value(this));
            assert_eq!(dates.next_update, next.map(value));
            assert_eq!(early_entries(&der), [0, 2]);
            let entries = tbs.revoked_certificates.unwrap();
            for (at, (entry, date)) in entries.iter().zip(all).enumerate() {
                let early = at % 2 == 0;
                assert_eq!(revocation_date(entry, early), value(date));
            }
        }
    }
    // One that is no date is refused, wherever it stands.
    let bad = (0x17, "501301000000Z");
    for der in [
        crl(bad, Some(late), &all),
        crl(early, Some(bad), &all),
        crl(early, Some(late), &[early, bad]),
    ] {
        assert!(crate::oid::crl_from_der(&der).is_err());
    }
}

/// CRL-071: a CRL is current from its thisUpdate to before its nextUpdate.
#[test]
fn a_crl_is_current_between_its_dates() {
    for (this_update, next_update, current) in [
        (-1, None, true),
        (5, None, true),
        (6, None, false),
        (-1, Some(6), true),
        (-1, Some(5), false),
        (-2, Some(-1), false),
    ] {
        let dates = CrlDates {
            this_update,
            next_update,
        };
        assert_eq!(dates.current(5), current, "{this_update} {next_update:?}");
    }
}
