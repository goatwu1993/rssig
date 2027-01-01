//! LIMIT-T041: a certificate's entries in a CRL are found by its serial
//! number, without reading the others, and are what a scan of the whole list
//! finds, in the CRL's order.
use crate::VerifyOptions;
use crate::format::Format;
use crate::trust::counts;
use crate::trust::loaded_crl::*;
use crate::trust::revocation::tests::{REVOKING, at, edited, evidence_signed_at, reason, signer};
use crate::trust::revocation::{CRL_ENTRIES, Outcome, reported};
use crate::trust::*;
use crate::verify::verify_inner_budget;
use crate::x509_model::CertificateList;
use x509_cert::serial_number::SerialNumber;

const AT: u64 = 1_800_000_000;
const SIGNED: &[u8] = include_bytes!("../../../../../tests/fixtures/good-pe64.exe");
/// The other serials' entries in a [`long`] CRL.
const OTHERS: u32 = 2_000;
/// The most entries one lookup reads in a [`long`] CRL: a binary search's
/// 12 of 2,002, the serial's own two and the one after them.
const A_LOOKUP: usize = 12 + 2 + 1;

/// Make `crl` list [`OTHERS`] other serials, half of them before its own
/// entry for the signer and half after, and the signer again at the end,
/// for superseded, as its first entry is made to.
fn long(crl: &mut CertificateList) {
    let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
    assert_eq!(entries.len(), 1);
    entries[0].revocation_date = at(AT - 60);
    entries[0].crl_entry_extensions = Some(vec![reason(4)]);
    let own = entries[0].clone();
    let other = |serial: u32| RevokedCert {
        serial_number: crate::x509_model::tests::listed(SerialNumber::from(0x5000_0000 + serial)),
        ..own.clone()
    };
    entries.splice(0..0, (0..OTHERS / 2).map(other));
    entries.extend((OTHERS / 2..OTHERS).map(other));
    entries.push(own.clone());
}

/// Each time a certificate is checked against a CRL of many entries, only
/// its serial's entries are read, whatever is asked of them: whether the
/// CRL lists it, releases it, revokes it, lists it after its signing time
/// and which entries a revocation names. The CRL's other entries are read
/// once, by the first check.
#[test]
fn a_certificate_is_checked_without_reading_the_other_entries() {
    let cert = signer(SIGNED);
    let crls = [edited(REVOKING, long)];
    // `lists` and `listed_after_signing`, which discounts the listing and
    // is asked again for the entry TIME-016 names; and `lists`,
    // `lists_releasing`, `lists_revoking` (which asks both) and the entries
    // the revocation names.
    for (signed_at, lookups) in [(Some(AT - 61), 3), (None, 5)] {
        for _ in 0..2 {
            let evidence = evidence_signed_at(&cert, true, &crls, &[], signed_at);
            match (signed_at, evidence.outcome) {
                (Some(_), Outcome::Good(0)) => {}
                (None, Outcome::Revoked(error)) => {
                    let error = reported(&error, evidence.named, &crls);
                    assert_eq!(error.details()[CRL_ENTRIES].as_array().unwrap().len(), 2);
                }
                _ => panic!("{signed_at:?}"),
            }
            let (_, read) = counts::crl_entry_work();
            assert!(
                read <= lookups * A_LOOKUP,
                "{read} entries read for {lookups} lookups"
            );
        }
    }
}

/// The path searches of one verification share the reading of a CRL's
/// entries: the second reads none but those of the serials it asks for.
#[test]
fn two_searches_read_a_crls_other_entries_once() {
    let mut store = TrustStore::default();
    store
        .add_roots(include_bytes!("../../../../../tests/fixtures/root.der"))
        .unwrap();
    // The edit leaves the CRL's signature forged, and what a forged CRL
    // lists is asked all the same (TIME-015).
    store.add_crl(&edited(REVOKING, long).bytes).unwrap();
    let budget = Budget::default();
    let mut indexed = 0;
    counts::crl_entry_work();
    for _ in 0..2 {
        let error = verify_inner_budget(
            SIGNED,
            &VerifyOptions::trusted(&store, AT),
            Format::Pe,
            &budget,
        )
        .map(|_| ())
        .map_err(|error| {
            VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms)
        })
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidCrlSignature);
        let (more, read) = counts::crl_entry_work();
        indexed += more;
        // The signature carries its root, so two paths are offered: the
        // signer is looked up on both, the carried root on the second.
        assert!(read <= 3 * A_LOOKUP, "{read} entries read");
    }
    assert_eq!(budget.tally.searches.get(), 2);
    assert_eq!(indexed, OTHERS as usize + 2);
}

/// The serial of the INTEGER `octets`, of either sign.
fn serial(octets: &[u8]) -> SerialNumber {
    let mut der = vec![0x02, u8::try_from(octets.len()).unwrap()];
    der.extend_from_slice(octets);
    SerialNumber::from_der(&der).unwrap()
}
/// A CRL that lists `entries`: each a serial's octets, its date and its
/// reasonCode.
fn listing(entries: &[(&[u8], u64, u8)]) -> LoadedCrl {
    edited(REVOKING, |crl| {
        crl.tbs_cert_list.revoked_certificates = Some(
            entries
                .iter()
                .map(|&(octets, date, code)| RevokedCert {
                    serial_number: crate::x509_model::tests::listed(serial(octets)),
                    revocation_date: at(date),
                    crl_entry_extensions: Some(vec![reason(code)]),
                })
                .collect(),
        );
    })
}

/// Whatever a serial's sign, length and place, and however often it is
/// listed, a lookup finds the entries a scan of the list finds, in the
/// same order: the first and the last of the list, the smallest and the
/// greatest, none for a serial between two listed ones, and none for one
/// that differs from a listed one in sign or leading octets alone.
#[test]
fn a_lookup_finds_what_a_scan_of_the_list_finds() {
    let longest = [0x7f; 20];
    let listed: [&[u8]; 14] = [
        &[9],
        &[3],
        &[0x00, 0x80],
        &[0x80],
        &[3],
        &longest,
        &[1],
        &[1, 0],
        &[0],
        &[0xff],
        &[9],
        &[0x00, 0xff],
        &[3],
        &[7],
    ];
    let entries: Vec<_> = listed
        .iter()
        .zip(1u64..)
        .map(|(octets, place)| (*octets, AT - 100 + place, 4))
        .collect();
    let crl = listing(&entries);
    let empty = edited(REVOKING, |crl| {
        crl.tbs_cert_list.revoked_certificates = Some(Vec::new());
    });
    let absent = edited(REVOKING, |crl| {
        crl.tbs_cert_list.revoked_certificates = None;
    });
    let unlisted: [&[u8]; 9] = [
        &[],
        &[2],
        &[5],
        &[0, 3],
        &[0, 0],
        &[1, 0, 0],
        &[0x81],
        &[0xff, 0xff],
        &longest[1..],
    ];
    for octets in listed.iter().chain(&unlisted).copied() {
        for crl in [&crl, &empty, &absent] {
            let scanned: Vec<&RevokedCert> = crl
                .tbs
                .revoked_certificates
                .iter()
                .flatten()
                .filter(|entry| entry.serial_number.as_bytes() == octets)
                .collect();
            let found: Vec<&RevokedCert> = crl.entries_for(octets).collect();
            assert_eq!(found, scanned, "{octets:02x?}");
            assert_eq!(crl.lists(octets), !scanned.is_empty(), "{octets:02x?}");
        }
    }
    let times = |octets: &[u8]| crl.entries_for(octets).count();
    assert_eq!((times(&[3]), times(&[9]), times(&[0x80])), (3, 2, 1));
    assert!(unlisted.iter().all(|octets| !crl.lists(octets)));
}

/// A serial listed many times in a long list is found in the list's
/// order: 600 entries of five serials, each entry with its own date, so
/// that an index that sorted the entries without keeping equal serials
/// in order would hand them back in another (a list as short as the
/// others here is sorted the same way either way).
#[test]
fn a_serial_listed_many_times_in_a_long_list_is_found_in_the_lists_order() {
    let serials: [&[u8]; 5] = [&[7], &[3], &[0x00, 0x80], &[3, 0], &[1]];
    // The serials in an order that never settles: the place in the list
    // times a number coprime to five, plus a drift.
    let entries: Vec<(&[u8], u64, u8)> = (0..600u64)
        .map(|place| {
            let which = (place * 3 + place / 7) % 5;
            (serials[which as usize], AT - 1000 + place, 4)
        })
        .collect();
    let crl = listing(&entries);
    for octets in serials {
        let scanned: Vec<&RevokedCert> = crl
            .tbs
            .revoked_certificates
            .iter()
            .flatten()
            .filter(|entry| entry.serial_number.as_bytes() == octets)
            .collect();
        assert!(scanned.len() > 100, "{octets:02x?}");
        let found: Vec<&RevokedCert> = crl.entries_for(octets).collect();
        assert_eq!(found, scanned, "{octets:02x?}");
    }
}

/// Two encodings of one serial number never meet in a lookup, which
/// compares octets: a CRL with a serial that is not the shortest, padded
/// with 0x00 or 0xff, or that is empty, does not load.
#[test]
fn a_crl_with_a_padded_serial_does_not_load() {
    let bytes = listing(&[(&[0x12, 0x34], AT - 60, 4)]).bytes.clone();
    let place = bytes
        .windows(4)
        .position(|octets| octets == [0x02, 2, 0x12, 0x34])
        .unwrap();
    // The serial as written, to show the edits below are of the serial.
    assert!(LoadedCrl::load(&bytes).is_ok());
    for (first, second) in [(0x00, 0x34), (0xff, 0x80)] {
        let mut padded = bytes.clone();
        padded[place + 2] = first;
        padded[place + 3] = second;
        assert!(
            LoadedCrl::load(&padded).is_err(),
            "{first:02x} {second:02x}"
        );
    }
    // The reader of a list's entries refuses each form alone as well,
    // an INTEGER of no octets among them, which would be a second
    // encoding of zero.
    use x509_cert::serial_number::SerialNumber;
    assert!(<SerialNumber>::from_der(&[0x02, 0x01, 0x00]).is_ok());
    for refused in [
        &[0x02, 0x00][..],
        &[0x02, 0x02, 0x00, 0x01],
        &[0x02, 0x02, 0x00, 0x00],
        &[0x02, 0x02, 0xff, 0x80],
        &[0x02, 0x02, 0xff, 0xff],
    ] {
        assert!(<SerialNumber>::from_der(refused).is_err(), "{refused:02x?}");
    }
}

/// A serial listed twice, other entries before, between and after, is
/// judged by both its entries in the CRL's order: TIME-015 discounts it
/// only if both qualify and names the first; it is released only if both
/// release it (CRL-016); and a revocation names both, first to last
/// (CRL-065).
#[test]
fn a_serial_listed_twice_is_judged_by_both_entries_in_order() {
    let cert = signer(SIGNED);
    let own = cert.tbs_certificate.serial_number.as_bytes();
    let twice = |first: (u64, u8), second: (u64, u8)| {
        listing(&[
            (&[0x7f, 1], AT - 90, 1),
            (own, first.0, first.1),
            (&[0], AT - 90, 1),
            (own, second.0, second.1),
            (&[0x7f, 2], AT - 90, 1),
        ])
    };
    let signed = SignedAt {
        at: AT - 71,
        tsa: false,
    };
    let discounted = |first, second| {
        listed_after_signing(&twice(first, second), own, signed)
            .map(|entry| (entry.revoked_at, entry.reason))
    };
    let (superseded, changed) = ((AT - 65, 4), (AT - 70, 3));
    assert_eq!(discounted(superseded, changed), Some(superseded));
    assert_eq!(discounted(changed, superseded), Some(changed));
    let compromised = (AT - 65, 1);
    assert_eq!(discounted(superseded, compromised), None);
    assert_eq!(discounted(compromised, superseded), None);
    let removed = (AT - 65, 8);
    for (first, second, releases) in [
        (removed, removed, true),
        (removed, superseded, false),
        (superseded, removed, false),
    ] {
        let crl = twice(first, second);
        assert_eq!(lists_releasing(&crl, own), releases);
        assert_eq!(lists_revoking(&crl, own), !releases);
    }
    // A serial the CRL does not list neither releases nor revokes.
    let crl = twice(removed, removed);
    assert!(!lists_releasing(&crl, &[1]) && !lists_revoking(&crl, &[1]));
    for (first, second) in [(superseded, changed), (changed, superseded)] {
        let crls = [twice(first, second)];
        let evidence = evidence_signed_at(&cert, true, &crls, &[], None);
        let Outcome::Revoked(error) = evidence.outcome else {
            panic!("not revoked");
        };
        let error = reported(&error, evidence.named, &crls);
        let times: Vec<_> = error.details()[CRL_ENTRIES]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["revocation_time"].as_u64().unwrap())
            .collect();
        assert_eq!(times, [first.0, second.0]);
    }
}

/// CRL-071: of two entries out of serial order, the one dated before 1970 has
/// its own date, and the other, which holds the year that stands in for it,
/// keeps that.
#[test]
fn an_entrys_date_before_1970_is_its_own_whatever_the_order() {
    use ::der::Encode;
    let mut crl = crate::oid::crl_from_der(include_bytes!(
        "../../../../../tests/fixtures/crl-issuer-revoked-other-before-1970.crl"
    ))
    .unwrap();
    let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
    entries.push(entries[0].clone());
    for (entry, serial) in entries.iter_mut().zip([9, 5]) {
        entry.serial_number = crate::x509_model::tests::listed(
            x509_cert::serial_number::SerialNumber::new(&[serial]).unwrap(),
        );
    }
    let mut der = crl.to_der().unwrap();
    let first = der
        .windows(13)
        .position(|at| at == b"300101000000Z")
        .unwrap();
    der[first] = b'5';
    let crl = LoadedCrl::load(&der).unwrap();
    for (serial, date) in [(9, -631_152_000), (5, 1_893_456_000)] {
        let place = crl.place_of(&[serial]).unwrap();
        let dates: Vec<i64> = crl.entries_at(place).map(|(_, date)| date).collect();
        assert_eq!(dates, [date], "serial {serial}");
    }
}
