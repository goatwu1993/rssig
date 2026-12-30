//! Reading a certificate's validity with a date before 1970 (PATH-020).
//!
//! `der` 0.7, and so `x509-cert`, holds no time before 1970, so a certificate
//! with one does not decode. RFC 5280 section 4.1.2.5 sets no lower bound.
//!
//! As `crate::universal_string` does for a name value, the decode reads a copy
//! with a stand-in, here one digit of the year: a UTCTime of 1950 to 1969 is
//! read 80 years later, a GeneralizedTime of the years 0 to 1969 2000 years
//! later. Leap years fall alike in both, so a day that is no day of the
//! calendar is refused as in any year. No length changes.
//!
//! Every year a stand-in takes is also one a certificate may hold, and the
//! decoded time has no room to tell the two apart. So a certificate's validity
//! is read here alone, with the octets the certificate was decoded from
//! (`dates`), and an encoding of it gets its digits back from them
//! (`restore`): `a_validity_is_read_only_here`, in `tests/certificate_oids.rs`. The library's
//! `parse::CertificateChoice::x509()` hands the decoded certificate out with
//! the stand-in in it (docs/library.md).
//!
//! A CRL's times are not read so, and one before 1970 is refused.
use alloc::borrow::Cow;
#[cfg(feature = "verify-core")]
use alloc::vec::Vec;
#[cfg(feature = "verify-core")]
use x509_cert::Certificate;

use crate::der::{Node, take};

#[cfg(feature = "verify-core")]
use crate::report::DecodedCertificate;

#[cfg(feature = "verify-core")]
const DAY: i64 = 86_400;
/// The days of 80 years, 20 of them leap years, as of 1950 to 2049.
#[cfg(feature = "verify-core")]
const UTC_DAYS: i64 = 80 * 365 + 20;
/// The days of 2000 years, five Gregorian cycles.
#[cfg(feature = "verify-core")]
const GENERALIZED_DAYS: i64 = 5 * (400 * 365 + 97);

/// notBefore and notAfter of the certificate `der`; `None` where it is not the
/// shape of one, which `x509-cert` then reports.
fn times(der: &[u8]) -> Option<[Node<'_>; 2]> {
    let mut tbs = take(&mut take(&mut { der }).ok()?.body).ok()?.body;
    let mut field = take(&mut tbs).ok()?;
    // [0] version, serial, signature, issuer, validity.
    for _ in 0..3 + usize::from(field.tag == 0xa0) {
        field = take(&mut tbs).ok()?;
    }
    let mut validity = field.expect(0x30).ok()?.body;
    Some([take(&mut validity).ok()?, take(&mut validity).ok()?])
}

/// The first digit of the year `x509-cert` reads in place of `time`'s, when
/// that is before 1970.
fn stand_in(time: Node<'_>) -> Option<u8> {
    match (time.tag, time.body) {
        (0x17, [tens @ b'5'..=b'6', ..]) => Some(tens - 2),
        (0x18, [thousands @ b'0', ..]) => Some(thousands + 2),
        (0x18, [thousands @ b'1', year @ ..]) if year.get(..3)? < &b"970"[..] => {
            Some(thousands + 2)
        }
        _ => None,
    }
}

/// The offset of the first digit of `time`'s year in `der`, which holds it.
fn year_at(der: &[u8], time: Node<'_>) -> usize {
    time.body.as_ptr() as usize - der.as_ptr() as usize
}

/// Puts a stand-in in `readable`, a copy of the certificate `der` of its
/// length, for each of its dates before 1970.
pub(crate) fn put_stand_ins(der: &[u8], readable: &mut Cow<'_, [u8]>) {
    for time in times(der).into_iter().flatten() {
        if let Some(digit) = stand_in(time) {
            readable.to_mut()[year_at(der, time)] = digit;
        }
    }
}

/// `encoded`, which `x509-cert` wrote of the certificate decoded from
/// `read_from`, with the digit of each stand-in as `read_from` has it.
#[cfg(feature = "verify-core")]
pub(crate) fn restore(mut encoded: Vec<u8>, read_from: &[u8]) -> Vec<u8> {
    let Some(read) = times(read_from) else {
        return encoded;
    };
    let Some(at) = times(&encoded).map(|written| written.map(|time| year_at(&encoded, time)))
    else {
        return encoded;
    };
    for (time, at) in read.into_iter().zip(at) {
        if stand_in(time).is_some() {
            encoded[at] = time.body[0];
        }
    }
    encoded
}

/// notBefore and notAfter of `certificate`, decoded from `der`, in seconds
/// since the Unix epoch, negative before 1970.
#[cfg(feature = "verify-core")]
pub(crate) fn dates(certificate: &Certificate, der: &[u8]) -> [i64; 2] {
    let validity = &certificate.tbs_certificate.validity;
    let mut dates = [&validity.not_before, &validity.not_after]
        .map(|time| i64::try_from(time.to_unix_duration().as_secs()).unwrap_or(i64::MAX));
    for (date, time) in dates.iter_mut().zip(times(der).into_iter().flatten()) {
        if stand_in(time).is_some() {
            let days = if time.tag == 0x17 {
                UTC_DAYS
            } else {
                GENERALIZED_DAYS
            };
            *date -= days * DAY;
        }
    }
    dates
}

/// `certificate`'s notBefore ([`dates`]).
#[cfg(feature = "verify-core")]
pub(crate) fn not_before(certificate: &DecodedCertificate) -> i64 {
    dates(certificate, certificate.der())[0]
}

/// `certificate`'s notAfter ([`dates`]).
#[cfg(feature = "verify-core")]
pub(crate) fn not_after(certificate: &DecodedCertificate) -> i64 {
    dates(certificate, certificate.der())[1]
}

/// Whether the certificate date `date` is later than the time `at`.
#[cfg(feature = "verify-core")]
pub(crate) fn is_after(date: i64, at: u64) -> bool {
    u64::try_from(date).is_ok_and(|date| date > at)
}

#[cfg(all(test, feature = "verify"))]
mod tests;
