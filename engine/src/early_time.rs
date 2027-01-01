//! Reading a certificate's or CRL's dates before 1970 (PATH-020, CRL-071).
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
//! A CRL's thisUpdate, nextUpdate and revocationDates are read so too, each
//! with the octets the CRL was decoded from (`crl_dates`, `early_entries`,
//! `revocation_date`): `a_crls_dates_are_read_only_here`, in the same file.
use alloc::borrow::Cow;
#[cfg(feature = "verify-core")]
use alloc::vec::Vec;
#[cfg(feature = "verify-core")]
use x509_cert::{
    Certificate,
    crl::{RevokedCert, TbsCertList},
    time::Time,
};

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
    let early = times(der).map_or([false; 2], |times| {
        times.map(|time| stand_in(time).is_some())
    });
    [
        seconds(validity.not_before, early[0]),
        seconds(validity.not_after, early[1]),
    ]
}

/// The decoded `time` in seconds since the Unix epoch, `early` when it stands
/// in for a date before 1970.
#[cfg(feature = "verify-core")]
fn seconds(time: Time, early: bool) -> i64 {
    let date = i64::try_from(time.to_unix_duration().as_secs()).unwrap_or(i64::MAX);
    let days = match time {
        _ if !early => 0,
        Time::UtcTime(_) => UTC_DAYS,
        Time::GeneralTime(_) => GENERALIZED_DAYS,
    };
    date - days * DAY
}

/// Where a CRL holds its dates.
#[cfg(feature = "verify-core")]
struct CrlTimes<'a> {
    this_update: Node<'a>,
    next_update: Option<Node<'a>>,
    /// The content of revokedCertificates; empty when there is none.
    entries: &'a [u8],
}

#[cfg(feature = "verify-core")]
impl<'a> CrlTimes<'a> {
    /// `None` where `der` is not the shape of a CRL, which `x509-cert` then
    /// reports.
    fn of(der: &'a [u8]) -> Option<Self> {
        let mut tbs = take(&mut take(&mut { der }).ok()?.body).ok()?.body;
        let mut field = take(&mut tbs).ok()?;
        // version, signature, issuer, thisUpdate.
        for _ in 0..2 + usize::from(field.tag == 0x02) {
            field = take(&mut tbs).ok()?;
        }
        let this_update = field;
        let mut next = take(&mut tbs).ok();
        let next_update = next.filter(|field| matches!(field.tag, 0x17 | 0x18));
        if next_update.is_some() {
            next = take(&mut tbs).ok();
        }
        let entries = next.filter(|field| field.tag == 0x30);
        Some(Self {
            this_update,
            next_update,
            entries: entries.map_or(&[], |entries| entries.body),
        })
    }

    /// The fields of each entry after its serial: its revocationDate, and its
    /// extensions as they are written.
    fn entries(&self) -> impl Iterator<Item = Option<(Node<'a>, &'a [u8])>> + use<'a> {
        let mut entries = self.entries;
        core::iter::from_fn(move || take(&mut entries).ok()).map(|entry| {
            let mut fields = entry.body;
            take(&mut fields).ok()?;
            Some((take(&mut fields).ok()?, fields))
        })
    }
}

/// [`put_stand_ins`] for the dates of the CRL `der` that `x509-cert` decodes:
/// its thisUpdate, its nextUpdate and each revocationDate. An invalidityDate is
/// in an extension, whose value it does not decode.
#[cfg(feature = "verify-core")]
pub(crate) fn put_crl_stand_ins(der: &[u8], readable: &mut Cow<'_, [u8]>) {
    let Some(times) = CrlTimes::of(der) else {
        return;
    };
    let revoked = times.entries().flatten().map(|(date, _)| date);
    let header = [Some(times.this_update), times.next_update];
    for time in header.into_iter().flatten().chain(revoked) {
        if let Some(digit) = stand_in(time) {
            readable.to_mut()[year_at(der, time)] = digit;
        }
    }
}

/// A CRL's own dates, in seconds since the Unix epoch, negative before 1970.
#[cfg(feature = "verify-core")]
#[derive(Clone, Copy)]
pub(crate) struct CrlDates {
    pub(crate) this_update: i64,
    pub(crate) next_update: Option<i64>,
}

#[cfg(feature = "verify-core")]
impl CrlDates {
    /// Whether the CRL is current at `at`: issued by then, and its nextUpdate,
    /// if it has one, still to come.
    pub(crate) fn current(self, at: u64) -> bool {
        !is_after(self.this_update, at) && self.next_update.is_none_or(|next| is_after(next, at))
    }
}

/// The dates of the CRL `tbs`, decoded from `der`.
#[cfg(feature = "verify-core")]
pub(crate) fn crl_dates(tbs: &TbsCertList, der: &[u8]) -> CrlDates {
    let times = CrlTimes::of(der);
    let early = |time: Option<Node<'_>>| time.and_then(stand_in).is_some();
    let next_early = early(times.as_ref().and_then(|times| times.next_update));
    CrlDates {
        this_update: seconds(tbs.this_update, early(times.map(|times| times.this_update))),
        next_update: tbs.next_update.map(|next| seconds(next, next_early)),
    }
}

/// The places, in order, of the entries of the CRL `der` whose revocationDate
/// is before 1970.
#[cfg(feature = "verify-core")]
pub(crate) fn early_entries(der: &[u8]) -> Vec<usize> {
    let entries = CrlTimes::of(der)
        .into_iter()
        .flat_map(|times| times.entries());
    entries
        .enumerate()
        .filter(|(_, entry)| entry.is_some_and(|(date, _)| stand_in(date).is_some()))
        .map(|(at, _)| at)
        .collect()
}

/// `entry`'s revocationDate, `early` when [`early_entries`] has its place.
#[cfg(feature = "verify-core")]
pub(crate) fn revocation_date(entry: &RevokedCert, early: bool) -> i64 {
    seconds(entry.revocation_date, early)
}

/// Test builds only: the CRL `der` with the stand-in of each of its dates
/// before 1970, an invalidityDate's too, which webpki reads where it refuses
/// `der`; `None` when it has no such date.
#[cfg(all(
    feature = "verify-core",
    any(
        feature = "crl-differential",
        all(feature = "revocation-crosscheck", debug_assertions)
    )
))]
pub(crate) fn crl_from_1970(der: &[u8]) -> Option<Vec<u8>> {
    /// id-ce-invalidityDate, 2.5.29.24.
    const INVALIDITY_DATE: &[u8] = &[0x55, 0x1d, 0x18];
    let mut later = Cow::Borrowed(der);
    put_crl_stand_ins(der, &mut later);
    for (_, mut rest) in CrlTimes::of(der)?.entries().flatten() {
        let mut extensions = take(&mut rest).map_or(&[][..], |list| list.body);
        while let Ok(extension) = take(&mut extensions) {
            let mut fields = extension.body;
            if !take(&mut fields).is_ok_and(|id| crate::der::oid(id, INVALIDITY_DATE)) {
                continue;
            }
            // The value is the last field, after the critical flag if any.
            let value = core::iter::from_fn(|| take(&mut fields).ok()).last();
            if let Some(date) = value.and_then(|value| take(&mut { value.body }).ok())
                && let Some(digit) = stand_in(date)
            {
                later.to_mut()[year_at(der, date)] = digit;
            }
        }
    }
    match later {
        Cow::Owned(later) => Some(later),
        Cow::Borrowed(_) => None,
    }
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

/// Whether the certificate or CRL date `date` is later than the time `at`.
#[cfg(feature = "verify-core")]
pub(crate) fn is_after(date: i64, at: u64) -> bool {
    u64::try_from(date).is_ok_and(|date| date > at)
}

#[cfg(all(test, feature = "verify"))]
mod tests;
