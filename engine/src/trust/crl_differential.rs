//! Test-only CRL differential (CRL-T093), compiled only with the
//! `crl-differential` feature, which no product build enables.
//!
//! Every CRL rssig's own reader (`rssig_crl.rs`) judges, the stand-in copy
//! of a CRL without nextUpdate included, is read again by webpki 0.103.16
//! (`webpki_crl.rs`), the reader production used before CRL-T093, and any
//! difference in the reading or in the report it gives panics. There is no
//! allowlist and nothing is skipped: a CRL the reader is not asked about
//! (`CrlReading::NotJudged`, decided before either reader) is not a reading.
//! rssig's reader is authoritative; the second reading changes nothing.
//!
//! Compared, and counted in [`counts`]: each reading, as admitted or
//! rejected.
use super::crl_reading::CrlReading;
use super::webpki_crl;
use alloc::string::String;
use core::sync::atomic::{AtomicUsize, Ordering};

/// What the differential has compared: in this process ([`counts`]) or on
/// this thread (`thread_counts`, with `std`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// CRLs both readers admitted.
    pub admitted: usize,
    /// CRLs both readers rejected alike.
    pub rejected: usize,
}

#[cfg(feature = "std")]
std::thread_local! {
    /// What the differential compared on this thread.
    static THREAD: core::cell::Cell<Counts> = const {
        core::cell::Cell::new(Counts { admitted: 0, rejected: 0 })
    };
}

static ADMITTED: AtomicUsize = AtomicUsize::new(0);
static REJECTED: AtomicUsize = AtomicUsize::new(0);

/// The comparisons made so far in this process.
pub fn counts() -> Counts {
    Counts {
        admitted: ADMITTED.load(Ordering::Relaxed),
        rejected: REJECTED.load(Ordering::Relaxed),
    }
}

/// The comparisons made so far on this thread.
#[cfg(feature = "std")]
pub fn thread_counts() -> Counts {
    THREAD.with(core::cell::Cell::get)
}

/// Count one comparison, process-wide and, with `std`, on this thread.
fn count(reading: &CrlReading) {
    let admitted = matches!(reading, CrlReading::Admitted);
    if admitted { &ADMITTED } else { &REJECTED }.fetch_add(1, Ordering::Relaxed);
    #[cfg(feature = "std")]
    THREAD.with(|counts| {
        let mut value = counts.get();
        *if admitted {
            &mut value.admitted
        } else {
            &mut value.rejected
        } += 1;
        counts.set(value);
    });
}

/// Every panic message starts with this.
const DIFFERENCE: &str = "CRL-T093 CRL differential: webpki differs from rssig's reader";

/// Panic unless webpki reads `der` as rssig's reader did (`first`).
pub(super) fn compare(der: &[u8], first: &CrlReading) {
    compare_readings(der, first, &webpki_crl::verdict(der));
}

/// Panic unless `first` (rssig's reading of `der`) and `second` (webpki's)
/// are the same reading with the same report.
fn compare_readings(der: &[u8], first: &CrlReading, second: &CrlReading) {
    let (ours, theirs) = (report(first), report(second));
    if first != second || ours != theirs {
        panic!(
            "{DIFFERENCE}: rssig's reader {first:?} ({ours:?}), webpki {second:?} ({theirs:?}); \
             the CRL is {} octets: {}",
            der.len(),
            hex(der),
        );
    }
    count(first);
}

/// The reason and message a reading's rejection is reported with.
fn report(reading: &CrlReading) -> Option<(&'static str, String)> {
    match reading {
        CrlReading::Rejected(defect) => Some((defect.reason(), defect.message())),
        _ => None,
    }
}

/// `der` in hexadecimal, whole, so a difference can be replayed.
fn hex(der: &[u8]) -> String {
    use core::fmt::Write;
    let mut text = String::new();
    for octet in der {
        let _ = write!(text, "{octet:02x}");
    }
    text
}

/// Testing only: both readers on raw octets (the `compare_crls` fuzz
/// target). The verdict on `der` as it is, which compares; and, when `der`
/// decodes as a CRL without nextUpdate, rssig's reading of it, which
/// compares its stand-in copy (one with nextUpdate is read as it is, which
/// the first comparison made).
pub(crate) fn compare_raw(der: &[u8]) {
    super::rssig_crl::verdict(der);
    if let Ok(crl) = <x509_cert::crl::CertificateList as ::der::Decode>::from_der(der)
        && crl.tbs_cert_list.next_update.is_none()
    {
        super::rssig_crl::read(&crl, der);
    }
}

#[cfg(test)]
mod tests;
