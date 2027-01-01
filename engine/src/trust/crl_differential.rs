//! Test-only CRL differential (CRL-T093), compiled only with the
//! `crl-differential` feature, which no product build enables.
//!
//! Every CRL rssig's own reader (`rssig_crl.rs`) judges, the stand-in copy
//! of a CRL without nextUpdate included, is read again by webpki 0.103.16
//! (`webpki_crl.rs`), the reader production used before CRL-T093, and any
//! difference in the reading or in the report it gives panics, but the
//! predicted differences below. There is no allowlist and nothing is
//! skipped: a CRL that does not re-encode to its
//! own bytes (`Unjudged::NotCanonical`, decided before either reader) is not
//! a reading. rssig's reader is authoritative; the second reading changes
//! nothing.
//!
//! Some differences are deliberate and typed, the predicted differences
//! (`PredictedDifference`): where rssig reports a reading webpki cannot
//! give, the differential predicts exactly what webpki reports for the same
//! octets and panics on anything else.
//!
//! Compared, and counted in `counts`: each reading, as admitted or
//! rejected.
use super::crl_reading::{CrlDefect, CrlReading, Malformation, Unjudged};
use super::webpki_crl;
use alloc::string::String;
use core::sync::atomic::{AtomicUsize, Ordering};

/// What the differential has compared: in this process (`counts`) or on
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
    let second = webpki_crl::verdict(der);
    // webpki reads no date before 1970 (CRL-071). The CRL is compared all the
    // same with the stand-in of each (`crate::early_time`), which no rule of
    // either reader tells from it.
    if let Some(later) = crate::early_time::crl_from_1970(der) {
        let difference = PredictedDifference::EarlyDate;
        check_predicted(der, first, difference, &difference.predicted(der), &second);
        return compare(&later, first);
    }
    // webpki reads no CRL whose point is named relative to its issuer
    // (CRL-056). The rest of the CRL is compared all the same: webpki reads
    // the same octets with the name a fullName's, one tag apart.
    if let Some(named) = super::rssig_crl::named_in_full(der) {
        let difference = PredictedDifference::IssuerRelativePoint;
        check_predicted(der, first, difference, &difference.predicted(der), &second);
        return compare(&named, first);
    }
    // Nor one that names no point and is scoped by role (CRL-006). The rest of
    // the CRL is compared with the extension made one neither reader looks into.
    if let Some(without) = super::rssig_crl::without_role(der) {
        let difference = PredictedDifference::RoleWithoutPoint;
        check_predicted(der, first, difference, &difference.predicted(der), &second);
        return compare(&without, first);
    }
    // webpki reads no v1 CRL and none without extensions (CRL-077). The rest
    // of one rssig does not refuse for its version is compared all the same:
    // webpki reads the CRL made v2, with an extension neither reader processes.
    if *first != second
        && let Some(completed) = super::rssig_crl::completed(der)
    {
        let difference = PredictedDifference::WithoutExtensions;
        check_predicted(der, first, difference, &difference.predicted(der), &second);
        if *first != CrlReading::Rejected(CrlDefect::Version) {
            compare(&completed, first);
        }
        return;
    }
    // webpki reads no CRL past a value longer than it takes (CRL-076), so
    // nothing else of such a CRL is compared.
    if super::rssig_crl::has_long_value(der) {
        let difference = PredictedDifference::LongValue;
        return check_predicted(der, first, difference, &difference.predicted(der), &second);
    }
    // A repeated extension webpki reads past (CRL-060), an
    // issuingDistributionPoint field out of order (CRL-067) and an
    // invalidityDate that is a UTCTime (CRL-071) are the other
    // differences that are not a reading rssig alone can give: rssig rejects
    // a CRL webpki admits, or rejects for another defect. Whatever else
    // differs panics.
    for difference in [
        PredictedDifference::RepeatedExtension,
        PredictedDifference::MisorderedPointField,
        PredictedDifference::UtcInvalidityDate,
    ] {
        if *first != second && *first == difference.ours(der) {
            check_predicted(der, first, difference, &difference.predicted(der), &second);
            return;
        }
    }
    compare_readings(der, first, &second);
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

/// A reading rssig gives on purpose that webpki cannot, with webpki's report
/// for the same octets predicted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PredictedDifference {
    /// CRL-T094: a CRL without nextUpdate whose stand-in copy does not
    /// encode is `NotJudged(StandInDoesNotEncode)`, reported with its own
    /// message, where webpki has no copy to read (before CRL-T094 it was
    /// reported as one that does not re-encode). Predicted: webpki, which
    /// requires nextUpdate, rejects the CRL's own octets exactly as rssig's
    /// reader does without rssig's own rules (`rssig_crl::webpki_reading`), and
    /// does not admit them.
    StandInDoesNotEncode,
    /// CRL-060: a CRL or an entry repeats an extension, which rssig rejects
    /// as a repeated extension and webpki reads past, except for the
    /// issuingDistributionPoint, reasonCode and invalidityDate. Predicted:
    /// webpki reads the octets as rssig's reader does without that rule
    /// (`rssig_crl::webpki_reading`), whether it admits them or rejects them
    /// for another defect, which the repeat may precede in the reader's order.
    RepeatedExtension,
    /// CRL-067: the issuingDistributionPoint has a field out of order or
    /// repeated, which rssig rejects as malformed extensions and webpki reads
    /// past. Predicted as for [`Self::RepeatedExtension`]: webpki reads the
    /// octets as rssig's reader does without that rule, whether it admits
    /// them or rejects them for a defect that comes after the extension.
    MisorderedPointField,
    /// CRL-056: the issuingDistributionPoint names its point relative to the
    /// CRL's issuer, which rssig reads and webpki refuses as it does one that
    /// names no point. Predicted: webpki rejects the octets as
    /// `issuing_distribution_point`, and rssig reads them as it does the same
    /// CRL with the name's tag a fullName's (`rssig_crl::named_in_full`),
    /// which webpki reads too and is compared as any CRL is.
    IssuerRelativePoint,
    /// CRL-006: the issuingDistributionPoint names no point and has a role flag
    /// that is TRUE, which rssig reads and webpki refuses. Predicted: webpki
    /// rejects the octets as `issuing_distribution_point`, and reads the same
    /// CRL without the extension (`rssig_crl::without_role`) as rssig reads
    /// this one, which is compared as any CRL is.
    RoleWithoutPoint,
    /// CRL-071: a date of the CRL or of an entry is before 1970, which rssig
    /// reads and webpki refuses. Predicted: webpki reads the octets as rssig's
    /// reader does without that rule (`rssig_crl::webpki_reading`), and rssig
    /// reads them as it does the same CRL with a later year in each such date
    /// (`early_time::crl_from_1970`), which webpki reads too and is compared as
    /// any CRL is.
    EarlyDate,
    /// CRL-071: an entry's invalidityDate is a UTCTime, which rssig rejects as
    /// a bad time and webpki reads. Predicted as for
    /// [`Self::RepeatedExtension`].
    UtcInvalidityDate,
    /// CRL-076: a value of the CRL is longer than webpki takes, which rssig
    /// reads. Predicted: webpki rejects the octets as rssig's reader does with
    /// webpki's bound (`rssig_crl::webpki_reading`). rssig's reading is its
    /// reader's own, as webpki has none of what follows the value.
    LongValue,
    /// CRL-077: the CRL is v1, or has no extensions, which rssig reads and
    /// webpki refuses. Predicted: webpki rejects the octets as rssig's reader
    /// does without that rule (`rssig_crl::webpki_reading`), and rssig reads
    /// them as it does the same CRL made v2 with an extension
    /// (`rssig_crl::completed`), which webpki reads too and is compared as any
    /// CRL is; but for a v1 CRL that rssig refuses for having extensions.
    WithoutExtensions,
}

impl PredictedDifference {
    /// The reading rssig gives of `der` where it differs.
    fn ours(self, der: &[u8]) -> CrlReading {
        match self {
            Self::StandInDoesNotEncode => CrlReading::NotJudged(Unjudged::StandInDoesNotEncode),
            Self::RepeatedExtension => CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(
                Malformation::RepeatedExtension,
            )),
            Self::MisorderedPointField => CrlReading::Rejected(CrlDefect::MalformedExtensions),
            Self::UtcInvalidityDate => {
                CrlReading::Rejected(CrlDefect::UnsupportedOrMalformed(Malformation::BadDerTime))
            }
            Self::LongValue | Self::WithoutExtensions => super::rssig_crl::reading(der),
            Self::IssuerRelativePoint => super::rssig_crl::reading(
                &super::rssig_crl::named_in_full(der).expect("the CRL names a relative point"),
            ),
            Self::RoleWithoutPoint => super::rssig_crl::reading(der),
            Self::EarlyDate => super::rssig_crl::reading(
                &crate::early_time::crl_from_1970(der).expect("the CRL has a date before 1970"),
            ),
        }
    }

    /// What webpki is predicted to report for `der`.
    fn predicted(self, der: &[u8]) -> CrlReading {
        match self {
            Self::StandInDoesNotEncode
            | Self::RepeatedExtension
            | Self::MisorderedPointField
            | Self::EarlyDate
            | Self::UtcInvalidityDate
            | Self::LongValue
            | Self::WithoutExtensions => super::rssig_crl::webpki_reading(der),
            Self::IssuerRelativePoint | Self::RoleWithoutPoint => {
                CrlReading::Rejected(CrlDefect::IssuingDistributionPoint)
            }
        }
    }

    /// Whether webpki must reject the octets: with a stand-in copy that does
    /// not encode, it has no copy of its own to admit, and it reads no date
    /// before 1970, no long value, no v1 CRL and none without extensions.
    fn webpki_rejects(self) -> bool {
        matches!(
            self,
            Self::StandInDoesNotEncode
                | Self::EarlyDate
                | Self::LongValue
                | Self::WithoutExtensions
        )
    }
}

/// Panic unless `first` (rssig's reading of `der`) is `difference`'s reading
/// and webpki reads `der` exactly as predicted. A predicted difference is not
/// counted in `counts` (the comparison `compare` makes of the CRL named in full
/// or without its role is), and its panic gives the CRL's length, not its
/// octets: every CRL `read` hands here is at least 2^28 - 17 octets.
pub(super) fn expect_predicted(der: &[u8], first: &CrlReading, difference: PredictedDifference) {
    check_predicted(
        der,
        first,
        difference,
        &difference.predicted(der),
        &webpki_crl::verdict(der),
    );
}

/// [`expect_predicted`] with the prediction and webpki's reading given.
fn check_predicted(
    der: &[u8],
    first: &CrlReading,
    difference: PredictedDifference,
    predicted: &CrlReading,
    second: &CrlReading,
) {
    let theirs = report(second);
    let unpredicted = *first != difference.ours(der)
        || (difference.webpki_rejects() && !matches!(predicted, CrlReading::Rejected(_)))
        || predicted != second
        || report(predicted) != theirs;
    if unpredicted {
        panic!(
            "{DIFFERENCE}: rssig's reader {first:?} as {difference:?}, predicting webpki \
             {predicted:?}; webpki {second:?} ({theirs:?}); the CRL is {} octets",
            der.len(),
        );
    }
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
    if let Ok(crl) = crate::oid::crl_from_der(der)
        && crl.tbs_cert_list.next_update.is_none()
    {
        super::rssig_crl::read(&crl, der);
    }
}

#[cfg(test)]
mod tests;
