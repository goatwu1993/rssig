//! What a CRL reader says of a CRL, in rssig's terms (CRL-T083).
//!
//! rssig judges a CRL's signature, issuer, scope, time and entries itself.
//! Whether the CRL is otherwise usable (its version, extensions,
//! issuingDistributionPoint form and entries) is read by a CRL reader:
//! rssig's own since CRL-T093 (`rssig_crl.rs`, CRL-056), and webpki's parse
//! (`webpki_crl.rs`) only in test builds, where the CRL differential
//! (`crl_differential.rs`) compares the two on every CRL. The rest of
//! `trust` sees only [`CrlReading`].
//!
//! rssig's reader admits and rejects exactly the CRLs webpki 0.103.16's
//! `BorrowedCertRevocationList::from_der` and `to_owned` do (every entry
//! read), gives each rejection the [`CrlDefect`] webpki's error maps to,
//! and, for [`CrlDefect::UnsupportedOrMalformed`], the same name webpki's
//! error prints with `Debug` (such as `BadDer` or
//! `TrailingData(RevokedCertEntry)`), CRL-057. A CRL without nextUpdate is
//! judged as webpki judges it with a stand-in nextUpdate (`rssig_crl::read`);
//! one whose DER does not re-encode to its own bytes, or whose stand-in copy
//! does not encode, is [`CrlReading::NotJudged`] with its [`Unjudged`] cause
//! (`a_crl_that_does_not_reencode_to_its_bytes_is_not_judged` and
//! `a_crl_whose_stand_in_does_not_encode_is_reported_as_such` in `trust.rs`):
//! admitting one changes what rssig accepts, and rejecting it otherwise
//! changes its diagnostics.
use alloc::{format, string::String};

/// A CRL reader's verdict on a CRL, apart from a missing nextUpdate, which
/// rssig judges itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum CrlReading {
    /// The reader admits the CRL.
    Admitted,
    /// The reader rejects the CRL.
    Rejected(CrlDefect),
    /// A CRL without nextUpdate that could not be judged, so the reader was
    /// not asked (`rssig_crl::read`), and why.
    NotJudged(Unjudged),
}

/// Why a CRL without nextUpdate could not be judged. Each is reported as
/// `invalid_crl` with `details.reason` `unsupported_or_malformed` and its own
/// message ([`Unjudged::message`]), CRL-057.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Unjudged {
    /// Its DER does not re-encode to its own bytes: the reader must not judge
    /// a normalized copy of an encoding it would reject.
    NotCanonical,
    /// It re-encodes to its own bytes, but its copy with a stand-in
    /// nextUpdate does not encode (CRL-T094): with der 0.7, a CRL fewer octets
    /// below the 2^28 - 1 octets der encodes than its encoded thisUpdate has
    /// (within 14 octets for a UTCTime, 16 for a GeneralizedTime). No verification
    /// reaches it: the verification budget and the retrieval cap refuse such
    /// a CRL before it is read (`stand_in_overflow_is_out_of_reach` in
    /// `trust.rs`). It fails closed all the same, with the verdict of a CRL
    /// that does not re-encode.
    StandInDoesNotEncode,
}

impl Unjudged {
    /// The report's message.
    pub(super) fn message(self) -> &'static str {
        match self {
            Self::NotCanonical => {
                "CRL without nextUpdate does not re-encode to its own bytes, so it cannot be judged"
            }
            Self::StandInDoesNotEncode => {
                "CRL without nextUpdate cannot be judged: its copy with a stand-in nextUpdate \
                 does not encode as DER, which the verification's size limits should prevent"
            }
        }
    }
}

/// Why a CRL reader rejects a CRL. Each variant is reported as `invalid_crl`
/// with its stable `reason` ([`CrlDefect::reason`]) and message
/// ([`CrlDefect::message`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum CrlDefect {
    /// A critical CRL or entry extension the reader does not process.
    UnknownCriticalExtension,
    /// A delta CRL (deltaCRLIndicator).
    DeltaCrl,
    /// An indirect CRL (indirectCRL, or an entry's certificateIssuer).
    IndirectCrl,
    /// An issuingDistributionPoint without a fullName distribution point.
    IssuingDistributionPoint,
    /// A CRL version other than v2.
    Version,
    /// Missing or malformed crlExtensions, or a malformed
    /// issuingDistributionPoint.
    MalformedExtensions,
    /// An issuingDistributionPoint with onlySomeReasons.
    RevocationReasonsPartitioning,
    /// A reasonCode outside the values RFC 5280 defines.
    RevocationReason,
    /// A cRLNumber that is not a non-negative INTEGER of at most 20 octets.
    InvalidCrlNumber,
    /// Any other defect, by the name the report gives it.
    UnsupportedOrMalformed(String),
}

impl CrlDefect {
    /// The stable `reason` detail.
    pub(super) fn reason(&self) -> &'static str {
        match self {
            Self::UnknownCriticalExtension => "unknown_critical_extension",
            Self::DeltaCrl => "delta_crl",
            Self::IndirectCrl => "indirect_crl",
            Self::IssuingDistributionPoint => "issuing_distribution_point",
            Self::Version => "crl_version",
            Self::MalformedExtensions => "malformed_extensions",
            Self::RevocationReasonsPartitioning => "revocation_reasons_partitioning",
            Self::RevocationReason => "revocation_reason",
            Self::InvalidCrlNumber => "invalid_crl_number",
            Self::UnsupportedOrMalformed(_) => "unsupported_or_malformed",
        }
    }

    /// The report's message: the defect by the name webpki 0.103.16's error
    /// for it prints with `Debug`, which every report has carried (CRL-057).
    pub(super) fn message(&self) -> String {
        let name = match self {
            Self::UnknownCriticalExtension => "UnsupportedCriticalExtension",
            Self::DeltaCrl => "UnsupportedDeltaCrl",
            Self::IndirectCrl => "UnsupportedIndirectCrl",
            Self::IssuingDistributionPoint => "UnsupportedCrlIssuingDistributionPoint",
            Self::Version => "UnsupportedCrlVersion",
            Self::MalformedExtensions => "MalformedExtensions",
            Self::RevocationReasonsPartitioning => "UnsupportedRevocationReasonsPartitioning",
            Self::RevocationReason => "UnsupportedRevocationReason",
            Self::InvalidCrlNumber => "InvalidCrlNumber",
            Self::UnsupportedOrMalformed(name) => name,
        };
        format!("unsupported or malformed CRL: {name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Each defect's reason and message, pinned as `main` reported them
    /// before CRL-T083 (`crl_rejection_reason` and
    /// `format!("unsupported or malformed CRL: {e:?}")` on webpki's error).
    #[test]
    fn each_defect_keeps_its_reason_and_message() {
        let pinned = vec![
            (
                CrlDefect::UnknownCriticalExtension,
                "unknown_critical_extension",
                "unsupported or malformed CRL: UnsupportedCriticalExtension",
            ),
            (
                CrlDefect::DeltaCrl,
                "delta_crl",
                "unsupported or malformed CRL: UnsupportedDeltaCrl",
            ),
            (
                CrlDefect::IndirectCrl,
                "indirect_crl",
                "unsupported or malformed CRL: UnsupportedIndirectCrl",
            ),
            (
                CrlDefect::IssuingDistributionPoint,
                "issuing_distribution_point",
                "unsupported or malformed CRL: UnsupportedCrlIssuingDistributionPoint",
            ),
            (
                CrlDefect::Version,
                "crl_version",
                "unsupported or malformed CRL: UnsupportedCrlVersion",
            ),
            (
                CrlDefect::MalformedExtensions,
                "malformed_extensions",
                "unsupported or malformed CRL: MalformedExtensions",
            ),
            (
                CrlDefect::RevocationReasonsPartitioning,
                "revocation_reasons_partitioning",
                "unsupported or malformed CRL: UnsupportedRevocationReasonsPartitioning",
            ),
            (
                CrlDefect::RevocationReason,
                "revocation_reason",
                "unsupported or malformed CRL: UnsupportedRevocationReason",
            ),
            (
                CrlDefect::InvalidCrlNumber,
                "invalid_crl_number",
                "unsupported or malformed CRL: InvalidCrlNumber",
            ),
            (
                CrlDefect::UnsupportedOrMalformed("SignatureAlgorithmMismatch".into()),
                "unsupported_or_malformed",
                "unsupported or malformed CRL: SignatureAlgorithmMismatch",
            ),
            (
                CrlDefect::UnsupportedOrMalformed("TrailingData(RevokedCertEntry)".into()),
                "unsupported_or_malformed",
                "unsupported or malformed CRL: TrailingData(RevokedCertEntry)",
            ),
        ];
        for (defect, reason, message) in pinned {
            assert_eq!(defect.reason(), reason, "{defect:?}");
            assert_eq!(defect.message(), message, "{defect:?}");
        }
    }

    /// Each cause of a CRL going unjudged has its own message (CRL-T094):
    /// the first as `main` reported both before, the second its own, which
    /// says it should not happen.
    #[test]
    fn each_unjudged_cause_has_its_own_message() {
        assert_eq!(
            Unjudged::NotCanonical.message(),
            "CRL without nextUpdate does not re-encode to its own bytes, so it cannot be judged"
        );
        assert_eq!(
            Unjudged::StandInDoesNotEncode.message(),
            "CRL without nextUpdate cannot be judged: its copy with a stand-in nextUpdate does \
             not encode as DER, which the verification's size limits should prevent"
        );
    }
}
