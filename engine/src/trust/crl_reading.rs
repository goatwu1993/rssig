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
//! read), apart from a CRL or entry that repeats an extension (CRL-060) and
//! an issuingDistributionPoint with a field out of order or repeated
//! (CRL-067), which webpki reads past, and an issuingDistributionPoint that
//! names its point relative to the CRL's issuer (CRL-056), which webpki
//! refuses. It gives each rejection the [`CrlDefect`] webpki's
//! error maps to,
//! and, for [`CrlDefect::UnsupportedOrMalformed`], the [`Malformation`]
//! webpki's error stands for (such as `bad_der` or
//! `trailing_data` after a revoked certificate entry), CRL-057. A CRL without nextUpdate is
//! judged as webpki judges it with a stand-in nextUpdate (`rssig_crl::read`);
//! one whose DER does not re-encode to its own bytes, or whose stand-in copy
//! does not encode, is [`CrlReading::NotJudged`] with its [`Unjudged`] cause
//! (`a_crl_that_does_not_reencode_to_its_bytes_is_not_judged` and
//! `a_crl_whose_stand_in_does_not_encode_is_reported_as_such` in
//! `revocation/tests.rs`):
//! admitting one changes what rssig accepts, and rejecting it otherwise
//! changes its diagnostics.
use alloc::{format, string::String, vec, vec::Vec};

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
    /// `revocation/tests.rs`). It fails closed all the same, with the verdict of a CRL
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
    /// An issuingDistributionPoint that names no distribution point: it has
    /// none, or a nameRelativeToCRLIssuer that holds nothing (CRL-056).
    /// webpki reports one that names its point relative to the CRL's issuer
    /// so too.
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
    /// Any other defect, by the [`Malformation`] the report names.
    UnsupportedOrMalformed(Malformation),
}

/// How a CRL is malformed, where no other [`CrlDefect`] names it: the faults
/// of webpki's parse that rssig's reader reproduces (`error.rs`, `Error`).
/// Reported as `details.failure`, with `details.structure` for trailing data
/// (LIB-T021).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Malformation {
    /// A tag, length or value that is not DER as the reader reads it.
    BadDer,
    /// A UTCTime or GeneralizedTime that is not a valid time.
    BadDerTime,
    /// An extension occurs again in the list of a CRL or of an entry
    /// (CRL-060); webpki refuses a repeat only of the
    /// issuingDistributionPoint, reasonCode and invalidityDate.
    RepeatedExtension,
    /// An entry's serial that is not an INTEGER.
    InvalidSerialNumber,
    /// The signature AlgorithmIdentifier inside the tbsCertList differs from
    /// the one outside it.
    SignatureAlgorithmMismatch,
    /// Octets after a structure, which is named in snake case: `crl`,
    /// `crl_extension`, `issuing_distribution_point`, `reason_code`,
    /// `revoked_certificate_entry`, `entry_extension`, or one of the DER
    /// structures of a certificate's reading (`bit_string`, `bool`, `time`).
    TrailingData(&'static str),
}

impl Malformation {
    /// Test-only: the malformation webpki's error of this `Debug` name stands
    /// for (`BadDer`, `TrailingData(RevokedCertEntry)`), as the tests write
    /// the faults webpki's parse reports.
    #[cfg(test)]
    pub(super) fn from_webpki_name(name: &str) -> Self {
        match name {
            "BadDer" => Self::BadDer,
            "BadDerTime" => Self::BadDerTime,
            "ExtensionValueInvalid" => Self::RepeatedExtension,
            "InvalidSerialNumber" => Self::InvalidSerialNumber,
            "SignatureAlgorithmMismatch" => Self::SignatureAlgorithmMismatch,
            other => Self::TrailingData(match other {
                "TrailingData(BitString)" => "bit_string",
                "TrailingData(Bool)" => "bool",
                "TrailingData(Time)" => "time",
                "TrailingData(CertRevocationList)" => "crl",
                "TrailingData(CertRevocationListExtension)" => "crl_extension",
                "TrailingData(IssuingDistributionPoint)" => "issuing_distribution_point",
                "TrailingData(RevocationReason)" => "reason_code",
                "TrailingData(RevokedCertEntry)" => "revoked_certificate_entry",
                "TrailingData(RevokedCertificateExtension)" => "entry_extension",
                _ => panic!("{other} is no name of webpki's parse"),
            }),
        }
    }

    /// The `details.failure` value, snake case.
    pub(super) fn failure(&self) -> &'static str {
        match self {
            Self::BadDer => "bad_der",
            Self::BadDerTime => "bad_der_time",
            Self::RepeatedExtension => "repeated_extension",
            Self::InvalidSerialNumber => "invalid_serial_number",
            Self::SignatureAlgorithmMismatch => "signature_algorithm_mismatch",
            Self::TrailingData(_) => "trailing_data",
        }
    }

    /// The fault in words.
    fn text(&self) -> String {
        match self {
            Self::BadDer => "the CRL is not valid DER".into(),
            Self::BadDerTime => "the CRL has a time that is not valid".into(),
            Self::RepeatedExtension => "the CRL carries one of its extensions twice".into(),
            Self::InvalidSerialNumber => "a CRL entry's serial number is not an INTEGER".into(),
            Self::SignatureAlgorithmMismatch => "the CRL's two signature algorithms differ".into(),
            Self::TrailingData(structure) => format!(
                "trailing data after {}",
                match *structure {
                    "crl" => "the CRL",
                    "crl_extension" => "a CRL extension",
                    "issuing_distribution_point" => "an issuingDistributionPoint",
                    "reason_code" => "a reasonCode",
                    "revoked_certificate_entry" => "a revoked certificate entry",
                    "entry_extension" => "a CRL entry's extension",
                    "bit_string" => "a BIT STRING",
                    "bool" => "a BOOLEAN",
                    "time" => "a time",
                    other => other,
                }
            ),
        }
    }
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

    /// The report's message: the defect in words (CRL-057, LIB-T021).
    pub(super) fn message(&self) -> String {
        let text = match self {
            Self::UnknownCriticalExtension => {
                "the CRL has a critical extension that is not processed".into()
            }
            Self::DeltaCrl => "the CRL is a delta CRL".into(),
            Self::IndirectCrl => "the CRL is an indirect CRL".into(),
            Self::IssuingDistributionPoint => {
                "the CRL's issuingDistributionPoint names no distribution point".into()
            }
            Self::Version => "the CRL is not version 2".into(),
            Self::MalformedExtensions => "the CRL's extensions are missing or malformed".into(),
            Self::RevocationReasonsPartitioning => {
                "the CRL's issuingDistributionPoint has onlySomeReasons".into()
            }
            Self::RevocationReason => "a CRL entry's reasonCode is not one RFC 5280 defines".into(),
            Self::InvalidCrlNumber => {
                "the CRL's cRLNumber is not a non-negative INTEGER of at most 20 octets".into()
            }
            Self::UnsupportedOrMalformed(malformation) => malformation.text(),
        };
        format!("unsupported or malformed CRL: {text}")
    }

    /// The report's details besides `reason`: `failure`, and `structure` for
    /// trailing data, for a defect no `reason` names alone.
    pub(super) fn details(&self) -> Vec<(&'static str, &'static str)> {
        match self {
            Self::UnsupportedOrMalformed(Malformation::TrailingData(structure)) => {
                vec![("failure", "trailing_data"), ("structure", structure)]
            }
            Self::UnsupportedOrMalformed(malformation) => vec![("failure", malformation.failure())],
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Each defect's reason, message and extra details: the reasons as `main`
    /// reported them before CRL-T083, the messages in words (LIB-T021),
    /// where they had been the name of webpki's error (`UnsupportedDeltaCrl`).
    #[test]
    fn each_defect_keeps_its_reason_and_says_it_in_words() {
        let pinned = vec![
            (
                CrlDefect::UnknownCriticalExtension,
                "unknown_critical_extension",
                "unsupported or malformed CRL: the CRL has a critical extension that is not processed",
                vec![],
            ),
            (
                CrlDefect::DeltaCrl,
                "delta_crl",
                "unsupported or malformed CRL: the CRL is a delta CRL",
                vec![],
            ),
            (
                CrlDefect::IndirectCrl,
                "indirect_crl",
                "unsupported or malformed CRL: the CRL is an indirect CRL",
                vec![],
            ),
            (
                CrlDefect::IssuingDistributionPoint,
                "issuing_distribution_point",
                "unsupported or malformed CRL: the CRL's issuingDistributionPoint names no distribution point",
                vec![],
            ),
            (
                CrlDefect::Version,
                "crl_version",
                "unsupported or malformed CRL: the CRL is not version 2",
                vec![],
            ),
            (
                CrlDefect::MalformedExtensions,
                "malformed_extensions",
                "unsupported or malformed CRL: the CRL's extensions are missing or malformed",
                vec![],
            ),
            (
                CrlDefect::RevocationReasonsPartitioning,
                "revocation_reasons_partitioning",
                "unsupported or malformed CRL: the CRL's issuingDistributionPoint has onlySomeReasons",
                vec![],
            ),
            (
                CrlDefect::RevocationReason,
                "revocation_reason",
                "unsupported or malformed CRL: a CRL entry's reasonCode is not one RFC 5280 defines",
                vec![],
            ),
            (
                CrlDefect::InvalidCrlNumber,
                "invalid_crl_number",
                "unsupported or malformed CRL: the CRL's cRLNumber is not a non-negative INTEGER of at most 20 octets",
                vec![],
            ),
            (
                CrlDefect::UnsupportedOrMalformed(Malformation::BadDer),
                "unsupported_or_malformed",
                "unsupported or malformed CRL: the CRL is not valid DER",
                vec![("failure", "bad_der")],
            ),
            (
                CrlDefect::UnsupportedOrMalformed(Malformation::BadDerTime),
                "unsupported_or_malformed",
                "unsupported or malformed CRL: the CRL has a time that is not valid",
                vec![("failure", "bad_der_time")],
            ),
            (
                CrlDefect::UnsupportedOrMalformed(Malformation::RepeatedExtension),
                "unsupported_or_malformed",
                "unsupported or malformed CRL: the CRL carries one of its extensions twice",
                vec![("failure", "repeated_extension")],
            ),
            (
                CrlDefect::UnsupportedOrMalformed(Malformation::InvalidSerialNumber),
                "unsupported_or_malformed",
                "unsupported or malformed CRL: a CRL entry's serial number is not an INTEGER",
                vec![("failure", "invalid_serial_number")],
            ),
            (
                CrlDefect::UnsupportedOrMalformed(Malformation::SignatureAlgorithmMismatch),
                "unsupported_or_malformed",
                "unsupported or malformed CRL: the CRL's two signature algorithms differ",
                vec![("failure", "signature_algorithm_mismatch")],
            ),
            (
                CrlDefect::UnsupportedOrMalformed(Malformation::TrailingData(
                    "revoked_certificate_entry",
                )),
                "unsupported_or_malformed",
                "unsupported or malformed CRL: trailing data after a revoked certificate entry",
                vec![
                    ("failure", "trailing_data"),
                    ("structure", "revoked_certificate_entry"),
                ],
            ),
        ];
        for (defect, reason, message, details) in pinned {
            assert_eq!(defect.reason(), reason, "{defect:?}");
            assert_eq!(defect.message(), message, "{defect:?}");
            assert_eq!(defect.details(), details, "{defect:?}");
        }
    }

    /// Every structure a trailing-data fault names has its own words: the
    /// names of both readers (`rssig_crl.rs`, `webpki_crl.rs`) are the ones
    /// `Malformation::text` knows, so no message falls back to a bare name.
    #[test]
    fn every_trailing_data_structure_is_described() {
        for structure in [
            "crl",
            "crl_extension",
            "issuing_distribution_point",
            "reason_code",
            "revoked_certificate_entry",
            "entry_extension",
            "bit_string",
            "bool",
            "time",
        ] {
            let text = Malformation::TrailingData(structure).text();
            assert!(!text.contains('_'), "{structure}: {text}");
            assert!(text.starts_with("trailing data after "), "{text}");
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
