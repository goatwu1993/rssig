//! What a chain asks of the signer itself: its KeyUsage and extKeyUsage, the
//! signing time it is judged at, and the failures that need no path.
use super::{TIME_STAMPING, issued_after};
use crate::domain::{ErrorCode, Stage, TimeSource, VerificationError};
use crate::early_time::not_before;
use crate::report::DecodedCertificate;
use crate::x509_model::Certificate;
use alloc::string::ToString;
use anyhow::Result;

/// Microsoft lifetime signing, 1.3.6.1.4.1.311.10.3.13.
const LIFETIME_SIGNING: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 10, 3, 13];

/// Whether [`TrustStore::verify`](crate::trust::TrustStore::verify) rejects
/// `leaf` before building any path,
/// for a reason no other usage can change: a KeyUsage without
/// digitalSignature (`lacks_digital_signature`, judged in
/// `SignerRequirements::check`), or a lifetime signer
/// (`lists_lifetime_signing`, read there for any usage but timeStamping and
/// the test-only harness usage that reads no extKeyUsage)
/// issued after its signing time (the `issued_after` check that follows it in
/// `TrustStore::verify`); a change to either keeps this in step. Neither reads the usage, so RDP's `verify_trust` asks no
/// other usage once one holds (LIMIT-T007). It only reads the signer's
/// KeyUsage and extKeyUsage and builds no report. Every other rejection
/// answers `false`, so a usage-dependent one added to
/// `SignerRequirements::check` keeps the search going; an extension that
/// repeats, does not decode, or is critical and unprocessed never gets here,
/// as PATH-014, PATH-013 and PATH-006 reject it in `check_signer`, nor does an
/// empty issuer name (PATH-050).
pub(crate) fn fails_before_any_path(
    leaf: &DecodedCertificate,
    signing_time: Option<SigningTime<'_>>,
) -> bool {
    use crate::x509_model::extensions::ExtendedKeyUsage;
    let lifetime = || {
        leaf.tbs_certificate
            .get::<ExtendedKeyUsage>()
            .ok()
            .flatten()
            .is_some_and(|(_, usage)| lists_lifetime_signing(&usage))
    };
    lacks_digital_signature(leaf).unwrap_or(false)
        || signing_time
            .is_some_and(|at| lifetime() && issued_after(leaf, Some(at.seconds)).is_some())
}

/// The `invalid_eku` failure at `certificate` of a signer whose own
/// extKeyUsage is missing or omits the usage asked for, with the details a
/// path's `invalid_eku` has: the signer named in `details.certificate` and
/// `required` as `details.required_eku` (PATH-007).
pub(crate) fn signer_eku_failure(
    leaf: &DecodedCertificate,
    required: &[u8],
    message: &str,
) -> Result<VerificationError> {
    let required =
        ::der::asn1::ObjectIdentifier::from_bytes(required).map_err(crate::compat_error)?;
    Ok(
        VerificationError::new(ErrorCode::InvalidEku, Stage::Certificate, message)
            .about(leaf)
            .detail("required_eku", required.to_string()),
    )
}

/// Whether the signer's KeyUsage, when present, lacks digitalSignature.
fn lacks_digital_signature(leaf: &Certificate) -> Result<bool> {
    use x509_cert::ext::pkix::KeyUsage;
    Ok(leaf
        .tbs_certificate
        .get::<KeyUsage>()
        .map_err(crate::compat_error)?
        .is_some_and(|(_, ku)| !ku.digital_signature()))
}

/// Whether an extKeyUsage lists Microsoft lifetime signing.
fn lists_lifetime_signing(usage: &crate::x509_model::extensions::ExtendedKeyUsage) -> bool {
    usage.0.iter().any(|id| id.as_bytes() == LIFETIME_SIGNING)
}

/// What a signer without an extKeyUsage gets: the format's rule, never the
/// usage's (RDP asks for codeSigning too, under its own rule). Only the
/// test-only chain harness picks it by usage: its codeSigning stands for the
/// Authenticode formats (`harness::Usage::CodeSigning`), never for RDP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AbsentEku {
    /// It fails (`invalid_eku` at `certificate`): RDP (RDP-T006), timestamp
    /// signers (TSA-003), and MSIX/AppX until the owner decides (PATH-T063).
    Rejected,
    /// It is accepted on a path where no other certificate, the configured
    /// root included, carries an extKeyUsage (PATH-007): every Authenticode
    /// format but MSIX/AppX, as Microsoft's Authenticode specification
    /// states.
    EkuFreeChain,
}

/// A verified timestamp's time: whole seconds and, when it has one, the exact
/// digits of its nonzero fraction. The two travel together so that no caller
/// validates a path at the whole second alone (TIME-005).
#[derive(Clone, Copy)]
pub(crate) struct SigningTime<'a> {
    pub(crate) seconds: u64,
    pub(crate) fraction: Option<&'a str>,
}

impl<'a> SigningTime<'a> {
    /// The signing time a verified timestamp reports.
    pub(crate) fn of(timestamp: &'a crate::result::Timestamp) -> Self {
        Self {
            seconds: timestamp.signing_time,
            fraction: timestamp.fractional_seconds.as_deref(),
        }
    }

    /// The whole second of a fractional time: a certificate whose notAfter
    /// is at or before it has expired by the signing time.
    pub(super) fn fractional(self) -> Option<u64> {
        self.fraction.map(|_| self.seconds)
    }
}

/// The signer's own key usage and EKU, and the times its chain is judged at.
pub(super) struct SignerRequirements {
    pub(super) eku_oid: ::der::asn1::ObjectIdentifier,
    /// Whether the signer has the Microsoft lifetime-signing EKU.
    pub(super) lifetime_signing: bool,
    /// Whether the signer carries no extKeyUsage and its format accepts it
    /// on a path free of EKUs (PATH-007, [`AbsentEku::EkuFreeChain`]).
    pub(super) eku_free: bool,
    /// The time the builder validates the path at.
    pub(super) validation_time: u64,
    /// What gave `validation_time`.
    time_from: TimeSource,
    /// The signing time, only for a lifetime-signing signer.
    pub(super) lifetime_signed_at: Option<u64>,
    pub(super) now: u64,
}

impl SignerRequirements {
    /// What gave the time the path is validated at.
    pub(super) fn time_from(&self) -> TimeSource {
        self.time_from
    }

    pub(super) fn check(
        leaf: &DecodedCertificate,
        eku: &'static [u8],
        critical_tsa_eku: bool,
        absent_eku: AbsentEku,
        signing_time: Option<u64>,
        now: u64,
    ) -> Result<Self> {
        use crate::x509_model::extensions::ExtendedKeyUsage;
        Self::check_digital_signature(leaf)?;
        let lifetime_signing = if eku == TIME_STAMPING {
            let (critical, usage) = leaf
                .tbs_certificate
                .get::<ExtendedKeyUsage>()
                .map_err(crate::compat_error)?
                .ok_or_else(|| {
                    VerificationError::new(
                        ErrorCode::InvalidEku,
                        Stage::Timestamp,
                        "TSA certificate needs timeStamping EKU",
                    )
                    .detail("reason", "tsa_eku_missing")
                })?;
            // TSA-003: exclusivity always, then the critical bit only when
            // the caller asks for RFC 3161's requirement (TSA-009 orders them).
            let failure = if !(usage.0.len() == 1 && usage.0[0].as_bytes() == TIME_STAMPING) {
                Some((
                    "TSA EKU must contain only timeStamping",
                    "tsa_eku_not_exclusive",
                ))
            } else if critical_tsa_eku && !critical {
                Some((
                    "TSA EKU must be critical under --require-critical-tsa-eku",
                    "tsa_eku_not_critical",
                ))
            } else {
                None
            };
            if let Some((message, reason)) = failure {
                return Err(VerificationError::new(
                    ErrorCode::InvalidEku,
                    Stage::Timestamp,
                    message,
                )
                .detail("reason", reason)
                .about(leaf)
                .into());
            }
            false
        } else if Self::signer_usage_unchecked(eku) {
            false
        } else {
            let usage = leaf
                .tbs_certificate
                .get::<ExtendedKeyUsage>()
                .map_err(crate::compat_error)?;
            let Some((_, usage)) = usage else {
                // PATH-007: Microsoft's Authenticode rule accepts a signer
                // without an extKeyUsage when its whole chain carries none,
                // which the path check judges (`PathEvaluator::check`).
                // Microsoft's Application Policies extension is not an
                // extKeyUsage and is not read (owner, PR #290).
                if absent_eku == AbsentEku::EkuFreeChain {
                    return Self::new(eku, false, signing_time, now, true);
                }
                return Err(signer_eku_failure(
                    leaf,
                    eku,
                    "signer certificate lacks required EKU",
                )?
                .into());
            };
            if !usage.0.iter().any(|id| id.as_bytes() == eku) {
                return Err(signer_eku_failure(
                    leaf,
                    eku,
                    "signer certificate lacks required EKU",
                )?
                .into());
            }
            lists_lifetime_signing(&usage)
        };
        Self::new(eku, lifetime_signing, signing_time, now, false)
    }

    fn new(
        eku: &[u8],
        lifetime_signing: bool,
        signing_time: Option<u64>,
        now: u64,
        eku_free: bool,
    ) -> Result<Self> {
        // A lifetime-signing signer is not extended by its timestamp: the chain
        // must be valid at the validation time, as well as at the signing time.
        let (validation_time, time_from) = match signing_time {
            Some(at) if !lifetime_signing => (at, TimeSource::Timestamp),
            _ => (now, TimeSource::ValidationTime),
        };
        Ok(Self {
            time_from,
            eku_oid: ::der::asn1::ObjectIdentifier::from_bytes(eku).map_err(crate::compat_error)?,
            lifetime_signing,
            eku_free,
            validation_time,
            lifetime_signed_at: signing_time.filter(|_| lifetime_signing),
            now,
        })
    }

    /// Testing only (PATH-T038), never in a product build: the usage
    /// `harness::verify_chain_without_signer_usage` asks for, which no
    /// format does, is not required of the signer.
    #[cfg(feature = "chain-harness")]
    fn signer_usage_unchecked(eku: &[u8]) -> bool {
        eku == crate::harness::NO_SIGNER_USAGE
    }

    /// PATH-007 holds for every usage.
    #[cfg(not(feature = "chain-harness"))]
    fn signer_usage_unchecked(_: &[u8]) -> bool {
        false
    }

    /// KeyUsage digitalSignature is not enforced by the path builder (nor by
    /// the TLS-oriented webpki it was matched against), so enforce it explicitly for CMS signers. It reads
    /// the signer alone, whatever the usage.
    fn check_digital_signature(leaf: &DecodedCertificate) -> Result<()> {
        if lacks_digital_signature(leaf)? {
            return Err(VerificationError::new(
                ErrorCode::InvalidKeyUsage,
                Stage::Certificate,
                "signer KeyUsage lacks digitalSignature",
            )
            .about(leaf)
            .into());
        }
        Ok(())
    }

    /// TIME-013: what a failed path search's errors, and the rejections after
    /// it (CRL-008, and PATH-013 and PATH-014 for the configured root), add for a lifetime
    /// signer.
    pub(super) fn lifetime_details(&self, mut error: VerificationError) -> VerificationError {
        if self.lifetime_signing {
            error = error.of_a_lifetime_signer();
        }
        if let Some(at) = self.lifetime_signed_at {
            error = error.detail("signing_time", at);
        }
        error
    }

    /// `cert` was issued after the lifetime signing time `at`.
    pub(super) fn not_valid_at_signing(
        &self,
        cert: &DecodedCertificate,
        at: u64,
    ) -> VerificationError {
        VerificationError::new(
            ErrorCode::CertificateNotYetValid,
            Stage::CertificateChain,
            "lifetime-signing certificate was not valid at the signing time",
        )
        .of_a_lifetime_signer()
        .detail("signing_time", at)
        .detail("validation_time", self.now)
        .detail("not_before", not_before(cert))
        .detail("required_eku", self.eku_oid.to_string())
        .about(cert)
    }
}
