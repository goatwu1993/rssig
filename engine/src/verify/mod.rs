//! Authenticate parsed containers using explicit time, trust, and revocation policy.
//!
//! Parsing alone never establishes integrity or trust. Existing byte-oriented
//! entry points remain available; [`verify_parsed_pe`], [`verify_parsed_cab`], and
//! [`verify_parsed_navx`] reuse parsed container layouts. `verify_parsed_msi`
//! and `verify_parsed_appx` borrow reusable parsed package objects.

#[cfg(feature = "appx")]
mod appx;
mod authenticode;
pub(crate) mod budget;
mod container;
mod integrity;
pub(crate) mod timestamp;

#[cfg(feature = "appx")]
use crate::appx::Appx;
#[cfg(feature = "msi")]
use crate::msi::Msi;

pub use crate::domain::SignaturePolicy;
use crate::domain::*;
use crate::{
    cab::Cab,
    format::{self, Format},
    navx::Navx,
    pe::Pe,
    powershell::Powershell,
    trust::TrustStore,
    wsh::{Kind, Wsh},
};
use anyhow::Result;
use authenticode::verify_container;
pub(crate) use authenticode::{log_signer, primary_signer_failure};
use budget::Budget;
use container::Container;

/// Explicit policy for verification; the engine never reads the clock or loads roots.
pub struct VerifyOptions<'a> {
    /// Configured trust anchors and CRLs. `None` explicitly selects integrity-only
    /// verification, reported without a trusted-chain claim.
    pub trust: Option<&'a TrustStore>,
    /// Require supplied CRLs when validating a trust chain. Ignored when `trust`
    /// is `None`; legacy struct literals retain this behavior.
    pub check_revocation: bool,
    /// Permit SHA-1 content/signature digests, never SHA-1 certificate/CRL chains.
    pub allow_sha1: bool,
    /// Caller-supplied validation time in Unix seconds.
    pub now: u64,
    /// Which of a file's signatures must verify (POLICY-001). Every
    /// constructor selects [`SignaturePolicy::All`].
    pub signatures: SignaturePolicy,
    /// Require a TSA certificate's extKeyUsage to be marked critical, as RFC
    /// 3161 section 2.3 does (TSA-003). Off in every constructor: a TSA
    /// certificate then needs an extKeyUsage holding only timeStamping,
    /// critical or not. Ignored when `trust` is `None`.
    pub require_critical_tsa_eku: bool,
    /// Allow a legacy (PKCS#9) Authenticode countersignature to carry a
    /// signed contentType attribute whose value is id-data, as Microsoft's
    /// legacy timestamps do (CMS-006, POLICY-006). Off in every constructor:
    /// a countersignature must then omit contentType, as RFC 5652 section
    /// 11.4 requires. Any other value fails either way; RDP signatures and
    /// RFC 3161 tokens are not affected.
    pub allow_countersignature_content_type: bool,
}

/// Explicit revocation policy for configured-root verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevocationPolicy {
    /// Require applicable, current local CRLs; unknown status fails closed.
    Required,
    /// Explicitly omit revocation checks; reports record `revocation_checked: false`.
    Disabled,
}

impl<'a> VerifyOptions<'a> {
    /// Verify against caller-supplied roots and CRLs at the required Unix time.
    /// Revocation is required and SHA-1 content digests are disabled.
    /// An empty store is not replaced with system roots or integrity-only policy.
    pub fn trusted(trust: &'a TrustStore, now: u64) -> Self {
        Self::trusted_with_revocation(trust, now, RevocationPolicy::Required)
    }

    /// Configure trusted verification with an explicit revocation decision.
    /// This never loads roots, fetches CRLs, or reads the clock.
    pub fn trusted_with_revocation(
        trust: &'a TrustStore,
        now: u64,
        revocation: RevocationPolicy,
    ) -> Self {
        Self {
            trust: Some(trust),
            check_revocation: revocation == RevocationPolicy::Required,
            allow_sha1: false,
            now,
            signatures: SignaturePolicy::All,
            require_critical_tsa_eku: false,
            allow_countersignature_content_type: false,
        }
    }

    /// Explicit integrity-only verification at the required Unix time.
    /// Reports make no trusted-chain or revocation claim. SHA-1 is disabled.
    pub fn integrity_only(now: u64) -> Self {
        Self {
            trust: None,
            check_revocation: false,
            allow_sha1: false,
            now,
            signatures: SignaturePolicy::All,
            require_critical_tsa_eku: false,
            allow_countersignature_content_type: false,
        }
    }
}

/// Verification with caller-injected collaborators, currently a diagnostic
/// [`Logger`](crate::log::Logger). Policy still comes only from [`VerifyOptions`];
/// a logger observes verification and cannot change its result.
///
/// Fields are private so later collaborators do not break callers. Without a
/// logger the methods behave exactly like the free functions of the same name.
/// Parsed-container entry points (`verify_parsed_*`) do not log.
///
/// ```
/// use rssig_engine::{log::{Level, Logger, Record}, verify::{Verifier, VerifyOptions}};
/// use std::sync::Mutex;
///
/// struct Lines(Mutex<Vec<String>>);
/// impl Logger for Lines {
///     fn enabled(&self, level: Level) -> bool { level >= Level::Info }
///     fn log(&self, record: &Record<'_>) {
///         self.0.lock().unwrap().push(format!("{} {}", record.stage, record.message));
///     }
/// }
///
/// # let bytes = include_bytes!(concat!(concat!(env!("CARGO_MANIFEST_DIR"), "/.."), "/tests/fixtures/good-pe64.exe"));
/// let lines = Lines(Mutex::new(Vec::new()));
/// let options = VerifyOptions::integrity_only(1800000000);
/// let report = Verifier::new(&options).with_logger(&lines).verify(bytes)?;
/// assert!(!report.signatures[0].chain_trusted);
/// assert!(!lines.0.lock().unwrap().is_empty());
/// # Ok::<(), rssig_engine::VerificationError>(())
/// ```
#[derive(Clone, Copy)]
pub struct Verifier<'a> {
    options: &'a VerifyOptions<'a>,
    logger: Option<&'a dyn crate::log::Logger>,
}

impl<'a> Verifier<'a> {
    /// Verify under `options` with no logger.
    pub fn new(options: &'a VerifyOptions<'a>) -> Self {
        Self {
            options,
            logger: None,
        }
    }

    /// Send diagnostics for subsequent verifications to `logger`.
    pub fn with_logger(mut self, logger: &'a dyn crate::log::Logger) -> Self {
        self.logger = Some(logger);
        self
    }

    /// Detect the signed container from its bytes; see [`verify`].
    pub fn verify(
        &self,
        bytes: &[u8],
    ) -> core::result::Result<VerificationBundle, VerificationError> {
        self.verify_with_hint(bytes, None)
    }

    /// [`verify_with_hint`], which describes detection, with this verifier's
    /// logger.
    pub fn verify_with_hint(
        &self,
        bytes: &[u8],
        filename: Option<&str>,
    ) -> core::result::Result<VerificationBundle, VerificationError> {
        let budget = Budget::with_logger(self.logger);
        logged(&budget, self.options, || {
            let format = format::detect(bytes, filename)?;
            let verified = verify_inner_budget(bytes, self.options, format, &budget)?;
            judged_last(verified, bytes, self.options, format, &budget)
        })
    }

    /// Select an explicit container format; see [`verify_as`].
    pub fn verify_as(
        &self,
        bytes: &[u8],
        format: Format,
    ) -> core::result::Result<VerificationBundle, VerificationError> {
        let budget = Budget::with_logger(self.logger);
        logged(&budget, self.options, || {
            let verified = verify_inner_budget(bytes, self.options, format, &budget)?;
            judged_last(verified, bytes, self.options, format, &budget)
        })
    }

    #[cfg(feature = "retrieval")]
    pub(crate) fn parts(&self) -> (&'a VerifyOptions<'a>, Option<&'a dyn crate::log::Logger>) {
        (self.options, self.logger)
    }
}

/// Log explicitly weakened policy before `run`, and the typed failure after it.
pub(crate) fn logged(
    budget: &Budget,
    options: &VerifyOptions<'_>,
    run: impl FnOnce() -> Result<VerificationBundle>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    let log = &budget.log;
    if options.trust.is_none() {
        log.warn(
            Stage::Configuration,
            format_args!("integrity-only policy: certificate trust and revocation are not checked"),
        );
    } else if !options.check_revocation {
        log.warn(
            Stage::Configuration,
            format_args!("revocation checking is disabled by policy"),
        );
    }
    if options.allow_sha1 {
        log.warn(
            Stage::Configuration,
            format_args!("SHA-1 content digests are permitted by policy"),
        );
    }
    if options.signatures == SignaturePolicy::Any {
        log.warn(
            Stage::Configuration,
            format_args!(
                "signature policy `any`: a primary verifies through itself or one nested signature"
            ),
        );
    }
    run()
        .map_err(|e| {
            VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
        })
        .inspect_err(|error| {
            log.warn(
                error.stage,
                format_args!("verification failed ({}): {}", error.code, error.message),
            );
        })
}

pub fn verify_pe(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_inner(bytes, options, Format::Pe).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

/// Detect the signed container from its bytes; file extensions are not trusted.
pub fn verify(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_with_hint(bytes, None, options)
}

/// Detect using bytes and an optional filename hint, without filesystem access,
/// then verify as [`verify_as`] does; input that matches no supported format is
/// `unsupported_format` ([`format::detect`]). It runs
/// [`Verifier::verify_with_hint`] with no logger, so every error reports the
/// same `causes` either way.
pub fn verify_with_hint(
    bytes: &[u8],
    filename: Option<&str>,
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    Verifier::new(options).verify_with_hint(bytes, filename)
}

/// Select an explicit container format, bypassing detection and filename hints.
/// The selected parser still validates the input; policy is unchanged.
pub fn verify_as(
    bytes: &[u8],
    format: Format,
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_inner(bytes, options, format).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

/// Verify an MSI installer or MSP patch's embedded Authenticode signature.
///
/// Both use the MSI SIP and report `msi_authenticode`. An MSP is verified on its
/// own; this does not check applicability to an installation or apply the patch.
#[cfg(feature = "msi")]
pub fn verify_msi(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_inner(bytes, options, Format::Msi).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

/// Verify a Microsoft Dynamics NAVX package with an embedded Authenticode signature.
pub fn verify_navx(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_inner(bytes, options, Format::Navx).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

pub fn verify_cab(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_inner(bytes, options, Format::Cab).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

/// Verify a hash-comment PowerShell script with an embedded Authenticode block.
pub fn verify_powershell(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_inner(bytes, options, Format::Powershell).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

/// Verify XML-comment PowerShell Authenticode (.ps1xml), not XMLDSig.
pub fn verify_powershell_xml(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_inner(bytes, options, Format::PowershellXml).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

/// Verify a detached CMS signature over the explicitly scoped RDP settings.
pub fn verify_rdp(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    crate::rdp::verify(bytes, options).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

/// Verify an embedded-signature MSIX/AppX package or bundle and its embedded packages.
#[cfg(feature = "appx")]
pub fn verify_appx(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_inner(bytes, options, Format::Appx).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

/// Verify Windows Script Host Authenticode, detecting the signature comment style.
pub fn verify_wsh(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    let kind = crate::wsh::detect(bytes)
        .map_err(|e| VerificationError::from_internal(e, ErrorCode::InvalidWsh, Stage::Wsh))?;
    verify_wsh_as(bytes, kind, options)
}
pub(crate) fn verify_wsh_as(
    bytes: &[u8],
    kind: Kind,
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_inner(bytes, options, Format::Wsh(kind)).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

fn tagged<T, E: Into<anyhow::Error>>(
    result: core::result::Result<T, E>,
    code: ErrorCode,
    stage: Stage,
) -> Result<T> {
    result.map_err(|e| VerificationError::from_internal(e.into(), code, stage).into())
}

fn verify_inner(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
    format: Format,
) -> Result<VerificationBundle> {
    let budget = Budget::default();
    let verified = verify_inner_budget(bytes, options, format, &budget)?;
    judged_last(verified, bytes, options, format, &budget)
}

/// `verified`, the result of an accepted input, or that of verifying it once
/// more where a CRL on an accepted path has a name that only OpenSSL finds
/// equal: with those names equal too, a budget of its own, the CRLs of
/// `options` and no source (CRL-010, CRL-041).
///
/// Made only of what is accepted, after everything else, with the CRLs in the
/// state it was accepted in: whatever it says, neither a file nor one of its
/// signatures verifies that did not before. A judgement within the first
/// verification can change what is tried, asked or charged after it, and so
/// let another signature clear the file.
pub(crate) fn judged_last(
    verified: VerificationBundle,
    bytes: &[u8],
    options: &VerifyOptions<'_>,
    format: Format,
    budget: &Budget,
) -> Result<VerificationBundle> {
    if !budget.trust.reads_otherwise() {
        return Ok(verified);
    }
    drop(verified);
    verify_inner_budget(bytes, options, format, &budget.for_the_last())
}

pub(crate) fn verify_inner_budget(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
    format: Format,
    budget: &Budget,
) -> Result<VerificationBundle> {
    budget.log.debug(
        Stage::Input,
        format_args!(
            "verifying {} input ({} bytes) at validation time {}",
            format.report_format(),
            bytes.len(),
            options.now
        ),
    );
    budget.container(bytes)?;
    #[cfg(feature = "appx")]
    let appx;
    #[cfg(feature = "msi")]
    let mut msi;
    let container = match format {
        Format::Rdp => {
            return with_crls(
                crate::rdp::verify_budget(bytes, options, budget)?,
                options,
                budget,
            );
        }
        Format::Wsh(kind) => Container::Wsh(tagged(
            Wsh::parse(bytes, kind),
            ErrorCode::InvalidWsh,
            Stage::Wsh,
        )?),
        #[cfg(feature = "appx")]
        Format::Appx => {
            budget.appx(bytes).map_err(|e| {
                VerificationError::from_internal(e, ErrorCode::InvalidAppx, Stage::Appx)
            })?;
            appx = Appx::parse(bytes).map_err(VerificationError::from)?;
            Container::Appx(&appx)
        }
        Format::PowershellXml => Container::Powershell(tagged(
            Powershell::parse_xml(bytes),
            ErrorCode::InvalidPowershell,
            Stage::Powershell,
        )?),
        Format::Powershell => Container::Powershell(tagged(
            Powershell::parse(bytes),
            ErrorCode::InvalidPowershell,
            Stage::Powershell,
        )?),
        #[cfg(feature = "msi")]
        Format::Msi => {
            msi = Msi::parse(bytes).map_err(VerificationError::from)?;
            Container::Msi(&mut msi)
        }
        #[cfg(not(feature = "appx"))]
        Format::Appx => {
            return Err(VerificationError::new(
                ErrorCode::Configuration,
                Stage::Configuration,
                "appx verification feature is disabled",
            )
            .into());
        }
        #[cfg(not(feature = "msi"))]
        Format::Msi => {
            return Err(VerificationError::new(
                ErrorCode::Configuration,
                Stage::Configuration,
                "msi verification feature is disabled",
            )
            .into());
        }
        Format::Pe => Container::Pe(
            Pe::parse(bytes).map_err(VerificationError::from)?,
            core::marker::PhantomData,
        ),
        Format::Navx => Container::Navx(Navx::parse(bytes).map_err(VerificationError::from)?),
        Format::Cab => Container::Cab(Cab::parse(bytes).map_err(VerificationError::from)?),
    };
    with_crls(
        authenticode::verify_container_budget(
            bytes,
            options,
            format,
            container,
            budget,
            authenticode::TOP_LEVEL,
        )?,
        options,
        budget,
    )
}

/// `verification` with the CRLs its trust store held listed, once for the
/// result and only when revocation was checked (CRL-065). It is the last
/// step of each entry point, so the members of an AppX bundle, verified
/// under the same store, list none of their own.
pub(crate) fn with_crls(
    mut verification: VerificationBundle,
    options: &VerifyOptions<'_>,
    budget: &Budget,
) -> Result<VerificationBundle> {
    if let Some(trust) = options.trust
        && options.check_revocation
    {
        verification.crls = trust.crl_reports(&budget.trust)?;
    }
    Ok(verification)
}

/// Verify a parsed PE without reparsing its headers. All hashes, CMS signatures,
/// timestamps, trust chains, and configured CRLs are still checked.
///
/// The parsed value has private fields and borrows immutable bytes, so it
/// cannot substitute altered bytes or caller-supplied verification assertions.
///
/// ```
/// use rssig_engine::{parse::Pe, verify::{SignaturePolicy, VerifyOptions, verify_parsed_pe}};
/// # let bytes = include_bytes!(concat!(concat!(env!("CARGO_MANIFEST_DIR"), "/.."), "/tests/fixtures/good-pe64.exe"));
/// let pe = Pe::parse(bytes)?;
/// // Explicit integrity-only policy. Supply a TrustStore for trusted verification.
/// let options = VerifyOptions {
///     trust: None, check_revocation: false, allow_sha1: false, now: 1800000000,
///     signatures: SignaturePolicy::All, require_critical_tsa_eku: false,
///     allow_countersignature_content_type: false,
/// };
/// let report = verify_parsed_pe(pe, &options)?;
/// assert!(!report.signatures[0].chain_trusted);
/// # Ok::<(), rssig_engine::VerificationError>(())
/// ```
pub fn verify_parsed_pe(
    pe: crate::parse::Pe<'_>,
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_container(
        pe.data,
        options,
        Format::Pe,
        Container::Pe(pe, core::marker::PhantomData),
    )
    .map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

/// Verify a parsed CAB without reparsing its container layout.
///
/// Checks CMS framing, all hashes, signatures, timestamps, certificate trust,
/// and configured CRLs using the same policy as [`verify_cab`]. The parsed
/// value borrows immutable bytes and carries no authenticated assertions.
pub fn verify_parsed_cab(
    cab: crate::parse::Cab<'_>,
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_container(cab.as_bytes(), options, Format::Cab, Container::Cab(cab)).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

/// Verify a parsed NAVX without reparsing its container layout.
///
/// Checks CMS framing, all hashes, signatures, timestamps, certificate trust,
/// and configured CRLs using the same policy as [`verify_navx`]. The parsed
/// value borrows immutable bytes and carries no authenticated assertions.
pub fn verify_parsed_navx(
    navx: crate::parse::Navx<'_>,
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_container(
        navx.as_bytes(),
        options,
        Format::Navx,
        Container::Navx(navx),
    )
    .map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

/// Verify a reusable parsed MSI/MSP. Only the CFB read cursor changes;
/// extended metadata, content, CMS, timestamps, trust and CRLs are rechecked.
#[cfg(feature = "msi")]
pub fn verify_parsed_msi(
    msi: &mut crate::parse::Msi<'_>,
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_container(msi.as_bytes(), options, Format::Msi, Container::Msi(msi)).map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}

/// Verify an immutable parsed AppX package/bundle. Digest evidence and reports
/// belong to this call; the parsed package acquires no verification state.
#[cfg(feature = "appx")]
pub fn verify_parsed_appx(
    appx: &crate::parse::Appx<'_>,
    options: &VerifyOptions<'_>,
) -> core::result::Result<VerificationBundle, VerificationError> {
    verify_container(
        appx.as_bytes(),
        options,
        Format::Appx,
        Container::Appx(appx),
    )
    .map_err(|e| {
        VerificationError::from_internal(e, ErrorCode::InvalidCertificate, Stage::Certificate)
    })
}
