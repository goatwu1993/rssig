//! Authenticode signer orchestration: integrity, CMS, timestamp, trust, report.
use super::{
    VerifyOptions,
    budget::Budget,
    container::{Container, cms_der},
    integrity, listed, tagged,
    timestamp::verify_timestamp,
};
use crate::{
    cms::{self, SignedData},
    crypto::Hash,
    domain::*,
    format::Format,
    result::{CertificatePath, Signature, Verification, VerifiedSignature},
    trust,
};
use alloc::{boxed::Box, rc::Rc, vec::Vec};
use anyhow::{Context, Result};

pub(super) fn verify_container(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
    format: Format,
    container: Container<'_, '_>,
) -> Result<Verification> {
    let budget = Budget::default();
    let verified = super::with_crls(
        verify_container_budget(bytes, options, format, container, &budget, TOP_LEVEL)?,
        options,
        &budget,
    )?;
    super::judged_last(verified, bytes, options, format, &budget)
}

/// The code and stage an untyped internal error takes at the boundary that
/// converts this verification's errors: `verify_*`, `Verifier` and CRL
/// retrieval use [`TOP_LEVEL`]; a bundle member is converted as
/// `invalid_appx` at `appx` (`appx::verify_bundle`). An error without a code says
/// nothing of the file, so the top level gives it none of the file's codes.
pub(crate) type Untyped = (ErrorCode, Stage);
pub(crate) const TOP_LEVEL: Untyped = (ErrorCode::InternalError, Stage::Input);

pub(super) fn verify_container_budget(
    bytes: &[u8],
    options: &VerifyOptions<'_>,
    format: Format,
    mut container: Container<'_, '_>,
    budget: &Budget,
    untyped: Untyped,
) -> Result<Verification> {
    let mut walk = Walk::new(options.signatures, untyped);
    // The container embeds one signature, the primary: a PE's certificate
    // table holds one entry (PE-008) and its SignedData one signer (CMS-017).
    let signature = container.signature()?;
    walk.start_primary();
    match cms_der(&signature, format) {
        Ok(der) => verify_signature(der, &mut container, options, 0, None, &mut walk, budget)?,
        Err(error) => walk.failed(0, None, error, true)?,
    }
    if let Container::Catalog(_, Some(_)) = &container
        && !walk.lists
    {
        // The catalog verifies, and not for this file (CAT-008). The failed
        // signatures go with the error: one of them may list it.
        let refused = walk.refused.take();
        let mut error = refused.map_or_else(listed::not_listed, |error| *error);
        error.signatures = Some(walk.outcomes);
        return Err(error.into());
    }
    #[allow(unused_mut)]
    let mut verification = Verification {
        format: format.report_format(),
        file_sha256: hex(&Hash::Sha256.digest(bytes)),
        policy: Policy::of(options, false),
        signatures: walk.outcomes,
        crls: Vec::new(),
        rdp: None,
        appx: walk.appx.map(|appx| Box::new(Rc::unwrap_or_clone(appx))),
        members: Vec::new(),
        crl_retrieval: None,
        catalog: None,
    };
    #[cfg(feature = "appx")]
    if let Container::Appx(appx) = &container
        && appx.is_bundle()
    {
        super::appx::verify_bundle(appx, &mut verification, options, budget)?;
    }
    Ok(verification)
}

/// A file's signatures as they are checked, in file order (POLICY-001 to
/// POLICY-004, POLICY-012, POLICY-013).
struct Walk {
    policy: SignaturePolicy,
    untyped: Untyped,
    /// One per signature checked so far, verified or failed.
    outcomes: Vec<Signature>,
    /// How many of them verified.
    verified: usize,
    /// The AppX evidence of the last verified signature, shared with the
    /// SignedData it came from.
    appx: Option<Rc<AppxReport>>,
    /// The outcome index of the primary whose signatures are being checked.
    primary: usize,
    /// How many signatures had verified when that primary started.
    primary_verified: usize,
    /// The container's digests, kept by algorithm for every signature of
    /// the walk (LIMIT-T028).
    digests: integrity::Digests,
    /// Whether a verified signature of a catalog lists the file verified
    /// through it, and why the first that has its digest does not.
    lists: bool,
    refused: Option<Box<VerificationError>>,
}

impl Walk {
    fn new(policy: SignaturePolicy, untyped: Untyped) -> Self {
        Self {
            policy,
            untyped,
            outcomes: Vec::new(),
            verified: 0,
            appx: None,
            primary: 0,
            primary_verified: 0,
            digests: integrity::Digests::default(),
            lists: false,
            refused: None,
        }
    }

    /// The next signature checked is a primary (POLICY-012).
    fn start_primary(&mut self) {
        self.primary = self.outcomes.len();
        self.primary_verified = self.verified;
    }

    /// Whether the current primary has failed and none of its nested
    /// signatures has verified yet.
    fn primary_failed_alone(&self) -> bool {
        self.verified == self.primary_verified
            && self
                .outcomes
                .get(self.primary)
                .is_some_and(|primary| !primary.is_verified())
    }

    fn verified(
        &mut self,
        depth: usize,
        parent: Option<usize>,
        signature: VerifiedSignature,
        appx: Option<Rc<AppxReport>>,
    ) {
        self.outcomes
            .push(Signature::verified(depth, parent, signature));
        self.verified += 1;
        self.appx = appx;
    }

    /// Record that the signature at `depth` failed with `error`. Continue
    /// (`Ok`) only under `any` and when the failure is the signature's own;
    /// otherwise return the file's error. `fatal` marks a step that fails
    /// the file whatever its code: a primary envelope, a certificate-table
    /// entry, the nesting limit.
    fn failed(
        &mut self,
        depth: usize,
        parent: Option<usize>,
        error: anyhow::Error,
        fatal: bool,
    ) -> Result<()> {
        let (error, typed) = self.convert(error);
        self.record(depth, parent, error, fatal || !typed)
    }

    /// `error` as the boundary converts it, and whether it had a typed layer.
    /// An error with no typed layer has no code of its own to place, so it
    /// fails the file: only a typed failure can be set aside (POLICY-013).
    fn convert(&self, error: anyhow::Error) -> (VerificationError, bool) {
        Self::convert_as(self.untyped, error)
    }

    /// [`Walk::convert`] for a walk whose untyped errors convert as
    /// `untyped`.
    fn convert_as(untyped: Untyped, error: anyhow::Error) -> (VerificationError, bool) {
        let typed = error
            .chain()
            .any(|cause| cause.is::<VerificationError>() || cause.is::<crate::parse::Error>());
        (
            VerificationError::from_internal(error, untyped.0, untyped.1),
            typed,
        )
    }

    /// [`Walk::failed`] for an error already converted.
    fn record(
        &mut self,
        depth: usize,
        parent: Option<usize>,
        error: VerificationError,
        fatal: bool,
    ) -> Result<()> {
        let fatal = fatal || !own_failure(error.code);
        if fatal && !self.primary_failed_alone() {
            // The fatal error is the file's, and no signature's outcome:
            // nothing failed before it, or a nested signature had already
            // verified, so the primary's failure no longer decides the file.
            return Err(error.into());
        }
        // An outcome's error never carries outcomes of its own (POLICY-003),
        // even when it came from a walk of its own.
        self.outcomes.push(Signature::failed(depth, parent, error));
        if fatal || self.policy == SignaturePolicy::All {
            // Under `all` this is the first failure, the primary's when it is
            // the primary; under `any` a fatal error after the primary failed
            // alone reports the primary, so it never masks that failure.
            return Err(self.primary_failure());
        }
        Ok(())
    }

    /// The file's error under the policy: the failure of the primary being
    /// checked, or under `all` the failure that stopped the walk, with the
    /// policy and every outcome so far (POLICY-003, POLICY-004), which it
    /// takes: the walk ends here.
    fn primary_failure(&mut self) -> anyhow::Error {
        let failed = match self.policy {
            SignaturePolicy::All => self.outcomes.last(),
            SignaturePolicy::Any => self.outcomes.get(self.primary),
        };
        // A failed outcome always carries its error; fail closed if not.
        let mut error = failed
            .and_then(|outcome| outcome.result().err().cloned())
            .unwrap_or_else(|| {
                VerificationError::new(
                    ErrorCode::InternalError,
                    Stage::Cms,
                    "a failed signature has no recorded error",
                )
            });
        error.signatures = Some(core::mem::take(&mut self.outcomes));
        error.into()
    }
}

/// Whether a failure with `code` is one signature's own, which `any` sets
/// aside, rather than one that fails the file (POLICY-001, POLICY-013). A
/// container or format error, a resource limit and any code not yet placed
/// here fail the file; keep the match exhaustive so a new code is placed on
/// purpose.
fn own_failure(code: ErrorCode) -> bool {
    match code {
        ErrorCode::MalformedCms
        | ErrorCode::UnsupportedAlgorithm
        | ErrorCode::WeakAlgorithm
        | ErrorCode::ImageDigestMismatch
        | ErrorCode::PageHashMismatch
        | ErrorCode::NavxDigestMismatch
        | ErrorCode::AppxDigestMismatch
        | ErrorCode::BlockHashMismatch
        | ErrorCode::AppxPublisherMismatch
        | ErrorCode::ScriptDigestMismatch
        | ErrorCode::CabDigestMismatch
        | ErrorCode::PackageDigestMismatch
        | ErrorCode::ExtendedDigestMismatch
        | ErrorCode::InvalidSignature
        | ErrorCode::AmbiguousSignerCertificate
        | ErrorCode::ContentDigestMismatch
        | ErrorCode::InvalidTimestamp
        | ErrorCode::TimestampImprintMismatch
        | ErrorCode::TimestampInFuture
        | ErrorCode::CertificateExpired
        | ErrorCode::CertificateNotYetValid
        | ErrorCode::UntrustedRoot
        | ErrorCode::InvalidEku
        | ErrorCode::InvalidKeyUsage
        | ErrorCode::CertificateRevoked
        | ErrorCode::CrlExpired
        | ErrorCode::CrlNotYetValid
        | ErrorCode::InvalidCrlSignature
        | ErrorCode::RevocationUnknown
        | ErrorCode::CrlFetchFailed
        | ErrorCode::CrlFetchDenied
        | ErrorCode::CrlFetchAborted
        | ErrorCode::InvalidCrl
        | ErrorCode::InvalidCertificate
        | ErrorCode::CertificateChainInvalid => true,
        ErrorCode::InvalidPe
        | ErrorCode::InvalidMsi
        | ErrorCode::InvalidCab
        | ErrorCode::InvalidNavx
        | ErrorCode::InvalidPowershell
        | ErrorCode::InvalidWsh
        | ErrorCode::InvalidRdp
        | ErrorCode::InvalidAppx
        | ErrorCode::UnsupportedAppx
        | ErrorCode::UnsupportedRdpScope
        | ErrorCode::UnsupportedFormat
        | ErrorCode::Unsigned
        | ErrorCode::InvalidCertificateTable
        | ErrorCode::DuplicateCertificateEntry
        | ErrorCode::ResourceLimitExceeded
        | ErrorCode::FileNotInCatalog
        | ErrorCode::ReadFailed
        | ErrorCode::Configuration
        | ErrorCode::InternalError => false,
    }
}

/// Describe one verified signer. A record is not a verdict: later checks can
/// still reject the file, and only the returned `Verification` reports success.
pub(crate) fn log_signer(
    budget: &Budget,
    signer: &crate::x509::Certificate,
    subject: &str,
    timestamp: Option<u64>,
    path: Option<&CertificatePath>,
) {
    let log = &budget.log;
    match timestamp {
        Some(time) => log.debug(
            Stage::Timestamp,
            format_args!("timestamp verified: signing time {time}"),
        ),
        None => log.debug(Stage::Timestamp, format_args!("signer has no timestamp")),
    }
    if let Some(path) = path {
        log.debug(
            Stage::CertificateChain,
            format_args!(
                "certificate path of {} certificate(s) validated at {}; revocation status {}",
                path.certificates.len(),
                path.validation_time,
                path.revocation.status
            ),
        );
    }
    log.info(
        Stage::Cms,
        format_args!(
            "signer verified: subject {:?}, certificate SHA-256 {}",
            subject,
            signer.sha256()
        ),
    );
}

/// LIMIT-004: nested signatures are read to depth eight, the outer one's zero.
fn nesting(depth: usize) -> Result<()> {
    const DEEPEST: usize = 8;
    if depth <= DEEPEST {
        return Ok(());
    }
    Err(VerificationError::new(
        ErrorCode::MalformedCms,
        Stage::Cms,
        "too many nested signatures",
    )
    .detail("resource", "nesting")
    .detail("limit", DEEPEST)
    .detail("used", depth - 1)
    .detail("requested", 1)
    .into())
}

/// Check the SignedData `bytes` at `depth`, which holds one signer
/// (CMS-017), and then that signer's nested signatures, recording each
/// outcome in `walk`.
fn verify_signature(
    bytes: &[u8],
    container: &mut Container<'_, '_>,
    options: &VerifyOptions<'_>,
    depth: usize,
    parent: Option<usize>,
    walk: &mut Walk,
    budget: &Budget,
) -> Result<()> {
    if let Err(error) = nesting(depth) {
        return walk.failed(depth, parent, error, true);
    }
    // An Authenticode SignedData has version 1 (CMS-010), an envelope
    // defect like any other, found before CMS-017's signer count.
    let mut sd = match tagged(
        SignedData::parse(bytes),
        ErrorCode::MalformedCms,
        Stage::Cms,
    ) {
        Ok(sd) => sd,
        // Nested signatures live inside the primary envelope, so a primary
        // that does not parse fails the file (POLICY-001).
        Err(error) => {
            return failed_whole(depth, parent, error, walk, budget);
        }
    };
    // An Authenticode SignedData holds one SignerInfo (CMS-017, owner, CMS-T008),
    // found before any of them is checked. Like an envelope that does not
    // parse, a primary that holds more fails the file under both policies;
    // a nested one is that nested signature's own failure, which `any` sets
    // aside (POLICY-001).
    if sd.signers.len() > 1 {
        let error = VerificationError::new(
            ErrorCode::MalformedCms,
            Stage::Cms,
            "an Authenticode SignedData holds more than one SignerInfo",
        )
        .detail("signer_infos", sd.signers.len())
        .into();
        return failed_whole(depth, parent, error, walk, budget);
    }
    budget.log.debug(
        Stage::Cms,
        format_args!(
            "CMS at nested depth {depth}: {} signer(s), {} embedded certificate(s)",
            sd.signers.len(),
            sd.certs.len()
        ),
    );
    // The binding and its AppX evidence, or the failure, for the
    // SignedData's one signer, keeping whether the failure was typed.
    let untyped = walk.untyped;
    let convert = move |error| {
        let (error, typed) = Walk::convert_as(untyped, error);
        (Box::new(error), typed)
    };
    let integrity = integrity::verify(
        container,
        &mut walk.digests,
        &sd,
        options.allow_sha1,
        &convert,
    )
    .map(|mut integrity| {
        let appx = integrity.appx.take().map(Rc::from);
        (integrity, appx)
    });
    if let Ok((integrity, _)) = &integrity {
        match integrity.hash {
            Some(hash) => budget.log.debug(
                Stage::Cms,
                format_args!("signed content digest matches ({})", hash.algorithm()),
            ),
            None => budget
                .log
                .debug(Stage::Cms, format_args!("trust list read")),
        }
    }
    for si in core::mem::take(&mut sd.signers) {
        // The one SignerInfo (CMS-017) of a primary envelope is a primary,
        // which must verify through itself or its nested signatures.
        if depth == 0 {
            walk.start_primary();
        }
        let index = walk.outcomes.len();
        let nested = match &integrity {
            Ok((integrity, appx)) => {
                let absent_eku = absent_eku(container);
                match verify_signer(
                    &sd,
                    si,
                    integrity,
                    appx.as_deref(),
                    absent_eku,
                    options,
                    budget,
                ) {
                    Ok((mut signature, nested)) => {
                        // The object its signer and path hold of each
                        // certificate, which shares the decoding; what the
                        // checks read of each is dropped as it is listed:
                        // the signatures nested in this one are read next
                        // (LIMIT-T049).
                        signature.certificates = core::mem::take(&mut sd.certs)
                            .into_iter()
                            .map(|certificate| certificate.object())
                            .collect();
                        walk.verified(depth, parent, signature, appx.clone());
                        walk.lists |= integrity.listed.digests.is_some();
                        if walk.refused.is_none() {
                            walk.refused.clone_from(&integrity.listed.refused);
                        }
                        nested
                    }
                    Err(error) => {
                        // Nothing reads them decoded any more: what the error
                        // names it holds by its octets, and the signatures
                        // nested in this one are read next (LIMIT-T053).
                        drop(core::mem::take(&mut sd.certs));
                        walk.failed(depth, parent, error, false)?;
                        set_aside(budget, walk, depth);
                        unread_nested(budget, si, depth)
                    }
                }
            }
            Err((error, typed)) => {
                if walk.policy == SignaturePolicy::Any && *typed && own_failure(error.code) {
                    // A failure `any` will set aside takes a report, as
                    // `verify_signer` takes one for a signer it checks, so
                    // such failures stay bounded; a fatal one, and any
                    // failure under `all`, ends the walk and takes none.
                    if let Err(limit) = budget.signatures_and_timestamps.charge(1) {
                        return walk.failed(depth, parent, limit, true);
                    }
                }
                drop(core::mem::take(&mut sd.certs));
                walk.record(depth, parent, VerificationError::clone(error), !typed)?;
                set_aside(budget, walk, depth);
                unread_nested(budget, si, depth)
            }
        };
        for value in nested {
            verify_signature(
                value.full,
                container,
                options,
                depth + 1,
                Some(index),
                walk,
                budget,
            )?;
        }
        if depth == 0 && walk.verified == walk.primary_verified {
            // Only `any` gets here: `all` stops at the first failure.
            return Err(walk.primary_failure());
        }
    }
    Ok(())
}

/// Record the failure of a signature none of whose SignerInfos is checked: a
/// SignedData that does not parse, or one of several (CMS-017). A primary's
/// fails the file. One that `any` will set aside takes one of the `signatures_and_timestamps`,
/// as every other signature examined does, so the count bounds them too
/// (LIMIT-003).
fn failed_whole(
    depth: usize,
    parent: Option<usize>,
    error: anyhow::Error,
    walk: &mut Walk,
    budget: &Budget,
) -> Result<()> {
    let (error, typed) = walk.convert(error);
    let fatal = depth == 0 || !typed;
    if walk.policy == SignaturePolicy::Any
        && !fatal
        && own_failure(error.code)
        && let Err(limit) = budget.signatures_and_timestamps.charge(1)
    {
        return walk.failed(depth, parent, limit, true);
    }
    walk.record(depth, parent, error, fatal)?;
    set_aside(budget, walk, depth);
    Ok(())
}

/// The nested signatures of a signer that failed, which `any` still checks;
/// when its unsigned attributes cannot be read, none, with a record saying
/// so, as no outcome can list signatures that were never found.
fn unread_nested<'a>(
    budget: &Budget,
    si: crate::der::Node<'a>,
    depth: usize,
) -> Vec<crate::der::Node<'a>> {
    cms::nested_signatures(si).unwrap_or_else(|error| {
        budget.log.warn(
            Stage::Cms,
            format_args!(
                "unsigned attributes of the failed signature at nested depth {depth} cannot be read; its nested signatures are not checked: {error:#}"
            ),
        );
        Vec::new()
    })
}

/// Log the failure `any` has just set aside, the walk's last outcome.
fn set_aside(budget: &Budget, walk: &Walk, depth: usize) {
    if let Some(error) = walk.outcomes.last().and_then(|o| o.result().err()) {
        budget.log.warn(
            error.stage,
            format_args!(
                "signature at nested depth {depth} set aside under `any` ({}): {}",
                error.code, error.message
            ),
        );
    }
}

/// The file's error when signer `outcomes.len()` of a file whose signers are
/// all primaries without nested signatures (RDP) fails with `error`, after
/// `outcomes` verified (POLICY-012, POLICY-004).
pub(crate) fn primary_signer_failure(
    error: anyhow::Error,
    policy: SignaturePolicy,
    outcomes: Vec<Signature>,
) -> anyhow::Error {
    let mut walk = Walk::new(policy, TOP_LEVEL);
    walk.outcomes = outcomes;
    walk.start_primary();
    match walk.failed(0, None, error, false) {
        Err(error) => error,
        // `any` set the failure aside, but it is the primary's alone.
        Ok(()) => walk.primary_failure(),
    }
}

/// The rule for a signer without an extKeyUsage in `container`'s format
/// (PATH-007): the EKU-free chain of Microsoft's Authenticode specification,
/// but for an MSIX/AppX package, which keeps rejecting such a signer until
/// the owner decides (PATH-T063).
fn absent_eku(
    #[cfg_attr(not(feature = "appx"), allow(unused_variables))] container: &Container<'_, '_>,
) -> trust::AbsentEku {
    #[cfg(feature = "appx")]
    if matches!(container, Container::Appx(_)) {
        return trust::AbsentEku::Rejected;
    }
    trust::AbsentEku::EkuFreeChain
}

/// Check one signer of `sd` whose content `integrity` has bound to the
/// container: the signature and the nested signatures it carries.
#[allow(clippy::too_many_arguments)]
fn verify_signer<'a>(
    sd: &SignedData<'a>,
    si: crate::der::Node<'a>,
    integrity: &integrity::Integrity,
    #[cfg_attr(not(feature = "appx"), allow(unused_variables))] appx: Option<&AppxReport>,
    absent_eku: trust::AbsentEku,
    options: &VerifyOptions<'_>,
    budget: &Budget,
) -> Result<(VerifiedSignature, Vec<crate::der::Node<'a>>)> {
    budget.signatures_and_timestamps.charge(1)?;
    let signer = tagged(
        sd.verify(si, options.allow_sha1)
            .context("CMS signature verification"),
        ErrorCode::InvalidSignature,
        Stage::Cms,
    )?;
    // An Authenticode signature names one digest algorithm (CMS-018): the
    // signer's alone in digestAlgorithms, and its content digest's.
    tagged(
        sd.authenticode_digest_algorithms(signer.hash, integrity.hash),
        ErrorCode::InvalidSignature,
        Stage::Cms,
    )?;
    #[cfg(feature = "appx")]
    if let Some(report) = appx {
        tagged(
            crate::appx::publisher(report, signer.cert),
            ErrorCode::AppxPublisherMismatch,
            Stage::Appx,
        )?;
    }
    let (timestamp, timestamp_guarded) = tagged(
        verify_timestamp(&sd.certs, &signer, options, budget, true),
        ErrorCode::InvalidTimestamp,
        Stage::Timestamp,
    )?;
    let path = if let Some(trust) = options.trust {
        let trusted = tagged(
            trust.verify(
                trust::ChainRequest {
                    leaf: signer.cert,
                    certificates: &sd.certs,
                    eku: trust::CODE_SIGNING,
                    signing_time: timestamp.as_ref().map(trust::SigningTime::of),
                    now: options.now,
                    revocation: options.check_revocation,
                    critical_tsa_eku: false,
                    absent_eku,
                },
                budget,
            ),
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
        )?;
        Some(trusted.path)
    } else {
        None
    };
    // Last, so that they spare none of the work above (CMS-023).
    tagged(signer.guarded, ErrorCode::InvalidSignature, Stage::Cms)?;
    tagged(
        timestamp_guarded,
        ErrorCode::InvalidTimestamp,
        Stage::Timestamp,
    )?;
    let certificate = signer.cert.object();
    log_signer(
        budget,
        &certificate,
        &signer.cert.subject(),
        timestamp.as_ref().map(|t| t.signing_time),
        path.as_ref(),
    );
    let report = VerifiedSignature {
        // The content digest's too, where there is one (CMS-018).
        digest_algorithm: signer.hash.algorithm(),
        digests: integrity.digests(),
        signer: certificate,
        // Listed by `verify_signature`, once nothing reads them decoded.
        certificates: [].into(),
        other_certificate_choices: sd.unverified_certificate_choices.as_slice().into(),
        path,
        timestamp,
    };
    let nested = signer
        .unsigned
        .iter()
        .filter(|(oid, _)| oid == cms::NESTED)
        .flat_map(|(_, values)| values.iter().copied())
        .collect();
    Ok((report, nested))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::budget::Counter;

    /// PATH-007 (PATH-T054): a PE takes the EKU-free chain of Microsoft's
    /// Authenticode specification for a signer without an extKeyUsage; an
    /// MSIX/AppX package keeps rejecting one until the owner decides
    /// (PATH-T063).
    #[test]
    fn a_pe_takes_the_eku_free_chain_and_an_msix_package_does_not() {
        let bytes = include_bytes!("../../../tests/fixtures/good-pe64.exe");
        let pe = crate::pe::Pe::parse(bytes).unwrap();
        assert_eq!(
            absent_eku(&Container::Pe(pe, core::marker::PhantomData)),
            trust::AbsentEku::EkuFreeChain
        );
        #[cfg(feature = "appx")]
        {
            let appx = crate::appx::Appx::parse(include_bytes!(
                "../../../tests/fixtures/appx-independent-jsign.msix"
            ))
            .unwrap();
            assert_eq!(
                absent_eku(&Container::Appx(&appx)),
                trust::AbsentEku::Rejected
            );
        }
    }

    /// `policy-bad-primary-good-nested.exe` under `policy` with room for one
    /// report only, so its nested signature is refused after the primary has
    /// failed on its own.
    fn one_report(file: &[u8], policy: SignaturePolicy) -> VerificationError {
        let budget = Budget {
            signatures_and_timestamps: Counter::new("signatures_and_timestamps", 1),
            ..Budget::default()
        };
        let options = VerifyOptions {
            signatures: policy,
            ..VerifyOptions::integrity_only(1_800_000_000)
        };
        let error =
            super::super::verify_inner_budget(file, &options, Format::Pe, &budget).unwrap_err();
        VerificationError::from_internal(error, TOP_LEVEL.0, TOP_LEVEL.1)
    }

    /// LIMIT-004: the depth is judged alone, before the signature is read.
    #[test]
    fn depth_nine_is_refused_unread() {
        nesting(8).unwrap();
        let error = nesting(9).unwrap_err();
        let error = error.downcast_ref::<VerificationError>().unwrap();
        assert_eq!(error.message, "too many nested signatures");
        assert_eq!(
            (error.code, error.stage),
            (ErrorCode::MalformedCms, Stage::Cms)
        );
    }

    /// POLICY-004: under `any`, a fatal error after the primary has failed
    /// reports the primary's failure, and the fatal error is the outcome of
    /// the signature it stopped; a later limit never masks the earlier
    /// cryptographic failure. Under `all` the walk stops at the primary.
    #[test]
    fn a_fatal_error_after_a_failed_primary_reports_the_primary() {
        let file = include_bytes!("../../../tests/fixtures/policy-bad-primary-good-nested.exe");
        let error = one_report(file, SignaturePolicy::Any);
        assert_eq!(
            (error.code, error.stage),
            (ErrorCode::InvalidSignature, Stage::Cms)
        );
        let outcomes = error.signatures.unwrap();
        let codes: Vec<_> = outcomes
            .iter()
            .map(|o| (o.nested_depth(), o.parent(), o.result().unwrap_err().code))
            .collect();
        assert_eq!(
            codes,
            [
                (0, None, ErrorCode::InvalidSignature),
                (1, Some(0), ErrorCode::ResourceLimitExceeded)
            ]
        );
        let error = one_report(file, SignaturePolicy::All);
        assert_eq!(error.code, ErrorCode::InvalidSignature);
        assert_eq!(error.signatures.unwrap().len(), 1);
    }

    /// POLICY-004: a fatal error while the primary stands is the file's error
    /// under either policy, carrying no outcomes.
    #[test]
    fn a_fatal_error_after_a_verified_primary_is_the_files_error() {
        let file = include_bytes!("../../../tests/fixtures/bad-nested-signature.exe");
        for policy in [SignaturePolicy::All, SignaturePolicy::Any] {
            let error = one_report(file, policy);
            assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
            assert!(error.signatures.is_none());
        }
    }

    /// POLICY-013: an error with no typed layer fails the file under `any`,
    /// even where the walk's fallback is a code that a typed failure has set
    /// aside. At the top level the fallback is `internal_error`.
    #[test]
    fn an_untyped_error_is_never_set_aside() {
        let own = (ErrorCode::InvalidCertificate, Stage::Certificate);
        assert!(own_failure(own.0));
        for fallback in [own, TOP_LEVEL] {
            let mut walk = Walk::new(SignaturePolicy::Any, fallback);
            walk.start_primary();
            let untyped = anyhow::anyhow!("an invariant does not hold");
            let error = walk.failed(0, None, untyped, false).unwrap_err();
            let error = VerificationError::from_internal(error, ErrorCode::ReadFailed, Stage::Cms);
            assert_eq!((error.code, error.stage), fallback);
            assert!(error.signatures.is_none());
            let typed = VerificationError::new(own.0, own.1, "typed");
            walk.failed(0, None, typed.into(), false).unwrap();
        }
        assert_eq!(TOP_LEVEL, (ErrorCode::InternalError, Stage::Input));
    }

    /// POLICY-003: an outcome's error never carries outcomes of its own, even
    /// when the failure it records already did.
    #[test]
    fn an_outcomes_error_carries_no_outcomes() {
        let mut walk = Walk::new(SignaturePolicy::Any, TOP_LEVEL);
        walk.start_primary();
        let mut carried = VerificationError::new(ErrorCode::InvalidSignature, Stage::Cms, "inner");
        let options = VerifyOptions {
            signatures: SignaturePolicy::Any,
            ..VerifyOptions::integrity_only(1_800_000_000)
        };
        let verified = super::super::verify_pe(
            include_bytes!("../../../tests/fixtures/good-pe64.exe"),
            &options,
        )
        .unwrap()
        .signatures;
        assert!(verified.len() == 1 && verified[0].is_verified());
        carried.signatures = Some(verified);
        walk.failed(0, None, carried.into(), false).unwrap();
        let stored = walk.outcomes[0].result().unwrap_err();
        assert!(stored.signatures.is_none());
        // The file's rejection gives the walk's outcomes and the policy.
        let file = super::super::rejected(walk.primary_failure(), &options, false);
        assert_eq!(file.policy().signatures, SignaturePolicy::Any);
        assert_eq!(file.signatures().len(), 1);
        assert!(file.error().signatures.is_none());
    }

    /// POLICY-013: every code outside a signature's own failures fails the
    /// file under `any`; a format's container code never becomes a set-aside failure.
    #[test]
    fn container_and_limit_codes_are_never_a_signatures_own_failure() {
        for code in [
            ErrorCode::InvalidPe,
            ErrorCode::InvalidMsi,
            ErrorCode::InvalidCab,
            ErrorCode::InvalidNavx,
            ErrorCode::InvalidPowershell,
            ErrorCode::InvalidWsh,
            ErrorCode::InvalidRdp,
            ErrorCode::InvalidAppx,
            ErrorCode::UnsupportedAppx,
            ErrorCode::UnsupportedRdpScope,
            ErrorCode::UnsupportedFormat,
            ErrorCode::Unsigned,
            ErrorCode::InvalidCertificateTable,
            ErrorCode::DuplicateCertificateEntry,
            ErrorCode::ResourceLimitExceeded,
            ErrorCode::FileNotInCatalog,
        ] {
            assert!(!own_failure(code), "{code:?}");
        }
        assert!(own_failure(ErrorCode::InvalidSignature));
        assert!(own_failure(ErrorCode::MalformedCms));
        // The path builder's per-search limits end one signature's path
        // search and are reported as its `certificate_chain_invalid`, which
        // is set aside.
        let search = crate::trust::PathError::MaximumPathBuildCallsExceeded.report();
        assert!(own_failure(search.code));
    }
}
