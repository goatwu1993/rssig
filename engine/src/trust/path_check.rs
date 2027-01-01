//! rssig's check of each candidate path the builder offers, the path callback:
//! its extensions, key usage, certificate policies, times and revocation, and
//! the error a failed search reports.
#[cfg(test)]
use super::counts;
use super::crl_signer::{CrlSigners, GoodStatus, JudgedPath, PathKeys};
use super::extensions::{
    CertificateDefect, carries_eku, certificate_defect_error, with_extension_defect,
};
use super::issuer_key::{CertificateName, IssuerKey, RootCrlSign};
use super::listed_points::Reading;
use super::loaded_crl::LoadedCrl;
use super::names::CanonicalName;
use super::path::{AcceptedPath, CandidatePath, Decisive, PathRejection, SearchFailure};
use super::policy::{PolicyCert, PolicyFailure, PolicyInputs};
use super::revocation::{
    CertificateEvidence, ChosenCrl, Outcome, Position, SignatureCheck, SignedAt,
    ambiguous_issuer_keys, completable_path, evaluate_crls, names_a_key, names_issuer_key,
    revocation_failure,
};
use super::signer::{SignerRequirements, SigningTime};
use super::{issued_after, loading, policy};
use crate::domain::{ErrorCode, Stage, VerificationError};
use crate::early_time::{is_after, not_after, not_before};
use crate::report::DecodedCertificate;
use crate::result::{DecidedWithoutNextUpdate, RevokedAfterSigning};
use crate::verify::budget::Budget;
#[cfg(test)]
use crate::verify::budget::Tally;
use alloc::{
    boxed::Box,
    format,
    rc::Rc,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use anyhow::Result;
use core::fmt;

/// What rssig's check recorded across every candidate path the builder
/// offered it. Why each candidate was rejected is the builder's to return
/// (`SearchFailure::rejections`).
#[derive(Default)]
pub(super) struct PathState {
    /// CRL signature results by (CRL, issuer key), shared by every candidate
    /// path and counted once each (LIMIT-012).
    pub(super) signatures: SignatureCache,
    /// Per candidate path: the revocation outcomes it produced.
    pub(super) outcomes: Vec<CertificateEvidence>,
    /// The CRLs chosen for the last path whose revocation passed.
    pub(super) chosen: Vec<ChosenCrl>,
    pub(super) paths_evaluated: usize,
    /// The last path whose revocation passed: the accepted one on success.
    pub(super) accepted_path: Option<usize>,
    /// In the verification without the bodies, the paths rejected for their
    /// revocation alone, for [`PathEvaluator::spoiled_by_a_body`].
    pub(super) turned_down: Vec<(usize, AcceptedPath)>,
}

/// What the CRLs say of a path's certificates, in path order, and those chosen
/// for them ([`PathEvaluator::judge_crls`]).
pub(super) type JudgedCrls = (Vec<CertificateEvidence>, Vec<ChosenCrl>);

impl PathState {
    /// Takes what [`PathEvaluator::read_as_openssl`] found of the accepted
    /// path, in place of what rssig's own reading said, and returns the
    /// failure of a certificate that is revoked, or unknown, only so (CRL-010,
    /// CRL-041). Asked once the search has ended, and final: were the path
    /// failed in the search, it would go on, and a file rejected after it
    /// (CRL-008, PATH-013, PATH-014) could verify by another path.
    pub(super) fn reread(
        &mut self,
        (mut evidence, chosen): JudgedCrls,
        crls: &[LoadedCrl],
    ) -> Option<VerificationError> {
        for certificate in &mut evidence {
            certificate.path = self.accepted_path.unwrap_or_default();
        }
        let rejected = revocation_rejection(&evidence).is_some();
        // Another path's status is no longer asked about.
        (self.outcomes, self.chosen) = (evidence, chosen);
        rejected.then(|| revocation_failure(&self.outcomes, crls))?
    }

    /// The evidence of the accepted path's certificates, in path order.
    fn accepted(&self) -> impl Iterator<Item = &CertificateEvidence> {
        self.outcomes
            .iter()
            .filter(|o| Some(o.path) == self.accepted_path)
    }

    /// The status of each certificate on the own path of an embedded CRL signer
    /// whose CRL decided one on the accepted path (CRL-007), with the signer's
    /// SHA-256: in the order of the certificates it decided, each once.
    fn of_crl_signers(&self) -> Vec<(&str, &GoodStatus)> {
        let mut all = Vec::new();
        for path in self.accepted().filter_map(|o| o.crl_signer.as_deref()) {
            for status in &path.statuses {
                let on = (path.signer.as_str(), status);
                if !all.contains(&on) {
                    all.push(on);
                }
            }
        }
        all
    }

    /// Each certificate on the accepted path whose status a CRL without
    /// nextUpdate decided, in path order, with that CRL (CRL-069, CRL-T098),
    /// and then each such one on the own path of a CRL signer it relied on:
    /// such a CRL is current however old it is, so a warning says where the
    /// result relied on one.
    pub(super) fn decided_without_next_update(
        &self,
        crls: &[LoadedCrl],
    ) -> Vec<DecidedWithoutNextUpdate> {
        let own = self.accepted().filter_map(|o| match o.outcome {
            Outcome::Good(index) => Some((None, &o.sha256, index)),
            _ => None,
        });
        let of_signers = self.of_crl_signers().into_iter();
        let all = own.chain(of_signers.map(|(signer, on)| (Some(signer), &on.sha256, on.crl)));
        let mut decided = Vec::new();
        for (signer, sha256, index) in all {
            if crls[index].tbs.next_update.is_some() {
                continue;
            }
            let on = DecidedWithoutNextUpdate {
                certificate_sha256: sha256.clone(),
                crl_sha256: crls[index].sha256().into(),
                crl_signer_sha256: signer.map(String::from),
            };
            // Two paths of one signer may differ in what is logged alone.
            if !decided.contains(&on) {
                decided.push(on);
            }
        }
        decided
    }

    /// Each certificate on the accepted path, the timestamped signer or the
    /// TSA only, whose listing TIME-015 (TIME-017) discounted, with that CRL
    /// (TIME-016).
    pub(super) fn revoked_after_signing(&self, crls: &[LoadedCrl]) -> Vec<RevokedAfterSigning> {
        self.accepted()
            .filter_map(|o| {
                let discounted = o.revoked_after_signing?;
                Some(RevokedAfterSigning {
                    certificate_sha256: o.sha256.clone(),
                    crl_sha256: crls[discounted.crl].sha256().into(),
                    revocation_time: discounted.entry.revoked_at,
                    invalidity_time: discounted.entry.invalid_at,
                    reason: crate::domain::DatedRevocationReason::of(discounted.entry.reason)?,
                })
            })
            .collect()
    }

    /// Once, for the accepted path and the own paths of the CRL signers it
    /// relied on: a listing that did not count, or
    /// that removeFromCRL released, is never dropped silently. `tsa` says
    /// whether the path is a TSA's, whose time is its token's (TIME-017).
    pub(super) fn warn_ignored_listings(&self, budget: &Budget, tsa: bool) {
        let (time, reason, rule) = if tsa {
            (
                "after its token's time; a TSA revoked later",
                "a reason RFC 3161 section 4 keeps earlier tokens valid for",
                "TIME-015, TIME-017",
            )
        } else {
            (
                "after the signing time; a timestamped signer revoked later",
                "a reason that states no compromise",
                "TIME-015",
            )
        };
        let released = |certificate: &dyn fmt::Display| {
            budget.log.warn(
                Stage::Revocation,
                format_args!(
                    "certificate {certificate} is listed only with reasonCode removeFromCRL by \
                     the only usable CRL (byte-identical copies count as one), which releases \
                     it; not revoked"
                ),
            );
        };
        let ignored = |certificate: &dyn fmt::Display, listings: usize| {
            budget.log.warn(
                Stage::Revocation,
                format_args!(
                    "certificate {certificate} is listed by {listings} authenticated CRL(s) that \
                     do not decide (not current, superseded, out of scope, or listing it as \
                     another CA's or removed by a delta CRL); not counted"
                ),
            );
        };
        for evidence in self.accepted() {
            if evidence.released {
                released(&evidence.sha256);
            }
            if let Some(discounted) = evidence.revoked_after_signing {
                budget.log.warn(
                    Stage::Revocation,
                    format_args!(
                        "certificate {} is listed with reasonCode {} and revocationDate {}, \
                         {time} for {reason} is not revoked ({rule})",
                        evidence.sha256,
                        crate::domain::DatedRevocationReason::of(discounted.entry.reason)
                            .map_or("?", crate::domain::DatedRevocationReason::as_str),
                        discounted.entry.revoked_at
                    ),
                );
            }
            if evidence.other_discounted > 0 {
                budget.log.warn(
                    Stage::Revocation,
                    format_args!(
                        "certificate {} is also listed after {}, for {reason}, by {} other \
                         CRL(s) as new as the deciding one; discounted alike ({rule})",
                        evidence.sha256,
                        if tsa {
                            "its token's time"
                        } else {
                            "the signing time"
                        },
                        evidence.other_discounted
                    ),
                );
            }
            if evidence.ignored_listings > 0 {
                ignored(&evidence.sha256, evidence.ignored_listings);
            }
        }
        for (signer, on) in self.of_crl_signers() {
            let certificate = format_args!("{} on the path of CRL signer {signer}", on.sha256);
            if on.released {
                released(&certificate);
            }
            if on.ignored_listings > 0 {
                ignored(&certificate, on.ignored_listings);
            }
        }
    }
}

/// The embedded certificates the builder is given as path candidates, each as
/// the file holds it (PATH-032), in file order. Of embedded certificates that
/// re-encode alike (the same certificate held twice, with the same signature,
/// and written two ways), only the first is a candidate: as OpenSSL takes the
/// first issuer it finds and does not try another copy of it, a copy whose
/// issuer's signature covers only the later one's bytes is not tried. A copy
/// with another signature is another certificate and is a candidate of its
/// own (PATH-009). They are told apart by the digest of their encoding, kept
/// with each, and handed over without a copy (LIMIT-T048).
pub(super) fn builder_candidates(
    certificates: &[DecodedCertificate],
) -> Result<Vec<&DecodedCertificate>> {
    let mut seen = alloc::collections::BTreeSet::new();
    let mut candidates = Vec::with_capacity(certificates.len());
    for certificate in certificates {
        if seen.insert(certificate.scope().reencoded(certificate)?) {
            candidates.push(certificate);
        }
    }
    Ok(candidates)
}

/// The embedded certificate the builder was given as `held`: the builder
/// reads each embedded certificate as the file holds it (PATH-032), so it is
/// the one whose bytes those are. Copies that re-encode alike are not both
/// candidates (`builder_candidates`), so the copy a path went through is the
/// first of them (PATH-031); byte-identical copies are one certificate, so the
/// first is as good as any. The builder reads the bytes in place, so those of a
/// path it offers are found by where they are and not compared with each
/// certificate's; those of the accepted path, which it copies, are compared.
pub(super) fn embedded_certificate<'e>(
    embedded: &'e [DecodedCertificate],
    held: &[u8],
) -> Option<&'e DecodedCertificate> {
    embedded
        .iter()
        .find(|certificate| {
            #[cfg(test)]
            counts::add(&counts::CERTIFICATES_LOOKED_AT, 1);
            core::ptr::eq(certificate.der(), held)
        })
        .or_else(|| {
            embedded.iter().find(|certificate| {
                #[cfg(test)]
                counts::add(&counts::CERTIFICATES_COMPARED, 1);
                certificate.der() == held
            })
        })
}

/// rssig's checks of each candidate path the builder offers (`path.rs`).
///
/// Rejecting a candidate path is non-fatal: the builder tries other issuers,
/// and keeps one failure across every candidate by its own ranking. What
/// each path established is kept in `state` for the path accepted or the error.
pub(super) struct PathEvaluator<'a, 'b> {
    pub(super) signer: &'a DecodedCertificate,
    /// The embedded certificates, which the builder reads as the file holds
    /// them (PATH-032): a path's intermediates are found among them by
    /// those bytes, to be reported from them (PATH-031).
    pub(super) embedded: &'a [DecodedCertificate],
    /// Whether the signer carries no extKeyUsage under PATH-007's
    /// Authenticode rule, so a path is accepted only when no other
    /// certificate on it, the configured root included, carries one. Set
    /// only for an Authenticode signer (`AbsentEku`), which reads no usage:
    /// RDP's signers are always `false`.
    pub(super) eku_free: bool,
    /// For each configured root, by index in configuration order, a root of
    /// its key that carries an extKeyUsage
    /// (`roots_with_eku`); empty unless `eku_free`.
    pub(super) roots_with_eku: &'a [Option<DecodedCertificate>],
    /// Every configured root, decoded, by index in configuration order;
    /// empty without revocation.
    pub(super) anchor_certificates: &'a [DecodedCertificate],
    /// Whether each configured root permits cRLSign, read once per
    /// verification; empty without revocation (CRL-015, CRL-053).
    pub(super) anchor_crl_sign: &'a [RootCrlSign],
    pub(super) crls: &'a [LoadedCrl],
    /// The embedded certificates as signers of those CRLs (CRL-007).
    pub(super) crl_signers: CrlSigners<'a>,
    /// Bodies a source returned that did not load (CRL-061).
    pub(super) refused: loading::RefusedCrls<'a>,
    pub(super) now: u64,
    pub(super) revocation: bool,
    pub(super) lifetime_signed_at: Option<u64>,
    /// The signing time of a timestamped signer, or a TSA's token's time:
    /// its own certificate's listings dated after it may not revoke
    /// (TIME-015, TIME-017).
    pub(super) signer_signed_at: Option<SignedAt>,
    /// The whole second of a fractional signing time.
    pub(super) fractional_at: Option<u64>,
    /// The policy inputs (PATH-027).
    pub(super) policy_inputs: &'a PolicyInputs<'a>,
    /// The policy steps this search's candidate paths have taken: once it
    /// reaches `policy::MAX_POLICY_VISITS` (a tree that ran out overshoots
    /// it), every later path whose policy processing takes a step fails
    /// (PATH-029).
    pub(super) policy_steps: core::cell::Cell<usize>,
    /// Whether a CRL, or a CRL signer, has a name that only OpenSSL finds equal
    /// to one it was compared with: the accepted path is then judged by that
    /// too ([`Self::read_as_openssl`]).
    pub(super) reads_otherwise: core::cell::Cell<bool>,
    /// Whether the bodies in `refused` are left out, as
    /// [`Self::spoiled_by_a_body`] asks.
    pub(super) without_bodies: core::cell::Cell<bool>,
    pub(super) budget: &'a Budget<'b>,
    pub(super) state: core::cell::RefCell<PathState>,
}

/// RDP's usage search (LIMIT-T007) rests on the path checks never reading the
/// usage: this stops compiling if `PathEvaluator` or the `CandidatePath` the
/// builder hands it gains a field, so whoever adds one decides whether it is
/// the usage. It covers the path checks only; `path_error` and
/// `SignerRequirements` hold the usage to name it in `required_eku`, and
/// RDP's `without_a_steering_certificate_every_usage_has_the_same_result`
/// fails if any other result comes to depend on it.
#[cfg(test)]
pub(crate) fn path_checks_hold_no_usage() {
    #[allow(dead_code)]
    fn fields(evaluator: PathEvaluator<'_, '_>) {
        let PathEvaluator {
            signer: _,
            embedded: _,
            eku_free: _,
            roots_with_eku: _,
            anchor_certificates: _,
            anchor_crl_sign: _,
            crls: _,
            crl_signers: _,
            refused: _,
            now: _,
            revocation: _,
            lifetime_signed_at: _,
            signer_signed_at: _,
            fractional_at: _,
            policy_inputs: _,
            policy_steps: _,
            reads_otherwise: _,
            without_bodies: _,
            budget: _,
            state: _,
        } = evaluator;
    }
    #[allow(dead_code)]
    fn candidate(path: CandidatePath<'_>) {
        let CandidatePath {
            intermediates: _,
            anchor_roots: _,
        } = path;
    }
}

impl PathEvaluator<'_, '_> {
    /// What the CRLs say of the accepted path's certificates with the names
    /// equal too that only OpenSSL finds equal (CRL-010, CRL-041; CRL-T147,
    /// owner, 2026-12-24); `None` where no such name was met.
    pub(super) fn read_as_openssl(
        &self,
        path: &AcceptedPath,
    ) -> Option<core::result::Result<JudgedCrls, PathRejection>> {
        if !self.reads_otherwise.get() {
            return None;
        }
        Some(self.judge_found(path, Reading::OpenSsl))
    }

    /// Whether a body a source returned and that did not load is held, which may
    /// have kept a path from being accepted (CRL-061).
    pub(super) fn holds_bodies(&self) -> bool {
        self.revocation && !self.refused.bodies.is_empty()
    }

    /// Of a search that accepted `accepted`: the evidence that fails the file
    /// without the bodies that did not load (CRL-061), if any does. Of the first
    /// path before it that only they kept from being accepted: without them the
    /// search ends there, and that path may be one that CRL-008, PATH-013 or PATH-014
    /// rejects. Or of `accepted`, where they kept a CRL signer from being
    /// certified whose CRL lists a certificate, or sent the search for its path
    /// past one that OpenSSL's reading fails.
    ///
    /// Asked only in a verification of its own, of what every other accepts
    /// (`verify::judged_last`), so that the bodies count in the search as any
    /// evidence does, and a file rejected without this is rejected as it is. The
    /// evidence asks a source about
    /// nothing.
    pub(super) fn spoiled_by_a_body(
        &self,
        accepted: &AcceptedPath,
    ) -> core::result::Result<Option<Vec<CertificateEvidence>>, PathRejection> {
        if !self.holds_bodies() {
            return Ok(None);
        }
        let asks_nothing = |on: CertificateEvidence| CertificateEvidence {
            path_viable: false,
            ..on
        };
        let turned_down = core::mem::take(&mut self.state.borrow_mut().turned_down);
        self.without_bodies.set(true);
        self.crl_signers.judge_again();
        for (index, path) in turned_down {
            let (evidence, _) = self.judge_found(&path, Reading::Own)?;
            if revocation_rejection(&evidence).is_none() {
                let outcomes = &mut self.state.borrow_mut().outcomes;
                let of_it = outcomes.extract_if(.., |on| on.path == index);
                return Ok(Some(of_it.map(asks_nothing).collect()));
            }
        }
        let (evidence, _) = self.judge_found(accepted, Reading::OpenSsl)?;
        let rejected = revocation_rejection(&evidence).is_some();
        Ok(rejected.then(|| evidence.into_iter().map(asks_nothing).collect()))
    }

    /// What the CRLs say by `reading` of the certificates of `path`, which the
    /// search has found.
    fn judge_found(
        &self,
        path: &AcceptedPath,
        reading: Reading,
    ) -> core::result::Result<JudgedCrls, PathRejection> {
        let first = Position::Signer {
            signed_at: self.signer_signed_at,
        };
        // Already charged when its candidate was checked.
        let issuers = path.intermediates.iter();
        let issuers = issuers.map(|der| embedded_certificate(self.embedded, der.as_ref()));
        let certificates: Option<Vec<_>> = core::iter::once(Some(self.signer))
            .chain(issuers)
            .map(|certificate| certificate.cloned())
            .collect();
        let certificates = certificates.ok_or(PathRejection::Unreadable)?;
        self.judge_crls(&certificates, &path.anchor_roots, first, true, reading)
    }

    /// Whether two names are one by `reading`.
    pub(super) fn same_name(&self, a: &CanonicalName, b: &CanonicalName, reading: Reading) -> bool {
        a.matches(b)
            || a.openssl_matches(b) && {
                self.reads_otherwise.set(true);
                reading == Reading::OpenSsl
            }
    }

    pub(super) fn check(
        &self,
        path: &CandidatePath<'_>,
    ) -> core::result::Result<(), PathRejection> {
        let path_certificates = self.path_certificates(self.signer, path)?;
        // PATH-013, PATH-014, PATH-006 and PATH-050: the builder has linked
        // this path to a configured root, so an intermediate that repeats an
        // extension, whose extension does not decode, that has a critical
        // extension rssig does not process, or whose issuer name is empty, is what rejects it. The signer was judged
        // before any path was built.
        self.check_extensions(&path_certificates[1..])?;
        // PATH-007's rule for a signer without an extKeyUsage is judged
        // before revocation, as the builder's own EKU check of an
        // intermediate is: a path it rejects reports no revocation
        // (`chain_carrying_an_eku_is_reported_before_a_revoked_issuer`).
        if self.eku_free {
            self.check_eku_free(path, &path_certificates)?;
        }
        // The other path checks are judged first but applied after
        // revocation, as webpki checked revocation while verifying the
        // path's signatures: only a path that would pass it can still be
        // completed by a fetched CRL.
        let other_failure = self.path_check_failure(
            &path_certificates,
            self.lifetime_signed_at,
            self.fractional_at,
            &self.policy_steps,
        )?;
        if self.revocation {
            self.check_revocation(path, &path_certificates, other_failure.is_none())?;
        }
        match other_failure {
            None => Ok(()),
            Some(failure) => Err(self.other_rejection(&path_certificates, failure)),
        }
    }

    /// [`path_check_failure`] under this verification's policy inputs, its
    /// policy steps added to `steps`.
    pub(super) fn path_check_failure<'c>(
        &self,
        certificates: &'c [DecodedCertificate],
        lifetime_signed_at: Option<u64>,
        fractional_at: Option<u64>,
        steps: &core::cell::Cell<usize>,
    ) -> core::result::Result<Option<PathCheckFailure<'c>>, PathRejection> {
        #[cfg(test)]
        let before = steps.get();
        let failure = path_check_failure(
            certificates,
            lifetime_signed_at,
            fractional_at,
            self.policy_inputs,
            steps,
        );
        #[cfg(test)]
        Tally::add(&self.budget.tally.policy_steps, steps.get() - before);
        failure
    }

    /// PATH-013, PATH-014, PATH-006 and PATH-050 of each of `certificates`.
    pub(super) fn check_extensions(
        &self,
        certificates: &[DecodedCertificate],
    ) -> core::result::Result<(), PathRejection> {
        if let Some((cert, defect)) = certificates
            .iter()
            .find_map(|cert| Some((cert, cert.scope().defect(cert)?)))
        {
            self.budget.log.debug(
                Stage::CertificateChain,
                format_args!(
                    "candidate path rejected: certificate {:?} {}",
                    crate::report::name_display(&cert.tbs_certificate.subject),
                    match &defect {
                        CertificateDefect::Repeated(oid) =>
                            format!("repeats extension {}", crate::quoted::oid_in_words(oid)),
                        CertificateDefect::Malformed(oid, words) => format!(
                            "has extension {} that {words}",
                            crate::quoted::oid_in_words(oid)
                        ),
                        CertificateDefect::UnknownCritical(oid) => format!(
                            "has critical extension {} that rssig does not process",
                            crate::quoted::oid_in_words(oid)
                        ),
                        CertificateDefect::EmptyIssuer => "has an empty issuer name".into(),
                    }
                ),
            );
            return Err(PathRejection::CertificateDefect(
                Box::new(cert.clone()),
                defect,
            ));
        }
        Ok(())
    }

    /// The rejection of a path whose certificates fail a check other than
    /// revocation.
    pub(super) fn other_rejection(
        &self,
        path_certificates: &[DecodedCertificate],
        failure: PathCheckFailure<'_>,
    ) -> PathRejection {
        match failure {
            PathCheckFailure::IssuedAfterSigning(cert, at) => PathRejection::IssuedAfterSigning {
                certificate: Box::new(cert.clone()),
                at,
            },
            PathCheckFailure::ExpiredAtFraction(cert, at) => {
                self.budget.log.debug(
                    Stage::CertificateChain,
                    format_args!(
                        "candidate path rejected: {:?} expires at {}, within the second \
                         of the fractional signing time",
                        crate::report::name_display(&cert.tbs_certificate.subject),
                        not_after(cert)
                    ),
                );
                // TIME-005: the builder accepted this path at the whole
                // second. Rejecting it here lets the builder try another
                // issuer of the same name and key.
                PathRejection::ExpiredAtFraction {
                    certificate: Box::new(cert.clone()),
                    at,
                }
            }
            PathCheckFailure::LacksCertSign(cert) => {
                PathRejection::LacksCertSign(Box::new(cert.clone()))
            }
            PathCheckFailure::Policy(failure, at) => {
                let rejection = policy_rejection(path_certificates, failure, at);
                self.budget.log.debug(
                    Stage::CertificateChain,
                    format_args!(
                        "candidate path rejected: certificate policies: {}",
                        PolicyRejected(failure, at.map(|at| &path_certificates[at]))
                    ),
                );
                rejection
            }
        }
    }

    /// PATH-007 for a signer without an extKeyUsage: Microsoft's
    /// Authenticode rule accepts it only when "the entire certificate chain
    /// must contain no EKUs", which rssig reads as every intermediate and
    /// the configured root (owner, PR #290), and the root as every configured
    /// root of the anchor's key, whatever its name and name constraints
    /// (`roots_with_eku`); a root's extKeyUsage restricts its key, so a
    /// certificate on the path whose key is such a root's, a cross-certificate
    /// of it, carries one too (owner, PR #290).
    fn check_eku_free(
        &self,
        path: &CandidatePath<'_>,
        path_certificates: &[DecodedCertificate],
    ) -> core::result::Result<(), PathRejection> {
        // An anchor always stands for a root; one that stood for none
        // would read no root here, so it fails as `anchor_key` fails it.
        if path.anchor_roots.is_empty() {
            return Err(PathRejection::AnchorWithoutRoot);
        }
        // An intermediate that carries one, or whose key is a configured
        // root's that carries one (a cross-certificate of that root's key).
        let intermediate = path_certificates[1..].iter().find_map(|cert| {
            if carries_eku(cert) {
                return Some(cert);
            }
            self.roots_with_eku.iter().flatten().find(|root| {
                root.tbs_certificate.subject_public_key_info
                    == cert.tbs_certificate.subject_public_key_info
            })
        });
        let carrier = match intermediate {
            Some(cert) => Some(cert),
            None => {
                let mut roots = Vec::new();
                for index in &path.anchor_roots {
                    roots.push(
                        self.roots_with_eku
                            .get(*index)
                            .ok_or(PathRejection::AnchorWithoutRoot)?,
                    );
                }
                roots.into_iter().find_map(Option::as_ref)
            }
        };
        let Some(carrier) = carrier else {
            return Ok(());
        };
        self.budget.log.debug(
            Stage::CertificateChain,
            format_args!(
                "candidate path rejected: the signer has no extKeyUsage and {:?} carries one",
                crate::report::name_display(&carrier.tbs_certificate.subject)
            ),
        );
        Err(PathRejection::ChainCarriesEku(Box::new(carrier.clone())))
    }

    /// `signer` and the path's intermediates, decoded: each intermediate is the embedded certificate the builder read it
    /// from, with the bytes it was decoded from (PATH-031).
    pub(super) fn path_certificates(
        &self,
        signer: &DecodedCertificate,
        path: &CandidatePath<'_>,
    ) -> core::result::Result<Vec<DecodedCertificate>, PathRejection> {
        let mut path_certificates = vec![signer.clone()];
        for intermediate in &path.intermediates {
            path_certificates.push(
                embedded_certificate(self.embedded, intermediate.as_ref())
                    .ok_or(PathRejection::Unreadable)?
                    .clone(),
            );
        }
        Ok(path_certificates)
    }

    /// The anchor's key. Configured roots that are this anchor to the
    /// builder (one key, name and constraints: `anchor_roots`) may carry
    /// different key identifiers: a CRL naming any of them is this anchor's.
    /// They may also carry different KeyUsage: the key may sign CRLs only if
    /// all of them permit it.
    pub(super) fn anchor_key(
        &self,
        anchor_roots: &[usize],
    ) -> core::result::Result<IssuerKey, PathRejection> {
        let mut anchors = anchor_roots
            .iter()
            .filter_map(|index| self.anchor_certificates.get(*index));
        let first = anchors.next().ok_or(PathRejection::AnchorWithoutRoot)?;
        let mut anchor_key = IssuerKey::of(first, true).map_err(|_| PathRejection::Unreadable)?;
        for same_key in anchors {
            let identity = same_key
                .scope()
                .identity(same_key)
                .map_err(|_| PathRejection::Unreadable)?;
            anchor_key
                .certificates
                .push(CertificateName::of(same_key).map_err(|_| PathRejection::Unreadable)?);
            match identity.key_id.clone() {
                Some(id) => anchor_key.other_key_ids.push(id),
                // One that names no key cannot disprove a match.
                None => anchor_key.undisprovable = true,
            }
        }
        // Every configured root with this name and key must permit cRLSign
        // for the key to sign CRLs (a key is its SubjectPublicKeyInfo as
        // encoded; one key encoded two ways is PATH-T065), whatever its name
        // constraints: those make another anchor to the builder, not another
        // key (CRL-053). Names
        // compare as a CRL's issuer does (CRL-041), so a root that spells
        // the name in another string type, ASCII case or ASCII spacing is the
        // same issuer of the same CRLs, and one that differs beyond ASCII is
        // another (CRL-T127).
        let name = first.scope().subject(first);
        if name.der().is_empty() {
            return Err(PathRejection::Unreadable);
        }
        for (index, root) in self.anchor_certificates.iter().enumerate() {
            if root.tbs_certificate.subject_public_key_info
                != first.tbs_certificate.subject_public_key_info
            {
                continue;
            }
            // One that does not encode has no bytes and matches none.
            let same_name = name.matches(root.scope().subject(root));
            if let (true, Some(permission)) = (same_name, self.anchor_crl_sign.get(index)) {
                anchor_key.restrict_crl_sign_by(*permission, root);
            }
        }
        Ok(anchor_key)
    }

    /// Check every certificate on the path against its issuer's CRLs, so
    /// that an unknown status names every certificate without a usable CRL
    /// at once.
    fn check_revocation(
        &self,
        path: &CandidatePath<'_>,
        path_certificates: &[DecodedCertificate],
        path_viable: bool,
    ) -> core::result::Result<(), PathRejection> {
        let signer = Position::Signer {
            signed_at: self.signer_signed_at,
        };
        let (mut evidence, chosen) = self.judge_crls(
            path_certificates,
            &path.anchor_roots,
            signer,
            true,
            Reading::Own,
        )?;
        let mut state = self.state.borrow_mut();
        let path_index = state.paths_evaluated;
        state.paths_evaluated += 1;
        for certificate in &mut evidence {
            certificate.path = path_index;
            certificate.path_viable = path_viable;
        }
        for on in &evidence {
            let another = on.by_another_key.len();
            if another > 0 {
                self.budget.log.debug(
                    Stage::Revocation,
                    format_args!(
                        "CRLs of certificate {} that another certified key of its issuer \
                         signed: {another}",
                        on.sha256
                    ),
                );
            }
        }
        let rejected = revocation_rejection(&evidence);
        state.outcomes.extend(evidence);
        if let Some(error) = rejected {
            if path_viable && self.budget.trust.judges_without_bodies() {
                let intermediates = path.intermediates.iter();
                let found = AcceptedPath {
                    intermediates: intermediates.map(|der| der.clone().into_owned()).collect(),
                    anchor_roots: path.anchor_roots.clone(),
                };
                state.turned_down.push((path_index, found));
            }
            return Err(error);
        }
        state.chosen = chosen;
        state.accepted_path = Some(path_index);
        Ok(())
    }

    /// What the CRLs say of each of `path_certificates`, a path that ends at
    /// `anchor_roots`, its first at `first`, and the CRL chosen for each that
    /// is good, or was before CRL-008 was asked. `embedded_signers` says whether an embedded certificate off
    /// the path may have signed one (CRL-007), `reading` which names are equal.
    pub(super) fn judge_crls(
        &self,
        path_certificates: &[DecodedCertificate],
        anchor_roots: &[usize],
        first: Position,
        embedded_signers: bool,
        reading: Reading,
    ) -> core::result::Result<JudgedCrls, PathRejection> {
        // Each certificate's issuer on this path: the next certificate, or
        // the configured root behind the anchor.
        let anchor_key = self.anchor_key(anchor_roots)?;
        let mut issuers = Vec::with_capacity(path_certificates.len());
        for next in &path_certificates[1..] {
            let issuer = IssuerKey::of(next, false).map_err(|_| PathRejection::Unreadable)?;
            issuers.push(Rc::new(issuer));
        }
        issuers.push(Rc::new(anchor_key));
        let path = JudgedPath {
            certificates: path_certificates,
            issuers: &issuers,
            anchor_roots,
            embedded_signers,
        };
        let refused = loading::RefusedCrls {
            bodies: if self.without_bodies.get() {
                &[]
            } else {
                self.refused.bodies
            },
            ..self.refused
        };
        let mut all = Vec::with_capacity(path_certificates.len());
        let mut path_chosen = Vec::new();
        for (depth, cert) in path_certificates.iter().enumerate() {
            let issuer = &issuers[depth];
            let evidence = evaluate_crls(
                cert,
                if depth == 0 { first } else { Position::Ca },
                issuer,
                self.crls,
                refused,
                self.now,
                &mut PathKeys {
                    evaluator: self,
                    path: &path,
                    depth,
                    reading,
                },
            )
            .ok_or(PathRejection::Unreadable)?;
            if evidence.reads_otherwise {
                self.reads_otherwise.set(true);
            }
            if let Outcome::Good(index) = evidence.outcome {
                let crl = &self.crls[index];
                let by_another = evidence.by_another_key.iter().any(|(by, _)| *by == index);
                path_chosen.push(ChosenCrl {
                    index,
                    by_another,
                    names_issuer: if by_another {
                        names_a_key(crl)
                    } else {
                        names_issuer_key(crl, issuer)
                    },
                    #[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
                    by_another_key: evidence
                        .by_another_key
                        .iter()
                        .map(|(by, key)| (*by, key.spki.clone()))
                        .collect(),
                    issuer_spki: issuer.spki.clone(),
                    // Not empty: `evaluate_crls` judged by it.
                    issuer_name: (**cert.scope().issuer(cert)).clone(),
                });
            }
            all.push(evidence);
        }
        // CRL-008 where a CRL of another key decided: such a CRL is not used
        // there, so the status is what it was without one and the search goes
        // on. A path that only the issuers' own CRLs clear is CRL-008's.
        if ambiguous_issuer_keys(&path_chosen) {
            for evidence in &mut all {
                if let Outcome::Good(index) = evidence.outcome
                    && evidence.by_another_key.iter().any(|(by, _)| *by == index)
                {
                    evidence.without_another_key();
                }
            }
        }
        Ok((all, path_chosen))
    }

    /// Whether `crl` is signed by `issuer`, cached by (CRL, issuer key) for
    /// the search, which counts each pair it asks about once (LIMIT-012),
    /// and answered by the verification's own result for the pair once one
    /// search has checked it (`CrlContent::signed_under`, LIMIT-T038). A pair
    /// the count refuses is not checked: the search goes on, and the verification
    /// fails once it has ended. The refusal is kept for this search alone and
    /// never reaches the verification's results.
    pub(super) fn crl_signature(
        &self,
        index: usize,
        crl: &LoadedCrl,
        issuer: &IssuerKey,
    ) -> SignatureCheck {
        let mut state = self.state.borrow_mut();
        let checks = state.signatures.entry(index).or_default();
        if let Some(check) = checks.get(&issuer.spki.sha256) {
            return *check;
        }
        let check = (|| {
            // Over the search's count: no verification, and the exhausted
            // counter ends the run after path building.
            let counted = self.crl_signers.signature_checks.charge(1);
            counted.map_err(|_| ())?;
            #[cfg(test)]
            Tally::add(&self.budget.tally.checks, 1);
            // An identifier the path builder's algorithm adapter
            // (`crypto::ALGORITHMS`) rejects is unsupported, whatever its OID.
            if !crl.algorithm_accepted {
                return Ok(None);
            }
            Ok(crl.signed_under(&issuer.spki))
        })();
        checks.insert(issuer.spki.sha256, check);
        check
    }
}

/// Rank a search's failure, with what rssig's check recorded, into the
/// reported verification error. The builder's ranking chose
/// `failure.decisive`; rssig's rules below may replace it.
pub(super) fn path_error(
    failure: &SearchFailure,
    state: &PathState,
    crls: &[LoadedCrl],
    requirements: &SignerRequirements,
    signing_time: Option<SigningTime<'_>>,
    leaf: &DecodedCertificate,
) -> VerificationError {
    let decisive = failure.decisive_rejection();
    // The builder ranks another path's validity error above unknown
    // revocation status, but a path that passes every path check and only
    // lacks CRLs is the one a CRL could complete: it outranks every other
    // path's error, including a CA issued after the lifetime signing time. A
    // definite revocation does not: a higher-ranked error on another path
    // still decides, as pinned by `time-011-lifetime-rollover-revoked-issuer`
    // (TIME-011).
    let revocation_rejected = matches!(
        decisive,
        Some(PathRejection::Revoked | PathRejection::RevocationUnknown)
    );
    // The builder's own search limits are never replaced: the search did
    // not finish, so no other path's status is final.
    let search_limit = failure.decisive == Decisive::SearchLimit;
    let viable = if revocation_rejected || search_limit {
        None
    } else {
        completable_path(&state.outcomes, crls)
    };
    // Only rssig's check rejects a CA issued after the lifetime signing
    // time; the builder's own checks use the (later) validation time. The
    // first such CA is reported, and only when its rejection is the one kept.
    // The decisive rejection is read back by value (`Decisive::Rejection`), so
    // it may be a later one equal to the builder's own error: the comparisons
    // below keep that case reported as before PATH-T027.
    let issued_after_signing = failure.rejections.iter().find_map(|r| match r {
        PathRejection::IssuedAfterSigning { certificate, .. } => Some(certificate),
        _ => None,
    });
    if let (
        Some(PathRejection::IssuedAfterSigning {
            certificate: rejected,
            at: time,
        }),
        Some(at),
        Some(cert),
    ) = (
        decisive,
        requirements.lifetime_signed_at,
        issued_after_signing,
    ) && viable.is_none()
        && *time == at
        && not_before(rejected) == not_before(cert)
    {
        // Every candidate path failed; report the issuer that postdates signing.
        return requirements.not_valid_at_signing(cert, at);
    }
    // TIME-014: a path that failed only the fractional comparison passed the
    // builder's checks, every other path check and revocation. Its expiry is
    // reported whatever validity error of another candidate the builder kept
    // (an issuer expired at the whole second ranks equally and may come
    // first), unless the search did not finish or CRL-027 decides: a
    // revocation on another path, or a path a CRL could still complete.
    let fraction_expiry = failure
        .rejections
        .iter()
        .find_map(|r| match r {
            PathRejection::ExpiredAtFraction { certificate, .. } => Some(certificate),
            _ => None,
        })
        .filter(|_| viable.is_none() && !search_limit);
    let revoked_elsewhere = fraction_expiry.is_some()
        && state
            .outcomes
            .iter()
            .any(|o| matches!(o.outcome, Outcome::Revoked(_)));
    if let (
        Some(SigningTime {
            seconds,
            fraction: Some(fraction),
        }),
        Some(cert),
        false,
    ) = (signing_time, fraction_expiry, revoked_elsewhere)
    {
        return VerificationError::new(
            ErrorCode::CertificateExpired,
            Stage::CertificateChain,
            "fractional timestamp exceeds certificate validity",
        )
        .about(cert)
        .detail("not_after", not_after(cert))
        .detail("validation_time", seconds)
        .detail("fractional_seconds", fraction);
    }
    let revocation_error = if revocation_rejected || revoked_elsewhere {
        revocation_failure(&state.outcomes, crls)
    } else {
        viable
    };
    // PATH-035: the first path rejected for a CA without keyCertSign, when no
    // candidate failed for a reason the builder ranks.
    let lacks_cert_sign = failure
        .rejections
        .iter()
        .find_map(|r| match r {
            PathRejection::LacksCertSign(cert) => Some(cert),
            _ => None,
        })
        .filter(|_| failure.decisive == Decisive::UnknownIssuer);
    let mut error = if let Some(error) = revocation_error {
        error
    } else if let Some(cert) = lacks_cert_sign {
        VerificationError::new(
            ErrorCode::InvalidKeyUsage,
            Stage::CertificateChain,
            "intermediate certificate KeyUsage lacks keyCertSign",
        )
        .detail(
            "certificate_sha256",
            crate::domain::hex(&crate::crypto::Hash::Sha256.digest(cert.der())),
        )
    } else if let Some(PathRejection::ChainCarriesEku(cert)) = decisive {
        // PATH-007: the signer has no extKeyUsage, and a certificate on
        // every path the builder ranked highest carries one.
        VerificationError::new(
            ErrorCode::InvalidEku,
            Stage::Certificate,
            "signer certificate lacks required EKU, and a certificate in its chain, or a \
             configured root of its anchor's key, carries one",
        )
        .detail("reason", "chain_carries_eku")
        .detail(
            "certificate_sha256",
            crate::domain::hex(&crate::crypto::Hash::Sha256.digest(cert.der())),
        )
    } else if let Some(PathRejection::Policy(failure, cert)) = decisive {
        // PATH-027 to PATH-029: the path's certificate policies.
        policy_error(*failure, cert.as_deref())
    } else if let Some(PathRejection::CertificateDefect(cert, defect)) = decisive {
        // rssig's check rejected a path through an intermediate that repeats
        // an extension (PATH-014), whose extension does not decode
        // (PATH-013), that has a critical extension rssig does not process
        // (PATH-006) or whose issuer name is empty (PATH-050).
        certificate_defect_error(cert, defect)
    } else {
        failure.report.clone()
    };
    error = error
        .about(leaf)
        .detail("required_eku", requirements.eku_oid.to_string());
    requirements.lifetime_details(error)
}

/// The rejection of a path for what the CRLs say of its certificates: one that
/// is revoked before one whose status is unknown.
pub(super) fn revocation_rejection(evidence: &[CertificateEvidence]) -> Option<PathRejection> {
    let any = |wanted: fn(&Outcome) -> bool| evidence.iter().any(|on| wanted(&on.outcome));
    if any(|outcome| matches!(outcome, Outcome::Revoked(_))) {
        Some(PathRejection::Revoked)
    } else if any(|outcome| matches!(outcome, Outcome::Missing(_))) {
        Some(PathRejection::RevocationUnknown)
    } else {
        None
    }
}

/// Keyed by CRL index, then by the digest of the issuer's SPKI, so an entry
/// holds nothing of it (`Spki`).
type SignatureCache =
    alloc::collections::BTreeMap<usize, alloc::collections::BTreeMap<[u8; 32], SignatureCheck>>;

/// A path-check failure other than revocation, judged without side effects.
pub(super) enum PathCheckFailure<'c> {
    /// A CA certificate issued after the lifetime signing time.
    IssuedAfterSigning(&'c DecodedCertificate, u64),
    /// A signer or CA certificate whose notAfter is at or before the whole
    /// second of a fractional signing time.
    ExpiredAtFraction(&'c DecodedCertificate, u64),
    /// A CA certificate whose KeyUsage lacks keyCertSign.
    LacksCertSign(&'c DecodedCertificate),
    /// PATH-027 to PATH-029: the path's certificate policies, and the index
    /// in `path_certificates` of the certificate the failure names.
    Policy(PolicyFailure, Option<usize>),
}

/// The first path-check failure on a path, in the order it is reported:
/// without a lifetime signing time a missing keyCertSign is reported where it
/// is found; with one, every signing-time check comes first, so it outranks a
/// missing keyCertSign wherever each defect sits in the path. Last, as when
/// it ran after path selection (TIME-014), the signer or a CA that expires
/// within the second of a fractional signing time (`fractional_at`,
/// TIME-005). The path's anchor is not among `path_certificates`, so it is
/// never compared; an embedded certificate that the builder uses as an
/// intermediate is, whatever it shares with a configured root. Before that
/// last one, after the others, the path's certificate policies (PATH-027),
/// as OpenSSL's `verify_chain` runs `check_policy` after its other checks
/// (`x509_vfy.c`).
fn path_check_failure<'c>(
    path_certificates: &'c [DecodedCertificate],
    lifetime_signed_at: Option<u64>,
    fractional_at: Option<u64>,
    policy_inputs: &PolicyInputs<'_>,
    policy_steps: &core::cell::Cell<usize>,
) -> core::result::Result<Option<PathCheckFailure<'c>>, PathRejection> {
    let mut lacks_cert_sign = None;
    for cert in &path_certificates[1..] {
        if let Some(at) = issued_after(cert, lifetime_signed_at) {
            return Ok(Some(PathCheckFailure::IssuedAfterSigning(cert, at)));
        }
        if let Some((_, ku)) = cert
            .tbs_certificate
            .get::<x509_cert::ext::pkix::KeyUsage>()
            .map_err(|_| PathRejection::Unreadable)?
            && !ku.key_cert_sign()
        {
            if lifetime_signed_at.is_none() {
                return Ok(Some(PathCheckFailure::LacksCertSign(cert)));
            }
            lacks_cert_sign = lacks_cert_sign.or(Some(cert));
        }
    }
    if let Some(cert) = lacks_cert_sign {
        return Ok(Some(PathCheckFailure::LacksCertSign(cert)));
    }
    // The path's policies before the fractional expiry, so that a path
    // rejected for that expiry passed every other path check, as TIME-014
    // reports it.
    if let Some((failure, at)) = path_policy_failure(path_certificates, policy_inputs, policy_steps)
    {
        return Ok(Some(PathCheckFailure::Policy(failure, at)));
    }
    Ok(fractional_at.and_then(|at| {
        path_certificates
            .iter()
            .find(|cert| !is_after(not_after(cert), at))
            .map(|cert| PathCheckFailure::ExpiredAtFraction(cert, at))
    }))
}

/// PATH-027: the policies of the path whose certificates are
/// `path_certificates`, the signer first, with `inputs`, its steps added to
/// the search's `steps` (PATH-029); on failure, the index in
/// `path_certificates` of the certificate it names, if any.
fn path_policy_failure(
    path_certificates: &[DecodedCertificate],
    inputs: &PolicyInputs<'_>,
    steps: &core::cell::Cell<usize>,
) -> Option<(PolicyFailure, Option<usize>)> {
    // Top down: the certificate the anchor issued first.
    let top_down: Vec<_> = path_certificates
        .iter()
        .rev()
        .map(|cert| policy_cert(cert))
        .collect();
    let mut spent = steps.get();
    let result = policy::process_within(&top_down, inputs, &mut spent);
    steps.set(spent);
    let failure = result.err()?;
    let named = match failure {
        PolicyFailure::Malformed { index, .. } | PolicyFailure::AnyPolicyMapped { index } => {
            Some(path_certificates.len() - 1 - index)
        }
        PolicyFailure::NoValidPolicy | PolicyFailure::TreeTooLarge => None,
    };
    Some((failure, named))
}

/// `cert` as policy processing reads it: whether it is self-issued (its
/// subject and issuer the same name as the path builder compares names, as
/// OpenSSL's `X509_NAME_cmp` does: PATH-037, as OpenSSL sets `EXFLAG_SI`,
/// `crypto/x509/v3_purp.c:780`; compared re-encoded, which gives the
/// builder's verdict since every name of a decoded certificate compares by
/// its prepared form, never by its whole bytes, PATH-040:
/// `every_certificate_name_compares_alike_as_written_and_re_encoded`), and
/// its policy extensions' values.
/// The first of each is taken; a repeat fails the path before this is asked
/// (PATH-014).
fn policy_cert(cert: &DecodedCertificate) -> PolicyCert<'_> {
    let value = |oid: &[u8]| {
        cert.tbs_certificate
            .extensions
            .iter()
            .flatten()
            .find(|e| e.extn_id.as_bytes() == oid)
            .map(|e| e.extn_value.as_bytes())
    };
    PolicyCert {
        self_issued: cert.scope().self_issued(cert),
        policies: value(policy::CERTIFICATE_POLICIES),
        mappings: value(policy::POLICY_MAPPINGS),
        constraints: value(policy::POLICY_CONSTRAINTS),
        inhibit_any_policy: value(policy::INHIBIT_ANY_POLICY),
    }
}

/// Whether two names are the same as OpenSSL compares them (PATH-037):
/// never when either does not encode, so a certificate whose names cannot be
/// compared is not taken as self-issued, which would spare it a count (RFC
/// 5280 section 6.1.4 (h)).
pub(super) fn same_name<E>(
    subject: core::result::Result<Vec<u8>, E>,
    issuer: core::result::Result<Vec<u8>, E>,
) -> bool {
    match (subject, issuer) {
        (Ok(subject), Ok(issuer)) => {
            CanonicalName::new(subject).matches(&CanonicalName::new(issuer))
        }
        _ => false,
    }
}

/// A path's policy failure in a log record (LIB-T026): its reason and the
/// extension the error names, then the certificate it names, by subject,
/// as the other `candidate path rejected` records name a certificate:
/// `malformed_extension: extension 2.5.29.32 in "CN=Signer"`.
struct PolicyRejected<'a>(PolicyFailure, Option<&'a DecodedCertificate>);

impl core::fmt::Display for PolicyRejected<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)?;
        match self.1 {
            Some(cert) => write!(
                f,
                " in {:?}",
                crate::report::name_display(&cert.tbs_certificate.subject)
            ),
            None => Ok(()),
        }
    }
}

/// The rejection of a path whose policies fail with `failure`, naming the
/// certificate at `at` in `path_certificates`. A policy extension that does
/// not decode is PATH-013's rejection, as rssig's check judges it before
/// policies are processed (PATH-028).
fn policy_rejection(
    path_certificates: &[DecodedCertificate],
    failure: PolicyFailure,
    at: Option<usize>,
) -> PathRejection {
    let certificate = at.map(|at| Box::new(path_certificates[at].clone()));
    match (failure, certificate) {
        (PolicyFailure::Malformed { extension, .. }, Some(certificate)) => {
            // The words of the extension the tree names, read as PATH-013
            // reads it (PATH-028). rssig's check judges PATH-013 first, so no
            // path of a search reaches here today.
            let oid = ::der::asn1::ObjectIdentifier::new_unwrap(extension.oid());
            let words = certificate
                .tbs_certificate
                .extensions
                .iter()
                .flatten()
                .find(|e| e.extn_id == oid)
                .and_then(|e| policy::defect(oid.as_bytes(), e.extn_value.as_bytes()).flatten())
                .unwrap_or(policy::DOES_NOT_DECODE);
            PathRejection::CertificateDefect(
                certificate,
                CertificateDefect::Malformed(oid.into(), words),
            )
        }
        (failure, certificate) => PathRejection::Policy(failure, certificate),
    }
}

/// The failure of a path rejected for its certificate policies (PATH-030):
/// `certificate_chain_invalid` at `certificate_chain`, with `details.reason`
/// naming the rule, and for an anyPolicy mapping the extension and the
/// certificate that carries it.
pub(super) fn policy_error(
    failure: PolicyFailure,
    certificate: Option<&DecodedCertificate>,
) -> VerificationError {
    let reason = failure.reason();
    let message = match failure {
        PolicyFailure::NoValidPolicy => String::from(
            "certificate policies: the path's policy constraints leave no valid policy \
             where one is required",
        ),
        PolicyFailure::AnyPolicyMapped { .. } => {
            String::from("certificate policies: a policyMappings maps anyPolicy")
        }
        PolicyFailure::TreeTooLarge => format!(
            "certificate policies: the policy tree exceeds {} nodes or its search's {} steps",
            policy::MAX_POLICY_NODES,
            policy::MAX_POLICY_VISITS
        ),
        PolicyFailure::Malformed { extension, .. } => {
            format!("certificate extension {} does not decode", extension.oid())
        }
    };
    let error = VerificationError::new(
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        message,
    );
    match (failure, certificate) {
        (PolicyFailure::AnyPolicyMapped { .. }, Some(cert)) => with_extension_defect(
            error,
            cert,
            reason,
            policy::PolicyExtension::PolicyMappings.oid(),
        ),
        (PolicyFailure::Malformed { extension, .. }, Some(cert)) => {
            with_extension_defect(error, cert, reason, extension.oid())
        }
        _ => error.detail("reason", reason),
    }
}

#[cfg(test)]
mod tests;
