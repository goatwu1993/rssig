use alloc::{collections::BTreeSet, format, string::ToString, sync::Arc, vec, vec::Vec};
/// What a verification reads of the roots and CRLs, once (LIMIT-T029).
mod cache;
#[cfg(test)]
mod counts;
/// The test-only CRL differential (CRL-T093): webpki beside rssig's CRL
/// reader on every CRL it reads.
#[cfg(feature = "crl-differential")]
mod crl_differential;
mod crl_reading;
mod crl_signer;
#[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
mod crosscheck;
/// The test-only path differential (PATH-T028): webpki beside rssig's
/// builder on every search.
#[cfg(feature = "path-differential")]
pub(crate) mod differential;
mod error;
mod extensions;
mod issuer_key;
/// What a certificate's own extensions say of the CRLs that cover it, read
/// once (LIMIT-T018).
mod listed_points;
mod loaded_crl;
mod loading;
mod names;
mod path;
mod path_check;
pub(crate) mod policy;
mod revocation;
/// rssig's own CRL reader (CRL-T093), the one production uses.
mod rssig_crl;
/// rssig's own path builder (PATH-T028), the one production uses
/// (PATH-T029).
mod rssig_path;
mod signer;
#[cfg(test)]
mod tests;
/// webpki's CRL reading, compiled only where it is compared with rssig's
/// reader or hands its parse to the revocation cross-check (CRL-T093).
#[cfg(any(
    test,
    feature = "crl-differential",
    all(feature = "revocation-crosscheck", debug_assertions)
))]
mod webpki_crl;
/// webpki behind the path seam, compiled only where it is compared with
/// rssig's builder: the engine's tests and the test-only path differential.
/// A production build cannot name it (PATH-T029, `boundary_tests`).
#[cfg(any(test, feature = "path-differential"))]
mod webpki_path;
pub(crate) mod written_names;
/// The webpki boundary (CRL-T083, PATH-T029, CRL-T093): no production
/// module names webpki, which is an optional dependency only the test-only
/// features enable. This module's own code outside tests names no webpki
/// item: this empty module shadows the webpki crate here, so `webpki::` in
/// that code fails to compile even where a test-only feature brings the
/// crate in. It reaches webpki only through the test-only child modules
/// (`crl_differential.rs`, `crosscheck.rs`, `differential.rs`,
/// `webpki_crl.rs` and `webpki_path.rs`), none of which re-exports a webpki
/// item (`boundary_tests`). Every other file that names webpki in its tests
/// carries the same shadow (`no_production_module_names_webpki`). Test
/// builds, whose tests compare with webpki directly, keep the crate.
#[cfg(not(test))]
mod webpki {}
use crate::crypto::ALGORITHMS;
use crate::domain::{
    CertificateReport, CrlReport, DecidedWithoutNextUpdate, ErrorCode, NamedCertificate, OidReport,
    RevocationMethod, RevocationReport, RevocationStatus, RevokedAfterSigning, Stage, TrustReport,
    VerificationError,
};
use crate::report::DecodedCertificate;
use crate::verify::budget::Budget;
use anyhow::{Context, Result};
pub(crate) use cache::TrustCache;
use core::time::Duration;
pub use error::{TrustLoadError, TrustLoadErrorCode, TrustLoadErrorKind};
pub(crate) use extensions::subject_alt_name_decodes;
use extensions::{
    ExtensionDefect, charge_extensions, extension_defect_error, with_extension_defect,
};
pub(crate) use listed_points::CertificateScope;
#[cfg(test)]
pub(crate) use loaded_crl::mark_crl_number_critical;
use loaded_crl::{LoadedCrl, crl_may_apply};
pub(crate) use loading::RefusedCrl;
#[cfg(feature = "retrieval")]
pub(crate) use loading::crl_issuers;
use names::NameDigest;
/// OpenSSL's name comparison: the path builder finds an issuer with it
/// (PATH-037), CRL-041 matches a CRL's issuer, and TSA-006 a timestamp's
/// `tsa` name.
pub(crate) use names::{CanonicalName, NameKey};
use path::{AcceptedPath, PathBuilder};
#[cfg(test)]
pub(crate) use path_check::path_checks_hold_no_usage;
use path_check::{PathEvaluator, builder_candidates, embedded_certificate, path_error};
use policy::DOES_NOT_DECODE;
pub(crate) use policy::PolicyInputs;
pub(crate) use revocation::SignedAt;
use revocation::ambiguous_issuer_keys;
use signer::SignerRequirements;
pub(crate) use signer::{AbsentEku, SigningTime, fails_before_any_path, signer_eku_failure};
#[cfg(test)]
pub(crate) use webpki_path::webpki_error;

/// What the test-only CRL differential compared (CRL-T093).
#[cfg(feature = "crl-differential")]
pub use crl_differential::Counts as CrlDifferentialCounts;
#[cfg(all(feature = "crl-differential", feature = "std"))]
pub(crate) use crl_differential::thread_counts as crl_differential_thread_counts;
#[cfg(feature = "crl-differential")]
pub(crate) use crl_differential::{compare_raw as compare_crls, counts as crl_differential_counts};
/// What the test-only revocation cross-check compared (CRL-T100).
#[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
pub(crate) use crosscheck::counts as crosscheck_counts;
#[cfg(all(feature = "revocation-crosscheck", debug_assertions, feature = "std"))]
pub(crate) use crosscheck::thread_counts as crosscheck_thread_counts;
/// For `set_order::check`, which judges each value both ways.
#[cfg(any(
    all(test, feature = "verify"),
    all(feature = "fuzzing", feature = "verify-core")
))]
pub(crate) use extensions::check_judged;
/// For measurements elsewhere in the engine.
#[cfg(all(test, feature = "verify", feature = "path-differential"))]
pub(crate) use listed_points::tests::each_in_its_own_process;
/// A CRL those certificates' issuers sign.
#[cfg(test)]
pub(crate) use loaded_crl::tests::crl_scopes_read_once::crl_under;
#[cfg(test)]
pub(crate) use rssig_path::PathError;
#[cfg(test)]
pub(crate) use rssig_path::anchors_hold_no_usage;
/// The certificates tests elsewhere in the engine build.
#[cfg(test)]
pub(crate) use rssig_path::tests::forge as path_forge;
#[cfg(all(test, feature = "std"))]
pub(crate) use rssig_path::tests::usage_is_read_once;
use rustls_pki_types::CertificateDer;
use x509_cert::Certificate;

/// The path builder behind the seam (`path.rs`): rssig's own (PATH-T029).
type Builder = rssig_path::Rssig;
/// The refused bodies kept for one issuer (CRL-061) before they become one that
/// always counts.
#[cfg(feature = "retrieval")]
pub(crate) const MAX_REFUSED_PER_ISSUER: usize = 64;
/// The blocks one marker stands for (CRL-061) before it is never cleared.
#[cfg(feature = "retrieval")]
pub(crate) const MAX_BLOCKS_PER_MARKER: usize = 64;
/// The path searches one verification may make (LIMIT-T015): the allowances
/// below are this many searches' worth of each limit one search has.
pub(crate) const MAX_SEARCHES: usize = 64;
/// The issuers one verification's searches may try together: `MAX_SEARCHES`
/// searches' path-build calls (LIMIT-T015).
pub(crate) const MAX_PATH_WORK: usize = MAX_SEARCHES * rssig_path::MAX_PATH_BUILD_CALLS;
/// The name-constraint subtrees one verification's searches may read
/// together (LIMIT-T015).
pub(crate) const MAX_NAME_CONSTRAINT_COMPARISONS: usize =
    MAX_SEARCHES * rssig_path::MAX_NAME_CONSTRAINT_COMPARISONS;
/// The policy steps one verification's searches may take together
/// (LIMIT-T015, PATH-029).
pub(crate) const MAX_POLICY_STEPS: usize = MAX_SEARCHES * policy::MAX_POLICY_VISITS;

pub(crate) const CODE_SIGNING: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 3];
pub(crate) const TIME_STAMPING: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 8];
/// Keep what a body that did not load says of itself (CRL-061), once. At most
/// `MAX_REFUSED_PER_ISSUER` are kept for one issuer: past that they become one
/// that always counts (no thisUpdate, no nextUpdate), which is what none of
/// them could read as, so the work and memory stay bounded and the status
/// stays unknown. Answers whether more bodies of that issuer can still change
/// anything: not once the issuer has the one that always counts.
#[cfg(feature = "retrieval")]
fn note_refused_in(markers: &mut Vec<RefusedCrl>, refused: RefusedCrl) -> bool {
    let issuer = refused.issuer.clone();
    let same = |held: &RefusedCrl| {
        held.issuer == refused.issuer
            && held.this_update == refused.this_update
            && held.next_update == refused.next_update
    };
    let always = |held: &RefusedCrl| {
        held.issuer == refused.issuer && held.this_update.is_none() && held.next_update.is_none()
    };
    // One that always counts holds every other of its issuer.
    if markers
        .iter()
        .any(|held| always(held) && held.blocks.is_none())
    {
        return false;
    }
    // The same times: one marker, standing for each block.
    if let Some(held) = markers.iter_mut().find(|held| same(held)) {
        held.blocks = match (held.blocks.take(), refused.blocks) {
            (Some(mut blocks), Some(more)) => {
                for block in more {
                    if !blocks.contains(&block) {
                        blocks.push(block);
                    }
                }
                (blocks.len() <= MAX_BLOCKS_PER_MARKER).then_some(blocks)
            }
            _ => None,
        };
    } else {
        let held = markers
            .iter()
            .filter(|held| held.issuer == refused.issuer)
            .count();
        if held >= MAX_REFUSED_PER_ISSUER {
            markers.retain(|held| held.issuer != refused.issuer);
            markers.push(RefusedCrl {
                this_update: None,
                next_update: None,
                blocks: None,
                ..refused
            });
        } else {
            markers.push(refused);
        }
    }
    !markers.iter().any(|held| {
        held.issuer == issuer
            && held.this_update.is_none()
            && held.next_update.is_none()
            && held.blocks.is_none()
    })
}

/// Keep what each CRL envelope in a body that was not loaded claims for
/// `issuer` in `markers` (CRL-061, CRL-062), leaving out a CRL `held` has: the
/// claims are noted under the spelling `issuer` has, so every spelling that
/// matches it (CRL-041) is that issuer. Reading stops once the issuer's
/// markers have become the one that always counts, which nothing more can
/// change. Answers whether anything more can: not once that is so.
#[cfg(feature = "retrieval")]
pub(crate) fn note_body_in(
    markers: &mut Vec<RefusedCrl>,
    held: &dyn Fn(&[u8]) -> bool,
    bytes: &[u8],
    issuer: &[u8],
) -> bool {
    let wanted = CanonicalName::new(issuer.to_vec());
    let mut more = true;
    loading::refused_crls_each(
        bytes,
        held,
        // The claimed issuer as written: a name that decodes compares by its
        // prepared form whatever order its SET OF is written in (PATH-037).
        &|name| CanonicalName::new(name.to_vec()).matches(&wanted),
        &mut |read| {
            more = note_refused_in(
                markers,
                RefusedCrl {
                    issuer: issuer.to_vec(),
                    ..read
                },
            );
            more
        },
    );
    more
}

#[derive(Clone, Default)]
pub struct TrustStore {
    /// The roots, and each CRL below, are shared so that a verification's
    /// `TrustCache` knows what it has read by the `Arc` it holds
    /// (LIMIT-T029); change the roots through `Arc::make_mut` only.
    roots: Arc<Vec<CertificateDer<'static>>>,
    crls: Vec<Arc<[u8]>>,
    /// Retrieved bodies that did not load but claim the issuer of a
    /// certificate they were asked about (CRL-061). Only retrieval adds one;
    /// no input loaded by `add_crl` ever does.
    refused: Vec<RefusedCrl>,
}

impl TrustStore {
    /// Whether this exact CRL (DER) is already loaded.
    #[cfg(feature = "retrieval")]
    pub(crate) fn has_crl(&self, der: &[u8]) -> bool {
        self.crls.iter().any(|crl| **crl == *der)
    }
    /// A CRL that loaded since the first `since` was held is read, not guessed
    /// at: a marker kept for that very block (an earlier body that carried it
    /// framed so that the loader refused it) goes, so what it said does not
    /// depend on which body came first (CRL-061).
    #[cfg(feature = "retrieval")]
    pub(crate) fn forget_loaded(&mut self, since: usize) {
        for crl in &self.crls[since..] {
            let digest = crate::crypto::Hash::Sha256.digest(crl);
            for held in &mut self.refused {
                if let Some(blocks) = &mut held.blocks {
                    blocks.retain(|block| *block != digest);
                }
            }
        }
        self.refused
            .retain(|held| held.blocks.as_ref().is_none_or(|blocks| !blocks.is_empty()));
    }
    /// What retrieval kept of the bodies that did not load (CRL-061).
    #[cfg(all(test, feature = "retrieval"))]
    pub(crate) fn refused(&self) -> &[RefusedCrl] {
        &self.refused
    }
    /// Keep what each CRL envelope in a retrieved body that was not loaded
    /// claims for `issuer` (CRL-061, CRL-062), unless that CRL is already
    /// held: the claims are noted under the spelling `issuer` has, so every
    /// spelling that matches it (CRL-041) is that issuer. Reading stops once
    /// the issuer's markers have become the one that always counts, which
    /// nothing more can change.
    #[cfg(feature = "retrieval")]
    pub(crate) fn note_refused_body(&mut self, bytes: &[u8], issuer: &[u8]) {
        let Self { crls, refused, .. } = self;
        note_body_in(
            refused,
            &|der| crls.iter().any(|crl| **crl == *der),
            bytes,
            issuer,
        );
    }
    /// Keep the markers `fetch_each` read from over-cap bodies it dropped
    /// without keeping them (CRL-062), as [`Self::note_refused_body`] would
    /// have kept them, so a CRL the store holds, or loaded from another body,
    /// is not held against the issuer: a block whose SHA-256 is one of the
    /// held CRLs' is left out of its marker, and a marker left with no block
    /// goes. Hashes the held CRLs, which the caller charges.
    #[cfg(feature = "retrieval")]
    pub(crate) fn note_unread_markers(&mut self, markers: &[RefusedCrl]) {
        let held: Vec<Vec<u8>> = self
            .crls
            .iter()
            .map(|crl| crate::crypto::Hash::Sha256.digest(crl))
            .collect();
        for marker in markers {
            let mut marker = marker.clone();
            if let Some(blocks) = &mut marker.blocks {
                blocks.retain(|block| !held.contains(block));
                if blocks.is_empty() {
                    continue;
                }
            }
            note_refused_in(&mut self.refused, marker);
        }
    }
    /// The bytes of the CRLs held, which hashing them is charged for.
    #[cfg(feature = "retrieval")]
    pub(crate) fn crl_encoded_len(&self) -> usize {
        self.crls.iter().map(|crl| crl.len()).sum()
    }
    /// [`note_refused_in`] on this store's markers.
    #[cfg(all(test, feature = "retrieval"))]
    pub(crate) fn note_refused(&mut self, refused: RefusedCrl) {
        note_refused_in(&mut self.refused, refused);
    }
    /// Drop the CRLs loaded after the first `len`: undoes an `add_crl`
    /// that would exceed a cap, since it only appends.
    #[cfg(feature = "retrieval")]
    pub(crate) fn truncate_crls(&mut self, len: usize) {
        self.crls.truncate(len);
    }
    /// The number of configured trust anchors.
    pub fn root_count(&self) -> usize {
        self.roots.len()
    }
    /// The number of loaded CRLs.
    pub fn crl_count(&self) -> usize {
        self.crls.len()
    }
    /// The DER bytes held: every root and every CRL. An application bounds
    /// what it loads with this; the engine bounds CRL retrieval with it.
    pub fn encoded_len(&self) -> usize {
        self.roots.iter().map(|v| v.as_ref().len()).sum::<usize>()
            + self.crls.iter().map(|crl| crl.len()).sum::<usize>()
    }
    /// PATH-013, PATH-014 and PATH-006 for the signer, which is on every
    /// path: a signer that repeats an extension, whose extension does not
    /// decode, or that has a critical extension rssig does not process, fails
    /// before any path is built. A format that reads the signer's extensions
    /// before `verify` calls this first. Without a configured root it reports
    /// `untrusted_root`, as `verify` does, so that comes first for every
    /// format; RDP's `verify_trust` asks `verify` itself then, to charge the
    /// same budget.
    pub(crate) fn check_signer(&self, leaf: &DecodedCertificate, budget: &Budget) -> Result<()> {
        if self.roots.is_empty() {
            return Err(no_trust_anchors().into());
        }
        charge_extensions(leaf, budget)?;
        let Some(defect) = leaf.scope().defect(leaf) else {
            return Ok(());
        };
        Err(extension_defect_error(leaf, defect).about(leaf).into())
    }
    /// Build and validate the signer's chain to a configured root, checking
    /// revocation per certificate on each candidate path when requested.
    pub(crate) fn verify(&self, request: ChainRequest<'_>, budget: &Budget) -> Result<Trusted> {
        self.verify_with_policy(request, budget, &PolicyInputs::RSSIG)
    }

    /// [`TrustStore::verify`] with the policy inputs `policy_inputs`
    /// (PATH-027): production passes rssig's own, [`PolicyInputs::RSSIG`];
    /// only the test-only chain harness passes others, for NIST PKITS.
    pub(crate) fn verify_with_policy(
        &self,
        request: ChainRequest<'_>,
        budget: &Budget,
        policy_inputs: &PolicyInputs<'_>,
    ) -> Result<Trusted> {
        let ChainRequest {
            leaf,
            certificates,
            eku,
            signing_time,
            now,
            revocation,
            critical_tsa_eku,
            absent_eku,
        } = request;
        // The search is counted before anything else is judged; the work it
        // does is charged as it is done (LIMIT-T015).
        budget.path_searches.charge(1)?;
        budget.certificate_bytes(certificates)?;
        budget
            .report_certificates
            .charge(certificates.len() + self.roots.len())?;
        if self.roots.is_empty() {
            return Err(no_trust_anchors().into());
        }
        self.check_signer(leaf, budget)?;
        let requirements = SignerRequirements::check(
            leaf,
            eku,
            critical_tsa_eku,
            absent_eku,
            signing_time.map(|at| at.seconds),
            now,
        )?;
        if let Some(at) = issued_after(leaf, requirements.lifetime_signed_at) {
            return Err(requirements.not_valid_at_signing(leaf, at).into());
        }
        // The builder verifies each certificate over the tbsCertificate bytes
        // the file holds, so it is given those, not the certificate encoded
        // again (PATH-032). A decoded certificate always encodes (der 0.7); the
        // one re-encoding left, the dedupe key of `builder_candidates`, fails
        // closed all the same.
        let leaf_der = CertificateDer::from(leaf.der().to_vec());
        let signer = Builder::signer(&leaf_der);
        // Test builds only: webpki must read the signer alike.
        #[cfg(feature = "path-differential")]
        differential::compare_signer::<webpki_path::Webpki, _>(&leaf_der, &signer);
        let signer = signer?;
        self.charge_loaded(budget)?;
        // What depends on the store alone is read once for the verification
        // (LIMIT-T029).
        let roots = budget.trust.roots(&self.roots);
        let anchors = roots.anchors();
        // Test builds only: and the configured roots.
        #[cfg(feature = "path-differential")]
        differential::compare_anchors::<webpki_path::Webpki, _>(&self.roots, &anchors);
        let anchors = anchors?;
        let intermediates = builder_candidates(certificates)?;
        // Revocation is checked here, certificate by certificate on each
        // candidate path, as OpenSSL's check_cert_crl and Bouncy Castle's
        // X509RevocationChecker do: each certificate's CRLs are authenticated
        // under that path's real issuer key, and the best usable one decides.
        // This is the only revocation check; the builder builds paths
        // without one.
        // With no applicable CRL at all, the path is still built: an
        // untrusted chain fails as such, and a trusted one reports every
        // certificate on it as without a CRL.
        let anchor_certificates = if revocation { roots.decoded()? } else { &[] };
        let crls = if revocation {
            self.applicable_crls(&roots, certificates, budget)?
        } else {
            Vec::new()
        };
        let anchor_crl_sign = if revocation { roots.crl_sign()? } else { &[] };
        // TIME-015: a timestamped signer's own revocation is judged against
        // its signing time, and TIME-017: a TSA's own revocation against its
        // token's time, by the same rule. Revocation dates are whole
        // seconds, so the whole second of a fractional signing time
        // compares exactly: a date is after `at.f` exactly when it is after
        // `at`.
        let signer_signed_at = signing_time.map(|at| SignedAt {
            at: at.seconds,
            tsa: eku == TIME_STAMPING,
        });
        // PATH-007: an EKU-free signer's path must be free of EKUs, the
        // configured root included, so each root is read for one.
        let roots_with_eku = if requirements.eku_free {
            roots.with_eku()?
        } else {
            &[]
        };
        let evaluator = PathEvaluator {
            signer: leaf,
            embedded: certificates,
            eku_free: requirements.eku_free,
            roots_with_eku,
            anchor_certificates,
            anchor_crl_sign,
            crls: &crls,
            crl_signers: crl_signer::CrlSigners::new(&intermediates, &anchors),
            refused: loading::RefusedCrls {
                bodies: &self.refused,
                names: &budget.trust.claimed,
            },
            now,
            revocation,
            lifetime_signed_at: requirements.lifetime_signed_at,
            signer_signed_at,
            fractional_at: signing_time.and_then(SigningTime::fractional),
            policy_inputs,
            policy_steps: Default::default(),
            reads_otherwise: Default::default(),
            budget,
            state: Default::default(),
        };
        let request = path::PathRequest {
            candidates: &intermediates,
            time: requirements.validation_time,
            usage: eku,
            budget,
            algorithms: ALGORITHMS,
        };
        // Before the first request a path that ends at an undecodable root is
        // passed over, and the first such is kept for when no other passes.
        let passed_over = core::cell::Cell::new(None);
        let check = |candidate: &path::CandidatePath<'_>| {
            evaluator.check(candidate)?;
            if budget.trust.is_before_requests()
                && let Some(&index) = candidate.anchor_roots.first()
                && Self::passes_over(&roots, index, passed_over.get().is_some())
                    .map_err(|_| path::PathRejection::Unreadable)?
            {
                passed_over.set(passed_over.get().or(Some(index)));
                return Err(path::PathRejection::UndecodableRoot);
            }
            Ok(())
        };
        // Test builds only: what rssig's check said of each candidate,
        // replayed to webpki below.
        #[cfg(feature = "path-differential")]
        let recording = differential::Recording::new(budget);
        let path = Builder::search(&signer, &anchors, &request, &|candidate| {
            #[cfg(feature = "path-differential")]
            return recording.checked(candidate, || check(candidate));
            #[cfg(not(feature = "path-differential"))]
            check(candidate)
        });
        // Test builds only: webpki must search alike. rssig's builder's
        // result is the one used.
        #[cfg(all(test, feature = "path-differential"))]
        let compared_from = std::time::Instant::now();
        #[cfg(feature = "path-differential")]
        differential::compare_search::<webpki_path::Webpki>(
            &leaf_der,
            &self.roots,
            &request,
            recording,
            &path,
        );
        #[cfg(all(test, feature = "path-differential"))]
        differential::SPENT.with(|spent| spent.set(spent.get() + compared_from.elapsed()));
        let limits = |signers: &crl_signer::CrlSigners<'_>| {
            budget.crypto.check()?;
            budget.check_path()?;
            // A CRL signer that could not be tried may have signed a CRL that
            // lists a certificate (LIMIT-011).
            budget.path_searches.check()?;
            signers.tried.check()?;
            // Nor is what a CRL lists whose signature was not checked
            // (LIMIT-012).
            signers.signature_checks.check()
        };
        limits(&evaluator.crl_signers)?;
        // Nor is it known of one whose search ended at a limit of its own, or
        // found no path after rejecting one for its policy tree: the
        // verification fails with that limit.
        let path = match evaluator.crl_signers.unfinished.take() {
            Some(failure) => Err(failure),
            None => path,
        };
        budget.hash_bytes.check()?;
        budget.decoded_bytes.check()?;
        if path.is_err()
            && let Some(index) = passed_over.get()
            && let Some(error) = Self::undecodable_root(index, &roots, &requirements, leaf)?
        {
            return Err(error.into());
        }
        // Judged here, where the evaluator holds what it needs, and asked last.
        let reread = match &path {
            Ok(path) if budget.trust.judges_last() => evaluator.read_as_openssl(path),
            Ok(_) => {
                if evaluator.reads_otherwise.get() {
                    budget.trust.met_otherwise();
                }
                None
            }
            Err(_) => None,
        };
        let mut state = evaluator.state.into_inner();
        let failed = |failure: &path::SearchFailure, state: &path_check::PathState| {
            path_error(failure, state, &crls, &requirements, signing_time, leaf)
        };
        let path = path.map_err(|failure| failed(&failure, &state))?;
        // rssig's per-certificate check above is the only revocation
        // decision. Issuers of one name with different keys on the accepted
        // path are rejected here when their CRLs cannot be told apart by key,
        // as OpenSSL and BoringSSL do (see `ambiguous_issuer_keys`).
        let ambiguous = || -> anyhow::Error {
            let error = VerificationError::new(
                ErrorCode::CertificateChainInvalid,
                Stage::CertificateChain,
                "CRLs of two issuers with one name and different keys cannot be told \
                 apart: each must name its issuer's key in an authorityKeyIdentifier",
            )
            .about(leaf)
            .detail("required_eku", requirements.eku_oid.to_string())
            .detail("reason", "ambiguous_issuer_keys");
            requirements.lifetime_details(error).into()
        };
        let warn_ignored = |state: &path_check::PathState| {
            state.warn_ignored_listings(budget, eku == TIME_STAMPING)
        };
        if revocation {
            let rejects = ambiguous_issuer_keys(&state.chosen);
            // Test builds only: webpki's own revocation check must agree.
            #[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
            crosscheck::confirm(
                &leaf_der,
                &path,
                &self.roots,
                requirements.validation_time,
                signer_signed_at,
                eku,
                &state.chosen,
                &crls,
                loading::RefusedCrls {
                    bodies: &self.refused,
                    names: &budget.trust.claimed,
                },
                now,
                rejects,
            );
            if rejects {
                return Err(ambiguous());
            }
            if reread.is_none() {
                warn_ignored(&state);
            }
        }
        // PATH-013 for the configured root, judged once the search has ended
        // and final: rejecting the path in the search would let it go on to
        // another path, and a file rejected here verify.
        let index = *path
            .anchor_roots
            .first()
            .context("the accepted path's anchor stands for no configured root")?;
        if let Some(error) = Self::undecodable_root(index, &roots, &requirements, leaf)? {
            return Err(error.into());
        }
        // CRL-010, CRL-041: what rssig accepts so far stays accepted only if
        // it is with the names equal too that OpenSSL alone finds equal.
        if let Some(reread) = reread {
            // It may be the first to try a CRL signer.
            limits(&evaluator.crl_signers)?;
            budget.hash_bytes.check()?;
            budget.decoded_bytes.check()?;
            if let Some(failure) = evaluator.crl_signers.unfinished.take() {
                return Err(failed(&failure, &state).into());
            }
            let reread = reread
                .ok()
                .context("the accepted path cannot be judged again")?;
            if let Some(error) = state.reread(reread, &crls) {
                let error = error
                    .about(leaf)
                    .detail("required_eku", requirements.eku_oid.to_string());
                return Err(requirements.lifetime_details(error).into());
            }
            if ambiguous_issuer_keys(&state.chosen) {
                return Err(ambiguous());
            }
            warn_ignored(&state);
        }
        let (chain, named) = Self::chain_report(leaf, &path, certificates, &roots)?;
        Ok(Trusted {
            report: TrustReport {
                validation_time: requirements.validation_time,
                lifetime_signing: requirements.lifetime_signing,
                chain,
                required_eku: OidReport::new(&requirements.eku_oid),
                revocation: Self::revocation_report(
                    revocation,
                    state.decided_without_next_update(&crls),
                    state.revoked_after_signing(&crls),
                ),
            },
            path: named,
        })
    }

    /// Whether the search made before the first request goes on past a path
    /// that ends at the configured root `index`: one PATH-013 fails, unless
    /// it is the first such path and the root's own report has an extension
    /// that does not decode. That path has always ended the run here, and
    /// going on could verify the file: the owner's call (PATH-T076).
    fn passes_over(roots: &cache::ReadRoots, index: usize, passed_one: bool) -> Result<bool> {
        if roots.undecodable(index)?.is_none() {
            return Ok(false);
        }
        let (report, _) = roots
            .report(index)?
            .context("a path's anchor is no configured root")?;
        Ok(passed_one || report.undecoded_extensions.is_empty())
    }

    /// The failure of a path that ends at the configured root `index`, when
    /// it has an extension that does not decode, or another configured root
    /// of its subject and key has one (PATH-013, PATH-011).
    fn undecodable_root(
        index: usize,
        roots: &cache::ReadRoots,
        requirements: &SignerRequirements,
        leaf: &DecodedCertificate,
    ) -> Result<Option<VerificationError>> {
        let Some((root, extension)) = roots.undecodable(index)? else {
            return Ok(None);
        };
        let extension = crate::oid::dotted(&extension);
        let error = VerificationError::new(
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            format!("configured root extension {extension} {DOES_NOT_DECODE}"),
        );
        let error = with_extension_defect(error, &root, "malformed_extension", &extension)
            .about(leaf)
            .detail("required_eku", requirements.eku_oid.to_string());
        Ok(Some(requirements.lifetime_details(error)))
    }

    /// Charge the loaded roots and CRLs to the hash and decode budgets.
    fn charge_loaded(&self, budget: &Budget) -> Result<()> {
        let loaded = self
            .roots
            .iter()
            .map(|root| root.as_ref().len())
            .chain(self.crls.iter().map(|crl| crl.len()));
        for len in loaded {
            for _ in 0..8 {
                budget.hash_bytes.charge(len)?;
                budget.decoded_bytes.charge(len)?;
            }
        }
        Ok(())
    }

    /// The loaded CRLs whose issuer could be on a chain through
    /// `certificates` to one of `roots`, this store's own.
    ///
    /// Only a CRL whose issuer could be on the chain is decoded in full; the
    /// issuer is read from the top-level fields first and compared
    /// re-encoded, as the chain's names are (der sorts a SET OF while
    /// decoding, so raw and re-encoded bytes can differ). One whose issuer
    /// cannot be read that way is decoded and judged. A CRL is chosen by its
    /// issuer against a certificate's issuer field (CRL-041), which since
    /// PATH-037 need not be its issuer's subject in bytes; but a path links a
    /// certificate to an issuer whose subject matches that field under the
    /// same comparison, which is an equivalence
    /// (`a_canonical_key_is_equal_exactly_when_names_match`), so a CRL that
    /// matches the field matches the issuer's subject too, and the names a
    /// CRL may match are each root's and certificate's subject.
    ///
    /// Each CRL's issuer is read, and each applicable CRL loaded, once for
    /// the verification (LIMIT-T029). Within the prefilter each root's and
    /// CRL's name is prepared at most once for the verification and each
    /// certificate's once for the search; a CRL that passes it has its issuer
    /// prepared again when it is loaded (CRL-T033).
    fn applicable_crls(
        &self,
        roots: &cache::ReadRoots,
        certificates: &[DecodedCertificate],
        budget: &Budget,
    ) -> Result<Vec<LoadedCrl>> {
        let mut issuer_names: BTreeSet<&NameDigest> = roots.subjects()?.iter().collect();
        for certificate in certificates {
            issuer_names.insert(certificate.scope().subject_digest(certificate)?);
        }
        budget
            .trust
            .applicable_crls(&self.crls, |issuer| crl_may_apply(issuer, &issuer_names))
    }

    /// The accepted chain: the signer, the path's intermediates, and a
    /// configured root representing the anchor actually selected. Each is
    /// reported from the bytes it was decoded from (PATH-031): an
    /// intermediate reaches the builder as the file holds it (PATH-032), so it
    /// is found among the embedded `certificates` by those bytes. Each report
    /// is the one every path through that certificate lists (LIMIT-T039).
    /// Each is named as an error names a certificate (PATH-042), for a
    /// report's `path`; the subject text of a name is one for the paths that
    /// take the certificate from one SignedData, and a root's for those of
    /// the verification (CLI-T021).
    fn chain_report(
        leaf: &DecodedCertificate,
        path: &AcceptedPath,
        certificates: &[DecodedCertificate],
        roots: &cache::ReadRoots,
    ) -> Result<(Vec<Arc<CertificateReport>>, Vec<NamedCertificate>)> {
        let mut named = vec![NamedCertificate::of(leaf)];
        let mut chain = vec![leaf.report()];
        for intermediate in &path.intermediates {
            let embedded = embedded_certificate(certificates, intermediate.as_ref())
                .context("the accepted path's intermediate is not an embedded certificate")?;
            named.push(NamedCertificate::of(embedded));
            chain.push(embedded.report());
        }
        // The first configured root the anchor stands for: equal
        // subject/key pairs may carry different anchor constraints. An
        // anchor that stands for none fails closed; the builder's never does
        // (`roots_are_tried_in_order_and_equal_ones_stand_together`).
        let (root, name) = match path.anchor_roots.first() {
            Some(index) => roots.report(*index)?,
            None => None,
        }
        .context("the accepted path's anchor stands for no configured root")?;
        named.push(name);
        chain.push(root);
        Ok((chain, named))
    }

    /// `decided_without_next_update` is empty without revocation: no CRL
    /// was evaluated.
    fn revocation_report(
        revocation: bool,
        decided_without_next_update: Vec<DecidedWithoutNextUpdate>,
        revoked_after_signing: Vec<RevokedAfterSigning>,
    ) -> RevocationReport {
        RevocationReport {
            status: if revocation {
                RevocationStatus::Good
            } else {
                RevocationStatus::NotChecked
            },
            method: revocation.then_some(RevocationMethod::Crl),
            decided_without_next_update,
            revoked_after_signing,
        }
    }

    /// Every loaded CRL by its digest and header, in the store's order, for
    /// a result's `crls` (CRL-065). One the verification of `trust` judged is
    /// reported from its loaded form (`CrlContent::report`, LIMIT-T044); any
    /// other is decoded here, with the reader loading decoded it with
    /// (`validate` in `loading.rs`), so this fails only if the two disagree.
    pub(crate) fn crl_reports(&self, trust: &TrustCache) -> Result<Vec<CrlReport>> {
        self.crls
            .iter()
            .map(|crl| {
                let mut report = match trust.loaded_crl(crl) {
                    Some(loaded) => loaded.report(),
                    None => CrlReport::parse(crl)?,
                };
                // The store's own octets, shared: `include_crls` writes them.
                report.der = crate::domain::HeldDer(vec![Arc::clone(crl)]);
                Ok(report)
            })
            .collect()
    }
}

/// A path [`TrustStore::verify`] accepted: its report, and its certificates
/// by name, for the `path` of the report that takes it (CLI-T021).
#[derive(Debug)]
pub(crate) struct Trusted {
    pub(crate) report: TrustReport,
    pub(crate) path: Vec<NamedCertificate>,
}

/// One chain-validation request for [`TrustStore::verify`].
pub(crate) struct ChainRequest<'a> {
    /// The signer certificate.
    pub(crate) leaf: &'a DecodedCertificate,
    /// Untrusted embedded certificates, used as chain candidates only.
    pub(crate) certificates: &'a [DecodedCertificate],
    /// The extended key usage the signer must have.
    pub(crate) eku: &'static [u8],
    /// A verified timestamp's signing time, if any; for a TSA's chain, its
    /// token's time, against which its own revocation is read (TIME-017).
    pub(crate) signing_time: Option<SigningTime<'a>>,
    /// The validation time.
    pub(crate) now: u64,
    /// Whether to check revocation against CRLs.
    pub(crate) revocation: bool,
    /// Whether a timeStamping signer's extKeyUsage must also be critical
    /// (TSA-003's critical-TSA-EKU policy); ignored for any other usage.
    pub(crate) critical_tsa_eku: bool,
    /// What a signer without an extKeyUsage gets.
    pub(crate) absent_eku: AbsentEku,
}

/// How long this thread's searches were compared with webpki's since the last
/// call, for measurements.
#[cfg(all(test, feature = "verify", feature = "path-differential"))]
pub(crate) fn time_compared() -> Duration {
    differential::SPENT.with(core::cell::Cell::take)
}

/// How many names of certificates' distribution points and issuerAltNames
/// this thread has read since the last call, for tests elsewhere.
#[cfg(all(test, feature = "verify"))]
pub(crate) fn point_names_read() -> usize {
    counts::certificate_scope_work().1
}

/// How many names this thread has prepared since the last call, for tests.
#[cfg(test)]
pub(crate) fn names_prepared() -> usize {
    names::PREPARED.with(core::cell::Cell::take)
}

fn not_before(cert: &Certificate) -> Duration {
    cert.tbs_certificate.validity.not_before.to_unix_duration()
}

fn not_after(cert: &Certificate) -> Duration {
    cert.tbs_certificate.validity.not_after.to_unix_duration()
}

/// The lifetime signing time, when `cert` was issued after it.
fn issued_after(cert: &Certificate, signed_at: Option<u64>) -> Option<u64> {
    signed_at.filter(|at| not_before(cert).as_secs() > *at)
}

/// The failure of a store without a configured root (PATH-001).
fn no_trust_anchors() -> VerificationError {
    VerificationError::new(
        ErrorCode::UntrustedRoot,
        Stage::CertificateChain,
        "no trust anchors configured",
    )
}
