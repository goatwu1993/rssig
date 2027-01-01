use alloc::{collections::BTreeSet, format, string::ToString, sync::Arc, vec::Vec};
/// A TSA certificate's names as a token's `tsa` name is compared with them, read
/// once (LIMIT-T068).
mod alternative_names;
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
    ErrorCode, OidReport, RevocationMethod, RevocationStatus, Stage, VerificationError,
};
use crate::early_time::{is_after, not_before};
use crate::report::DecodedCertificate;
use crate::result::{CertificatePath, Revocation};
use crate::verify::budget::Budget;
#[cfg(test)]
use crate::verify::budget::Tally;
pub(crate) use alternative_names::directory_name;
use anyhow::{Context, Result};
pub(crate) use cache::TrustCache;
pub use error::{TrustLoadError, TrustLoadErrorCode, TrustLoadErrorKind};
#[cfg(all(test, feature = "verify"))]
pub(crate) use extensions::subject_alt_name_decodes;
use extensions::{CertificateDefect, certificate_defect_error, with_extension_defect};
pub(crate) use listed_points::CertificateScope;
#[cfg(test)]
pub(crate) use loaded_crl::mark_crl_number_critical;
use loaded_crl::{LoadedCrl, crl_may_apply};
pub(crate) use loading::RefusedCrl;
#[cfg(feature = "retrieval")]
pub(crate) use loading::crl_issuers;
/// OpenSSL's name comparison: the path builder finds an issuer with it
/// (PATH-037), CRL-041 matches a CRL's issuer, and TSA-006 a timestamp's
/// `tsa` name, by its digest.
pub(crate) use names::{CanonicalName, NameDigest, NameKey};
use path::{AcceptedPath, PathBuilder};
#[cfg(test)]
pub(crate) use path_check::path_checks_hold_no_usage;
use path_check::{PathEvaluator, builder_candidates, embedded_certificate, path_error};
pub(crate) use policy::{PolicyInputs, policies_decode};
pub(crate) use revocation::SignedAt;
use revocation::ambiguous_issuer_keys;
use signer::SignerRequirements;
pub(crate) use signer::{AbsentEku, SigningTime, fails_before_any_path, signer_eku_failure};
#[cfg(test)]
pub(crate) use webpki_path::webpki_error;
pub(crate) use written_names::x400_address_decodes;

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
#[cfg(test)]
use {crate::x509_model::Certificate, core::time::Duration};

/// The path builder behind the seam (`path.rs`): rssig's own (PATH-T029).
type Builder = rssig_path::Rssig;
/// The refused bodies kept for one issuer (CRL-061) before they become one that
/// always counts.
#[cfg(feature = "retrieval")]
pub(crate) const MAX_REFUSED_PER_ISSUER: usize = 64;
/// The blocks one marker stands for (CRL-061) before it is never cleared.
#[cfg(feature = "retrieval")]
pub(crate) const MAX_BLOCKS_PER_MARKER: usize = 64;

pub(crate) const CODE_SIGNING: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 3];
pub(crate) const TIME_STAMPING: &[u8] = &[43, 6, 1, 5, 5, 7, 3, 8];
/// Keep what a body that did not load says of itself (CRL-061), once. At most
/// `MAX_REFUSED_PER_ISSUER` are kept for one issuer: past that they become one
/// that always counts (no thisUpdate, no nextUpdate), which is what none of
/// them could read as, so the work and memory stay bounded and the status
/// stays unknown. The markers that count in the verification made last alone
/// (`RefusedCrl::joined`) are bounded apart, so that none becomes one that
/// counts before. Answers whether more bodies of that issuer can still change
/// anything: not once the issuer has the one that always counts, in every
/// verification.
#[cfg(feature = "retrieval")]
fn note_refused_in(markers: &mut Vec<RefusedCrl>, refused: RefusedCrl) -> bool {
    let issuer = refused.issuer.clone();
    let alike = |held: &RefusedCrl| held.issuer == refused.issuer && held.joined == refused.joined;
    let same = |held: &RefusedCrl| {
        alike(held)
            && held.this_update == refused.this_update
            && held.next_update == refused.next_update
    };
    let always = |held: &RefusedCrl| {
        held.issuer == issuer
            && held.this_update.is_none()
            && held.next_update.is_none()
            && held.blocks.is_none()
    };
    // One that always counts holds every other of its issuer, or every other
    // that counts only last where it does itself.
    if markers.iter().any(|held| always(held) && !held.joined) {
        return false;
    }
    if markers.iter().any(|held| always(held) && alike(held)) {
        return true;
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
        let held = markers.iter().filter(|held| alike(held)).count();
        if held >= MAX_REFUSED_PER_ISSUER {
            markers.retain(|held| !alike(held));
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
    !markers.iter().any(|held| always(held) && !held.joined)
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
    /// Keep that a retrieved body was refused for a VisibleString in a CRL's
    /// issuer (PATH-051): the one marker that always counts, for every issuer.
    /// Any of its CRLs may be another certificate's than the one asked about,
    /// and count at any age (CRL-016, TIME-015).
    #[cfg(feature = "retrieval")]
    pub(crate) fn note_a_body_of_any_issuer(&mut self) {
        let any = RefusedCrl {
            issuer: Vec::new(),
            this_update: None,
            next_update: None,
            blocks: None,
            joined: false,
        };
        note_refused_in(&mut self.refused, any);
    }
    /// Keep the markers `fetch_each` read from over-cap bodies it dropped
    /// without keeping them (CRL-062), as [`Self::note_refused_body`] would
    /// have kept them, so a CRL the store holds, or loaded from another body,
    /// is not held against the issuer: a block whose SHA-256 is one of the
    /// held CRLs' is left out of its marker, and a marker left with no block
    /// goes. Hashes the held CRLs.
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
    /// PATH-013, PATH-014, PATH-006 and PATH-050 for the signer, which is on
    /// every path: a signer that repeats an extension, whose extension does not
    /// decode, that has a critical extension rssig does not process, or whose
    /// issuer name is empty, fails
    /// before any path is built. A format that reads the signer's extensions
    /// before `verify` calls this first. Without a configured root it reports
    /// `untrusted_root`, as `verify` does, so that comes first for every
    /// format; RDP's `verify_trust` asks `verify` itself then.
    pub(crate) fn check_signer(&self, leaf: &DecodedCertificate) -> Result<()> {
        if self.roots.is_empty() {
            return Err(no_trust_anchors().into());
        }
        let Some(defect) = leaf.scope().defect(leaf) else {
            return Ok(());
        };
        Err(certificate_defect_error(leaf, &defect).about(leaf).into())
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
        #[cfg(test)]
        Tally::add(&budget.tally.searches, 1);
        if self.roots.is_empty() {
            return Err(no_trust_anchors().into());
        }
        self.check_signer(leaf)?;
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
        // Without `lifetime_details`: a failure of the signer alone (TIME-013).
        let signer = signer.map_err(|error| {
            error
                .about(leaf)
                .detail("required_eku", requirements.eku_oid.to_string())
        })?;
        // What depends on the store alone is read once for the verification
        // (LIMIT-T029).
        let roots = budget.trust.roots(&self.roots);
        let anchors = roots.anchors();
        // Test builds only: and the configured roots.
        #[cfg(feature = "path-differential")]
        differential::compare_anchors::<webpki_path::Webpki, _>(&self.roots, &anchors);
        let anchors = anchors?;
        let held = builder_candidates(certificates)?;
        let intermediates: Vec<_> = held
            .iter()
            .map(|certificate| CertificateDer::from(certificate.der()))
            .collect();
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
            crl_signers: crl_signer::CrlSigners::new(
                &held,
                Builder::candidates(&intermediates, &budget.trust),
                &anchors,
            ),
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
            without_bodies: Default::default(),
            budget,
            state: Default::default(),
        };
        let request = path::PathRequest {
            time: requirements.validation_time,
            usage: eku,
            algorithms: ALGORITHMS,
            #[cfg(test)]
            tally: &budget.tally,
            #[cfg(feature = "path-differential")]
            did: None,
        };
        // Before the first request a path that ends at a defective root is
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
                return Err(path::PathRejection::DefectiveRoot);
            }
            Ok(())
        };
        // Test builds only: what rssig's check said of each candidate,
        // replayed to webpki below.
        #[cfg(feature = "path-differential")]
        let recording = differential::Recording::default();
        let candidates = &evaluator.crl_signers.candidates;
        let search = |request: &path::PathRequest<'_>| {
            Builder::search(&signer, &anchors, candidates, request, &|candidate| {
                #[cfg(feature = "path-differential")]
                return recording.record(candidate, check(candidate));
                #[cfg(not(feature = "path-differential"))]
                check(candidate)
            })
        };
        #[cfg(feature = "path-differential")]
        let (path, checked) = differential::counted(&request, search);
        #[cfg(not(feature = "path-differential"))]
        let path = search(&request);
        // Test builds only: webpki must search alike. rssig's builder's
        // result is the one used.
        #[cfg(all(test, feature = "path-differential"))]
        let compared_from = std::time::Instant::now();
        #[cfg(feature = "path-differential")]
        differential::compare_search::<webpki_path::Webpki>(
            &leaf_der,
            &self.roots,
            &intermediates,
            &request,
            recording,
            &path,
            checked,
        );
        #[cfg(all(test, feature = "path-differential"))]
        differential::SPENT.with(|spent| spent.set(spent.get() + compared_from.elapsed()));
        let limits = |signers: &crl_signer::CrlSigners<'_>| {
            // A CRL signer that could not be tried may have signed a CRL that
            // lists a certificate (LIMIT-011).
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
        // Judged here, where the evaluator holds what it needs, and asked last,
        // with what stopped it: it may be the first to try a CRL signer.
        let reread = match &path {
            Ok(path) if budget.trust.judges_last() => evaluator.read_as_openssl(path),
            Ok(_) => {
                if evaluator.reads_otherwise.get() || evaluator.crl_signers.too_deep.get() {
                    budget.trust.met_otherwise();
                }
                None
            }
            Err(_) => None,
        };
        let signers = &evaluator.crl_signers;
        let ended = || (limits(signers), signers.unfinished.take());
        let reread = reread.map(|read| (read, ended()));
        let spoiled = match &path {
            Ok(path) if budget.trust.judges_without_bodies() => {
                let spoiled = evaluator.spoiled_by_a_body(path);
                Some((spoiled, ended()))
            }
            Ok(_) if evaluator.holds_bodies() => {
                budget.trust.met_a_body();
                None
            }
            _ => None,
        };
        let too_deep = signers.too_deep.get();
        // No search is left to read the candidates for, and what was read of
        // them is as much as the file has certificates: it is not held while
        // the result is made.
        drop(evaluator.crl_signers);
        if path.is_err()
            && let Some(index) = passed_over.get()
            && let Some(error) = Self::defective_root(index, &roots, &requirements, leaf)?
        {
            return Err(error.into());
        }
        let mut state = evaluator.state.into_inner();
        let failed = |failure: &path::SearchFailure, state: &path_check::PathState| {
            path_error(failure, state, &crls, &requirements, signing_time, leaf)
        };
        let path = path.map_err(|failure| failed(&failure, &state))?;
        // What stopped a judgement made after the search fails the file.
        let judged =
            |(limits, unfinished): (Result<()>, Option<alloc::boxed::Box<path::SearchFailure>>),
             state: &path_check::PathState|
             -> Result<()> {
                limits?;
                unfinished.map_or(Ok(()), |failure| Err(failed(&failure, state).into()))
            };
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
        // PATH-013 and PATH-014 for the configured root, judged once the search has ended
        // and final: rejecting the path in the search would let it go on to
        // another path, and a file rejected here verify.
        let index = *path
            .anchor_roots
            .first()
            .context("the accepted path's anchor stands for no configured root")?;
        if let Some(error) = Self::defective_root(index, &roots, &requirements, leaf)? {
            return Err(error.into());
        }
        // CRL-010, CRL-041: what rssig accepts so far stays accepted only if
        // it is with the names equal too that OpenSSL alone finds equal.
        if let Some((reread, ended)) = reread {
            judged(ended, &state)?;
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
        // A path of a CRL signer's that was not followed for its depth may
        // certify it (LIMIT-011). Only what is accepted otherwise fails for it,
        // and only here: see `verify::judged_last`.
        if too_deep && budget.trust.judges_last() {
            let failure = path::SearchFailure {
                rejections: Vec::new(),
                decisive: path::Decisive::SearchLimit,
                report: rssig_path::PathError::MaximumPathDepthExceeded.report(),
                too_deep,
            };
            return Err(failed(&failure, &state).into());
        }
        // CRL-061: nor is it accepted in place of a path, its own or a CRL
        // signer's, that only a body that did not load kept the search from, nor
        // where only one hid a listing of a CRL signer's. In a verification of
        // its own, of what every other accepts: see `verify::judged_last`.
        if let Some((spoiled, ended)) = spoiled {
            judged(ended, &state)?;
            let spoiled = spoiled
                .ok()
                .context("a path the search found cannot be judged again")?;
            if let Some(evidence) = spoiled {
                let error = revocation::revocation_failure(&evidence, &crls)
                    .context("a path turned down for its revocation has no failure")?
                    .about(leaf)
                    .detail("required_eku", requirements.eku_oid.to_string());
                return Err(requirements.lifetime_details(error).into());
            }
        }
        Ok(Trusted {
            path: CertificatePath {
                certificates: Self::path_certificates(leaf, &path, certificates, &roots)?,
                validation_time: requirements.validation_time,
                time_from: requirements.time_from(),
                lifetime_signing: requirements.lifetime_signing,
                required_eku: OidReport::new(&requirements.eku_oid),
                revocation: Revocation {
                    status: if revocation {
                        RevocationStatus::Good
                    } else {
                        RevocationStatus::NotChecked
                    },
                    method: revocation.then_some(RevocationMethod::Crl),
                },
                decided_without_next_update: state.decided_without_next_update(&crls),
                revoked_after_signing: state.revoked_after_signing(&crls),
            },
        })
    }

    /// Whether the search made before the first request goes on past a path
    /// that ends at the configured root `index`: one PATH-013 or PATH-014
    /// fails, unless
    /// it is the first such path and the root's own report has an extension
    /// that does not decode. That path has always ended the run here, and
    /// going on could verify the file: the owner's call (PATH-T076).
    fn passes_over(roots: &cache::ReadRoots, index: usize, passed_one: bool) -> Result<bool> {
        if roots.defective(index)?.is_none() {
            return Ok(false);
        }
        let root = roots
            .object(index)?
            .context("a path's anchor is no configured root")?;
        // The three extensions a certificate's report lists when they do
        // not decode (PATH-015), read as the report reads them.
        let undecoded = root.basic_constraints().is_err()
            || root.key_usage().is_err()
            || root.extended_key_usage().is_err();
        Ok(passed_one || !undecoded)
    }

    /// The failure of a path that ends at the configured root `index`, when
    /// it, or another configured root of its subject and key, has an
    /// extension twice (PATH-014) or one that does not decode (PATH-013,
    /// PATH-011).
    fn defective_root(
        index: usize,
        roots: &cache::ReadRoots,
        requirements: &SignerRequirements,
        leaf: &DecodedCertificate,
    ) -> Result<Option<VerificationError>> {
        let Some((root, defect)) = roots.defective(index)? else {
            return Ok(None);
        };
        let (oid, reason, words) = match defect {
            CertificateDefect::Repeated(oid) => {
                (oid, "repeated_extension", "occurs more than once")
            }
            CertificateDefect::Malformed(oid, words) => (oid, "malformed_extension", words),
            CertificateDefect::UnknownCritical(_) | CertificateDefect::EmptyIssuer => {
                anyhow::bail!("a configured root is not judged for this defect")
            }
        };
        let extension = crate::quoted::oid_in_words(&oid);
        let error = VerificationError::new(
            ErrorCode::CertificateChainInvalid,
            Stage::CertificateChain,
            format!("configured root extension {extension} {words}"),
        );
        let error = with_extension_defect(error, &root, reason, crate::quoted::oid(&oid))
            .about(leaf)
            .detail("required_eku", requirements.eku_oid.to_string());
        Ok(Some(requirements.lifetime_details(error)))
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
            issuer_names.insert(certificate.scope().openssl_subject_digest(certificate)?);
        }
        budget
            .trust
            .applicable_crls(&self.crls, |issuer| crl_may_apply(issuer, &issuer_names))
    }

    /// The accepted path's certificates as a result gives them: the leaf,
    /// each intermediate, which the SignedData carries, and the configured
    /// root, whose object every path of the verification that ends at it
    /// shares.
    fn path_certificates(
        leaf: &DecodedCertificate,
        path: &AcceptedPath,
        certificates: &[DecodedCertificate],
        roots: &cache::ReadRoots,
    ) -> Result<Vec<crate::x509::Certificate>> {
        let mut listed = Vec::with_capacity(path.intermediates.len() + 2);
        listed.push(leaf.object());
        for intermediate in &path.intermediates {
            let embedded = embedded_certificate(certificates, intermediate.as_ref())
                .context("the accepted path's intermediate is not an embedded certificate")?;
            listed.push(embedded.object());
        }
        // The first configured root the anchor stands for: equal
        // subject/key pairs may carry different anchor constraints. An
        // anchor that stands for none fails closed; the builder's never does
        // (`roots_are_tried_in_order_and_equal_ones_stand_together`).
        let root = match path.anchor_roots.first() {
            Some(index) => roots.object(*index)?,
            None => None,
        }
        .context("the accepted path's anchor stands for no configured root")?;
        listed.push(root);
        Ok(listed)
    }

    /// Every CRL the store holds, in its order, as a result gives them
    /// (CRL-065): each shares the store's own octets, and one the
    /// verification loaded is neither decoded nor hashed again.
    pub(crate) fn crl_objects(&self, trust: &TrustCache) -> Result<Vec<crate::x509::Crl>> {
        self.crls
            .iter()
            .map(|crl| match trust.loaded_crl(crl) {
                Some(loaded) => Ok(loaded.object(Arc::clone(crl))),
                None => {
                    #[cfg(test)]
                    crate::report::CRLS_DECODED.with(|decoded| decoded.set(decoded.get() + 1));
                    crate::x509::Crl::shared(Arc::clone(crl)).map_err(crate::compat_error)
                }
            })
            .collect()
    }
}

/// What [`TrustStore::verify`] gives when it accepts: the path it chose.
#[derive(Debug)]
pub(crate) struct Trusted {
    pub(crate) path: CertificatePath,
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

/// How many keys this thread's searches read as CRL signers' since the last
/// call, for the figures.
#[cfg(all(test, feature = "verify"))]
pub(crate) fn crl_signer_keys_read() -> usize {
    counts::crl_signer_work()[0]
}

/// How many candidates this thread's path searches read since the last call,
/// for the figures.
#[cfg(all(test, feature = "verify"))]
pub(crate) fn candidates_read() -> usize {
    rssig_path::READ.take()
}

/// How many CRLs this thread has matched with a certificate since the last
/// call, and how many certificates came to keep 1,000 answers of CRLs, for the
/// figures.
#[cfg(all(test, feature = "verify", feature = "path-differential"))]
pub(crate) fn crl_answers() -> [usize; 2] {
    counts::answer_work()
}

/// How many names of certificates' distribution points and issuerAltNames
/// this thread has read since the last call, for tests elsewhere.
#[cfg(all(test, feature = "verify"))]
pub(crate) fn point_names_read() -> usize {
    counts::certificate_scope_work().1
}

/// How many certificates this thread has hashed since the last call, for tests
/// elsewhere.
#[cfg(all(test, feature = "verify"))]
pub(crate) fn certificates_hashed() -> usize {
    counts::certificate_work()[1]
}

/// How many names this thread has prepared since the last call, for tests.
#[cfg(test)]
pub(crate) fn names_prepared() -> usize {
    names::PREPARED.with(core::cell::Cell::take)
}

/// The lifetime signing time, when `cert` was issued after it.
fn issued_after(cert: &DecodedCertificate, signed_at: Option<u64>) -> Option<u64> {
    signed_at.filter(|at| is_after(not_before(cert), *at))
}

/// The failure of a store without a configured root (PATH-001).
fn no_trust_anchors() -> VerificationError {
    VerificationError::new(
        ErrorCode::UntrustedRoot,
        Stage::CertificateChain,
        "no trust anchors configured",
    )
}
