use alloc::{
    boxed::Box,
    collections::BTreeSet,
    format,
    rc::Rc,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
/// What a verification reads of the roots and CRLs, once (LIMIT-T029).
mod cache;
/// The test-only CRL differential (CRL-T093): webpki beside rssig's CRL
/// reader on every CRL it reads.
#[cfg(feature = "crl-differential")]
mod crl_differential;
mod crl_reading;
#[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
mod crosscheck;
/// The test-only path differential (PATH-T028): webpki beside rssig's
/// builder on every search.
#[cfg(feature = "path-differential")]
pub(crate) mod differential;
mod error;
/// What a certificate's own extensions say of the CRLs that cover it, read
/// once (LIMIT-T018).
mod listed_points;
mod loading;
mod names;
mod path;
pub(crate) mod policy;
/// rssig's own CRL reader (CRL-T093), the one production uses.
mod rssig_crl;
/// rssig's own path builder (PATH-T028), the one production uses
/// (PATH-T029).
mod rssig_path;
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
    CertificateReport, CrlReport, DecidedWithoutNextUpdate, ErrorCode, FailureCrlReport, OidReport,
    RevocationMethod, RevocationReport, RevocationStatus, RevokedAfterSigning, Stage, TrustReport,
    VerificationError,
};
use crate::report::DecodedCertificate;
use crate::set_order::extension_value;
use crate::verify::budget::Budget;
use ::der::oid::AssociatedOid;
use ::der::{Decode, Encode};
use anyhow::{Context, Result};
pub(crate) use cache::TrustCache;
use core::cell::OnceCell;
use core::time::Duration;
use crl_reading::{CrlDefect, CrlReading, Unjudged};
use error::RevocationFailure;
pub use error::{TrustLoadError, TrustLoadErrorCode, TrustLoadErrorKind};
pub(crate) use listed_points::CertificateScope;
use listed_points::Coverage;
pub(crate) use loading::RefusedCrl;
#[cfg(feature = "retrieval")]
pub(crate) use loading::crl_issuers;
/// OpenSSL's name comparison: the path builder finds an issuer with it
/// (PATH-037), CRL-041 matches a CRL's issuer, and TSA-006 a timestamp's
/// `tsa` name.
pub(crate) use names::{CanonicalName, NameKey};
use names::{NameDigest, NameIndex, Sorted};
use path::{AcceptedPath, CandidatePath, Decisive, PathBuilder, PathRejection, SearchFailure};
pub(crate) use policy::PolicyInputs;
use policy::{PolicyCert, PolicyFailure};
#[cfg(test)]
pub(crate) use webpki_path::webpki_error;

/// For measurements elsewhere in the engine.
#[cfg(all(test, feature = "verify", feature = "path-differential"))]
pub(crate) use certificate_points_read_once::each_in_its_own_process;
/// What the test-only CRL differential compared (CRL-T093).
#[cfg(feature = "crl-differential")]
pub use crl_differential::Counts as CrlDifferentialCounts;
#[cfg(all(feature = "crl-differential", feature = "std"))]
pub(crate) use crl_differential::thread_counts as crl_differential_thread_counts;
#[cfg(feature = "crl-differential")]
pub(crate) use crl_differential::{compare_raw as compare_crls, counts as crl_differential_counts};
/// A CRL those certificates' issuers sign.
#[cfg(all(test, feature = "verify"))]
pub(crate) use crl_scopes_read_once::crl_under;
/// What the test-only revocation cross-check compared (CRL-T100).
#[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
pub(crate) use crosscheck::counts as crosscheck_counts;
#[cfg(all(feature = "revocation-crosscheck", debug_assertions, feature = "std"))]
pub(crate) use crosscheck::thread_counts as crosscheck_thread_counts;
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
use x509_cert::{
    Certificate,
    crl::RevokedCert,
    ext::pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier, name::GeneralName},
};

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
/// Microsoft lifetime signing, 1.3.6.1.4.1.311.10.3.13.
const LIFETIME_SIGNING: &[u8] = &[43, 6, 1, 4, 1, 130, 55, 10, 3, 13];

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
        Err(extension_defect_error(leaf, defect)
            .detail("certificate", CertificateReport::parse(leaf))
            .into())
    }
    /// Build and validate the signer's chain to a configured root, checking
    /// revocation per certificate on each candidate path when requested.
    pub(crate) fn verify(&self, request: ChainRequest<'_>, budget: &Budget) -> Result<TrustReport> {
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
    ) -> Result<TrustReport> {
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
        let leaf_report = leaf.report();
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
        // Test builds only: what rssig's check said of each candidate,
        // replayed to webpki below.
        #[cfg(feature = "path-differential")]
        let recording = differential::Recording::new(budget);
        let path = Builder::search(&signer, &anchors, &request, &|candidate| {
            #[cfg(feature = "path-differential")]
            return recording.checked(candidate, || evaluator.check(candidate));
            #[cfg(not(feature = "path-differential"))]
            evaluator.check(candidate)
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
        budget.crypto.check()?;
        budget.check_path()?;
        budget.hash_bytes.check()?;
        budget.decoded_bytes.check()?;
        let state = evaluator.state.into_inner();
        let path = path.map_err(|failure| {
            path_error(
                &failure,
                &state,
                &crls,
                &requirements,
                signing_time,
                &leaf_report,
            )
        })?;
        // rssig's per-certificate check above is the only revocation
        // decision. Issuers of one name with different keys on the accepted
        // path are rejected here when their CRLs cannot be told apart by key,
        // as OpenSSL and BoringSSL do (see `ambiguous_issuer_keys`).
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
                rejects,
            );
            if rejects {
                let error = VerificationError::new(
                    ErrorCode::CertificateChainInvalid,
                    Stage::CertificateChain,
                    "CRLs of two issuers with one name and different keys cannot be told \
                     apart: each must name its issuer's key in an authorityKeyIdentifier",
                )
                .detail("certificate", &*leaf_report)
                .detail("required_eku", requirements.eku_oid.to_string())
                .detail("reason", "ambiguous_issuer_keys");
                return Err(requirements.lifetime_details(error).into());
            }
            state.warn_ignored_listings(budget, eku == TIME_STAMPING);
        }
        Ok(TrustReport {
            validation_time: requirements.validation_time,
            lifetime_signing: requirements.lifetime_signing,
            chain: Self::chain_report(leaf_report, &path, certificates, &roots)?,
            required_eku: OidReport::new(&requirements.eku_oid),
            revocation: Self::revocation_report(
                revocation,
                state.decided_without_next_update(&crls),
                state.revoked_after_signing(&crls),
            ),
        })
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
    fn chain_report(
        leaf_report: Arc<CertificateReport>,
        path: &AcceptedPath,
        certificates: &[DecodedCertificate],
        roots: &cache::ReadRoots,
    ) -> Result<Vec<Arc<CertificateReport>>> {
        let mut chain = vec![leaf_report];
        for intermediate in &path.intermediates {
            let embedded = embedded_certificate(certificates, intermediate.as_ref())
                .context("the accepted path's intermediate is not an embedded certificate")?;
            chain.push(embedded.report());
        }
        // The first configured root the anchor stands for: equal
        // subject/key pairs may carry different anchor constraints. An
        // anchor that stands for none fails closed; the builder's never does
        // (`roots_are_tried_in_order_and_equal_ones_stand_together`).
        let root = match path.anchor_roots.first() {
            Some(index) => roots.report(*index)?,
            None => None,
        }
        .context("the accepted path's anchor stands for no configured root")?;
        // A root is a key and is not judged (PATH-011), but until
        // PATH-T010 a path to a root whose report could not be built
        // failed here. Accepting it is the owner's call (PATH-T016), so
        // the rejection stays.
        // It is untyped, as the report failure was, so each caller
        // still gives it its own code and stage.
        if let Some(undecoded) = root.undecoded_extensions.first() {
            anyhow::bail!(
                "configured root extension {} cannot be decoded for its report",
                undecoded.oid
            );
        }
        chain.push(root);
        Ok(chain)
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
            .map(|crl| match trust.loaded_crl(crl) {
                Some(loaded) => Ok(loaded.report()),
                None => CrlReport::parse(crl),
            })
            .collect()
    }
}

/// Whether [`TrustStore::verify`] rejects `leaf` before building any path,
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
/// as PATH-014, PATH-013 and PATH-006 reject it in `check_signer`.
pub(crate) fn fails_before_any_path(
    leaf: &Certificate,
    signing_time: Option<SigningTime<'_>>,
) -> bool {
    use x509_cert::ext::pkix::ExtendedKeyUsage;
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
/// path's `invalid_eku` has: the signer's report as `details.certificate` and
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
            .detail("certificate", CertificateReport::parse(leaf))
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
fn lists_lifetime_signing(usage: &x509_cert::ext::pkix::ExtendedKeyUsage) -> bool {
    usage.0.iter().any(|id| id.as_bytes() == LIFETIME_SIGNING)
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
    pub(crate) fn of(timestamp: &'a crate::domain::TimestampReport) -> Self {
        Self {
            seconds: timestamp.signing_time,
            fraction: timestamp.fractional_seconds.as_deref(),
        }
    }

    /// The whole second of a fractional time: a certificate whose notAfter
    /// is at or before it has expired by the signing time.
    fn fractional(self) -> Option<u64> {
        self.fraction.map(|_| self.seconds)
    }
}

/// The signer's own key usage and EKU, and the times its chain is judged at.
struct SignerRequirements {
    eku_oid: ::der::asn1::ObjectIdentifier,
    /// Whether the signer has the Microsoft lifetime-signing EKU.
    lifetime_signing: bool,
    /// Whether the signer carries no extKeyUsage and its format accepts it
    /// on a path free of EKUs (PATH-007, [`AbsentEku::EkuFreeChain`]).
    eku_free: bool,
    /// The time the builder validates the path at.
    validation_time: u64,
    /// The signing time, only for a lifetime-signing signer.
    lifetime_signed_at: Option<u64>,
    now: u64,
}

impl SignerRequirements {
    fn check(
        leaf: &DecodedCertificate,
        eku: &'static [u8],
        critical_tsa_eku: bool,
        absent_eku: AbsentEku,
        signing_time: Option<u64>,
        now: u64,
    ) -> Result<Self> {
        use x509_cert::ext::pkix::ExtendedKeyUsage;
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
                .detail("certificate", CertificateReport::parse(leaf))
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
        let validation_time = match signing_time {
            Some(at) if !lifetime_signing => at,
            _ => now,
        };
        Ok(Self {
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
            .detail("certificate", CertificateReport::parse(leaf))
            .into());
        }
        Ok(())
    }

    /// TIME-013: what a failed path search's errors, and the CRL-008
    /// rejection after it, add for a lifetime signer.
    fn lifetime_details(&self, mut error: VerificationError) -> VerificationError {
        if self.lifetime_signing {
            error = error.detail("lifetime_signing", true);
        }
        if let Some(at) = self.lifetime_signed_at {
            error = error.detail("signing_time", at);
        }
        error
    }

    /// `cert` was issued after the lifetime signing time `at`.
    fn not_valid_at_signing(&self, cert: &DecodedCertificate, at: u64) -> VerificationError {
        VerificationError::new(
            ErrorCode::CertificateNotYetValid,
            Stage::CertificateChain,
            "lifetime-signing certificate was not valid at the signing time",
        )
        .detail("lifetime_signing", true)
        .detail("signing_time", at)
        .detail("validation_time", self.now)
        .detail("not_before", not_before(cert).as_secs())
        .detail("required_eku", self.eku_oid.to_string())
        .detail("certificate", CertificateReport::parse(cert))
    }
}

/// What rssig's check recorded across every candidate path the builder
/// offered it. Why each candidate was rejected is the builder's to return
/// (`SearchFailure::rejections`).
#[derive(Default)]
struct PathState {
    /// CRL signature results by (CRL, issuer key), shared by every candidate
    /// path and charged to the work budget once each.
    signatures: SignatureCache,
    /// Per candidate path: the revocation outcomes it produced.
    outcomes: Vec<CertificateEvidence>,
    /// The CRLs chosen for the last path whose revocation passed.
    chosen: Vec<ChosenCrl>,
    paths_evaluated: usize,
    /// The last path whose revocation passed: the accepted one on success.
    accepted_path: Option<usize>,
}

impl PathState {
    /// Each certificate on the accepted path whose status a CRL without
    /// nextUpdate decided, in path order, with that CRL (CRL-002, CRL-T098):
    /// such a CRL is current however old it is, so the report says where the
    /// result relied on one.
    fn decided_without_next_update(&self, crls: &[LoadedCrl]) -> Vec<DecidedWithoutNextUpdate> {
        self.outcomes
            .iter()
            .filter(|o| Some(o.path) == self.accepted_path)
            .filter_map(|o| match o.outcome {
                Outcome::Good(index) if crls[index].tbs.next_update.is_none() => {
                    Some(DecidedWithoutNextUpdate {
                        certificate_sha256: o.sha256.clone(),
                        crl_sha256: crls[index].sha256().into(),
                    })
                }
                _ => None,
            })
            .collect()
    }

    /// Each certificate on the accepted path, the timestamped signer or the
    /// TSA only, whose listing TIME-015 (TIME-017) discounted, with that CRL
    /// (TIME-016).
    fn revoked_after_signing(&self, crls: &[LoadedCrl]) -> Vec<RevokedAfterSigning> {
        self.outcomes
            .iter()
            .filter(|o| Some(o.path) == self.accepted_path)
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

    /// Once, for the accepted path only: a listing that did not count, or
    /// that removeFromCRL released, is never dropped silently. `tsa` says
    /// whether the path is a TSA's, whose time is its token's (TIME-017).
    fn warn_ignored_listings(&self, budget: &Budget, tsa: bool) {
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
        for evidence in self
            .outcomes
            .iter()
            .filter(|o| Some(o.path) == self.accepted_path)
        {
            if evidence.released {
                budget.log.warn(
                    Stage::Revocation,
                    format_args!(
                        "certificate {} is listed only with reasonCode removeFromCRL by the \
                         only usable CRL (byte-identical copies count as one), which \
                         releases it; not revoked",
                        evidence.sha256
                    ),
                );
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
                budget.log.warn(
                    Stage::Revocation,
                    format_args!(
                        "certificate {} is listed by {} authenticated CRL(s) that do not \
                         decide (not current, superseded or out of scope); not counted",
                        evidence.sha256, evidence.ignored_listings
                    ),
                );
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
fn builder_candidates(certificates: &[DecodedCertificate]) -> Result<Vec<CertificateDer<'_>>> {
    let mut seen = alloc::collections::BTreeSet::new();
    let mut candidates = Vec::with_capacity(certificates.len());
    for certificate in certificates {
        if seen.insert(certificate.scope().reencoded(certificate)?) {
            candidates.push(CertificateDer::from(certificate.der()));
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
fn embedded_certificate<'e>(
    embedded: &'e [DecodedCertificate],
    held: &[u8],
) -> Option<&'e DecodedCertificate> {
    embedded
        .iter()
        .find(|certificate| core::ptr::eq(certificate.der(), held))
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
/// each path established is kept in `state` for the final report or error.
struct PathEvaluator<'a, 'b> {
    signer: &'a DecodedCertificate,
    /// The embedded certificates, which the builder reads as the file holds
    /// them (PATH-032): a path's intermediates are found among them by
    /// those bytes, to be reported from them (PATH-031).
    embedded: &'a [DecodedCertificate],
    /// Whether the signer carries no extKeyUsage under PATH-007's
    /// Authenticode rule, so a path is accepted only when no other
    /// certificate on it, the configured root included, carries one. Set
    /// only for an Authenticode signer (`AbsentEku`), which reads no usage:
    /// RDP's signers are always `false`.
    eku_free: bool,
    /// For each configured root, by index in configuration order, a root of
    /// its key that carries an extKeyUsage
    /// (`roots_with_eku`); empty unless `eku_free`.
    roots_with_eku: &'a [Option<DecodedCertificate>],
    /// Every configured root, decoded, by index in configuration order;
    /// empty without revocation.
    anchor_certificates: &'a [DecodedCertificate],
    /// Whether each configured root permits cRLSign, read once per
    /// verification; empty without revocation (CRL-015, CRL-053).
    anchor_crl_sign: &'a [RootCrlSign],
    crls: &'a [LoadedCrl],
    /// Bodies a source returned that did not load (CRL-061).
    refused: loading::RefusedCrls<'a>,
    now: u64,
    revocation: bool,
    lifetime_signed_at: Option<u64>,
    /// The signing time of a timestamped signer, or a TSA's token's time:
    /// its own certificate's listings dated after it may not revoke
    /// (TIME-015, TIME-017).
    signer_signed_at: Option<SignedAt>,
    /// The whole second of a fractional signing time.
    fractional_at: Option<u64>,
    /// The policy inputs (PATH-027).
    policy_inputs: &'a PolicyInputs<'a>,
    /// The policy steps this search's candidate paths have taken: once it
    /// reaches `policy::MAX_POLICY_VISITS` (a tree that ran out overshoots
    /// it), every later path whose policy processing takes a step fails
    /// (PATH-029).
    policy_steps: core::cell::Cell<usize>,
    budget: &'a Budget<'b>,
    state: core::cell::RefCell<PathState>,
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
            refused: _,
            now: _,
            revocation: _,
            lifetime_signed_at: _,
            signer_signed_at: _,
            fractional_at: _,
            policy_inputs: _,
            policy_steps: _,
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
    fn check(&self, path: &CandidatePath<'_>) -> core::result::Result<(), PathRejection> {
        let path_certificates = self.path_certificates(path)?;
        // PATH-013, PATH-014 and PATH-006: the builder has linked this path
        // to a configured root, so an intermediate that repeats an extension,
        // whose extension does not decode, or that has a critical extension
        // rssig does not process, is what rejects it. The signer was judged
        // before any path was built.
        for cert in &path_certificates[1..] {
            charge_extensions(cert, self.budget).map_err(|_| PathRejection::Unreadable)?;
        }
        if let Some((cert, defect)) = path_certificates[1..]
            .iter()
            .find_map(|cert| Some((cert, cert.scope().defect(cert)?)))
        {
            self.budget.log.debug(
                Stage::CertificateChain,
                format_args!(
                    "candidate path rejected: intermediate {:?} {}",
                    crate::report::name_display(&cert.tbs_certificate.subject),
                    match defect {
                        ExtensionDefect::Repeated(oid) =>
                            format!("repeats extension {}", crate::oid::dotted(&oid)),
                        ExtensionDefect::Malformed(oid, words) =>
                            format!("has extension {} that {words}", crate::oid::dotted(&oid)),
                        ExtensionDefect::UnknownCritical(oid) => format!(
                            "has critical extension {} that rssig does not process",
                            crate::oid::dotted(&oid)
                        ),
                    }
                ),
            );
            return Err(PathRejection::ExtensionDefect(
                Box::new(cert.clone()),
                defect,
            ));
        }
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
        let other_failure = path_check_failure(
            &path_certificates,
            self.lifetime_signed_at,
            self.fractional_at,
            self.policy_inputs,
            &self.policy_steps,
            self.budget,
        )?;
        if self.revocation {
            self.check_revocation(path, &path_certificates, other_failure.is_none())?;
        }
        match other_failure {
            None => Ok(()),
            Some(PathCheckFailure::IssuedAfterSigning(cert, at)) => {
                Err(PathRejection::IssuedAfterSigning {
                    certificate: Box::new(cert.clone()),
                    at,
                })
            }
            Some(PathCheckFailure::ExpiredAtFraction(cert, at)) => {
                self.budget.log.debug(
                    Stage::CertificateChain,
                    format_args!(
                        "candidate path rejected: {:?} expires at {}, within the second \
                         of the fractional signing time",
                        crate::report::name_display(&cert.tbs_certificate.subject),
                        not_after(cert).as_secs()
                    ),
                );
                // TIME-005: the builder accepted this path at the whole
                // second. Rejecting it here lets the builder try another
                // issuer of the same name and key.
                Err(PathRejection::ExpiredAtFraction {
                    certificate: Box::new(cert.clone()),
                    at,
                })
            }
            Some(PathCheckFailure::LacksCertSign) => Err(PathRejection::LacksCertSign),
            Some(PathCheckFailure::Policy(failure, at)) => {
                let rejection = policy_rejection(&path_certificates, failure, at);
                self.budget.log.debug(
                    Stage::CertificateChain,
                    format_args!(
                        "candidate path rejected: certificate policies: {}",
                        PolicyRejected(failure, at.map(|at| &path_certificates[at]))
                    ),
                );
                Err(rejection)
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

    /// The signer and the path's intermediates, decoded under the budget:
    /// each intermediate is the embedded certificate the builder read it
    /// from, with the bytes it was decoded from (PATH-031).
    fn path_certificates(
        &self,
        path: &CandidatePath<'_>,
    ) -> core::result::Result<Vec<DecodedCertificate>, PathRejection> {
        let mut path_certificates = vec![self.signer.clone()];
        for intermediate in &path.intermediates {
            for _ in 0..8 {
                self.budget
                    .decoded_bytes
                    .charge(intermediate.as_ref().len())
                    .map_err(|_| PathRejection::Unreadable)?;
            }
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
    fn anchor_key(&self, anchor_roots: &[usize]) -> core::result::Result<IssuerKey, PathRejection> {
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
        // Each certificate's issuer on this path: the next certificate, or
        // the configured root behind the anchor.
        let anchor_key = self.anchor_key(&path.anchor_roots)?;
        let path_index = {
            let mut state = self.state.borrow_mut();
            state.paths_evaluated += 1;
            state.paths_evaluated - 1
        };
        let mut path_chosen = Vec::new();
        let mut rejected = None;
        for (depth, cert) in path_certificates.iter().enumerate() {
            let issuer = match path_certificates.get(depth + 1) {
                Some(next) => IssuerKey::of(next, false).map_err(|_| PathRejection::Unreadable)?,
                None => anchor_key.clone(),
            };
            let position = if depth == 0 {
                Position::Signer {
                    signed_at: self.signer_signed_at,
                }
            } else {
                Position::Ca
            };
            let mut evidence = evaluate_crls(
                cert,
                position,
                &issuer,
                self.crls,
                self.refused,
                self.now,
                &mut |index, crl: &LoadedCrl| self.crl_signature(index, crl, &issuer),
            )
            .ok_or(PathRejection::Unreadable)?;
            evidence.path = path_index;
            evidence.path_viable = path_viable;
            match &evidence.outcome {
                Outcome::Good(index) => {
                    let names_issuer = names_issuer_key(&self.crls[*index], &issuer);
                    path_chosen.push(ChosenCrl {
                        index: *index,
                        names_issuer,
                        issuer_spki: issuer.spki.clone(),
                        // Not empty: `evaluate_crls` judged by it.
                        issuer_name: (**cert.scope().issuer(cert)).clone(),
                    });
                }
                Outcome::Revoked(_) => rejected = Some(PathRejection::Revoked),
                Outcome::Missing(_) => {
                    rejected.get_or_insert(PathRejection::RevocationUnknown);
                }
            }
            self.state.borrow_mut().outcomes.push(evidence);
        }
        if let Some(error) = rejected {
            return Err(error);
        }
        let mut state = self.state.borrow_mut();
        state.chosen = path_chosen;
        state.accepted_path = Some(path_index);
        Ok(())
    }

    /// Whether `crl` is signed by `issuer`, cached by (CRL, issuer key) for
    /// the search, which charges `crypto_operations` once for each pair it
    /// asks about, and answered by the verification's own result for the
    /// pair once one search has checked it (`CrlContent::signed_under`,
    /// LIMIT-T038). A charge the budget refuses is kept for this search
    /// alone and never reaches the verification's results.
    fn crl_signature(&self, index: usize, crl: &LoadedCrl, issuer: &IssuerKey) -> SignatureCheck {
        let mut state = self.state.borrow_mut();
        let checks = state.signatures.entry(index).or_default();
        if let Some(check) = checks.get(issuer.spki.as_slice()) {
            return *check;
        }
        let check = (|| {
            // Over budget: no verification, and the exhausted counter ends
            // the run after path building.
            self.budget.crypto.charge(1).map_err(|_| ())?;
            // An identifier the path builder's algorithm adapter
            // (`crypto::ALGORITHMS`) rejects is unsupported, whatever its OID.
            if !crl.algorithm_accepted {
                return Ok(None);
            }
            Ok(crl.signed_under(&issuer.spki))
        })();
        checks.insert(issuer.spki.clone(), check);
        check
    }
}

/// Rank a search's failure, with what rssig's check recorded, into the
/// reported verification error. The builder's ranking chose
/// `failure.decisive`; rssig's rules below may replace it.
fn path_error(
    failure: &SearchFailure,
    state: &PathState,
    crls: &[LoadedCrl],
    requirements: &SignerRequirements,
    signing_time: Option<SigningTime<'_>>,
    leaf_report: &CertificateReport,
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
        completable_path(&state.outcomes)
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
        && not_before(rejected).as_secs() == not_before(cert).as_secs()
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
        .detail("certificate", CertificateReport::parse(cert))
        .detail("validation_time", seconds)
        .detail("fractional_seconds", fraction);
    }
    let revocation_error = if revocation_rejected || revoked_elsewhere {
        revocation_failure(&state.outcomes)
    } else {
        viable
    };
    let lacks_cert_sign = failure
        .rejections
        .iter()
        .any(|r| matches!(r, PathRejection::LacksCertSign));
    let mut error = if let Some(mut error) = revocation_error {
        report_crls(&mut error, crls);
        error
    } else if lacks_cert_sign && failure.decisive == Decisive::UnknownIssuer {
        // PATH-035: some path was rejected for a CA without keyCertSign,
        // and no candidate failed for a reason the builder ranks. Asked of
        // every rejected path, not per path (PATH-T007).
        VerificationError::new(
            ErrorCode::InvalidKeyUsage,
            Stage::CertificateChain,
            "intermediate certificate KeyUsage lacks keyCertSign",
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
    } else if let Some(PathRejection::ExtensionDefect(cert, defect)) = decisive {
        // rssig's check rejected a path through an intermediate that repeats
        // an extension (PATH-014), whose extension does not decode
        // (PATH-013) or that has a critical extension rssig does not process
        // (PATH-006).
        extension_defect_error(cert, *defect)
    } else {
        failure.report.clone()
    };
    error = error
        .detail("certificate", leaf_report)
        .detail("required_eku", requirements.eku_oid.to_string());
    requirements.lifetime_details(error)
}

/// CRL signature results by (CRL index, issuer SPKI): `Ok(None)` when the
/// algorithm is unsupported, `Err` when the work budget is spent.
type SignatureCheck = core::result::Result<Option<bool>, ()>;
/// Keyed by CRL index, then issuer SPKI, so a hit borrows the SPKI and copies
/// nothing.
type SignatureCache =
    alloc::collections::BTreeMap<usize, alloc::collections::BTreeMap<Vec<u8>, SignatureCheck>>;

/// A supplied or retrieved CRL, decoded once per verification
/// (`TrustCache`): a clone shares what was decoded.
#[derive(Clone)]
struct LoadedCrl(Rc<CrlContent>);

impl core::ops::Deref for LoadedCrl {
    type Target = CrlContent;

    fn deref(&self) -> &CrlContent {
        &self.0
    }
}

/// For a test that sets a field of a CRL it alone holds.
#[cfg(test)]
impl core::ops::DerefMut for LoadedCrl {
    fn deref_mut(&mut self) -> &mut CrlContent {
        Rc::get_mut(&mut self.0).expect("a CRL a test changes is not shared")
    }
}

/// The entries a CRL holds for one serial as a failure names them (CRL-065).
struct FailureListing {
    /// The first `report::FAILURE_CRL_ENTRIES`.
    entries: Vec<crate::domain::RevokedCertificateReport>,
    /// How many more there are.
    omitted: usize,
}

/// What a [`LoadedCrl`] holds.
struct CrlContent {
    bytes: Vec<u8>,
    tbs: x509_cert::crl::TbsCertList,
    /// The original tbsCertList bytes, never a re-encoding.
    signed: Vec<u8>,
    algorithm: ::der::asn1::ObjectIdentifier,
    /// Whether the complete signature AlgorithmIdentifier is one the webpki
    /// algorithm adapter accepts.
    algorithm_accepted: bool,
    signature: ::der::asn1::BitString,
    /// The issuer, prepared once for comparison (CRL-041).
    issuer: CanonicalName,
    /// The authorityKeyIdentifier keyIdentifier; `Err` when malformed.
    authority_key: core::result::Result<Option<Vec<u8>>, ()>,
    /// The authorityKeyIdentifier's authorityCertIssuer (its directoryNames)
    /// and authorityCertSerialNumber, when well formed.
    authority_cert: Option<AuthorityCert>,
    /// The entries of `tbs` by serial number, sorted by the first lookup: a
    /// CRL no certificate is looked up in is never sorted (LIMIT-T041).
    entries: OnceCell<EntryIndex>,
    /// What the rules read of the entries of each serial looked up and
    /// listed, by the place of its first entry in the index: made at the
    /// first lookup that asks for it, so a serial listed many times is read
    /// whole once for a verification (LIMIT-T044).
    listings: core::cell::RefCell<alloc::collections::BTreeMap<usize, Listing>>,
    /// The SHA-256 of `bytes` in hex, by which a result names the CRL
    /// (CRL-065), computed the first time one does. It depends on `bytes`
    /// alone, which nothing changes, and cannot fail (LIMIT-T044). OpenSSL
    /// 3a3f1356 keeps a CRL's fingerprint likewise, made when it decodes the
    /// CRL (`crypto/x509/x_crl.c:248-251`).
    sha256: OnceCell<String>,
    /// What the rules read of the CRL's extensions, but for its
    /// authorityKeyIdentifier, made the first time a rule asks (LIMIT-T046).
    /// That its issuingDistributionPoint cannot be read is part of it, so
    /// each judgement finds the same.
    scope: OnceCell<CrlScope>,
    /// How `bytes` compares with those of each CRL it was compared with, by
    /// the address of that CRL's content: two CRLs are compared once for a
    /// verification (LIMIT-T046). The `Weak` keeps the address from standing
    /// for another CRL, and the CRL from being changed.
    orders: core::cell::RefCell<alloc::collections::BTreeMap<usize, ComparedCrl>>,
    /// The CRL as a failure names it (CRL-065), made for the first that does:
    /// it holds the digest of a large extension or issuer, so a file's other
    /// failures do not hash the CRL's extensions again (LIMIT-T045).
    failure_report: OnceCell<FailureCrlReport>,
    /// The entries of a serial as a failure names them (CRL-065), by the
    /// place of its first entry in the index: made for the first failure that
    /// names them, as they hold the digests of large values too, each of
    /// which may be nearly as long as the CRL (LIMIT-T045).
    failure_listings: core::cell::RefCell<alloc::collections::BTreeMap<usize, Rc<FailureListing>>>,
    /// The CRL reader's verdict (`rssig_crl::read`), apart from a missing
    /// nextUpdate. It is not used to check revocation; its defects name the
    /// CRL features rssig does not support (delta, indirect, unknown
    /// critical extensions), reported as `invalid_crl`.
    reading: CrlReading,
    /// What [`signed_by`] said of this CRL under each issuer key it was
    /// checked under, by the key's SubjectPublicKeyInfo DER: the outcome
    /// depends on the key and on this CRL alone, which is decoded once per
    /// verification (`TrustCache`), so a verification checks each pair once
    /// however many path searches ask (LIMIT-T038).
    signatures: core::cell::RefCell<alloc::collections::BTreeMap<Vec<u8>, Option<bool>>>,
    /// The digest of `signed` under each digest algorithm, by
    /// [`crate::crypto::Hash::index`], computed the first time a check needs
    /// it: a check under another key verifies over it (LIMIT-T038, as
    /// `cms::Content` keeps a signed content's, LIMIT-T028).
    digests: core::cell::RefCell<[Option<Vec<u8>>; 4]>,
}

/// The issuingDistributionPoint CRL extension (RFC 5280 section 5.2.5). Named
/// here because x509-cert 0.2 gives the type another OID.
const ISSUING_DISTRIBUTION_POINT: ::der::asn1::ObjectIdentifier =
    ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28");

/// The cRLNumber CRL extension (RFC 5280 section 5.2.3).
const CRL_NUMBER: ::der::asn1::ObjectIdentifier =
    ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.20");

/// CRL-052 test inputs: marks the CRL's one cRLNumber critical. Shared by the
/// unit tests and the fixture generator so both build the same shape.
#[cfg(test)]
pub(crate) fn mark_crl_number_critical(tbs: &mut x509_cert::crl::TbsCertList) {
    let extensions = tbs.crl_extensions.as_mut().unwrap();
    assert_eq!(
        extensions
            .iter()
            .filter(|e| e.extn_id == CRL_NUMBER)
            .count(),
        1
    );
    for extension in extensions.iter_mut().filter(|e| e.extn_id == CRL_NUMBER) {
        extension.critical = true;
    }
}

/// Why a CRL is rejected apart from a missing nextUpdate.
enum Rejection<'a> {
    /// The CRL reader's own rejection (`rssig_crl.rs`).
    Reader(&'a CrlDefect),
    /// A CRL without nextUpdate that could not be judged, so the reader was
    /// not asked (`CrlReading::NotJudged`), and why.
    NotJudged(Unjudged),
    /// CRL-052: a cRLNumber marked critical, which the reader admits.
    CriticalCrlNumber,
}

/// A CRL's entries by serial number (LIMIT-T041), so that a certificate's are
/// found without reading the others however many paths and searches ask.
///
/// OpenSSL 3a3f1356 does the same: the first lookup sorts the CRL's entries by
/// serial, and each one searches them by halves and walks the serial's entries
/// from the first (`crypto/x509/x_crl.c:411-416`, `X509_REVOKED_cmp`, and
/// `:521-559`, `def_crl_lookup`). Bouncy Castle e03fee0b reads the entries in
/// the CRL's order up to the serial's first
/// (`prov/src/main/java/org/bouncycastle/jcajce/provider/asymmetric/x509/X509CRLImpl.java:327-344`,
/// `getRevokedCertificate`). Both then judge one entry; rssig judges every one
/// the CRL holds for the serial (CRL-016, TIME-015), so the index keeps them
/// all, in the CRL's order, and what the rules read of them is kept
/// (`Listing`).
struct EntryIndex {
    /// The position in the CRL of each entry, by the entry's serial and then
    /// by position. Serials compare by the octets of their INTEGER, which
    /// decoding holds to the one DER encoding of their value.
    by_serial: Vec<usize>,
    /// Whether any entry of the CRL, whatever its serial, has a critical
    /// extension (`lists_releasing`, `listed_after_signing`).
    critical_extension: bool,
}

impl EntryIndex {
    fn of(entries: &[RevokedCert]) -> Self {
        #[cfg(test)]
        counts::add(&counts::CRL_ENTRIES_INDEXED, entries.len());
        let mut by_serial: Vec<usize> = (0..entries.len()).collect();
        // A stable sort: entries of one serial stay in the CRL's order.
        by_serial.sort_by(|&a, &b| {
            let serial = |at: usize| entries[at].serial_number.as_bytes();
            serial(a).cmp(serial(b))
        });
        Self {
            by_serial,
            critical_extension: entries.iter().any(|entry| {
                entry
                    .crl_entry_extensions
                    .iter()
                    .flatten()
                    .any(|extension| extension.critical)
            }),
        }
    }
}

/// What the rules read of all the entries a CRL holds for one serial, whatever
/// the time they are asked for (LIMIT-T044): it depends on the CRL alone, so
/// it is made once for a verification.
#[derive(Clone, Copy)]
struct Listing {
    /// Whether every entry carries reasonCode removeFromCRL
    /// (`lists_releasing`, CRL-016).
    releases: bool,
    /// What `listed_after_signing` compares with a signing time; `None` when
    /// some entry revokes whatever that time is.
    dated: Option<DatedListing>,
}

/// Entries for one serial, each with a reason that is read by date
/// (`DatedRevocationReason`) and dates it can be read by (TIME-015, TIME-017).
#[derive(Clone, Copy)]
struct DatedListing {
    /// The first entry, in the CRL's order.
    first: DiscountedEntry,
    /// The earliest revocationDate or invalidityDate of any entry: every date
    /// is after a time exactly when this one is.
    earliest: u64,
    /// Whether every entry's reason is discounted for a timestamped signer.
    signer: bool,
    /// Whether every entry's reason is discounted for a TSA.
    tsa: bool,
}

impl DatedListing {
    /// What `entries`, in a CRL issued at `issued`, say; `None` when there is
    /// none, or one revokes whatever the signing time.
    fn of<'a>(entries: impl Iterator<Item = &'a RevokedCert>, issued: u64) -> Option<Self> {
        let mut read: Option<Self> = None;
        for entry in entries {
            let entry = DiscountedEntry::read(entry, issued)?;
            let reason = crate::domain::DatedRevocationReason::of(entry.reason)?;
            let held = read.get_or_insert(Self {
                first: entry,
                earliest: u64::MAX,
                signer: true,
                tsa: true,
            });
            held.earliest = held
                .earliest
                .min(entry.revoked_at)
                .min(entry.invalid_at.unwrap_or(u64::MAX));
            held.signer &= reason.discounted(false);
            held.tsa &= reason.discounted(true);
        }
        read
    }
}

/// Another CRL, and how a CRL's bytes compare with its.
type ComparedCrl = (alloc::rc::Weak<CrlContent>, core::cmp::Ordering);

/// What the rules read of a CRL's extensions to say which certificates it
/// covers and whether CRL-052 rejects it (LIMIT-T046). It depends on the CRL
/// alone. OpenSSL 3a3f1356 likewise decodes the issuingDistributionPoint once,
/// with the CRL (`crypto/x509/x_crl.c:252`), refuses a CRL whose point does
/// not decode (`:253-257`), and keeps its flags and its issuer-relative name
/// expanded (`setup_idp`, `:258-260` and `:347-394`). Bouncy Castle
/// e03fee0b decodes it for each certificate it judges
/// (`prov/src/main/java/org/bouncycastle/jce/provider/RFC3280CertPathUtilities.java:105-114`,
/// `processCRLB2`).
struct CrlScope {
    /// The first issuingDistributionPoint; the reader rejects a CRL that has
    /// two (CRL-060).
    point: IssuingPoint,
    /// Whether any issuingDistributionPoint carries a `[0]`
    /// distributionPoint, or is no SEQUENCE that could say so.
    names_point: bool,
    /// CRL-052: whether a cRLNumber is marked critical, which RFC 5280
    /// section 5.2.3 forbids. The reader reads the number whatever the flag;
    /// OpenSSL and Bouncy Castle find an unhandled critical extension.
    critical_number: bool,
}

/// A CRL's issuingDistributionPoint, as `authority_for` and
/// `listing_in_scope` read it.
enum IssuingPoint {
    /// The CRL has none.
    Absent,
    /// It does not decode.
    Unreadable,
    Read {
        only_user_certs: bool,
        only_ca_certs: bool,
        /// The names of its distributionPoint, if it has one.
        named: Option<IssuingNames>,
    },
}

/// The names of an issuingDistributionPoint's distributionPoint.
struct IssuingNames {
    /// Whether they are a fullName, not a nameRelativeToCRLIssuer.
    full: bool,
    names: ScopeNames,
}

impl CrlScope {
    /// What the extensions of `tbs`, a CRL of `issuer`, say.
    fn of(tbs: &x509_cert::crl::TbsCertList, issuer: &CanonicalName) -> Self {
        let mut scope = Self {
            point: IssuingPoint::Absent,
            names_point: false,
            critical_number: false,
        };
        for extension in tbs.crl_extensions.iter().flatten() {
            #[cfg(test)]
            counts::add(&counts::CRL_EXTENSIONS_READ, 1);
            if extension.extn_id == CRL_NUMBER {
                scope.critical_number |= extension.critical;
            } else if extension.extn_id == ISSUING_DISTRIBUTION_POINT {
                let value = extension.extn_value.as_bytes();
                scope.names_point |= crate::der::one(value, 0x30)
                    .and_then(|point| point.children())
                    .map_or(true, |fields| fields.iter().any(|field| field.tag == 0xa0));
                if matches!(scope.point, IssuingPoint::Absent) {
                    scope.point = IssuingPoint::of(value, issuer);
                }
            }
        }
        scope
    }
}

impl IssuingPoint {
    fn of(value: &[u8], issuer: &CanonicalName) -> Self {
        use x509_cert::ext::pkix::{
            crl::dp::IssuingDistributionPoint, name::DistributionPointName,
        };
        #[cfg(test)]
        counts::add(&counts::CRL_POINTS_READ, 1);
        let Ok(point) = extension_value::<IssuingDistributionPoint>(value) else {
            return Self::Unreadable;
        };
        let named = point.distribution_point.map(|name| IssuingNames {
            full: matches!(name, DistributionPointName::FullName(_)),
            names: point_names(&name, issuer.der()).into_iter().collect(),
        });
        #[cfg(test)]
        counts::add(
            &counts::CRL_NAMES_READ,
            named.as_ref().map_or(0, |named| named.names.len()),
        );
        Self::Read {
            only_user_certs: point.only_contains_user_certs,
            only_ca_certs: point.only_contains_ca_certs,
            named,
        }
    }
}

impl CrlContent {
    /// What the rules read of the CRL's extensions, read the first time.
    fn scope(&self) -> &CrlScope {
        self.scope
            .get_or_init(|| CrlScope::of(&self.tbs, &self.issuer))
    }

    /// The SHA-256 of the CRL's DER, in hex.
    fn sha256(&self) -> &str {
        self.sha256.get_or_init(|| {
            #[cfg(test)]
            counts::add(&counts::CRL_HASHES, 1);
            crate::domain::hex(&crate::crypto::Hash::Sha256.digest(&self.bytes))
        })
    }

    /// The CRL's report in a result's `crls` (CRL-065), from its loaded form: `load` decoded
    /// `bytes` with the reader `CrlReport::parse` uses and holds what that
    /// gave, not the copy with a stand-in nextUpdate that `rssig_crl::read`
    /// judges and drops, so it is the report of the CRL's own bytes.
    fn report(&self) -> CrlReport {
        CrlReport::of(&self.tbs, &self.algorithm, self.sha256().into())
    }

    /// The CRL as a failure names it (CRL-065): [`Self::report`], bounded
    /// whatever the CRL holds. The issuer's length and digest are of its
    /// bytes in the CRL.
    fn failure_report(&self) -> &FailureCrlReport {
        self.failure_report.get_or_init(|| {
            #[cfg(test)]
            counts::add(&counts::CRL_FAILURE_REPORTS, 1);
            // `load` read the same fields, so a loaded CRL always has an
            // issuer there: the re-encoding is never reached, and stands in
            // so that this cannot panic.
            let issuer = crate::der::tbs_issuer(&self.bytes, 0x02, 1);
            FailureCrlReport::of(
                &self.tbs,
                &self.algorithm,
                self.sha256().into(),
                issuer.unwrap_or(self.issuer.der()),
            )
        })
    }

    /// The CRL's entries in its order, and their index, made by the first
    /// lookup.
    fn indexed_entries(&self) -> (&[RevokedCert], &EntryIndex) {
        let entries = self.tbs.revoked_certificates.as_deref().unwrap_or_default();
        (
            entries,
            self.entries.get_or_init(|| EntryIndex::of(entries)),
        )
    }

    /// The serial of `entry`, counted in tests as an entry read.
    fn serial_of(entry: &RevokedCert) -> &[u8] {
        #[cfg(test)]
        counts::add(&counts::CRL_ENTRIES_READ, 1);
        entry.serial_number.as_bytes()
    }

    /// The place in the index of the first entry the CRL holds for `serial`,
    /// if it holds one.
    fn place_of(&self, serial: &[u8]) -> Option<usize> {
        let (entries, index) = self.indexed_entries();
        let place = index
            .by_serial
            .partition_point(|&at| Self::serial_of(&entries[at]) < serial);
        let &at = index.by_serial.get(place)?;
        (Self::serial_of(&entries[at]) == serial).then_some(place)
    }

    /// The entry at `place` in the index and every later one of its serial,
    /// in the CRL's order: all the CRL holds for the serial when `place` is
    /// one [`Self::place_of`] gave.
    fn entries_at(&self, place: usize) -> impl Iterator<Item = &RevokedCert> {
        let (entries, index) = self.indexed_entries();
        let mut listed = index
            .by_serial
            .iter()
            .skip(place)
            .map(|&at| &entries[at])
            .peekable();
        let serial = listed.peek().map(|entry| entry.serial_number.as_bytes());
        listed.take_while(move |entry| Some(Self::serial_of(entry)) == serial)
    }

    /// How many entries [`Self::entries_at`] gives for `place` past the first
    /// `kept`, found by halves: a serial's entries are together in the index.
    fn entries_past(&self, place: usize, kept: usize) -> usize {
        let (entries, index) = self.indexed_entries();
        let listed = index.by_serial.get(place..).unwrap_or_default();
        let (Some(&first), Some(rest)) = (listed.first(), listed.get(kept..)) else {
            return 0;
        };
        let serial = entries[first].serial_number.as_bytes();
        let same = |&at: &usize| Self::serial_of(&entries[at]) == serial;
        // One read settles it for a serial listed no more than that.
        if !rest.first().is_some_and(same) {
            return 0;
        }
        rest.partition_point(same)
    }

    /// The entries at `place`, one [`Self::place_of`] gave, as a failure
    /// names them: made once (`failure_listings`).
    fn failure_listing(&self, place: usize) -> Rc<FailureListing> {
        if let Some(listing) = self.failure_listings.borrow().get(&place) {
            return Rc::clone(listing);
        }
        let listing = Rc::new(FailureListing {
            entries: crate::domain::RevokedCertificateReport::listing(self.entries_at(place)),
            omitted: self.entries_past(place, crate::report::FAILURE_CRL_ENTRIES),
        });
        self.failure_listings
            .borrow_mut()
            .insert(place, Rc::clone(&listing));
        listing
    }

    /// Every entry the CRL holds for `serial`, in the CRL's order.
    #[cfg(test)]
    fn entries_for(&self, serial: &[u8]) -> impl Iterator<Item = &RevokedCert> {
        self.place_of(serial)
            .into_iter()
            .flat_map(|place| self.entries_at(place))
    }

    /// Whether the CRL holds an entry for `serial`.
    fn lists(&self, serial: &[u8]) -> bool {
        self.place_of(serial).is_some()
    }

    /// What the rules read of the entries the CRL holds for `serial`, if it
    /// holds one: read from them once (`listings`).
    fn listing(&self, serial: &[u8]) -> Option<Listing> {
        let place = self.place_of(serial)?;
        if let Some(listing) = self.listings.borrow().get(&place) {
            return Some(*listing);
        }
        let issued = self.tbs.this_update.to_unix_duration().as_secs();
        let listing = Listing {
            releases: self.entries_at(place).all(removed_from_crl),
            dated: DatedListing::of(self.entries_at(place), issued),
        };
        self.listings.borrow_mut().insert(place, listing);
        Some(listing)
    }

    /// Whether any entry of the CRL, whatever its serial, has a critical
    /// extension.
    fn has_critical_entry_extension(&self) -> bool {
        self.indexed_entries().1.critical_extension
    }

    /// [`signed_by`] for this CRL under `spki`, checked once for this CRL
    /// and key (`signatures`). The caller charges the budget first and checks
    /// `algorithm_accepted`.
    fn signed_under(&self, spki: &[u8]) -> Option<bool> {
        if let Some(outcome) = self.signatures.borrow().get(spki) {
            return *outcome;
        }
        #[cfg(test)]
        counts::add(&counts::CRL_CHECKS, 1);
        let outcome = signed_by(spki, &self.algorithm, &self.signature, &mut |hash| {
            self.digests.borrow_mut()[hash.index()]
                .get_or_insert_with(|| {
                    #[cfg(test)]
                    counts::add(&counts::CRL_DIGESTS, 1);
                    hash.digest(&self.signed)
                })
                .clone()
        });
        self.signatures.borrow_mut().insert(spki.to_vec(), outcome);
        outcome
    }

    /// Whether the reader admits the CRL, or its stand-in copy with a
    /// nextUpdate, and rssig's own rule (CRL-052) does not reject it.
    #[cfg(test)]
    fn admits(&self) -> bool {
        self.rejection().is_none()
    }

    /// Whether the reader admits the CRL apart from a missing nextUpdate, so its
    /// issuingDistributionPoint can be trusted to set it aside: CRL-052's
    /// rule is about the cRLNumber, not scope.
    fn scope_trusted(&self) -> bool {
        matches!(self.rejection(), None | Some(Rejection::CriticalCrlNumber))
    }

    /// Why the CRL is unusable, other than a missing nextUpdate: the reader's
    /// rejection first, then rssig's own (CRL-052).
    fn rejection(&self) -> Option<Rejection<'_>> {
        let reader = match &self.reading {
            CrlReading::Admitted => None,
            CrlReading::Rejected(defect) => Some(Rejection::Reader(defect)),
            // A CRL without nextUpdate that could not be judged (it does not
            // re-encode to its own bytes, or its stand-in copy does not
            // encode; see `Unjudged`): treated as malformed, as the reader
            // would on a normalized copy it must not see; replaceable.
            CrlReading::NotJudged(cause) => Some(Rejection::NotJudged(*cause)),
        };
        reader.or_else(|| {
            self.scope()
                .critical_number
                .then_some(Rejection::CriticalCrlNumber)
        })
    }
}

impl LoadedCrl {
    /// Whether `other` is this CRL or a byte-identical copy.
    fn same_bytes(&self, other: &Self) -> bool {
        self.bytes.len() == other.bytes.len() && self.order(other).is_eq()
    }

    /// How this CRL's bytes compare with `other`'s, which orders CRLs that
    /// nothing else tells apart (CRL-058, CRL-059): compared the first time
    /// two CRLs meet (`orders`), and never of a CRL with itself.
    fn order(&self, other: &Self) -> core::cmp::Ordering {
        if Rc::ptr_eq(&self.0, &other.0) {
            return core::cmp::Ordering::Equal;
        }
        let address = |crl: &Self| Rc::as_ptr(&crl.0) as usize;
        if let Some((_, order)) = self.orders.borrow().get(&address(other)) {
            return *order;
        }
        #[cfg(test)]
        counts::add(&counts::CRL_COMPARISONS, 1);
        let order = self.bytes.cmp(&other.bytes);
        let keep = |crl: &Self, met: &Self, order| {
            let met_at = (address(met), (Rc::downgrade(&met.0), order));
            crl.orders.borrow_mut().extend([met_at]);
        };
        keep(self, other, order);
        keep(other, self, order.reverse());
        order
    }

    fn load(bytes: &[u8]) -> Result<Self> {
        #[cfg(test)]
        counts::add(&counts::LOADS, 1);
        let crl = crate::oid::crl_from_der(bytes).map_err(crate::compat_error)?;
        let reading = rssig_crl::read(&crl, bytes);
        let signed = crate::der::one(bytes, 0x30)
            .and_then(|outer| outer.children())
            .map_err(crate::compat_error)?
            .first()
            .map(|tbs| tbs.full.to_vec())
            .context("CRL lacks tbsCertList")?;
        let tbs = crl.tbs_cert_list;
        let issuer = CanonicalName::new(
            crate::universal_string::name_der(&tbs.issuer).map_err(crate::compat_error)?,
        );
        let aki = tbs
            .crl_extensions
            .iter()
            .flatten()
            .find(|e| e.extn_id == AuthorityKeyIdentifier::OID)
            .map(|e| extension_value::<AuthorityKeyIdentifier>(e.extn_value.as_bytes()));
        let authority_key = match &aki {
            None => Ok(None),
            Some(Ok(aki)) => Ok(aki.key_identifier.as_ref().map(|k| k.as_bytes().to_vec())),
            Some(Err(_)) => Err(()),
        };
        let authority_cert = match aki {
            Some(Ok(aki)) => Some(AuthorityCert {
                issuers: aki
                    .authority_cert_issuer
                    .iter()
                    .flatten()
                    .filter_map(|name| match name {
                        GeneralName::DirectoryName(name) => {
                            name.to_der().ok().map(CanonicalName::new)
                        }
                        _ => None,
                    })
                    .collect(),
                serial: aki
                    .authority_cert_serial_number
                    .map(|serial| serial.as_bytes().to_vec()),
            }),
            _ => None,
        };
        // The whole AlgorithmIdentifier, parameters included, must be one
        // rssig's path builder's algorithm adapter (`crypto::ALGORITHMS`)
        // accepts for certificates: a CRL signed with an
        // identifier it rejects is unsupported and is never chosen ahead of a
        // usable one.
        let algorithm_accepted = crl
            .signature_algorithm
            .to_der()
            .ok()
            .and_then(|der| {
                crate::der::one(&der, 0x30)
                    .ok()
                    .map(|sequence| sequence.body.to_vec())
            })
            .is_some_and(|identifier| {
                ALGORITHMS
                    .iter()
                    .any(|a| a.signature_alg_id().as_ref() == identifier.as_slice())
            });
        Ok(Self(Rc::new(CrlContent {
            bytes: bytes.to_vec(),
            reading,
            signed,
            algorithm_accepted,
            algorithm: crl.signature_algorithm.oid,
            signature: crl.signature,
            issuer,
            authority_key,
            authority_cert,
            tbs,
            entries: OnceCell::new(),
            listings: Default::default(),
            sha256: OnceCell::new(),
            scope: OnceCell::new(),
            orders: Default::default(),
            failure_report: OnceCell::new(),
            failure_listings: Default::default(),
            signatures: Default::default(),
            digests: Default::default(),
        })))
    }
}

/// The certificate an authorityKeyIdentifier names: the directoryNames of its
/// issuer (any may be the one) and its serial, each when present.
struct AuthorityCert {
    /// By their prepared form, as a CRL may name any number of them and each
    /// issuer it is judged under asks for its own (LIMIT-T046).
    issuers: NameIndex,
    serial: Option<Vec<u8>>,
}

/// A certificate of an issuer: its issuer name and serial number.
#[derive(Clone)]
struct CertificateName {
    issuer: Rc<CanonicalName>,
    serial: Vec<u8>,
}

impl CertificateName {
    fn of(cert: &DecodedCertificate) -> Result<Self> {
        let issuer = cert.scope().issuer(cert);
        anyhow::ensure!(!issuer.der().is_empty(), "an issuer has no encoding");
        Ok(Self {
            issuer: Rc::clone(issuer),
            serial: cert.tbs_certificate.serial_number.as_bytes().to_vec(),
        })
    }
}

/// The key, identifier and CRL-signing permission of a certificate's issuer
/// on one path.
#[derive(Clone)]
struct IssuerKey {
    spki: Vec<u8>,
    key_id: Option<Vec<u8>>,
    /// The issuer's certificate, and any configured root that is this same
    /// anchor: the certificates an authorityKeyIdentifier may name by issuer
    /// and serial.
    certificates: Vec<CertificateName>,
    /// Identifiers of other configured roots that are this same anchor.
    other_key_ids: Vec<Vec<u8>>,
    /// Another configured root that is this same anchor names no key, so a
    /// CRL naming a different one cannot be disproved.
    undisprovable: bool,
    /// Whether the key may sign CRLs: its certificate's KeyUsage, when
    /// present, includes cRLSign (CRL-015). For an anchor, every configured
    /// root that is this same anchor must permit it (CRL-053); webpki does
    /// not track anchor KeyUsage, so rssig reads it from the configured roots.
    crl_sign: bool,
    /// The first configured root that is this anchor and whose KeyUsage
    /// does not decode, so it does not permit cRLSign (CRL-053). Named with
    /// the failure when no root's KeyUsage decodes and omits cRLSign
    /// (`key_usage_omits`, CRL-054).
    key_usage_malformed: Option<DecodedCertificate>,
    /// A configured root that is this anchor has a KeyUsage that decodes and
    /// omits cRLSign: that, not a malformed one, is then the failure.
    key_usage_omits: bool,
}

/// What a configured root's KeyUsage says about cRLSign (CRL-015, CRL-053).
/// A KeyUsage that does not decode cannot show cRLSign, so it does not
/// permit it: a root's extensions are otherwise not judged (PATH-011,
/// PATH-T016), and its CRLs fail closed.
#[derive(Clone, Copy)]
enum RootCrlSign {
    /// No KeyUsage, or one that includes cRLSign.
    Permits,
    /// A KeyUsage that decodes and omits cRLSign.
    Omits,
    /// A KeyUsage that does not decode.
    Malformed,
}

impl RootCrlSign {
    fn of(root: &Certificate) -> Self {
        match permits_crl_sign(root) {
            Ok(true) => Self::Permits,
            Ok(false) => Self::Omits,
            Err(_) => Self::Malformed,
        }
    }
}

/// Whether a certificate's KeyUsage, when present, includes cRLSign
/// (RFC 5280 section 4.2.1.3).
fn permits_crl_sign(cert: &Certificate) -> Result<bool> {
    use x509_cert::ext::pkix::KeyUsage;
    Ok(cert
        .tbs_certificate
        .get::<KeyUsage>()
        .map_err(crate::compat_error)?
        .is_none_or(|(_, ku)| ku.crl_sign()))
}

impl IssuerKey {
    fn of(cert: &DecodedCertificate, anchor: bool) -> Result<Self> {
        let identity = cert.scope().identity(cert)?.clone();
        let mut key = Self {
            spki: identity.spki,
            key_id: identity.key_id,
            certificates: vec![CertificateName::of(cert)?],
            other_key_ids: Vec::new(),
            undisprovable: false,
            crl_sign: true,
            key_usage_malformed: None,
            key_usage_omits: false,
        };
        // An anchor's permission is set by every configured root for its
        // key (`PathEvaluator::anchor_key`).
        if !anchor {
            key.crl_sign = permits_crl_sign(cert)?;
        }
        Ok(key)
    }
    /// Let a configured root with this anchor's name and key forbid cRLSign
    /// (CRL-015, CRL-053): one whose KeyUsage omits it, or does not decode
    /// and so cannot show it.
    fn restrict_crl_sign_by(&mut self, permission: RootCrlSign, root: &DecodedCertificate) {
        match permission {
            RootCrlSign::Permits => {}
            RootCrlSign::Omits => {
                self.crl_sign = false;
                self.key_usage_omits = true;
            }
            RootCrlSign::Malformed => {
                self.crl_sign = false;
                if self.key_usage_malformed.is_none() {
                    self.key_usage_malformed = Some(root.clone());
                }
            }
        }
    }
    /// The root whose KeyUsage does not decode, when that is why the anchor
    /// may not sign CRLs (CRL-054).
    fn malformed_key_usage(&self) -> Option<&DecodedCertificate> {
        self.key_usage_malformed
            .as_ref()
            .filter(|_| !self.crl_sign && !self.key_usage_omits)
    }
    /// Whether `identifier` names this key.
    fn names(&self, identifier: &[u8]) -> bool {
        self.key_id.as_deref() == Some(identifier)
            || self.other_key_ids.iter().any(|id| id == identifier)
    }
}

/// A certificate's subject, re-encoded, for the CRL prefilter.
fn subject_name(certificate: &DecodedCertificate) -> Result<CanonicalName> {
    crate::universal_string::name_der(&certificate.tbs_certificate.subject)
        .map(CanonicalName::new)
        .map_err(crate::compat_error)
}

/// A supplied CRL's issuer, read from its top-level fields without decoding
/// it in full, and re-encoded as the chain's names are; `None` when it cannot
/// be read that way.
fn crl_issuer(bytes: &[u8]) -> Option<CanonicalName> {
    #[cfg(test)]
    counts::add(&counts::ISSUERS, 1);
    crate::der::tbs_issuer(bytes, 0x02, 1)
        .and_then(|raw| crate::universal_string::name_from_der(raw).ok())
        .and_then(|name| crate::universal_string::name_der(&name).ok())
        .map(CanonicalName::new)
}

/// Whether a supplied CRL whose [`crl_issuer`] has the digest `issuer` could
/// be on the chain, by the digests of the names on it: names that match share
/// one, and a CRL kept for another's is judged by its name (`evaluate_crls`).
/// One whose issuer cannot be read is kept, to be decoded and judged.
fn crl_may_apply(issuer: Option<&NameDigest>, issuer_names: &BTreeSet<&NameDigest>) -> bool {
    issuer.is_none_or(|issuer| {
        #[cfg(test)]
        counts::add(&counts::CRLS_LOOKED_UP, 1);
        issuer_names.contains(issuer)
    })
}

/// What makes a path certificate's extensions fail the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExtensionDefect {
    /// PATH-014: the extension occurs more than once.
    Repeated(::der::asn1::ObjectIdentifier),
    /// PATH-013: the extension's value does not decode, with the words of
    /// the message that names it (PATH-028: for a policy extension that is
    /// DER of its type, the RFC 5280 rule it breaks; PATH-038: for a
    /// cRLDistributionPoints, a point with neither a name nor a CRL issuer).
    Malformed(::der::asn1::ObjectIdentifier, &'static str),
    /// PATH-006: the extension is critical and rssig does not process it.
    UnknownCritical(::der::asn1::ObjectIdentifier),
}

/// The defect `cert`'s extensions fail a path for: a repeat (PATH-014) is
/// reported before a value that does not decode (PATH-013), and that before
/// a critical extension rssig does not process (PATH-006).
fn extension_defect(cert: &Certificate) -> Option<ExtensionDefect> {
    repeated_extension(cert)
        .map(ExtensionDefect::Repeated)
        .or_else(|| {
            malformed_extension(cert).map(|(oid, words)| ExtensionDefect::Malformed(oid, words))
        })
        .or_else(|| unknown_critical_extension(cert).map(ExtensionDefect::UnknownCritical))
}

/// PATH-006: the extensions a path certificate may mark critical, the ones
/// rssig's checks or its path builder process on a path. basicConstraints
/// (the builder: PATH-003, PATH-004), keyUsage (rssig: PATH-008, TSA-003),
/// extKeyUsage (the builder and rssig: PATH-007, TSA-003), subjectAltName and
/// nameConstraints (the builder: PATH-005) and cRLDistributionPoints (rssig:
/// the CRL scope rules). These are the extensions the builder keeps
/// (`rssig_path/cert.rs`, `Remembered`), as webpki 0.103.16 does (`cert.rs`,
/// `remember_cert_extension`), and the four policy extensions, which rssig's
/// check processes in a policy tree (PATH-027): certificatePolicies,
/// policyMappings, policyConstraints and inhibitAnyPolicy. rssig decodes
/// subjectKeyIdentifier and authorityKeyIdentifier only to match CRLs, and
/// processes no SCT list.
const PROCESSED_EXTENSIONS: [::der::asn1::ObjectIdentifier; 10] = {
    use x509_cert::ext::pkix::{
        BasicConstraints, CrlDistributionPoints, ExtendedKeyUsage, KeyUsage, NameConstraints,
        SubjectAltName,
    };
    [
        BasicConstraints::OID,
        KeyUsage::OID,
        ExtendedKeyUsage::OID,
        SubjectAltName::OID,
        NameConstraints::OID,
        CrlDistributionPoints::OID,
        ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.32"),
        ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.33"),
        ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.36"),
        ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.54"),
    ]
};

/// PATH-006: the first critical extension of `cert` that rssig does not
/// process (`PROCESSED_EXTENSIONS`). RFC 5280 section 4.2: a certificate
/// with one must be rejected. rssig judges this itself, so a path builder
/// that comes to keep another extension does not loosen it.
fn unknown_critical_extension(cert: &Certificate) -> Option<::der::asn1::ObjectIdentifier> {
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.critical && !PROCESSED_EXTENSIONS.contains(&e.extn_id))
        .map(|e| e.extn_id)
}

/// PATH-014: the first extension of `cert` whose OID an earlier extension of
/// the certificate carries, whatever the extension and whether or not the two
/// values are equal (RFC 5280 section 4.2).
fn repeated_extension(cert: &Certificate) -> Option<::der::asn1::ObjectIdentifier> {
    let mut seen = alloc::collections::BTreeSet::new();
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| !seen.insert(e.extn_id))
        .map(|e| e.extn_id)
}

/// PATH-013: the first extension of `cert` that rssig or its path builder decodes and
/// whose value does not decode as that extension, with the words of the
/// message that names it, from the one read that judged it: for a policy
/// extension that is DER of its type, the RFC 5280 rule it breaks (PATH-028);
/// for a cRLDistributionPoints that decodes, a point with neither a name
/// nor a CRL issuer (PATH-038). OpenSSL and BoringSSL mark a certificate invalid
/// for an extension that does not decode, and OpenSSL for such a point too
/// (`setup_dp`); an extension neither decodes is PATH-006's.
fn malformed_extension(
    cert: &Certificate,
) -> Option<(::der::asn1::ObjectIdentifier, &'static str)> {
    use ::der::{Decode, asn1::ObjectIdentifier};
    use x509_cert::ext::pkix::{
        BasicConstraints, CrlDistributionPoints, ExtendedKeyUsage, KeyUsage, NameConstraints,
        SubjectAltName,
    };
    /// How `value` fails as the extension `oid`: `None` for one neither
    /// rssig nor its path builder decodes, `Some(None)` when it decodes.
    fn defect(oid: ObjectIdentifier, value: &[u8]) -> Option<Option<&'static str>> {
        fn as_type<T: for<'a> Decode<'a>>(value: &[u8]) -> Option<Option<&'static str>> {
            Some(
                T::from_der(value)
                    .is_err()
                    .then_some(policy::DOES_NOT_DECODE),
            )
        }
        match oid {
            BasicConstraints::OID => as_type::<BasicConstraints>(value),
            KeyUsage::OID => as_type::<KeyUsage>(value),
            ExtendedKeyUsage::OID => as_type::<ExtendedKeyUsage>(value),
            SubjectAltName::OID => {
                Some((!subject_alt_name_decodes(value)).then_some(policy::DOES_NOT_DECODE))
            }
            NameConstraints::OID => {
                let decoded = extension_value::<NameConstraints>(value);
                Some(decoded.is_err().then_some(policy::DOES_NOT_DECODE))
            }
            CrlDistributionPoints::OID => {
                #[cfg(test)]
                counts::add(&counts::CERT_POINTS_READ, 1);
                Some(match extension_value::<CrlDistributionPoints>(value) {
                    Err(_) => Some(policy::DOES_NOT_DECODE),
                    Ok(points) => points
                        .0
                        .iter()
                        .any(names_no_crl)
                        .then_some(NAMELESS_DISTRIBUTION_POINT),
                })
            }
            SubjectKeyIdentifier::OID => as_type::<SubjectKeyIdentifier>(value),
            AuthorityKeyIdentifier::OID => {
                let decoded = extension_value::<AuthorityKeyIdentifier>(value);
                Some(decoded.is_err().then_some(policy::DOES_NOT_DECODE))
            }
            // PATH-028: the policy extensions, as policy processing reads them.
            _ => policy::defect(oid.as_bytes(), value),
        }
    }
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find_map(|e| Some((e.extn_id, defect(e.extn_id, e.extn_value.as_bytes())??)))
}

/// PATH-038: the words of the message for a cRLDistributionPoints that holds
/// a point [`names_no_crl`] finds.
const NAMELESS_DISTRIBUTION_POINT: &str =
    "has a distribution point with neither a distributionPoint nor a cRLIssuer name";

/// PATH-038: whether `point` has no distributionPoint and no cRLIssuer that
/// holds a name, which RFC 5280 section 4.2.1.13 forbids ("either
/// distributionPoint or cRLIssuer MUST be present") and OpenSSL's `setup_dp`
/// rejects (`dp->distpoint == NULL && sk_GENERAL_NAME_num(dp->CRLissuer) <=
/// 0`), marking the certificate invalid.
fn names_no_crl(point: &x509_cert::ext::pkix::crl::dp::DistributionPoint) -> bool {
    point.distribution_point.is_none()
        && point
            .crl_issuer
            .as_ref()
            .is_none_or(|names| names.is_empty())
}

/// Whether a subjectAltName extension value decodes as GeneralNames: the one
/// decoder PATH-013 applies to a path certificate's subjectAltName and
/// TSA-006 to the TSA certificate's when it matches a timestamp's `tsa` name.
pub(crate) fn subject_alt_name_decodes(value: &[u8]) -> bool {
    extension_value::<x509_cert::ext::pkix::SubjectAltName>(value).is_ok()
}

/// Charge the decode of `cert`'s extension values to the decode budget.
fn charge_extensions(cert: &Certificate, budget: &Budget) -> Result<()> {
    let len = cert
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .map(|e| e.extn_value.as_bytes().len())
        .sum();
    budget.decoded_bytes.charge(len)?;
    Ok(())
}

/// The failure of PATH-013, PATH-014 or PATH-006 for `cert`, whose
/// extensions have `defect`.
fn extension_defect_error(cert: &DecodedCertificate, defect: ExtensionDefect) -> VerificationError {
    let (oid, reason, message) = match defect {
        ExtensionDefect::Repeated(oid) => (
            crate::oid::dotted(&oid),
            "repeated_extension",
            format!(
                "certificate extension {} occurs more than once",
                crate::oid::dotted(&oid)
            ),
        ),
        ExtensionDefect::Malformed(oid, words) => (
            crate::oid::dotted(&oid),
            "malformed_extension",
            format!("certificate extension {} {words}", crate::oid::dotted(&oid)),
        ),
        ExtensionDefect::UnknownCritical(oid) => (
            crate::oid::dotted(&oid),
            "unknown_critical_extension",
            format!(
                "certificate extension {} is critical and rssig does not process it",
                crate::oid::dotted(&oid)
            ),
        ),
    };
    let error = VerificationError::new(
        ErrorCode::CertificateChainInvalid,
        Stage::CertificateChain,
        message,
    );
    with_extension_defect(error, cert, reason, &oid)
}

/// PATH-013's names for a certificate's extension defect: `reason`,
/// `extension` and `certificate_sha256`, hashed from the bytes the certificate
/// was decoded from, so it is the report's `sha256` (PATH-031). CRL-054 names
/// a root's KeyUsage the same way.
fn with_extension_defect(
    error: VerificationError,
    cert: &DecodedCertificate,
    reason: &str,
    oid: &str,
) -> VerificationError {
    error
        .detail("reason", reason)
        .detail("extension", oid)
        .detail(
            "certificate_sha256",
            crate::domain::hex(&crate::crypto::Hash::Sha256.digest(cert.der())),
        )
}

/// For each configured root, by index, a configured root of its key that
/// carries an EKU (`carries_eku`), if one does: itself first. Roots of one
/// key vouch with that key whatever their names and name constraints (which
/// only make other anchors to the builder), so a root with an EKU closes the
/// path through every root of its key (PATH-007; owner, PR #290). Names are
/// not compared, which can
/// only reject more (CRL-053, by contrast, groups a CRL issuer's roots by
/// name too). A key is its SubjectPublicKeyInfo as encoded, as CRL-053 and
/// the builder's anchors compare keys; one key encoded two ways is
/// PATH-T065. A cross-certificate of such a root's key carries one too
/// (`check_eku_free`).
fn roots_with_eku(roots: &[DecodedCertificate]) -> Vec<Option<DecodedCertificate>> {
    let carriers: Vec<&DecodedCertificate> =
        roots.iter().filter(|root| carries_eku(root)).collect();
    if carriers.is_empty() {
        return vec![None; roots.len()];
    }
    roots
        .iter()
        .map(|root| {
            carriers
                .iter()
                .find(|carrier| core::ptr::eq(**carrier, root))
                .or_else(|| {
                    carriers.iter().find(|carrier| {
                        carrier.tbs_certificate.subject_public_key_info
                            == root.tbs_certificate.subject_public_key_info
                    })
                })
                .map(|carrier| (*carrier).clone())
        })
        .collect()
}

/// Whether `cert` carries an extKeyUsage, whatever it lists or whether it
/// decodes (PATH-007). Microsoft's Application Policies extension
/// (1.3.6.1.4.1.311.21.10) is not one: Microsoft's rule names EKUs (owner,
/// PR #290; how Windows treats it is PATH-T064).
fn carries_eku(cert: &DecodedCertificate) -> bool {
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .any(|extension| extension.extn_id == x509_cert::ext::pkix::ExtendedKeyUsage::OID)
}

/// A path-check failure other than revocation, judged without side effects.
enum PathCheckFailure<'c> {
    /// A CA certificate issued after the lifetime signing time.
    IssuedAfterSigning(&'c DecodedCertificate, u64),
    /// A signer or CA certificate whose notAfter is at or before the whole
    /// second of a fractional signing time.
    ExpiredAtFraction(&'c DecodedCertificate, u64),
    /// A CA certificate whose KeyUsage lacks keyCertSign.
    LacksCertSign,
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
    budget: &Budget,
) -> core::result::Result<Option<PathCheckFailure<'c>>, PathRejection> {
    let mut lacks_cert_sign = false;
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
                return Ok(Some(PathCheckFailure::LacksCertSign));
            }
            lacks_cert_sign = true;
        }
    }
    if lacks_cert_sign {
        return Ok(Some(PathCheckFailure::LacksCertSign));
    }
    // The path's policies before the fractional expiry, so that a path
    // rejected for that expiry passed every other path check, as TIME-014
    // reports it.
    if let Some((failure, at)) =
        path_policy_failure(path_certificates, policy_inputs, policy_steps, budget)
    {
        return Ok(Some(PathCheckFailure::Policy(failure, at)));
    }
    Ok(fractional_at.and_then(|at| {
        path_certificates
            .iter()
            .find(|cert| not_after(cert).as_secs() <= at)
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
    budget: &Budget,
) -> Option<(PolicyFailure, Option<usize>)> {
    // Top down: the certificate the anchor issued first.
    let top_down: Vec<_> = path_certificates
        .iter()
        .rev()
        .map(|cert| policy_cert(cert))
        .collect();
    let mut spent = steps.get();
    // Each batch of steps is charged to the verification's budget before it
    // is taken (LIMIT-T015).
    let result = policy::process_within(&top_down, inputs, &mut spent, &|steps| {
        budget.policy_steps.charge(steps).is_ok()
    });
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
fn same_name<E>(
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
            PathRejection::ExtensionDefect(certificate, ExtensionDefect::Malformed(oid, words))
        }
        (failure, certificate) => PathRejection::Policy(failure, certificate),
    }
}

/// The failure of a path rejected for its certificate policies (PATH-030):
/// `certificate_chain_invalid` at `certificate_chain`, with `details.reason`
/// naming the rule, and for an anyPolicy mapping the extension and the
/// certificate that carries it.
fn policy_error(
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

/// The CRL that decided one certificate's status on the accepted path.
struct ChosenCrl {
    index: usize,
    /// Whether its authorityKeyIdentifier names the key of the issuer it was
    /// authenticated under.
    names_issuer: bool,
    /// That issuer's subjectPublicKeyInfo.
    issuer_spki: Vec<u8>,
    /// The certificate's issuer name, re-encoded, compared as a CRL is
    /// matched to an issuer by name (CRL-041): the ambiguity CRL-008 guards
    /// against is a CRL matched by name to the other issuer, so two
    /// certificates have issuers of one name to it whenever CRL-041 cannot
    /// tell the names apart, which includes every pair the path builder takes
    /// as one name (PATH-037; CRL-T035).
    issuer_name: CanonicalName,
}

/// Whether the accepted path has two issuers of one name with different
/// keys whose CRLs cannot be told apart: at least one of the two CRLs chosen
/// for them does not name its issuer's key in an authorityKeyIdentifier.
/// `chosen` is in path order, the signer's first.
///
/// Matching a CRL to a certificate by issuer name alone gives both
/// certificates the same CRL, which then fails its signature check under
/// one of the two keys. OpenSSL (`get_crl_sk`, `check_crl`) and BoringSSL
/// reject such a path; Bouncy Castle (`checkCRL`) tries the next CRL and
/// accepts. rssig rejects, as pinned by
/// `crl-008-self-issued-rollover-with-both-crls-is-rejected`. When each CRL
/// names its issuer's key, all three give each certificate its own key's CRL
/// and accept (`crl-007-self-issued-rollover-with-key-identified-crls-verifies`).
fn ambiguous_issuer_keys(chosen: &[ChosenCrl]) -> bool {
    same_name_different_keys(chosen)
        .any(|(first, second)| !(first.names_issuer && second.names_issuer))
}

/// Pairs of CRLs chosen for a path whose issuers have one name and different
/// keys, in path order.
fn same_name_different_keys(
    chosen: &[ChosenCrl],
) -> impl Iterator<Item = (&ChosenCrl, &ChosenCrl)> {
    chosen
        .iter()
        .enumerate()
        .flat_map(move |(position, first)| {
            chosen[position + 1..]
                .iter()
                .filter(move |second| {
                    // One CRL cannot verify under two keys; skipped as the
                    // former rule did.
                    first.index != second.index
                        // The issuers' names on the path, compared as CRL-041
                        // matches a CRL's issuer (CRL-T035), not the CRLs'
                        // issuer fields, which CRL-041 lets differ in
                        // encoding: neither a CRL nor a certificate can escape
                        // this rule by spelling an issuer differently.
                        && first.issuer_name.matches(&second.issuer_name)
                        && first.issuer_spki != second.issuer_spki
                })
                .map(move |second| (first, second))
        })
}

/// What one certificate's CRLs established on one candidate path.
struct CertificateEvidence {
    /// The candidate path it was evaluated on, in the order the path builder
    /// offered them.
    path: usize,
    /// Whether that path passes every path check but revocation, so that a
    /// CRL for it could still make it verify.
    path_viable: bool,
    /// Authenticated CRLs that list the certificate but did not count: not
    /// current, older than the deciding CRL, or not covering it.
    ignored_listings: usize,
    /// Whether the deciding CRL listed the certificate only with reasonCode
    /// removeFromCRL and released it (CRL-016).
    released: bool,
    /// The listing TIME-015 discounted on a good status (TIME-016).
    revoked_after_signing: Option<Discounted>,
    /// Other CRLs, as new as the deciding one, whose listing TIME-015
    /// discounted beside the named one.
    other_discounted: usize,
    sha256: String,
    certificate: DecodedCertificate,
    outcome: Outcome,
}

/// A listing of the timestamped signer that TIME-015 discounted: its CRL and
/// its first entry.
#[derive(Clone, Copy)]
struct Discounted {
    crl: usize,
    entry: DiscountedEntry,
}

/// A CRL entry TIME-015 reads as dated after the signing time: its
/// revocationDate, reasonCode and invalidityDate, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DiscountedEntry {
    revoked_at: u64,
    reason: u8,
    invalid_at: Option<u64>,
}

enum Outcome {
    /// The index of the usable, authoritative CRL chosen for it.
    Good(usize),
    Revoked(VerificationError),
    /// No usable authoritative CRL; the most specific reason, if a CRL of
    /// its issuer was found but could not be used.
    Missing(Option<(u8, VerificationError)>),
}

/// The time a timestamped signer's own certificate's listings are dated
/// against (TIME-015), or a TSA's, its token's time (TIME-017), whose
/// reasons include unspecified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SignedAt {
    pub(crate) at: u64,
    /// Whether the certificate is a TSA's (TIME-017).
    pub(crate) tsa: bool,
}

/// Where a certificate sits on a candidate path, for its CRL check.
#[derive(Clone, Copy)]
enum Position {
    /// The signer, with its signing time when it is timestamped (a TSA's,
    /// its token's time, TIME-017): its own listings dated after it may not
    /// revoke (TIME-015).
    Signer { signed_at: Option<SignedAt> },
    /// An intermediate CA.
    Ca,
}

/// Choose the best CRL for `cert` among those of its issuer on this path, as
/// OpenSSL's CRL scoring and Bouncy Castle's validity filtering do: a CRL
/// that is forged for this key, from an issuer without cRLSign, unsupported,
/// out of scope, or not current is set aside when another is usable. Only
/// when none is usable does the most specific of their failures decide.
fn evaluate_crls(
    cert: &DecodedCertificate,
    position: Position,
    issuer: &IssuerKey,
    crls: &[LoadedCrl],
    refused: loading::RefusedCrls<'_>,
    now: u64,
    verify_signature: &mut dyn FnMut(usize, &LoadedCrl) -> SignatureCheck,
) -> Option<CertificateEvidence> {
    // The bytes the certificate was decoded from, not its re-encoding: they
    // are what `chain` names, what a source is asked about and what the
    // reports below hold, for a certificate that does not re-encode to itself
    // as for one that does (PATH-031, CRL-T109).
    let (end_entity, signed_at) = match position {
        Position::Signer { signed_at } => (true, signed_at),
        Position::Ca => (false, None),
    };
    let sha256 = String::from(cert.scope().sha256(cert));
    // Prepared at most once per certificate, when a CRL's issuer differs in
    // bytes (CRL-T033, LIMIT-T018).
    let issuer_name = cert.scope().issuer(cert);
    if issuer_name.der().is_empty() {
        return None;
    }
    let serial = cert.tbs_certificate.serial_number.as_bytes();
    let lists_points = cert.scope().lists_points(cert);
    let mut usable = None;
    // Every usable CRL: the deciding one releases a removeFromCRL listing
    // only when no other is usable (CRL-016, CRL-T022).
    let mut usable_crls: Vec<usize> = Vec::new();
    // Each with its thisUpdate: the newest usable CRL decides, and a listing
    // counts only from a CRL at least as new.
    let mut authenticated_listing: Option<(usize, u64)> = None;
    // Every listing that would count beside a usable CRL (current and
    // covering), with its CRL's thisUpdate: compared with the deciding CRL
    // once it is known, whatever the order of the CRLs.
    let mut counting_listings: Vec<(usize, u64)> = Vec::new();
    // CRLs whose current, covering listing of a timestamped signer is dated
    // after the signing time for a reason that states no compromise
    // (TIME-015): discounted after the loop only if every counting listing
    // is one of them.
    let mut qualifying: Vec<usize> = Vec::new();
    // Whether a CRL claiming this issuer that could not be authenticated
    // (forged, signed by another key of this issuer's name, or an algorithm
    // the engine cannot verify) lists the serial:
    // what it says is unknown, so TIME-015 discounts nothing beside it.
    let mut unjudged_listing = false;
    // Whether an authenticated, current CRL lists the serial with a listing
    // TIME-015 would not discount, whether or not its scope covers the
    // certificate or can be read: it keeps every listing counting.
    let mut blocking_listing = false;
    // The CRL whose issuingDistributionPoint asks for the names of more
    // issuer-relative points of the certificate than are matched (CRL-010):
    // of several, the one with the smallest encoding (as CRL-059).
    let mut too_many_names: Option<usize> = None;
    // Authenticated CRLs that list the serial, whether or not they count:
    // one that does not is logged, never dropped silently.
    let mut listings: Vec<usize> = Vec::new();
    let mut failure: Option<(u8, VerificationError)> = None;
    // The CRL the kept failure names: of equally ranked failures the CRL with
    // the smallest encoding is kept, not the first loaded (CRL-059, CRL-T102).
    let mut failing = 0;
    // A failure's error is built only when it would be kept.
    let mut fail = |index: usize, rank: u8, error: &dyn Fn() -> VerificationError| {
        if failure.as_ref().is_none_or(|(best, _)| {
            rank > *best || (rank == *best && crls[index].order(&crls[failing]).is_lt())
        }) {
            failing = index;
            failure = Some((rank, error()));
        }
    };
    for (index, crl) in crls.iter().enumerate() {
        let names = cert.scope().issuer_names(cert, crl);
        if !names.same {
            continue;
        }
        // Only the CRL's index is kept per candidate path: its report, the
        // digest and header (CRL-065), is built once, for the error returned.
        let with_crl = |error: VerificationError| error.detail(CRL_INDEX, index);
        // Authenticate under this path's issuer key first: what an
        // authenticated CRL lists counts whatever else is wrong with it.
        // A CRL that names another key and is not signed by this one is not
        // this issuer's: it is set aside without a failure.
        let named_key = crl.authority_key.as_ref().ok().and_then(Option::as_ref);
        // A CRL whose issuer equals the certificate's only under CRL-041
        // (another ASCII case, ASCII spacing or string type), and whose
        // authorityKeyIdentifier does not claim this issuer, is another CA's
        // unless its signature proves otherwise: set aside, so it neither
        // forges a result nor stops retrieval (CRL-018). One that claims this
        // issuer's key or certificate is judged like an exactly named CRL.
        let loose = !names.alike && !claims_issuer(named_key, crl.authority_cert.as_ref(), issuer);
        match verify_signature(index, crl) {
            Ok(Some(true)) => {}
            Ok(Some(false))
                if loose
                    || names_another_key(named_key, issuer)
                    || names_another_certificate(
                        named_key,
                        crl.authority_cert.as_ref(),
                        issuer,
                    ) =>
            {
                // A CRL of this issuer's name that another of its keys or
                // certificates signed (CRL-018) is not this path's, but what
                // it lists of the serial cannot be read here: TIME-015
                // discounts nothing beside it.
                unjudged_listing |= !loose && crl.lists(serial);
                continue;
            }
            // Nor is a loosely named CRL that cannot be verified this
            // issuer's unsupported CRL.
            Ok(None) if loose => continue,
            Ok(Some(false)) => {
                unjudged_listing |= crl.lists(serial);
                fail(index, FORGED, &|| {
                    with_crl(reported_revocation_error(
                        &sha256,
                        RevocationFailure::InvalidCrlSignature,
                    ))
                });
                continue;
            }
            // An algorithm the engine cannot verify: unsupported, not forged.
            Ok(None) => {
                unjudged_listing |= crl.lists(serial);
                fail(index, UNUSABLE, &|| {
                    with_crl(
                        revocation_error(
                            &sha256,
                            ErrorCode::InvalidCrl,
                            "CRL signature algorithm is unsupported",
                        )
                        .detail("reason", "unsupported_signature_algorithm"),
                    )
                });
                continue;
            }
            // The work budget is spent: the run ends with that error.
            Err(()) => continue,
        }
        // A listing counts only from a CRL that is current at the validation
        // time, as in OpenSSL (only the best-scored, current CRL is read) and
        // Bouncy Castle (CRLs past nextUpdate are dropped before any entry is
        // read): a stale CRL's entry may be a hold that was since released.
        // One without nextUpdate claims no expiry and is current, as in
        // OpenSSL (`ossl_x509_check_crl_time`), Bouncy Castle (`PKIXCRLUtil`)
        // and BoringSSL: it is judged as one with nextUpdate still to come,
        // so it revokes, releases and clears alike (CRL-002, the owner's
        // answer in CRL-T098). The newest listing is kept, to be compared
        // with the deciding CRL.
        let this_update = crl.tbs.this_update.to_unix_duration().as_secs();
        let current = this_update <= now
            && crl
                .tbs
                .next_update
                .is_none_or(|next| next.to_unix_duration().as_secs() > now);
        // Nor does one in a CRL that does not cover this certificate (a
        // partition for another point or role): OpenSSL gives it no scope
        // score and Bouncy Castle's processCRLB2 rejects it, so neither reads
        // its entries.
        let Coverage {
            authority,
            covers,
            too_many,
        } = cert.scope().coverage(cert, crl, end_entity);
        if too_many && too_many_names.is_none_or(|held| crl.order(&crls[held]).is_lt()) {
            too_many_names = Some(index);
        }
        let lists = crl.lists(serial);
        if lists {
            listings.push(index);
        }
        if let (true, true, Some(at)) = (current, lists, signed_at) {
            match listed_after_signing(crl, serial, at) {
                Some(_) if covers => qualifying.push(index),
                Some(_) => {}
                None => blocking_listing = true,
            }
        }
        // Beside a usable CRL, any authenticated, current, covering listing
        // counts, whatever else is wrong with its CRL: rejecting is the safe
        // side (decided in PR #60), a removeFromCRL entry included (CRL-T022).
        // Only the usable CRL that alone decides releases such an entry
        // (below, CRL-016). Without a usable CRL, a listing is no definite
        // revocation: the CRL's defect is reported, and replaceable ones are
        // asked about (CRL-028, CRL-052).
        if current && covers && lists {
            counting_listings.push((index, this_update));
            // Among equally new listings the smaller encoding is named, not
            // the first loaded (CRL-059).
            if authenticated_listing.is_none_or(|(held, newest)| {
                this_update > newest || (this_update == newest && crl.order(&crls[held]).is_lt())
            }) {
                authenticated_listing = Some((index, this_update));
            }
        }
        // An issuer without cRLSign signs no usable CRL, whatever else is
        // wrong with this one: recorded first, so that the certificate is
        // not offered to a source.
        if !issuer.crl_sign {
            fail(index, NO_CRL_SIGN, &|| {
                let error =
                    reported_revocation_error(&sha256, RevocationFailure::IssuerNotCrlSigner);
                // A root's KeyUsage that does not decode, not one that omits
                // cRLSign, as PATH-013 reports a path certificate's (CRL-054).
                with_crl(match issuer.malformed_key_usage() {
                    Some(root) => {
                        with_extension_defect(error, root, "malformed_extension", "2.5.29.15")
                    }
                    None => error,
                })
            });
            continue;
        }
        if crl.authority_key.is_err() {
            fail(index, REPLACEABLE, &|| {
                with_crl(
                    revocation_error(
                        &sha256,
                        ErrorCode::InvalidCrl,
                        "CRL authorityKeyIdentifier is malformed",
                    )
                    .detail("reason", "malformed_authority_key_identifier"),
                )
            });
            continue;
        }
        // A CRL scoped to a named distribution point covers a certificate
        // that lists none only when it names the certificate's issuer or one
        // of its issuerAltName entries, the point RFC 5280 6.3.3 assumes
        // (CRL-009, `authority_for`); any other is rejected rather than set
        // aside. Replaceable: a certificate that lists no point is still
        // asked about by certificate and issuer, and a full CRL from the
        // source decides, as OpenSSL's store lookup would after a scope miss.
        if !lists_points && crl.scope().names_point && authority != Some(true) {
            fail(index, REPLACEABLE, &|| {
                with_crl(
                    revocation_error(
                        &sha256,
                        ErrorCode::InvalidCrl,
                        "CRL is scoped to a distribution point that the certificate does not list",
                    )
                    .detail("reason", "distribution_point_scope"),
                )
            });
            continue;
        }
        // A CRL that the reader admits (apart from a missing nextUpdate) and
        // whose scope is known not to cover this certificate (another point
        // or role) is set aside, whatever its age, even one CRL-052 rejects:
        // a critical cRLNumber says nothing about scope, and OpenSSL scores
        // such a partition below the certificate's own CRL. One that the reader
        // rejects is reported below: its scope is not trusted enough to
        // set it aside silently.
        if crl.scope_trusted() && authority == Some(false) {
            continue;
        }
        // Feature support is reported before freshness. Whatever the reader or
        // CRL-052 rejects, unsupported or malformed, a source's CRL can
        // replace.
        if let Some(rejection) = crl.rejection() {
            fail(index, REPLACEABLE, &|| {
                let (message, reason, extra) = match &rejection {
                    Rejection::Reader(defect) => {
                        (defect.message(), defect.reason(), defect.details())
                    }
                    // Reported as the reader reports a malformed CRL, each
                    // cause with its own message (CRL-057).
                    Rejection::NotJudged(cause) => (
                        String::from(cause.message()),
                        "unsupported_or_malformed",
                        Vec::new(),
                    ),
                    Rejection::CriticalCrlNumber => (
                        String::from(
                            "CRL marks its cRLNumber extension (2.5.29.20) critical, which \
                             RFC 5280 section 5.2.3 forbids",
                        ),
                        // Reported as the reader reports an unknown
                        // critical extension, through the same mapping.
                        CrlDefect::UnknownCriticalExtension.reason(),
                        Vec::new(),
                    ),
                };
                let error = revocation_error(&sha256, ErrorCode::InvalidCrl, message)
                    .detail("reason", reason);
                with_crl(
                    extra
                        .into_iter()
                        .fold(error, |error, (key, value)| error.detail(key, value)),
                )
            });
            continue;
        }
        if crl.tbs.this_update.to_unix_duration().as_secs() > now {
            fail(index, NOT_YET_VALID, &|| {
                with_crl(revocation_error(
                    &sha256,
                    ErrorCode::CrlNotYetValid,
                    "CRL thisUpdate is in the future",
                ))
                .detail("validation_time", now)
            });
            continue;
        }
        // A missing nextUpdate is no defect (CRL-002): to OpenSSL, BoringSSL
        // and Bouncy Castle such a CRL never expires, so it is usable here
        // and, as they would, nothing is asked to replace it (CRL-035).
        if crl
            .tbs
            .next_update
            .is_some_and(|next| next.to_unix_duration().as_secs() <= now)
        {
            fail(index, EXPIRED, &|| {
                with_crl(revocation_error(
                    &sha256,
                    ErrorCode::CrlExpired,
                    "CRL has expired",
                ))
                .detail("validation_time", now)
            });
            continue;
        }
        match authority {
            // The newest usable CRL decides, as OpenSSL prefers the latest
            // lastUpdate among equally good CRLs. Between two as new, their
            // content decides (CRL-058, CRL-059), not the order they were
            // loaded in: neither OpenSSL (the first in its list) nor Bouncy
            // Castle (a hash set's order) has a rule to follow.
            Some(true) => {
                usable_crls.push(index);
                if usable.is_none_or(|(held, newest): (usize, u64)| {
                    this_update > newest
                        || (this_update == newest && tie_order(crl, &crls[held], issuer).is_lt())
                }) {
                    usable = Some((index, this_update));
                }
            }
            Some(false) => {}
            // Fails the certificate whatever else is found, below.
            None if too_many => {}
            // The reader admits it, but its scope cannot be read here: reported,
            // never silently dropped.
            // The certificate is at fault, not the CRL: its own points
            // cannot be read, so the CRL's scope cannot be matched.
            None if cert.scope().points_unreadable(cert) => fail(index, UNUSABLE, &|| {
                with_crl(
                    revocation_error(
                        &sha256,
                        ErrorCode::InvalidCrl,
                        "certificate cRLDistributionPoints cannot be read, so the CRL's \
                         distribution point cannot be matched",
                    )
                    .detail("reason", "certificate_distribution_points"),
                )
            }),
            None => fail(index, REPLACEABLE, &|| {
                with_crl(
                    revocation_error(
                        &sha256,
                        ErrorCode::InvalidCrl,
                        "CRL issuingDistributionPoint cannot be read",
                    )
                    .detail("reason", "issuing_distribution_point"),
                )
            }),
        }
    }
    // TIME-015: the timestamped signer's listings are discounted, and its
    // CRLs read as not listing it, only when every listing that counts (any
    // current, covering one, whatever its age) is dated after the signing
    // time for a reason that states no compromise, and each such CRL is
    // itself usable. Any other listing, an older keyCompromise one
    // included, keeps them all counting, so the rule never accepts what a
    // CRL the reader rejects, or another listing, would revoke. Nor does it
    // discount anything beside a listing it cannot read: in a CRL of this
    // issuer that could not be authenticated, or in a current body a source
    // returned that did not load and claims this issuer, whatever its age
    // (CRL-061 judges such a body only against the deciding CRL).
    // So does an authenticated, current listing it would not discount in a
    // CRL whose scope does not cover the certificate or cannot be read. The
    // refused bodies are read last, and only when the rest allows it.
    let unread_listing = || unjudged_listing || refused.could_count(issuer_name, 0, now);
    let discounted: Vec<(usize, u64)> = if !counting_listings.is_empty()
        && !blocking_listing
        && counting_listings
            .iter()
            .all(|(j, _)| qualifying.contains(j) && usable_crls.contains(j))
        && !unread_listing()
    {
        authenticated_listing = None;
        core::mem::take(&mut counting_listings)
    } else {
        Vec::new()
    };
    let mut released = false;
    let outcome = match (usable, authenticated_listing) {
        // A current authoritative CRL makes the status known; a listing in
        // a current CRL authenticated by this issuer key that covers the
        // certificate then revokes, unless the deciding CRL is newer: a
        // superseded CRL's entry may be a hold that was since released. The
        // one exception: the deciding CRL alone lists the certificate, only
        // with removeFromCRL, and no other CRL is usable (CRL-016).
        (Some((index, decided)), Some((listing, listed))) if listed >= decided => {
            let other = |j: usize| !crls[j].same_bytes(&crls[index]);
            let alone = !usable_crls.iter().any(|&j| other(j))
                && !counting_listings
                    .iter()
                    .any(|&(j, listed)| other(j) && listed >= decided);
            if alone && lists_releasing(&crls[index], serial) {
                released = true;
                Outcome::Good(index)
            } else {
                // The newest counting listing that revokes is named, if
                // any: beside it, a removeFromCRL listing is not the cause.
                // One TIME-015 would have discounted is named only when no
                // other listing that counts here (at least as new as the
                // deciding CRL) revokes: the other is the cause.
                let revoking = counting_listings
                    .iter()
                    .filter(|&&(j, listed)| listed >= decided && lists_revoking(&crls[j], serial))
                    .max_by(|&&(a, a_listed), &&(b, b_listed)| {
                        let rank = |j, listed| (!qualifying.contains(&j), listed);
                        rank(a, a_listed)
                            .cmp(&rank(b, b_listed))
                            .then_with(|| crls[b].order(&crls[a]))
                    })
                    .map_or(listing, |&(j, _)| j);
                // The entries that list it are named beside the CRL, which is
                // reported by digest and header alone (CRL-065): both once,
                // for the error returned (`report_crls`), so only their place
                // is kept per candidate path.
                Outcome::Revoked(
                    reported_revocation_error(&sha256, RevocationFailure::Revoked)
                        .detail(CRL_INDEX, revoking)
                        .detail_if_some(CRL_LISTED_AT, crls[revoking].place_of(serial)),
                )
            }
        }
        (Some((index, _)), _) => Outcome::Good(index),
        // Without one the status is unknown, even if a CRL lists it.
        (None, _) => Outcome::Missing(failure),
    };
    // A body a source returned that did not load, and claims this issuer, is
    // read as a CRL with a listing that cannot be read: it makes the status
    // unknown unless the deciding CRL is newer than it (CRL-061). A
    // revocation stays one.
    let outcome = match (outcome, usable) {
        (Outcome::Good(_), Some((_, decided)))
            if refused.could_count(issuer_name, decided, now) =>
        {
            released = false;
            Outcome::Missing(None)
        }
        (outcome, _) => outcome,
    };
    // CRL-010: a certificate one of whose CRLs asks for the names of too many
    // issuer-relative points fails its revocation check, whatever another CRL
    // says of it but that it is revoked, as OpenSSL ends the certificate's
    // check there (`get_crl_sk`, `check_cert_crl`). A source is not asked: no
    // CRL could change it. A CRL failure ranked above this one is reported
    // where no usable CRL stood beside it.
    let outcome = match (too_many_names, outcome) {
        (Some(_), Outcome::Missing(Some((rank, error)))) if rank > UNUSABLE => {
            Outcome::Missing(Some((rank, error)))
        }
        (Some(index), Outcome::Good(_) | Outcome::Missing(_)) => {
            released = false;
            let relative = cert.scope().relative_points(cert);
            let limit = listed_points::MAX_RELATIVE_POINTS;
            let error = revocation_error(
                &sha256,
                ErrorCode::InvalidCrl,
                format!(
                    "certificate cRLDistributionPoints has {relative} points named relative to \
                     the CRL issuer, more than the {limit} that are matched with a CRL's \
                     distribution point"
                ),
            )
            .detail("reason", "certificate_distribution_points")
            .detail("relative_points", relative)
            .detail("limit", limit)
            .detail(CRL_INDEX, index);
            Outcome::Missing(Some((UNUSABLE, error)))
        }
        (_, outcome) => outcome,
    };
    // TIME-016: on a good status, the newest listing TIME-015 discounted that
    // is at least as new as the deciding CRL, the smallest encoding of
    // equally new ones (as CRL-059 names a revoking CRL). An older one would
    // not have counted anyway, and is logged as one that did not decide.
    let revoked_after_signing = match (&outcome, usable, signed_at) {
        (Outcome::Good(_), Some((_, decided)), Some(at)) => discounted
            .iter()
            .filter(|&&(_, listed)| listed >= decided)
            .max_by(|&&(a, a_listed), &&(b, b_listed)| {
                a_listed
                    .cmp(&b_listed)
                    .then_with(|| crls[b].order(&crls[a]))
            })
            .and_then(|&(j, _)| {
                listed_after_signing(&crls[j], serial, at).map(|entry| Discounted { crl: j, entry })
            }),
        _ => None,
    };
    // The discounted listings as new as the deciding CRL, other than the one
    // TIME-016 names: they would have decided, so they are logged as
    // discounted, not as listings that do not decide. Byte-identical copies count
    // as one.
    let other_discounted: Vec<usize> = match (&outcome, usable) {
        (Outcome::Good(_), Some((_, decided))) => {
            let mut others: Vec<usize> = Vec::new();
            for &(j, listed) in &discounted {
                let named =
                    revoked_after_signing.is_some_and(|named| crls[j].same_bytes(&crls[named.crl]));
                if listed >= decided
                    && !named
                    && !others.iter().any(|&k| crls[k].same_bytes(&crls[j]))
                {
                    others.push(j);
                }
            }
            others
        }
        _ => Vec::new(),
    };
    // With a good status, no listing counted; the deciding CRL's own is
    // reported apart when it released the certificate, and so are the
    // listing TIME-016 names and the others discounted beside it. An older
    // discounted listing did not decide, and is logged as such.
    let ignored_listings = match outcome {
        Outcome::Good(index) => listings
            .iter()
            .filter(|&&j| !(released && crls[j].same_bytes(&crls[index])))
            .filter(|&&j| {
                revoked_after_signing.is_none_or(|named| !crls[j].same_bytes(&crls[named.crl]))
            })
            .filter(|&&j| {
                !other_discounted
                    .iter()
                    .any(|&k| crls[k].same_bytes(&crls[j]))
            })
            .count(),
        _ => 0,
    };
    Some(CertificateEvidence {
        path: 0,
        path_viable: true,
        ignored_listings,
        released,
        revoked_after_signing,
        other_discounted: other_discounted.len(),
        sha256,
        certificate: cert.clone(),
        outcome,
    })
}

/// A CRL that fails under this issuer's key and whose authorityKeyIdentifier
/// names no key identifier but another certificate, by issuer and serial, is
/// that certificate's CRL, and set aside likewise (CRL-043). The serial and
/// the issuer name must both match one certificate of the issuer, the name as
/// CRL-041 compares names; with several directoryNames, any one may match.
/// RFC 5280 requires the two fields together, so an extension with only one
/// names no certificate and is not judged, nor is one whose issuer holds no
/// directoryName: no other GeneralName form can be compared with a
/// certificate's issuer, so such a CRL stays forged. An
/// extension that does name a key identifier is judged by that alone.
fn names_another_certificate(
    crl_key: Option<&Vec<u8>>,
    named: Option<&AuthorityCert>,
    issuer: &IssuerKey,
) -> bool {
    crl_key.is_none()
        && named.and_then(|named| names_issuer_certificate(named, issuer)) == Some(false)
}

/// Whether an authorityKeyIdentifier claims this issuer: it names a key
/// identifier the issuer cannot disprove (one of its own, or any when it has
/// none, as CRL-042 holds), or one of its certificates by issuer and serial.
fn claims_issuer(
    crl_key: Option<&Vec<u8>>,
    named: Option<&AuthorityCert>,
    issuer: &IssuerKey,
) -> bool {
    match crl_key {
        Some(key) => !names_another_key(Some(key), issuer),
        None => named.and_then(|named| names_issuer_certificate(named, issuer)) == Some(true),
    }
}

/// Whether an authorityKeyIdentifier's issuer and serial name one of this
/// issuer's certificates; `None` when it does not carry both, which RFC 5280
/// requires together, or holds no directoryName to compare.
fn names_issuer_certificate(named: &AuthorityCert, issuer: &IssuerKey) -> Option<bool> {
    let serial = named
        .serial
        .as_ref()
        .filter(|_| !named.issuers.is_empty())?;
    Some(issuer.certificates.iter().any(|certificate| {
        *serial == certificate.serial && named.issuers.holds(&certificate.issuer)
    }))
}

/// A CRL that fails under this issuer's key is set aside as another key's
/// only when both identifiers are present and differ: an issuer without a
/// subjectKeyIdentifier cannot disprove a match, so the CRL counts as forged.
fn names_another_key(crl_key: Option<&Vec<u8>>, issuer: &IssuerKey) -> bool {
    matches!(
        crl_key,
        Some(named) if !issuer.undisprovable && issuer.key_id.is_some() && !issuer.names(named)
    )
}

/// Whether a CRL's authorityKeyIdentifier names this issuer's key. A positive
/// match only: an issuer with no key identifier never names itself, while
/// `names_another_key` (a CRL set aside as another key's) needs a negative
/// one it cannot make without an identifier.
fn names_issuer_key(crl: &LoadedCrl, issuer: &IssuerKey) -> bool {
    matches!(crl.authority_key.as_ref(), Ok(Some(named)) if issuer.names(named))
}

/// How usable CRLs with one thisUpdate are told apart, the smallest first
/// (CRL-058, CRL-059): one that does not name the issuer's key (the safe
/// side of `ambiguous_issuer_keys`), then one without nextUpdate (so the
/// report shows the reliance on a CRL that never expires), then the smaller
/// DER encoding. Every field is the CRL's own, so the order the CRLs were
/// loaded in never decides (CRL-T101).
fn tie_order(crl: &LoadedCrl, held: &LoadedCrl, issuer: &IssuerKey) -> core::cmp::Ordering {
    let rank = |crl: &LoadedCrl| (names_issuer_key(crl, issuer), crl.tbs.next_update.is_some());
    rank(crl).cmp(&rank(held)).then_with(|| crl.order(held))
}

/// The error for a revocation rejection, from what the candidate paths
/// established: a revocation first, then the most specific reason a CRL could
/// not be used, else unknown status naming every certificate that lacked a
/// usable CRL. Only paths that pass every other path check decide, unless
/// none does.
fn revocation_failure(outcomes: &[CertificateEvidence]) -> Option<VerificationError> {
    if outcomes.is_empty() {
        return None;
    }
    let viable: Vec<&CertificateEvidence> = outcomes.iter().filter(|o| o.path_viable).collect();
    if viable.is_empty() {
        // No path passes the other path checks. Revocation is still reported
        // first, as webpki checked it first, but the list of certificates
        // without a CRL is empty: no CRL could make such a path verify, so
        // retrieval asks nothing and reports the same result.
        let all: Vec<&CertificateEvidence> = outcomes.iter().collect();
        if let Some(revoked) = first_revocation(&all) {
            return Some(revoked);
        }
        return unknown_status(&all).map(|error| {
            // Nothing is named: no CRL could make such a path verify.
            let mut error = error;
            error.details.remove("certificates_with_expired_crl");
            error.details.remove(WITH_REPLACEABLE_CRL);
            if error.code == ErrorCode::RevocationUnknown {
                error.detail("certificates_without_crl", Vec::<CertificateReport>::new())
            } else {
                error
            }
        });
    }
    let revoked_paths: Vec<usize> = viable
        .iter()
        .filter(|o| matches!(o.outcome, Outcome::Revoked(_)))
        .map(|o| o.path)
        .collect();
    if let Some(revoked) = first_revocation(&viable) {
        // A revocation decides. Another path that passes every other path
        // checks and has certificates with no CRL at all, or whose only CRLs
        // have expired or are otherwise replaceable (not yet valid, malformed,
        // an unsupported feature), could still verify with a current one:
        // they are
        // named, so that a CRL source can be asked about them, as Bouncy
        // Castle tries every path and fetches past an expired CRL. Only a
        // path a source could complete is named: one with a CRL that cannot
        // be replaced (forged, no cRLSign) cannot verify whatever
        // is fetched, so nothing on it is asked about.
        let stuck = stuck_paths(&viable);
        let open: Vec<&CertificateEvidence> = viable
            .iter()
            .copied()
            .filter(|o| !revoked_paths.contains(&o.path) && !stuck.contains(&o.path))
            .collect();
        let (_, missing) = without_crl(&open);
        let expired = with_expired_crl(&open);
        let mut revoked = revoked;
        if !missing.is_empty() {
            revoked = revoked.detail("certificates_without_crl", missing);
        }
        if !expired.is_empty() {
            revoked = revoked.detail("certificates_with_expired_crl", expired);
        }
        let unusable = with_replaceable_crl(&open);
        if !unusable.is_empty() {
            revoked = revoked.detail(WITH_REPLACEABLE_CRL, unusable);
        }
        return Some(revoked);
    }
    // A path a source could complete is reported over a stuck path's more
    // specific failure, so that its certificates are named.
    unknown_status(&completable_first(&viable))
}

/// The paths with a CRL that no source can replace (forged, no cRLSign,
/// unreadable certificate points): no source could complete
/// them.
fn stuck_paths(outcomes: &[&CertificateEvidence]) -> Vec<usize> {
    outcomes
        .iter()
        .filter(|o| matches!(&o.outcome, Outcome::Missing(Some((rank, _))) if *rank > REPLACEABLE))
        .map(|o| o.path)
        .collect()
}

/// The outcomes of the paths a source could complete, if any has a gap;
/// otherwise all of them, so the most specific failure still decides.
fn completable_first<'a>(outcomes: &[&'a CertificateEvidence]) -> Vec<&'a CertificateEvidence> {
    let stuck = stuck_paths(outcomes);
    let completable: Vec<&CertificateEvidence> = outcomes
        .iter()
        .copied()
        .filter(|o| !stuck.contains(&o.path))
        .collect();
    if completable
        .iter()
        .any(|o| matches!(o.outcome, Outcome::Missing(_)))
    {
        completable
    } else {
        outcomes.to_vec()
    }
}

fn first_revocation(outcomes: &[&CertificateEvidence]) -> Option<VerificationError> {
    outcomes.iter().find_map(|o| match &o.outcome {
        Outcome::Revoked(error) => Some(error.clone()),
        _ => None,
    })
}

/// The status of a path that passes every path check, has no revocation
/// and only lacks CRLs or has only ones a source's CRL could replace
/// (expired, not yet valid, or another replaceable failure), if any path is
/// like that.
fn completable_path(outcomes: &[CertificateEvidence]) -> Option<VerificationError> {
    let revoked_paths: Vec<usize> = outcomes
        .iter()
        .filter(|o| matches!(o.outcome, Outcome::Revoked(_)))
        .map(|o| o.path)
        .collect();
    let open: Vec<&CertificateEvidence> = outcomes
        .iter()
        .filter(|o| o.path_viable && !revoked_paths.contains(&o.path))
        .collect();
    let stuck = stuck_paths(&open);
    let open: Vec<&CertificateEvidence> = open
        .into_iter()
        .filter(|o| !stuck.contains(&o.path))
        .collect();
    // What a CRL source could still supply: a CRL for a certificate that
    // has none, or one replacing CRLs that are expired or otherwise
    // replaceable. Any other
    // failure is not completable, and the other path's error stands.
    if !open
        .iter()
        .any(|o| matches!(o.outcome, Outcome::Missing(_)))
    {
        return None;
    }
    unknown_status(&open).filter(|error| {
        error.code == ErrorCode::RevocationUnknown
            || error.details.contains_key("certificates_with_expired_crl")
            || error.details.contains_key(WITH_REPLACEABLE_CRL)
    })
}

/// The certificates with no CRL at all, once each, and whether there were
/// any, each as the report of the bytes it was decoded from.
fn without_crl(outcomes: &[&CertificateEvidence]) -> (bool, Vec<CertificateReport>) {
    reports(outcomes, |o| matches!(o, Outcome::Missing(None)))
}

/// The certificates whose only CRLs have expired, once each: a source can
/// refresh them, as Bouncy Castle drops expired CRLs and then fetches from
/// the certificate's points.
fn with_expired_crl(outcomes: &[&CertificateEvidence]) -> Vec<CertificateReport> {
    reports(outcomes, |o| {
        matches!(o, Outcome::Missing(Some((EXPIRED, _))))
    })
    .1
}

/// The certificates whose only CRLs are unusable for another reason a
/// source's CRL could replace (not yet valid, an issuingDistributionPoint that
/// cannot be used, an unsupported feature), once each. A CRL known to cover
/// another scope is set aside without a failure, and its certificate is
/// named as one without a CRL.
fn with_replaceable_crl(outcomes: &[&CertificateEvidence]) -> Vec<CertificateReport> {
    reports(outcomes, |o| {
        matches!(o, Outcome::Missing(Some((rank, _))) if *rank > EXPIRED && *rank <= REPLACEABLE)
    })
    .1
}

fn reports(
    outcomes: &[&CertificateEvidence],
    wanted: impl Fn(&Outcome) -> bool,
) -> (bool, Vec<CertificateReport>) {
    let mut seen: Vec<&str> = Vec::new();
    let mut listed: Vec<CertificateReport> = Vec::new();
    for outcome in outcomes {
        if wanted(&outcome.outcome) && !seen.contains(&outcome.sha256.as_str()) {
            seen.push(&outcome.sha256);
            // The certificate as it was judged, with the bytes it was decoded
            // from (PATH-031), so its report is the one `chain` has.
            listed.push(CertificateReport::clone(&outcome.certificate.report()));
        }
    }
    (!seen.is_empty(), listed)
}

/// The detail under which a rejected path's evidence names a CRL by its
/// index among the loaded CRLs, until the returned error is built.
const CRL_INDEX: &str = "crl_index";

/// The detail under which a `certificate_revoked` error names the entries
/// that list the certificate in the CRL it reports (CRL-065), the first
/// `report::FAILURE_CRL_ENTRIES` of them.
const CRL_ENTRIES: &str = "crl_entries";

/// The detail that counts the entries [`CRL_ENTRIES`] leaves out, itself left
/// out when that is none (CRL-065).
const CRL_ENTRIES_OMITTED: &str = "crl_entries_omitted";

/// The detail under which a rejected path's `certificate_revoked` names those
/// entries by their place in the CRL's index (`CrlContent::place_of`), until
/// the returned error is built.
const CRL_LISTED_AT: &str = "crl_listed_at";

/// Replace each CRL index in the error to be returned, and in the unusable
/// CRL it reports, with that CRL's report, its digest and header, and the
/// place of the entries that list a revoked certificate with the first of
/// those entries and the number of the others, all bounded whatever the CRL
/// holds (CRL-065). With no CRL at the index, `crl` is left out, never `null`
/// (LIB-T012). A report that does not serialize is recorded as
/// `{"serialization_error": <serde_json's message>}` (LIB-T025).
fn report_crls(error: &mut VerificationError, crls: &[LoadedCrl]) {
    report_crls_with(error, crls, |crl| crl.failure_report());
}

/// [`report_crls`] with the maker of a CRL's report given, so a test can
/// supply a report that does not serialize.
fn report_crls_with<'a, R: serde::Serialize>(
    error: &mut VerificationError,
    crls: &'a [LoadedCrl],
    report: impl Fn(&'a LoadedCrl) -> R,
) {
    let number = |value: serde_json::Value| usize::try_from(value.as_u64()?).ok();
    let named = |index: serde_json::Value| crls.get(number(index)?);
    let report = |crl: &'a LoadedCrl| crate::domain::detail_value(&report(crl));
    let listed_at = error.details.remove(CRL_LISTED_AT).and_then(number);
    if let Some(index) = error.details.remove(CRL_INDEX)
        && let Some(crl) = named(index)
    {
        error.details.insert("crl".into(), report(crl));
        if let Some(place) = listed_at {
            let listing = crl.failure_listing(place);
            let entries = crate::domain::detail_value(&listing.entries);
            error.details.insert(CRL_ENTRIES.into(), entries);
            if listing.omitted > 0 {
                error
                    .details
                    .insert(CRL_ENTRIES_OMITTED.into(), listing.omitted.into());
            }
        }
    }
    if let Some(details) = error
        .details
        .get_mut("unusable_crl")
        .and_then(|unusable| unusable.get_mut("details"))
        .and_then(|details| details.as_object_mut())
        && let Some(index) = details.remove(CRL_INDEX)
        && let Some(crl) = named(index)
    {
        details.insert("crl".into(), report(crl));
    }
}

// The ranks of unusable-CRL failures; the highest among a certificate's
// CRLs is reported. Up to `REPLACEABLE`, a CRL from a source can replace
// the unusable one: it has expired, is not yet valid, has an
// issuingDistributionPoint that cannot be used, uses a feature that is not
// supported, or is malformed. OpenSSL and BoringSSL score such a CRL below a
// valid one, or drop it when decoding, and then look the issuer's CRLs up
// in the store (`get_crl_delta`, `get_crl`), and Bouncy Castle fetches after
// any CRL failure. Above it, a source is not asked, by decision: a fetched
// usable CRL would still decide if supplied, but OpenSSL and BoringSSL do
// not score the signature and report its failure (or an unsupported
// signature algorithm) without another lookup (BoringSSL decides the tie
// with Bouncy Castle); an issuer without cRLSign signs no usable CRL; and a
// certificate whose own points cannot be read, or that lists more
// issuer-relative ones than are matched (CRL-010), is itself at fault. (A
// missing nextUpdate is no defect, CRL-002: the CRL's other defects rank
// it.) A CRL
// scoped to a point, for a certificate that lists none, is replaceable: the
// certificate is asked about by certificate and issuer.

/// An expired CRL: replaceable (a source's CRL can decide).
const EXPIRED: u8 = 1;
/// Not yet valid: replaceable.
const NOT_YET_VALID: u8 = 2;
/// The highest replaceable rank (an unusable issuingDistributionPoint, an
/// unsupported feature, a malformed CRL, a point scope for a certificate
/// that lists none): offered to a source.
const REPLACEABLE: u8 = 3;
/// Stuck, a source is not asked: a CRL signed with an algorithm the engine
/// cannot verify, or a certificate whose own points cannot be matched with a
/// CRL's, as they cannot be read or more of them are issuer-relative than
/// [`listed_points::MAX_RELATIVE_POINTS`].
const UNUSABLE: u8 = 4;
/// An issuer without cRLSign: stuck.
const NO_CRL_SIGN: u8 = 5;
/// A bad signature: stuck. (An unsupported signature algorithm is
/// `UNUSABLE`: it is not proof of forgery.)
const FORGED: u8 = 6;
// `stuck_paths`, `with_replaceable_crl` and `unknown_status` compare these
// with `<=` and `>`: inserting a rank must keep the order, and the groups
// (replaceable up to `REPLACEABLE`, stuck above it) must be revisited.
const _: () = assert!(
    EXPIRED < NOT_YET_VALID
        && NOT_YET_VALID < REPLACEABLE
        && REPLACEABLE < UNUSABLE
        && UNUSABLE < NO_CRL_SIGN
        && NO_CRL_SIGN < FORGED
);

/// The detail naming certificates whose only CRLs are unusable for a reason
/// other than expiry that a CRL from a source could replace.
pub(crate) const WITH_REPLACEABLE_CRL: &str = "certificates_with_replaceable_crl";

/// The failure for paths without a revocation: unknown status naming every
/// certificate without any CRL, else the most specific unusable CRL.
fn unknown_status(outcomes: &[&CertificateEvidence]) -> Option<VerificationError> {
    // Each certificate in full, so that a CRL source can be asked about it
    // whichever candidate path it was on.
    let (any_without, missing) = without_crl(outcomes);
    let expired = with_expired_crl(outcomes);
    let unusable = with_replaceable_crl(outcomes);
    let named = |mut error: VerificationError| {
        if !expired.is_empty() {
            error = error.detail("certificates_with_expired_crl", expired.clone());
        }
        if !unusable.is_empty() {
            error = error.detail(WITH_REPLACEABLE_CRL, unusable.clone());
        }
        error
    };
    let mut best: Option<&(u8, VerificationError)> = None;
    for outcome in outcomes {
        if let Outcome::Missing(Some(failure)) = &outcome.outcome
            && best.is_none_or(|b| failure.0 > b.0)
        {
            best = Some(failure);
        }
    }
    // A certificate with no CRL at all makes the result unknown, so that it
    // can be retrieved; the most specific unusable CRL is still reported
    // with it. Only when no certificate simply lacks one does that failure
    // decide.
    match best {
        // Every failure is one a source's CRL could replace: the error
        // stands, and names the certificates to ask about.
        Some((rank, error)) if !any_without && *rank <= REPLACEABLE => Some(named(error.clone())),
        Some((_, error)) if !any_without => Some(error.clone()),
        best => {
            let error = VerificationError::new(
                ErrorCode::RevocationUnknown,
                Stage::Revocation,
                "no usable authoritative CRL for a certificate on the path",
            )
            .detail("certificates_without_crl", missing);
            let error = named(error);
            Some(error.detail_if_some("unusable_crl", best.map(|(_, failure)| failure)))
        }
    }
}

/// A revocation error naming the affected certificate.
fn revocation_error(
    certificate: &str,
    code: ErrorCode,
    message: impl Into<String>,
) -> VerificationError {
    VerificationError::new(code, Stage::Revocation, message)
        .detail("affected_certificate", certificate)
}

/// A revocation failure reported as webpki's own check reported it
/// (`RevocationFailure`), naming the affected certificate.
fn reported_revocation_error(certificate: &str, failure: RevocationFailure) -> VerificationError {
    failure.report().detail("affected_certificate", certificate)
}

/// A name of a distribution point, as RFC 5280 section 6.3.3 compares it: a
/// directoryName (an issuer-relative name expanded to one) compares as
/// CRL-041 compares names, any other GeneralName by its DER encoding, as
/// OpenSSL's `GENERAL_NAME_cmp` and Bouncy Castle's `GeneralName.equals`
/// compare it (a URI byte for byte).
enum PointName {
    Directory(CanonicalName),
    Other(Vec<u8>),
}

impl PointName {
    fn of(name: &x509_cert::ext::pkix::name::GeneralName) -> Option<Self> {
        use x509_cert::ext::pkix::name::GeneralName;
        match name {
            GeneralName::DirectoryName(name) => Some(Self::Directory(comparable(name))),
            other => other.to_der().ok().map(Self::Other),
        }
    }

    /// A name that could not be encoded (`comparable`, `read_name`, an
    /// expansion that failed) is held as no bytes and matches nothing, not
    /// even another such name. [`ScopeNames`] looks a name up by this rule,
    /// which the tests hold it to.
    #[cfg(test)]
    fn matches(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Directory(a), Self::Directory(b)) => !a.der().is_empty() && a.matches(b),
            (Self::Other(a), Self::Other(b)) => a == b,
            _ => false,
        }
    }
}

/// The names of a CRL's issuingDistributionPoint, kept to look others up in:
/// a point may have as many names as a CRL is long, and every certificate the
/// CRL is judged for asks for its own (LIMIT-T046). A lookup finds a name
/// exactly when one of them matches it by `PointName::matches`, the rule,
/// which the tests keep to hold a lookup to.
struct ScopeNames {
    directories: NameIndex,
    /// The encodings of the other names, sorted.
    others: Sorted,
}

impl FromIterator<PointName> for ScopeNames {
    fn from_iter<T: IntoIterator<Item = PointName>>(names: T) -> Self {
        let mut others = Vec::new();
        let directories = names
            .into_iter()
            .filter_map(|name| match name {
                // One that could not be encoded, which matches nothing.
                PointName::Directory(name) if name.der().is_empty() => None,
                PointName::Directory(name) => Some(name),
                PointName::Other(name) => {
                    others.push(name);
                    None
                }
            })
            .collect();
        Self {
            directories,
            others: Sorted::once(others),
        }
    }
}

impl ScopeNames {
    /// Whether the directoryName `name` is one of them.
    fn names(&self, name: &CanonicalName) -> bool {
        self.directories.holds(name)
    }

    /// Whether one of them is one of `other`'s.
    fn meets(&self, other: &Self) -> bool {
        self.directories.sorted().meets(other.directories.sorted())
            || self.others.meets(&other.others)
    }

    /// How many names there are, for tests.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.directories.sorted().len() + self.others.len()
    }
}

/// `name`, read from an extension, as a name CRL-041 compares. A name that
/// does not re-encode is held as no bytes, which `PointName::matches` and
/// the cRLIssuer check let match nothing.
/// Nothing in an extension was read as a UniversalString (PATH-034), so a
/// value tagged as its placeholder stays what it is, and matches only its
/// own bytes.
fn comparable(name: &x509_cert::name::Name) -> CanonicalName {
    CanonicalName::new(name.to_der().unwrap_or_default())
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

/// A certificate's or CRL's issuer, whose UniversalString values the reader
/// holds as placeholders (PATH-034), restored as `evaluate_crls` restores
/// them, as a name CRL-041 compares.
fn read_name(name: &x509_cert::name::Name) -> CanonicalName {
    CanonicalName::new(crate::universal_string::name_der(name).unwrap_or_default())
}

/// The names of a distribution point name: a fullName's GeneralNames, or a
/// nameRelativeToCRLIssuer appended to `base`, the DER name of the CRL issuer
/// it is relative to (OpenSSL `crldp_full_name` and the CRL's cached
/// `dpname`; Bouncy Castle `checkDistributionPointName`). The RDN is appended
/// to `base` as given, so an issuer's restored UniversalString (`read_name`)
/// stays restored and nothing of the extension is.
fn point_names(
    name: &x509_cert::ext::pkix::name::DistributionPointName,
    base: &[u8],
) -> Vec<PointName> {
    use x509_cert::ext::pkix::name::DistributionPointName;
    match name {
        DistributionPointName::FullName(names) => names.iter().filter_map(PointName::of).collect(),
        DistributionPointName::NameRelativeToCRLIssuer(rdn) => {
            let expanded = crate::der::one(base, 0x30).ok().and_then(|base| {
                let body = [base.body, &rdn.to_der().ok()?].concat();
                ::der::asn1::AnyRef::new(::der::Tag::Sequence, &body)
                    .ok()?
                    .to_der()
                    .ok()
            });
            vec![PointName::Directory(CanonicalName::new(
                expanded.unwrap_or_default(),
            ))]
        }
    }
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

#[derive(Clone)]
struct IssuerIdentity {
    key_id: Option<Vec<u8>>,
    spki: Vec<u8>,
}

/// The subject key identifier bytes when present, and the SPKI DER.
fn issuer_identity(cert: &Certificate) -> Result<IssuerIdentity> {
    let key_id = cert
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == SubjectKeyIdentifier::OID)
        .and_then(|e| SubjectKeyIdentifier::from_der(e.extn_value.as_bytes()).ok())
        .map(|ski| ski.0.as_bytes().to_vec());
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(crate::compat_error)?;
    Ok(IssuerIdentity { key_id, spki })
}

/// Whether the CRL signature verifies under `spki`. `None` when the signature
/// algorithm is not one we can map to a digest: the CRL is then unsupported,
/// not forged. A signature that is not whole octets does not verify.
/// `digest` gives the tbsCertList's digest under a digest algorithm, which
/// the signature is verified over, as over the tbsCertList itself
/// (`crypto::verify_spki_digest`, LIMIT-T028).
fn signed_by(
    spki: &[u8],
    algorithm: &::der::asn1::ObjectIdentifier,
    signature: &::der::asn1::BitString,
    digest: &mut dyn FnMut(crate::crypto::Hash) -> Vec<u8>,
) -> Option<bool> {
    let oid = algorithm.as_bytes();
    let hash = match oid {
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11] => crate::crypto::Hash::Sha256,
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 12] => crate::crypto::Hash::Sha384,
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 4]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 13] => crate::crypto::Hash::Sha512,
        _ => return None,
    };
    Some(signature.as_bytes().is_some_and(|signature| {
        crate::crypto::verify_spki_digest(spki, hash, oid, &digest(hash), signature).is_ok()
    }))
}

/// reasonCode (2.5.29.21): compared as an OID, without allocating.
const REASON_CODE: ::der::asn1::ObjectIdentifier =
    ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.21");

/// Whether the CRL lists `serial` and its listing releases the certificate
/// rather than revoking it: every entry for the serial carries reasonCode
/// removeFromCRL (8), which OpenSSL (`cert_crl`) and Bouncy Castle (step k)
/// agree releases, and no entry of the CRL carries a critical extension.
/// Where a serial is listed twice (CRL-064) both references read one entry,
/// the first, and rssig reads every one, so a second entry that revokes
/// counts (CRL-016, a departure that rejects more). OpenSSL
/// fails a CRL with a critical entry extension as unhandled (3a3f1356
/// `x_crl.c:198-201`, then `cert_crl`) unless it is certificateIssuer, which
/// it matches per entry and rssig does not (CRL-T076); Bouncy Castle checks
/// only the matched entry. Failing closed, the listing then revokes. webpki and
/// BoringSSL revoke on any entry. Used where a usable CRL decides alone
/// (CRL-016), and by the test-only cross-check.
fn lists_releasing(crl: &CrlContent, serial: &[u8]) -> bool {
    !crl.has_critical_entry_extension()
        && crl.listing(serial).is_some_and(|listing| listing.releases)
}

/// Whether `entry` carries reasonCode removeFromCRL (8).
fn removed_from_crl(entry: &RevokedCert) -> bool {
    entry
        .crl_entry_extensions
        .iter()
        .flatten()
        .any(|e| e.extn_id == REASON_CODE && e.extn_value.as_bytes() == [0x0a, 1, 8])
}

/// Whether the CRL lists `serial` and its listing revokes: every listing
/// that does not release (`lists_releasing`). Used to name the CRL whose
/// listing revokes when a release does not apply (CRL-016).
fn lists_revoking(crl: &CrlContent, serial: &[u8]) -> bool {
    crl.lists(serial) && !lists_releasing(crl, serial)
}

/// The invalidityDate CRL entry extension (RFC 5280, 5.3.2).
const INVALIDITY_DATE: ::der::asn1::ObjectIdentifier =
    ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.24");

/// TIME-015: when the CRL lists `serial` and every entry for it is dated
/// after `signed.at`, a timestamped signer's signing time, with a reason in
/// `DatedRevocationReason` (affiliationChanged, superseded and
/// cessationOfOperation, each a statement that the key was not
/// compromised; for a TSA's own certificate, at its token's time,
/// unspecified too, TIME-017), the first such entry: the report names the
/// reason by the same type, so the rule and TIME-016 cannot drift apart.
/// Every other reason, and none, revokes whatever the date.
///
/// An entry is dated after `at` when its revocationDate and its
/// invalidityDate, if present, are both later than `at` and neither is later
/// than the CRL's own thisUpdate. Anything that cannot be read as such
/// (another reason, none, a value of another shape, a critical or repeated
/// extension) is no such listing, so it revokes.
fn listed_after_signing(
    crl: &CrlContent,
    serial: &[u8],
    signed: SignedAt,
) -> Option<DiscountedEntry> {
    // A critical extension on any entry may change how the CRL is read, so
    // nothing in it is discounted, as CRL-016 releases nothing from such a
    // CRL (`lists_releasing`) and OpenSSL fails it.
    if crl.has_critical_entry_extension() {
        return None;
    }
    let dated = crl.listing(serial)?.dated?;
    let discounted = if signed.tsa { dated.tsa } else { dated.signer };
    (discounted && dated.earliest > signed.at).then_some(dated.first)
}

impl DiscountedEntry {
    /// `entry`, of a CRL issued at `issued`, as TIME-015 reads it: its dates
    /// and its reasonCode, whichever that is. `None` for an entry that
    /// revokes whatever the signing time, as it cannot be read so.
    fn read(entry: &RevokedCert, issued: u64) -> Option<Self> {
        let mut reason = None;
        let mut invalid_at = None;
        for extension in entry.crl_entry_extensions.iter().flatten() {
            // Read only what the rule needs, each once and not critical:
            // anything else critical, or a repeated value, may change the
            // entry's meaning, so the entry revokes.
            if extension.critical {
                return None;
            }
            if extension.extn_id == REASON_CODE {
                match extension.extn_value.as_bytes() {
                    [0x0a, 1, code] if reason.is_none() => reason = Some(*code),
                    _ => return None,
                }
            } else if extension.extn_id == INVALIDITY_DATE {
                if invalid_at.is_some() {
                    return None;
                }
                let time =
                    ::der::asn1::GeneralizedTime::from_der(extension.extn_value.as_bytes()).ok()?;
                invalid_at = Some(time.to_unix_duration().as_secs());
            }
        }
        let reason = reason?;
        let revoked_at = entry.revocation_date.to_unix_duration().as_secs();
        // A CRL cannot attest a revocation it dates after its own issue: such
        // an entry is inconsistent, so it revokes.
        if revoked_at > issued || invalid_at.is_some_and(|invalid| invalid > issued) {
            return None;
        }
        Some(Self {
            revoked_at,
            reason,
            invalid_at,
        })
    }
}

fn has_extension(cert: &Certificate, oid: &str) -> bool {
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .any(|e| crate::oid::dotted(&e.extn_id) == oid)
}

/// The failure of a store without a configured root (PATH-001).
fn no_trust_anchors() -> VerificationError {
    VerificationError::new(
        ErrorCode::UntrustedRoot,
        Stage::CertificateChain,
        "no trust anchors configured",
    )
}

/// How often this thread did each piece of work that depends on the trust
/// store alone and is kept for a verification (LIMIT-T029), for
/// `trust_inputs_read_once` below.
#[cfg(test)]
mod counts {
    use core::cell::Cell;
    use std::thread::LocalKey;
    std::thread_local! {
        /// Configured roots read as anchors.
        pub(super) static ANCHORS: Cell<usize> = const { Cell::new(0) };
        /// Configured roots decoded for revocation and PATH-007.
        pub(super) static DECODES: Cell<usize> = const { Cell::new(0) };
        /// CRLs loaded in full.
        pub(super) static LOADS: Cell<usize> = const { Cell::new(0) };
        /// CRLs whose issuer the prefilter read.
        pub(super) static ISSUERS: Cell<usize> = const { Cell::new(0) };
        /// Readings of all the decoded roots together: their cRLSign
        /// permissions, the roots of an extKeyUsage's key, their subjects.
        pub(super) static ROOT_READINGS: Cell<usize> = const { Cell::new(0) };
        /// CRL signatures checked under an issuer key (LIMIT-T038).
        pub(super) static CRL_CHECKS: Cell<usize> = const { Cell::new(0) };
        /// CRL tbsCertLists digested for a signature check (LIMIT-T038).
        pub(super) static CRL_DIGESTS: Cell<usize> = const { Cell::new(0) };
        /// CRL entries read to index a CRL by serial (LIMIT-T041).
        pub(super) static CRL_ENTRIES_INDEXED: Cell<usize> = const { Cell::new(0) };
        /// CRL entries whose serial a lookup read (LIMIT-T041).
        pub(super) static CRL_ENTRIES_READ: Cell<usize> = const { Cell::new(0) };
        /// CRLs hashed whole for the SHA-256 a result names (LIMIT-T044).
        pub(super) static CRL_HASHES: Cell<usize> = const { Cell::new(0) };
        /// Reports of a CRL made for a failure (LIMIT-T045).
        pub(super) static CRL_FAILURE_REPORTS: Cell<usize> = const { Cell::new(0) };
        /// CRLs compared by their bytes, to tell a copy (LIMIT-T044) or to
        /// order two (LIMIT-T046).
        pub(super) static CRL_COMPARISONS: Cell<usize> = const { Cell::new(0) };
        /// CRL extensions read to find those the rules judge a CRL's scope
        /// and cRLNumber by (LIMIT-T046).
        pub(super) static CRL_EXTENSIONS_READ: Cell<usize> = const { Cell::new(0) };
        /// CRL issuingDistributionPoints decoded for the rules (LIMIT-T046).
        pub(super) static CRL_POINTS_READ: Cell<usize> = const { Cell::new(0) };
        /// Names of those points made ready to be compared (LIMIT-T046).
        pub(super) static CRL_NAMES_READ: Cell<usize> = const { Cell::new(0) };
        /// Names of a CRL, of its point or its authorityKeyIdentifier, that a
        /// certificate's name was compared with (LIMIT-T046).
        pub(super) static CRL_NAMES_COMPARED: Cell<usize> = const { Cell::new(0) };
        /// Names of certificates encoded again for rssig's check of a path or
        /// a CRL's issuer (LIMIT-T048).
        pub(super) static CERT_NAMES_ENCODED: Cell<usize> = const { Cell::new(0) };
        /// Certificates hashed to name them in what a path established
        /// (LIMIT-T048).
        pub(super) static CERT_HASHES: Cell<usize> = const { Cell::new(0) };
        /// Certificates encoded again to tell copies apart (LIMIT-T048).
        pub(super) static CERT_ENCODINGS: Cell<usize> = const { Cell::new(0) };
        /// Times a CRL's issuer was looked up to tell whether the CRL may
        /// apply to a search (LIMIT-T048).
        pub(super) static CRLS_LOOKED_UP: Cell<usize> = const { Cell::new(0) };
        /// Certificates compared whole with one on a path (LIMIT-T048).
        pub(super) static CERTIFICATES_COMPARED: Cell<usize> = const { Cell::new(0) };
        /// Certificates whose key was read as an issuer's (LIMIT-T048).
        pub(super) static CERT_KEYS: Cell<usize> = const { Cell::new(0) };
        /// CRL issuers compared with a certificate's (LIMIT-T048).
        pub(super) static CRL_ISSUERS_COMPARED: Cell<usize> = const { Cell::new(0) };
        /// Certificates' cRLDistributionPoints decoded, to judge the path's
        /// extensions or a CRL's scope (LIMIT-T018).
        pub(super) static CERT_POINTS_READ: Cell<usize> = const { Cell::new(0) };
        /// Names of certificates' points and issuerAltNames made ready to be
        /// compared (LIMIT-T018).
        pub(super) static CERT_NAMES_READ: Cell<usize> = const { Cell::new(0) };
    }
    /// Count `more` pieces of one kind of work.
    pub(super) fn add(count: &'static LocalKey<Cell<usize>>, more: usize) {
        count.with(|count| count.set(count.get() + more));
    }
    /// The counts since the last call, which it resets.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct Work {
        pub(super) anchors: usize,
        pub(super) decodes: usize,
        pub(super) loads: usize,
        pub(super) issuers: usize,
    }
    /// The readings of all the decoded roots since the last call, which it
    /// resets.
    pub(super) fn root_readings() -> usize {
        ROOT_READINGS.with(Cell::take)
    }
    /// The CRL signature checks and CRL digests since the last call, which
    /// it resets (LIMIT-T038).
    pub(super) fn crl_signature_work() -> (usize, usize) {
        (CRL_CHECKS.with(Cell::take), CRL_DIGESTS.with(Cell::take))
    }
    /// The CRL entries indexed and the entries lookups read since the last
    /// call, which it resets (LIMIT-T041).
    pub(super) fn crl_entry_work() -> (usize, usize) {
        (
            CRL_ENTRIES_INDEXED.with(Cell::take),
            CRL_ENTRIES_READ.with(Cell::take),
        )
    }
    /// Since the last call, which resets them (LIMIT-T044): the CRLs hashed
    /// whole for a result, a report made from a CRL's DER included, and the
    /// CRLs such a report decoded.
    pub(super) fn whole_crl_work() -> (usize, usize) {
        let decoded = crate::report::CRLS_DECODED.with(Cell::take);
        (CRL_HASHES.with(Cell::take) + decoded, decoded)
    }
    /// The CRL extensions, issuingDistributionPoints and names of those
    /// points read since the last call, which it resets (LIMIT-T046).
    pub(super) fn crl_scope_work() -> (usize, usize, usize) {
        (
            CRL_EXTENSIONS_READ.with(Cell::take),
            CRL_POINTS_READ.with(Cell::take),
            CRL_NAMES_READ.with(Cell::take),
        )
    }
    /// The names of certificates encoded again, the certificates hashed,
    /// encoded again and read as an issuer, and the CRL issuers compared with one's, since the last
    /// call, which it resets (LIMIT-T048).
    pub(super) fn certificate_work() -> [usize; 5] {
        [
            CERT_NAMES_ENCODED.with(Cell::take),
            CERT_HASHES.with(Cell::take),
            CERT_ENCODINGS.with(Cell::take),
            CERT_KEYS.with(Cell::take),
            CRL_ISSUERS_COMPARED.with(Cell::take),
        ]
    }
    /// The cRLDistributionPoints of certificates decoded, and the names of
    /// certificates made ready, since the last call, which it resets
    /// (LIMIT-T018).
    pub(super) fn certificate_scope_work() -> (usize, usize) {
        (
            CERT_POINTS_READ.with(Cell::take),
            CERT_NAMES_READ.with(Cell::take),
        )
    }
    pub(super) fn take() -> Work {
        Work {
            anchors: ANCHORS.with(Cell::take),
            decodes: DECODES.with(Cell::take),
            loads: LOADS.with(Cell::take),
            issuers: ISSUERS.with(Cell::take),
        }
    }
}

/// LIMIT-T029: the configured roots and CRLs are read once for a
/// verification, however many path searches it runs.
#[cfg(test)]
mod trust_inputs_read_once {
    use super::counts::{self, Work};
    use super::*;
    use crate::VerifyOptions;
    use crate::format::Format;
    use crate::verify::verify_inner_budget;

    const AT: u64 = 1_800_000_000;
    /// 32 signatures, each with a timestamp: 64 path searches.
    const MANY: &[u8] = include_bytes!("../../tests/fixtures/limit-reports-64.exe");
    const ROOT: &[u8] = include_bytes!("../../tests/fixtures/root.der");
    const GOOD_CRL: &[u8] = include_bytes!("../../tests/fixtures/good.crl");
    const UNRELATED_CRL: &[u8] =
        include_bytes!("../../tests/fixtures/crl-unrelated-1500-entries.crl");

    fn store(crls: &[&[u8]]) -> TrustStore {
        let mut store = TrustStore::default();
        store.add_roots(ROOT).unwrap();
        for crl in crls {
            store.add_crl(crl).unwrap();
        }
        store
    }

    /// The signatures `store` verifies in `MANY` with revocation on, under
    /// `budget`.
    fn verified(store: &TrustStore, budget: &Budget) -> usize {
        verify_inner_budget(MANY, &VerifyOptions::trusted(store, AT), Format::Pe, budget)
            .unwrap()
            .signatures
            .len()
    }

    /// Each of the 64 searches read the root and both CRLs again before.
    #[test]
    fn many_searches_read_each_root_and_crl_once() {
        let store = store(&[GOOD_CRL, UNRELATED_CRL]);
        let budget = Budget::default();
        counts::take();
        counts::root_readings();
        assert_eq!(verified(&store, &budget), 32);
        assert_eq!(budget.path_searches.used(), 64);
        assert_eq!(
            counts::take(),
            Work {
                anchors: 1,
                decodes: 1,
                loads: 1,
                issuers: 2,
            }
        );
        // The roots' cRLSign permissions and their subjects, each read once
        // for the 64 searches; no signer here is without an extKeyUsage.
        assert_eq!(counts::root_readings(), 2);
    }

    /// What one search of `good-pe64.exe` answers under `budget`, with
    /// revocation on, and the work it did.
    fn searched(store: &TrustStore, budget: &Budget) -> (Result<(), VerificationError>, Work) {
        counts::take();
        let result = verify_inner_budget(
            include_bytes!("../../tests/fixtures/good-pe64.exe"),
            &VerifyOptions::trusted(store, AT),
            Format::Pe,
            budget,
        )
        .map(|_| ())
        .map_err(|error| {
            VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms)
        });
        (result, counts::take())
    }

    /// PATH-007 without revocation: a signer that carries no extKeyUsage
    /// has every root decoded and read for one, and no CRL read. The second
    /// search of the verification decodes no root again.
    #[test]
    fn an_eku_free_signer_without_revocation_reads_the_roots_once() {
        let mut store = TrustStore::default();
        store
            .add_roots(include_bytes!("../../tests/fixtures/path-root.der"))
            .unwrap();
        let options =
            VerifyOptions::trusted_with_revocation(&store, AT, crate::RevocationPolicy::Disabled);
        let budget = Budget::default();
        let search = || {
            counts::take();
            counts::root_readings();
            let verified = verify_inner_budget(
                include_bytes!("../../tests/fixtures/good-path-leaf-no-eku.exe"),
                &options,
                Format::Pe,
                &budget,
            )
            .unwrap();
            assert_eq!(verified.signatures.len(), 1);
            (counts::take(), counts::root_readings())
        };
        // The roots of an extKeyUsage's key are the one reading of the
        // decoded roots: without revocation no cRLSign or subject is read.
        assert_eq!(
            search(),
            (
                Work {
                    anchors: 1,
                    decodes: 1,
                    loads: 0,
                    issuers: 0,
                },
                1
            )
        );
        assert_eq!(
            search(),
            (
                Work {
                    anchors: 0,
                    decodes: 0,
                    loads: 0,
                    issuers: 0,
                },
                0
            )
        );
        assert_eq!(budget.path_searches.used(), 2);
    }

    /// Nothing is kept past a verification: another one, with its own
    /// budget, reads the same store again.
    #[test]
    fn another_verification_reads_the_store_again() {
        let store = store(&[GOOD_CRL, UNRELATED_CRL]);
        for _ in 0..2 {
            let (result, work) = searched(&store, &Budget::default());
            result.unwrap();
            assert_eq!(
                work,
                Work {
                    anchors: 1,
                    decodes: 1,
                    loads: 1,
                    issuers: 2,
                }
            );
        }
    }

    /// A store that grows between the searches of one verification, as CRL
    /// retrieval's does: the next search judges by what was added, and reads
    /// that alone.
    #[test]
    fn a_search_reads_only_what_was_added_since_the_last() {
        let budget = Budget::default();
        let mut store = store(&[include_bytes!("../../tests/fixtures/expired.crl")]);
        let none = Work {
            anchors: 0,
            decodes: 0,
            loads: 0,
            issuers: 0,
        };
        let (result, work) = searched(&store, &budget);
        assert_eq!(result.unwrap_err().code, ErrorCode::CrlExpired);
        assert_eq!(
            work,
            Work {
                anchors: 1,
                decodes: 1,
                loads: 1,
                issuers: 1,
            }
        );
        // The good CRL is seen; the expired one is not loaded again.
        store.add_crl(GOOD_CRL).unwrap();
        let (result, work) = searched(&store, &budget);
        result.unwrap();
        assert_eq!(
            work,
            Work {
                loads: 1,
                issuers: 1,
                ..none
            }
        );
        // A clone holds the same roots and CRLs.
        let (result, work) = searched(&store.clone(), &budget);
        result.unwrap();
        assert_eq!(work, none);
        // Another root makes other roots, all read; the CRLs are the same.
        let before = store.clone();
        store
            .add_roots(include_bytes!(
                "../../tests/fixtures/path-roots-alternative.pem"
            ))
            .unwrap();
        assert!(store.root_count() > before.root_count());
        assert_eq!(before.root_count(), 1);
        let (result, work) = searched(&store, &budget);
        result.unwrap();
        assert_eq!(
            work,
            Work {
                anchors: store.root_count(),
                decodes: store.root_count(),
                ..none
            }
        );
    }

    /// A failure is not kept: a CRL, or a root, that does not read fails each
    /// search of a verification with the same error.
    #[test]
    fn a_failure_is_met_again_by_every_search() {
        let garbage = [0x30, 0x00];
        let mut unread_crl = store(&[GOOD_CRL]);
        unread_crl.crls.push(garbage[..].into());
        let mut unread_root = store(&[GOOD_CRL]);
        Arc::make_mut(&mut unread_root.roots).push(CertificateDer::from(garbage.to_vec()));
        for (store, again) in [
            (
                unread_crl,
                Work {
                    anchors: 0,
                    decodes: 0,
                    loads: 1,
                    issuers: 0,
                },
            ),
            (
                unread_root,
                Work {
                    anchors: 2,
                    decodes: 0,
                    loads: 0,
                    issuers: 0,
                },
            ),
        ] {
            let budget = Budget::default();
            let json = |error: VerificationError| serde_json::to_value(error).unwrap();
            let first = json(searched(&store, &budget).0.unwrap_err());
            let (second, work) = searched(&store, &budget);
            assert_eq!(first, json(second.unwrap_err()));
            assert_eq!(work, again);
        }
    }

    /// An application may share a store across threads, whatever a
    /// verification keeps of it.
    #[test]
    fn a_store_is_send_and_sync() {
        fn assert<T: Send + Sync + Clone + Default>() {}
        assert::<TrustStore>();
    }
}

/// LIMIT-T038: a CRL's signature is checked once under each issuer key, and
/// its tbsCertList digested once, for a verification, however many path
/// searches it runs; each search still charges `crypto_operations` for each
/// pair as it did when it checked them itself.
#[cfg(test)]
mod crl_signatures_checked_once {
    use super::counts;
    use super::*;
    use crate::VerifyOptions;
    use crate::format::Format;
    use crate::verify::verify_inner_budget;

    const AT: u64 = 1_800_000_000;
    const ROOT: &[u8] = include_bytes!("../../tests/fixtures/root.der");
    const GOOD_CRL: &[u8] = include_bytes!("../../tests/fixtures/good.crl");
    /// `good.crl` with one signature octet changed.
    const FORGED_CRL: &[u8] = include_bytes!("../../tests/fixtures/forged.crl");

    fn store(crls: &[&[u8]]) -> TrustStore {
        let mut store = TrustStore::default();
        store.add_roots(ROOT).unwrap();
        for crl in crls {
            store.add_crl(crl).unwrap();
        }
        store
    }

    /// What `bytes` verifies to with revocation on, under `budget`.
    fn verified(
        bytes: &[u8],
        store: &TrustStore,
        budget: &Budget,
    ) -> Result<crate::domain::VerificationBundle, VerificationError> {
        verify_inner_budget(
            bytes,
            &VerifyOptions::trusted(store, AT),
            Format::Pe,
            budget,
        )
        .map_err(|error| {
            VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms)
        })
    }

    /// A signer and its RFC 3161 timestamp, both issued by the root: two
    /// searches, each judging the two CRLs of the root's name under the
    /// root's key. Each search checked both CRLs before; now the second
    /// meets the first's results, and the charges are those of main.
    #[test]
    fn two_searches_check_each_crl_once_and_charge_as_before() {
        let store = store(&[GOOD_CRL, FORGED_CRL]);
        let budget = Budget::default();
        counts::crl_signature_work();
        let bundle = verified(
            include_bytes!("../../tests/fixtures/good-rfc3161.exe"),
            &store,
            &budget,
        )
        .unwrap();
        assert_eq!(bundle.signatures.len(), 1);
        assert_eq!(budget.path_searches.used(), 2);
        // The signer's SignerInfo (1) and the token's (1); then, in each of
        // the two searches, the path's one certificate signature (1) and
        // the two CRLs under the root's key (2), the second search's
        // charged though it checks nothing again: 2 + 2 * (1 + 2).
        assert_eq!(budget.crypto.used(), 8);
        // One check and one digest for each CRL, for both searches.
        assert_eq!(counts::crl_signature_work(), (2, 2));
    }

    /// A forged CRL alone stays forged for every search of a verification,
    /// whose later searches meet the first one's result.
    #[test]
    fn a_forged_crl_fails_every_search_alike() {
        let store = store(&[FORGED_CRL]);
        let budget = Budget::default();
        let json = |error: VerificationError| serde_json::to_value(error).unwrap();
        counts::crl_signature_work();
        let pe = include_bytes!("../../tests/fixtures/good-pe64.exe");
        let first = verified(pe, &store, &budget).unwrap_err();
        assert_eq!(first.code, ErrorCode::InvalidCrlSignature);
        let second = verified(pe, &store, &budget).unwrap_err();
        assert_eq!(json(first), json(second));
        assert_eq!(budget.path_searches.used(), 2);
        assert_eq!(counts::crl_signature_work(), (1, 1));
    }

    /// An outcome is the CRL's, not its place's in a store: under one budget,
    /// a store whose one CRL is forged fails as it does alone after a store
    /// whose one CRL, in the same place, verified. What a verification keeps
    /// of a CRL goes by the CRL the store holds (`TrustCache`), and this fails
    /// if it went by position.
    #[test]
    fn an_outcome_is_the_crls_not_its_places_in_a_store() {
        let budget = Budget::default();
        let pe = include_bytes!("../../tests/fixtures/good-pe64.exe");
        verified(pe, &store(&[GOOD_CRL]), &budget).unwrap();
        let error = verified(pe, &store(&[FORGED_CRL]), &budget).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidCrlSignature);
        let alone = verified(pe, &store(&[FORGED_CRL]), &Budget::default()).unwrap_err();
        assert_eq!(
            serde_json::to_value(error).unwrap(),
            serde_json::to_value(alone).unwrap()
        );
    }

    /// Each key has its own outcome: a CRL the root signed verifies under the
    /// root's key and not under another, asked in either order and again,
    /// with one check for each key and one digest for the CRL.
    #[test]
    fn each_key_keeps_its_own_outcome() {
        let crl = LoadedCrl::load(GOOD_CRL).unwrap();
        let root = Certificate::from_der(ROOT)
            .unwrap()
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap();
        let other = rssig_path::tests::forge::spki(0x5a);
        counts::crl_signature_work();
        for _ in 0..2 {
            assert_eq!(crl.signed_under(&other), Some(false));
            assert_eq!(crl.signed_under(&root), Some(true));
        }
        assert_eq!(counts::crl_signature_work(), (2, 1));
        // The forged copy fails under the root's key, after one digest of
        // its own.
        let forged = LoadedCrl::load(FORGED_CRL).unwrap();
        assert_eq!(forged.signed_under(&root), Some(false));
        assert_eq!(crl.signed_under(&root), Some(true));
        assert_eq!(counts::crl_signature_work(), (1, 1));
    }

    /// A check the budget refuses is made by no search and kept by none: the
    /// run ends with the refusal, and the CRL holds no outcome.
    #[test]
    fn a_refused_check_is_not_an_outcome() {
        let store = store(&[GOOD_CRL]);
        // The SignerInfo (1) and the path's certificate signature (1); the
        // CRL's check would be the third.
        let budget = Budget {
            crypto: crate::verify::budget::Counter::new("crypto_operations", 2),
            ..Budget::default()
        };
        counts::crl_signature_work();
        let error = verified(
            include_bytes!("../../tests/fixtures/good-pe64.exe"),
            &store,
            &budget,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(error.details["resource"], "crypto_operations");
        assert_eq!(error.details["used"], 2);
        assert_eq!(counts::crl_signature_work(), (0, 0));
        assert_eq!(budget.trust.crl_signature_outcomes(), 0);
        // With room for it the same verification checks it, and keeps it.
        let budget = Budget::default();
        verified(
            include_bytes!("../../tests/fixtures/good-pe64.exe"),
            &store,
            &budget,
        )
        .unwrap();
        assert_eq!(budget.crypto.used(), 3);
        assert_eq!(counts::crl_signature_work(), (1, 1));
        assert_eq!(budget.trust.crl_signature_outcomes(), 1);
    }
}

/// LIMIT-T041: a certificate's entries in a CRL are found by its serial
/// number, without reading the others, and are what a scan of the whole list
/// finds, in the CRL's order.
#[cfg(test)]
mod crl_entries_found_by_serial {
    use super::counts;
    use super::revocation_reporting::{REVOKING, at, edited, evidence_signed_at, reason, signer};
    use super::*;
    use crate::VerifyOptions;
    use crate::format::Format;
    use crate::verify::verify_inner_budget;
    use x509_cert::crl::CertificateList;
    use x509_cert::serial_number::SerialNumber;

    const AT: u64 = 1_800_000_000;
    const SIGNED: &[u8] = include_bytes!("../../tests/fixtures/good-pe64.exe");
    /// The other serials' entries in a [`long`] CRL.
    const OTHERS: u32 = 2_000;
    /// The most entries one lookup reads in a [`long`] CRL: a binary search's
    /// 12 of 2,002, the serial's own two and the one after them.
    const A_LOOKUP: usize = 12 + 2 + 1;

    /// Make `crl` list [`OTHERS`] other serials, half of them before its own
    /// entry for the signer and half after, and the signer again at the end,
    /// for superseded, as its first entry is made to.
    fn long(crl: &mut CertificateList) {
        let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
        assert_eq!(entries.len(), 1);
        entries[0].revocation_date = at(AT - 60);
        entries[0].crl_entry_extensions = Some(vec![reason(4)]);
        let own = entries[0].clone();
        let other = |serial: u32| RevokedCert {
            serial_number: SerialNumber::from(0x5000_0000 + serial),
            ..own.clone()
        };
        entries.splice(0..0, (0..OTHERS / 2).map(other));
        entries.extend((OTHERS / 2..OTHERS).map(other));
        entries.push(own.clone());
    }

    /// Each time a certificate is checked against a CRL of many entries, only
    /// its serial's entries are read, whatever is asked of them: whether the
    /// CRL lists it, releases it, revokes it, lists it after its signing time
    /// and which entries a revocation names. The CRL's other entries are read
    /// once, by the first check.
    #[test]
    fn a_certificate_is_checked_without_reading_the_other_entries() {
        let cert = signer(SIGNED);
        let crls = [edited(REVOKING, long)];
        // `lists` and `listed_after_signing`, which discounts the listing and
        // is asked again for the entry TIME-016 names; and `lists`,
        // `lists_releasing`, `lists_revoking` (which asks both) and the entries
        // the revocation names.
        for (signed_at, lookups) in [(Some(AT - 61), 3), (None, 5)] {
            for _ in 0..2 {
                let evidence = evidence_signed_at(&cert, true, &crls, &[], signed_at);
                match (signed_at, evidence.outcome) {
                    (Some(_), Outcome::Good(0)) => {}
                    (None, Outcome::Revoked(mut error)) => {
                        report_crls(&mut error, &crls);
                        assert_eq!(error.details[CRL_ENTRIES].as_array().unwrap().len(), 2);
                    }
                    _ => panic!("{signed_at:?}"),
                }
                let (_, read) = counts::crl_entry_work();
                assert!(
                    read <= lookups * A_LOOKUP,
                    "{read} entries read for {lookups} lookups"
                );
            }
        }
    }

    /// The path searches of one verification share the reading of a CRL's
    /// entries: the second reads none but those of the serials it asks for.
    #[test]
    fn two_searches_read_a_crls_other_entries_once() {
        let mut store = TrustStore::default();
        store
            .add_roots(include_bytes!("../../tests/fixtures/root.der"))
            .unwrap();
        // The edit leaves the CRL's signature forged, and what a forged CRL
        // lists is asked all the same (TIME-015).
        store.add_crl(&edited(REVOKING, long).bytes).unwrap();
        let budget = Budget::default();
        let mut indexed = 0;
        counts::crl_entry_work();
        for _ in 0..2 {
            let error = verify_inner_budget(
                SIGNED,
                &VerifyOptions::trusted(&store, AT),
                Format::Pe,
                &budget,
            )
            .map(|_| ())
            .map_err(|error| {
                VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms)
            })
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidCrlSignature);
            let (more, read) = counts::crl_entry_work();
            indexed += more;
            // The signature carries its root, so two paths are offered: the
            // signer is looked up on both, the carried root on the second.
            assert!(read <= 3 * A_LOOKUP, "{read} entries read");
        }
        assert_eq!(budget.path_searches.used(), 2);
        assert_eq!(indexed, OTHERS as usize + 2);
    }

    /// The serial of the INTEGER `octets`, of either sign.
    fn serial(octets: &[u8]) -> SerialNumber {
        let mut der = vec![0x02, u8::try_from(octets.len()).unwrap()];
        der.extend_from_slice(octets);
        SerialNumber::from_der(&der).unwrap()
    }
    /// A CRL that lists `entries`: each a serial's octets, its date and its
    /// reasonCode.
    fn listing(entries: &[(&[u8], u64, u8)]) -> LoadedCrl {
        edited(REVOKING, |crl| {
            crl.tbs_cert_list.revoked_certificates = Some(
                entries
                    .iter()
                    .map(|&(octets, date, code)| RevokedCert {
                        serial_number: serial(octets),
                        revocation_date: at(date),
                        crl_entry_extensions: Some(vec![reason(code)]),
                    })
                    .collect(),
            );
        })
    }

    /// Whatever a serial's sign, length and place, and however often it is
    /// listed, a lookup finds the entries a scan of the list finds, in the
    /// same order: the first and the last of the list, the smallest and the
    /// greatest, none for a serial between two listed ones, and none for one
    /// that differs from a listed one in sign or leading octets alone.
    #[test]
    fn a_lookup_finds_what_a_scan_of_the_list_finds() {
        let longest = [0x7f; 20];
        let listed: [&[u8]; 14] = [
            &[9],
            &[3],
            &[0x00, 0x80],
            &[0x80],
            &[3],
            &longest,
            &[1],
            &[1, 0],
            &[0],
            &[0xff],
            &[9],
            &[0x00, 0xff],
            &[3],
            &[7],
        ];
        let entries: Vec<_> = listed
            .iter()
            .zip(1u64..)
            .map(|(octets, place)| (*octets, AT - 100 + place, 4))
            .collect();
        let crl = listing(&entries);
        let empty = edited(REVOKING, |crl| {
            crl.tbs_cert_list.revoked_certificates = Some(Vec::new());
        });
        let absent = edited(REVOKING, |crl| {
            crl.tbs_cert_list.revoked_certificates = None;
        });
        let unlisted: [&[u8]; 9] = [
            &[],
            &[2],
            &[5],
            &[0, 3],
            &[0, 0],
            &[1, 0, 0],
            &[0x81],
            &[0xff, 0xff],
            &longest[1..],
        ];
        for octets in listed.iter().chain(&unlisted).copied() {
            for crl in [&crl, &empty, &absent] {
                let scanned: Vec<&RevokedCert> = crl
                    .tbs
                    .revoked_certificates
                    .iter()
                    .flatten()
                    .filter(|entry| entry.serial_number.as_bytes() == octets)
                    .collect();
                let found: Vec<&RevokedCert> = crl.entries_for(octets).collect();
                assert_eq!(found, scanned, "{octets:02x?}");
                assert_eq!(crl.lists(octets), !scanned.is_empty(), "{octets:02x?}");
            }
        }
        let times = |octets: &[u8]| crl.entries_for(octets).count();
        assert_eq!((times(&[3]), times(&[9]), times(&[0x80])), (3, 2, 1));
        assert!(unlisted.iter().all(|octets| !crl.lists(octets)));
    }

    /// A serial listed many times in a long list is found in the list's
    /// order: 600 entries of five serials, each entry with its own date, so
    /// that an index that sorted the entries without keeping equal serials
    /// in order would hand them back in another (a list as short as the
    /// others here is sorted the same way either way).
    #[test]
    fn a_serial_listed_many_times_in_a_long_list_is_found_in_the_lists_order() {
        let serials: [&[u8]; 5] = [&[7], &[3], &[0x00, 0x80], &[3, 0], &[1]];
        // The serials in an order that never settles: the place in the list
        // times a number coprime to five, plus a drift.
        let entries: Vec<(&[u8], u64, u8)> = (0..600u64)
            .map(|place| {
                let which = (place * 3 + place / 7) % 5;
                (serials[which as usize], AT - 1000 + place, 4)
            })
            .collect();
        let crl = listing(&entries);
        for octets in serials {
            let scanned: Vec<&RevokedCert> = crl
                .tbs
                .revoked_certificates
                .iter()
                .flatten()
                .filter(|entry| entry.serial_number.as_bytes() == octets)
                .collect();
            assert!(scanned.len() > 100, "{octets:02x?}");
            let found: Vec<&RevokedCert> = crl.entries_for(octets).collect();
            assert_eq!(found, scanned, "{octets:02x?}");
        }
    }

    /// Two encodings of one serial number never meet in a lookup, which
    /// compares octets: a CRL with a serial that is not the shortest, padded
    /// with 0x00 or 0xff, or that is empty, does not load.
    #[test]
    fn a_crl_with_a_padded_serial_does_not_load() {
        let bytes = listing(&[(&[0x12, 0x34], AT - 60, 4)]).bytes.clone();
        let place = bytes
            .windows(4)
            .position(|octets| octets == [0x02, 2, 0x12, 0x34])
            .unwrap();
        // The serial as written, to show the edits below are of the serial.
        assert!(LoadedCrl::load(&bytes).is_ok());
        for (first, second) in [(0x00, 0x34), (0xff, 0x80)] {
            let mut padded = bytes.clone();
            padded[place + 2] = first;
            padded[place + 3] = second;
            assert!(
                LoadedCrl::load(&padded).is_err(),
                "{first:02x} {second:02x}"
            );
        }
        // The reader of a list's entries refuses each form alone as well,
        // an INTEGER of no octets among them, which would be a second
        // encoding of zero.
        use x509_cert::serial_number::SerialNumber;
        assert!(<SerialNumber>::from_der(&[0x02, 0x01, 0x00]).is_ok());
        for refused in [
            &[0x02, 0x00][..],
            &[0x02, 0x02, 0x00, 0x01],
            &[0x02, 0x02, 0x00, 0x00],
            &[0x02, 0x02, 0xff, 0x80],
            &[0x02, 0x02, 0xff, 0xff],
        ] {
            assert!(<SerialNumber>::from_der(refused).is_err(), "{refused:02x?}");
        }
    }

    /// A serial listed twice, other entries before, between and after, is
    /// judged by both its entries in the CRL's order: TIME-015 discounts it
    /// only if both qualify and names the first; it is released only if both
    /// release it (CRL-016); and a revocation names both, first to last
    /// (CRL-065).
    #[test]
    fn a_serial_listed_twice_is_judged_by_both_entries_in_order() {
        let cert = signer(SIGNED);
        let own = cert.tbs_certificate.serial_number.as_bytes();
        let twice = |first: (u64, u8), second: (u64, u8)| {
            listing(&[
                (&[0x7f, 1], AT - 90, 1),
                (own, first.0, first.1),
                (&[0], AT - 90, 1),
                (own, second.0, second.1),
                (&[0x7f, 2], AT - 90, 1),
            ])
        };
        let signed = SignedAt {
            at: AT - 71,
            tsa: false,
        };
        let discounted = |first, second| {
            listed_after_signing(&twice(first, second), own, signed)
                .map(|entry| (entry.revoked_at, entry.reason))
        };
        let (superseded, changed) = ((AT - 65, 4), (AT - 70, 3));
        assert_eq!(discounted(superseded, changed), Some(superseded));
        assert_eq!(discounted(changed, superseded), Some(changed));
        let compromised = (AT - 65, 1);
        assert_eq!(discounted(superseded, compromised), None);
        assert_eq!(discounted(compromised, superseded), None);
        let removed = (AT - 65, 8);
        for (first, second, releases) in [
            (removed, removed, true),
            (removed, superseded, false),
            (superseded, removed, false),
        ] {
            let crl = twice(first, second);
            assert_eq!(lists_releasing(&crl, own), releases);
            assert_eq!(lists_revoking(&crl, own), !releases);
        }
        // A serial the CRL does not list neither releases nor revokes.
        let crl = twice(removed, removed);
        assert!(!lists_releasing(&crl, &[1]) && !lists_revoking(&crl, &[1]));
        for (first, second) in [(superseded, changed), (changed, superseded)] {
            let crls = [twice(first, second)];
            let evidence = evidence_signed_at(&cert, true, &crls, &[], None);
            let Outcome::Revoked(mut error) = evidence.outcome else {
                panic!("not revoked");
            };
            report_crls(&mut error, &crls);
            let times: Vec<_> = error.details[CRL_ENTRIES]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["revocation_time"].as_u64().unwrap())
                .collect();
            assert_eq!(times, [first.0, second.0]);
        }
    }
}

/// LIMIT-T044: what a search needs of a whole CRL (its SHA-256, its report,
/// what the entries it holds for a certificate say) is read once for a
/// verification, and is what a fresh reading gives.
#[cfg(test)]
mod crls_read_whole_once {
    use super::counts;
    use super::revocation_reporting::{REVOKING, at, edited, reason};
    use super::rssig_path::tests::forge;
    use super::*;
    use crate::VerifyOptions;
    use crate::format::Format;
    use crate::verify::verify_inner_budget;
    use ::der::asn1::{BitString, ObjectIdentifier, OctetString};
    use x509_cert::crl::{CertificateList, TbsCertList};
    use x509_cert::ext::Extension;
    use x509_cert::serial_number::SerialNumber;

    const AT: u64 = 1_800_000_000;
    const ROOT: &[u8] = include_bytes!("../../tests/fixtures/root.der");
    /// How often a [`listing`] lists its certificate.
    const TIMES: usize = 1_000;
    /// The most entries whose serial one lookup reads to find a serial listed
    /// [`TIMES`] times: a binary search's, and the entry it ends at.
    const TO_FIND: usize = 11 + 1;

    pub(super) fn store(root: &[u8], crls: &[&[u8]]) -> TrustStore {
        let mut store = TrustStore::default();
        store.add_roots(root).unwrap();
        for crl in crls {
            store.add_crl(crl).unwrap();
        }
        store
    }

    /// What `pe` verifies to with revocation on, under `budget`.
    fn verified(
        pe: &[u8],
        store: &TrustStore,
        budget: &Budget,
    ) -> Result<crate::domain::VerificationBundle, VerificationError> {
        verify_inner_budget(pe, &VerifyOptions::trusted(store, AT), Format::Pe, budget).map_err(
            |error| VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms),
        )
    }

    pub(super) fn extension(oid: &str, value: &[u8]) -> Extension {
        Extension {
            extn_id: ObjectIdentifier::new_unwrap(oid),
            critical: false,
            extn_value: OctetString::new(value).unwrap(),
        }
    }

    /// A CRL of the CA `issuer`, signed by its key `key`, that lists `serial`
    /// [`TIMES`] times, each entry dated 60 seconds before [`AT`] with
    /// reasonCode `code`.
    fn listing(issuer: &str, key: u8, serial: &SerialNumber, code: u8) -> Vec<u8> {
        use p256::ecdsa::{Signature, signature::Signer};
        let algorithm = x509_cert::spki::AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        };
        let entry = RevokedCert {
            serial_number: serial.clone(),
            revocation_date: at(AT - 60),
            crl_entry_extensions: Some(vec![reason(code)]),
        };
        let tbs = TbsCertList {
            version: x509_cert::Version::V2,
            signature: algorithm.clone(),
            issuer: x509_cert::name::Name::from_der(&forge::name(issuer)).unwrap(),
            this_update: at(AT - 50),
            next_update: Some(at(AT + 1000)),
            revoked_certificates: Some(vec![entry; TIMES]),
            crl_extensions: Some(vec![extension("2.5.29.20", &[2, 1, 1])]),
        };
        let signature: Signature = forge::key(key).sign(&tbs.to_der().unwrap());
        CertificateList {
            tbs_cert_list: tbs,
            signature_algorithm: algorithm,
            signature: BitString::from_bytes(signature.to_der().as_bytes()).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    /// One path search for `leaf` under `budget`, signed at `signed_at`.
    pub(super) fn searched(
        store: &TrustStore,
        leaf: &DecodedCertificate,
        certificates: &[DecodedCertificate],
        signed_at: Option<u64>,
        budget: &Budget,
    ) -> Result<TrustReport, VerificationError> {
        let request = ChainRequest {
            leaf,
            certificates,
            eku: CODE_SIGNING,
            signing_time: signed_at.map(|seconds| SigningTime {
                seconds,
                fraction: None,
            }),
            now: AT,
            revocation: true,
            critical_tsa_eku: false,
            absent_eku: AbsentEku::Rejected,
        };
        store.verify(request, budget).map_err(|error| {
            VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Cms)
        })
    }

    /// Both searches of a file, its signer's and its TSA's, and the result's
    /// own list name one CRL by its SHA-256: hashed once and not decoded
    /// again, where each search hashed it and the list decoded and hashed it
    /// too. One result relies on a CRL without nextUpdate
    /// (`decided_without_next_update`), the other on listings dated after the
    /// signing time (`revoked_after_signing`).
    #[test]
    fn a_crl_two_searches_and_the_result_name_is_hashed_once() {
        for (pe, crl, without, after) in [
            (
                &include_bytes!("../../tests/fixtures/good-countersignature.exe")[..],
                &include_bytes!("../../tests/fixtures/crl-root-no-next-update.crl")[..],
                2,
                0,
            ),
            (
                include_bytes!("../../tests/fixtures/time-expired-timestamped.exe"),
                include_bytes!(
                    "../../tests/fixtures/time-root-revoked-leaf-twice-superseded-and-cessation-after.crl"
                ),
                0,
                1,
            ),
        ] {
            let store = store(ROOT, &[crl]);
            let budget = Budget::default();
            counts::whole_crl_work();
            let bundle = verified(pe, &store, &budget).unwrap();
            assert_eq!(counts::whole_crl_work(), (1, 0));
            assert_eq!(budget.path_searches.used(), 2);
            let sha256 = crate::domain::hex(&crate::crypto::Hash::Sha256.digest(crl));
            assert_eq!(bundle.crls.len(), 1);
            assert_eq!(bundle.crls[0].sha256, sha256);
            let signature = &bundle.signatures[0];
            let named: Vec<_> = [
                signature.trust.as_ref(),
                signature
                    .timestamp_verification
                    .as_ref()
                    .and_then(|timestamp| timestamp.trust.as_ref()),
            ]
            .into_iter()
            .map(|trust| &trust.unwrap().revocation)
            .collect();
            let without_next_update: Vec<_> = named
                .iter()
                .flat_map(|report| &report.decided_without_next_update)
                .map(|decided| &decided.crl_sha256)
                .collect();
            let after_signing: Vec<_> = named
                .iter()
                .flat_map(|report| &report.revoked_after_signing)
                .map(|listed| &listed.crl_sha256)
                .collect();
            assert_eq!(without_next_update, vec![&sha256; without]);
            assert_eq!(after_signing, vec![&sha256; after]);
        }
    }

    /// Every search that fails for one CRL reports it: hashed once for them
    /// all and never decoded again, where each decoded and hashed it, and
    /// one report of it made, which holds the digests of its large values.
    #[test]
    fn a_crl_failed_searches_name_is_hashed_once_and_not_decoded_again() {
        let crl = include_bytes!("../../tests/fixtures/forged.crl");
        let store = store(ROOT, &[crl]);
        let budget = Budget::default();
        counts::whole_crl_work();
        counts::CRL_FAILURE_REPORTS.with(core::cell::Cell::take);
        for search in 0..3 {
            let error = verified(
                include_bytes!("../../tests/fixtures/good-pe64.exe"),
                &store,
                &budget,
            )
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidCrlSignature);
            assert!(error.details["crl"]["sha256"].is_string());
            assert_eq!(counts::whole_crl_work(), (usize::from(search == 0), 0));
            let made = counts::CRL_FAILURE_REPORTS.with(core::cell::Cell::take);
            assert_eq!(made, usize::from(search == 0));
        }
        assert_eq!(budget.path_searches.used(), 3);
    }

    /// What a failure names of a CRL by its digest, a large value of an entry
    /// that revokes the certificate among it, is hashed for the first failure
    /// of a verification alone, and every one holds what a fresh reading
    /// gives.
    #[test]
    fn a_failures_large_crl_values_are_hashed_once_for_all_searches() {
        let hashed = || crate::report::FAILURE_VALUES_HASHED.with(core::cell::Cell::take);
        let pe = include_bytes!("../../tests/fixtures/good-pe64.exe");
        let store = store(ROOT, &[&fixture("crl-root-past-report-bounds-revoked.crl")]);
        let json = |budget: &Budget| {
            let error = verified(pe, &store, budget).unwrap_err();
            assert_eq!(error.code, ErrorCode::CertificateRevoked);
            assert!(error.details[CRL_ENTRIES][0]["extensions"][2]["value_sha256"].is_string());
            serde_json::to_string(&error).unwrap()
        };
        let fresh = json(&Budget::default());
        let budget = Budget::default();
        hashed();
        for search in 0..3 {
            assert_eq!(json(&budget), fresh);
            // The issuer, one value of the CRL's and one of the entry's.
            assert_eq!(hashed(), if search == 0 { 3 } else { 0 }, "{search}");
        }
        // The entries kept are those of one certificate: another's are its own.
        let crls = [LoadedCrl::load(&fixture("crl-root-two-signers-listed-16-times.crl")).unwrap()];
        hashed();
        for (serial, more) in [(2, 48), (3, 48), (2, 0), (3, 0)] {
            let place = crls[0].place_of(&[serial]).unwrap();
            let mut error =
                VerificationError::new(ErrorCode::CertificateRevoked, Stage::Revocation, "x")
                    .detail(CRL_INDEX, 0usize)
                    .detail(CRL_LISTED_AT, place);
            report_crls(&mut error, &crls);
            for entry in error.details[CRL_ENTRIES].as_array().unwrap() {
                assert_eq!(entry["serial_number"], crate::domain::hex(&[serial]));
            }
            assert_eq!(hashed(), more, "{serial}");
        }
    }

    pub(super) fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(alloc::format!(
            "{}/../tests/fixtures/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap_or_else(|error| panic!("{name}: {error}"))
    }

    /// The report made from a CRL's loaded form is the one its bytes decode
    /// to, for every committed CRL that loads: among them ones without
    /// nextUpdate, which the CRL reader judges through a copy with another
    /// (`rssig_crl::read`). One it cannot judge is in
    /// `a_crl_that_does_not_reencode_to_its_bytes_is_not_judged`.
    #[test]
    fn a_loaded_crl_reports_what_its_bytes_decode_to() {
        let (mut loaded, mut without) = (0, 0);
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures");
        for entry in std::fs::read_dir(fixtures).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if !name.ends_with(".crl") {
                continue;
            }
            let bytes = fixture(&name);
            let Ok(crl) = LoadedCrl::load(&bytes) else {
                continue;
            };
            let json = |report: CrlReport| serde_json::to_string(&report).unwrap();
            let decoded = json(CrlReport::parse(&bytes).unwrap());
            assert_eq!(json(crl.report()), decoded, "{name}");
            assert_eq!(json(crl.report()), decoded, "{name}, again");
            loaded += 1;
            without += usize::from(crl.tbs.next_update.is_none());
        }
        assert!(loaded > 100 && without > 5, "{loaded} {without}");
    }

    /// The failure a search reports is the same JSON whether it is the
    /// verification's first, a later one that meets what the first kept of
    /// the CRL, or alone, and names the CRL as decoding its bytes does: for
    /// each code, each `reason` and each place under which a failure reports
    /// a CRL.
    #[test]
    fn a_failure_reports_a_crl_alike_in_a_first_and_a_later_search() {
        let json = |error: &VerificationError| serde_json::to_string(error).unwrap();
        let direct = ("good-pe64.exe", "root.der");
        let unknown = ("good-intermediate.exe", "root.der");
        let no_crl_sign = ("good-path-basic.exe", "crl-root-no-crl-sign.der");
        for ((pe, root), crls, code, reason) in [
            (direct, &["revoked.crl"][..], "certificate_revoked", None),
            (
                direct,
                &["crl-root-no-next-update-revoked.crl"],
                "certificate_revoked",
                None,
            ),
            (direct, &["expired.crl"], "crl_expired", None),
            (
                direct,
                &["bad-crl-not-yet-valid.crl"],
                "crl_not_yet_valid",
                None,
            ),
            (direct, &["forged.crl"], "invalid_crl_signature", None),
            (
                direct,
                &["crl-root-delta.crl"],
                "invalid_crl",
                Some("delta_crl"),
            ),
            (
                direct,
                &["crl-root-indirect.crl"],
                "invalid_crl",
                Some("indirect_crl"),
            ),
            (
                direct,
                &["crl-root-idp-named-point-no-next-update.crl"],
                "invalid_crl",
                Some("distribution_point_scope"),
            ),
            (
                direct,
                &["crl-root-idp-user-certs.crl"],
                "invalid_crl",
                Some("issuing_distribution_point"),
            ),
            (
                direct,
                &["crl-root-malformed-aki.crl"],
                "invalid_crl",
                Some("malformed_authority_key_identifier"),
            ),
            (
                direct,
                &["crl-root-critical-crl-number.crl"],
                "invalid_crl",
                Some("unknown_critical_extension"),
            ),
            (
                direct,
                &["crl-root-repeated-aki.crl"],
                "invalid_crl",
                Some("unsupported_or_malformed"),
            ),
            (
                direct,
                &["crl-root-unsupported-signature-algorithm.crl"],
                "invalid_crl",
                Some("unsupported_signature_algorithm"),
            ),
            (
                no_crl_sign,
                &["path-root.crl", "path-issuer.crl"],
                "invalid_key_usage",
                None,
            ),
            // Beside a certificate without a CRL, the failure is
            // `unusable_crl` in the unknown status.
            (unknown, &["crl-root-aki-expired.crl"], "crl_expired", None),
            (
                unknown,
                &["bad-crl-not-yet-valid.crl"],
                "crl_not_yet_valid",
                None,
            ),
            (unknown, &["forged.crl"], "invalid_crl_signature", None),
            (
                unknown,
                &["crl-root-critical-crl-number.crl"],
                "invalid_crl",
                Some("unknown_critical_extension"),
            ),
        ] {
            let pe = fixture(pe);
            let crls_der: Vec<Vec<u8>> = crls.iter().map(|name| fixture(name)).collect();
            let der: Vec<&[u8]> = crls_der.iter().map(Vec::as_slice).collect();
            let store = store(&fixture(root), &der);
            let budget = Budget::default();
            let first = verified(&pe, &store, &budget).unwrap_err();
            let later = verified(&pe, &store, &budget).unwrap_err();
            let alone = verified(&pe, &store, &Budget::default()).unwrap_err();
            assert_eq!(json(&first), json(&later), "{crls:?}");
            assert_eq!(json(&first), json(&alone), "{crls:?}");
            let whole = serde_json::to_value(&first).unwrap();
            let failure = match whole["details"].get("unusable_crl") {
                Some(unusable) => {
                    assert_eq!(first.code, ErrorCode::RevocationUnknown);
                    unusable
                }
                None => &whole,
            };
            assert_eq!(failure["code"], code, "{crls:?}");
            let details = &failure["details"];
            assert_eq!(details.get("reason").and_then(|v| v.as_str()), reason);
            let decoded = serde_json::to_value(CrlReport::parse(der[0]).unwrap()).unwrap();
            assert_eq!(details["crl"], decoded, "{crls:?}");
            for kept in [CRL_INDEX, CRL_LISTED_AT] {
                assert!(details.get(kept).is_none(), "{crls:?}: {kept}");
            }
            assert_eq!(
                details.get(CRL_ENTRIES).is_some(),
                code == "certificate_revoked"
            );
        }
    }

    /// A certificate a CRL lists many times is judged by all its entries
    /// once for the verification, whatever the rule: the entries that revoke
    /// it, that release it (CRL-016) and that are dated after its signing
    /// time (TIME-015). The first search that reports a revocation reads the
    /// first 16 again and counts the others (CRL-065); later searches read an
    /// entry only to find the serial.
    #[test]
    fn a_serial_listed_many_times_is_judged_once_for_all_searches() {
        let root = forge::Cert::ca("R", 3, "R", 3).der();
        let leaf =
            DecodedCertificate::decode(&forge::Cert::leaf("signer", 1, "R", 3).der()).unwrap();
        let serial = &leaf.tbs_certificate.serial_number;
        for (code, signed_at, listed, released) in [
            (4, None, TIMES, false),
            (4, Some(AT - 61), 0, false),
            (4, Some(AT - 60), TIMES, false),
            (1, Some(AT - 61), TIMES, false),
            (8, None, 0, true),
        ] {
            let store = store(&root, &[&listing("R", 3, serial, code)]);
            let budget = Budget::default();
            counts::crl_entry_work();
            for search in 0..3 {
                let result = searched(&store, &leaf, &[], signed_at, &budget);
                let read = counts::crl_entry_work().1;
                match result {
                    Ok(report) => {
                        assert_eq!(listed, 0, "{code} {signed_at:?}");
                        let dated = report.revocation.revoked_after_signing.len();
                        assert_eq!(dated, usize::from(!released));
                    }
                    Err(error) => {
                        assert_eq!(error.code, ErrorCode::CertificateRevoked);
                        let entries = error.details[CRL_ENTRIES].as_array().unwrap();
                        assert_eq!(entries.len(), listed.min(16), "{code} {signed_at:?}");
                        assert_eq!(error.details[CRL_ENTRIES_OMITTED], listed - 16);
                    }
                }
                // All of them, and the first again: what releases and what is
                // read by date are read apart, each up to the first entry
                // that settles it, and here one of the two stops at once.
                // Then those an error lists, the one after them, and a search
                // by halves for the last.
                let once = if search == 0 {
                    TIMES + 1 + 17 + TO_FIND
                } else {
                    0
                };
                assert!(
                    read <= once + 6 * TO_FIND,
                    "{code} {signed_at:?}: search {search} read {read} entries"
                );
            }
        }
    }

    /// However many paths a search offers through one issuer key, the entries
    /// that revoke the signer are listed once, for the error returned, where
    /// each path listed them.
    #[test]
    fn a_revocation_on_several_paths_lists_the_entries_once() {
        let root = forge::Cert::ca("R", 3, "R", 3).der();
        let leaf =
            DecodedCertificate::decode(&forge::Cert::leaf("signer", 1, "X", 2).der()).unwrap();
        // Certificates of the signer's one issuer key: a path through each.
        let certificates: Vec<DecodedCertificate> = (1..=4)
            .map(|serial| {
                let mut ca = forge::Cert::ca("X", 2, "R", 3);
                ca.serial = forge::tlv(2, &[1, serial]);
                DecodedCertificate::decode(&ca.der()).unwrap()
            })
            .collect();
        let crl = listing("X", 2, &leaf.tbs_certificate.serial_number, 4);
        let store = store(&root, &[&crl]);
        counts::crl_entry_work();
        let error = searched(&store, &leaf, &certificates, None, &Budget::default()).unwrap_err();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert_eq!(error.details[CRL_ENTRIES].as_array().unwrap().len(), 16);
        assert_eq!(error.details[CRL_ENTRIES_OMITTED], TIMES - 16);
        let read = counts::crl_entry_work().1;
        // Judged once, listed once (the first 16 and the one after them), and
        // found by each of four paths up to six times.
        let once = TIMES + 1 + 17 + TO_FIND;
        assert!(read <= once + 4 * 6 * TO_FIND, "{read} entries read");
        // More than one path found it: one alone reads no more than this.
        assert!(read > once + 6 * TO_FIND, "{read} entries read");
    }

    /// The OID of 39 octets, the most the decoder reads, that is written
    /// longest: each arc past the first two an octet of three digits.
    fn long_oid(last: u8) -> ObjectIdentifier {
        let mut octets = [0x7f; 39];
        (octets[0], octets[38]) = (0x77, last);
        ObjectIdentifier::from_bytes(&octets).unwrap()
    }

    /// An extension of each of `lengths`, under OIDs that differ.
    fn padding(lengths: &[usize]) -> Vec<Extension> {
        lengths
            .iter()
            .zip((0..=0x7f).rev())
            .map(|(&len, last)| Extension {
                extn_id: long_oid(last),
                critical: false,
                extn_value: OctetString::new(vec![0x5a; len]).unwrap(),
            })
            .collect()
    }

    /// The DER of a name of `count` RDNs of one attribute each.
    fn name_of(oid: &[u8], tag: u8, value: &[u8], count: usize) -> Vec<u8> {
        let attribute = [forge::tlv(6, oid), forge::tlv(tag, value)].concat();
        let rdn = forge::tlv(0x31, &forge::tlv(0x30, &attribute));
        forge::tlv(0x30, &rdn.repeat(count))
    }

    /// The octets of a commonName's type.
    const CN: &[u8] = &[0x55, 4, 3];

    /// A CRL, not signed, whose issuer is the DER `issuer` as given, with
    /// `extensions` and one entry for each of `entries`, the INTEGER of its
    /// serial number and its extensions, dated as late as X.509 writes.
    fn unsigned(
        issuer: &[u8],
        extensions: &[Extension],
        entries: &[(&[u8], &[Extension])],
    ) -> LoadedCrl {
        let der = |extensions: &[Extension]| extensions.to_vec().to_der().unwrap();
        let algorithm = forge::tlv(0x30, &long_oid(0x7f).to_der().unwrap());
        let time = forge::tlv(0x18, b"99991231235959Z");
        let entries: Vec<u8> = entries
            .iter()
            .flat_map(|(serial, extensions)| {
                forge::seq(&[forge::tlv(2, serial), time.clone(), der(extensions)])
            })
            .collect();
        let tbs = forge::seq(&[
            forge::tlv(2, &[1]),
            algorithm.clone(),
            issuer.to_vec(),
            time.clone(),
            time.clone(),
            forge::tlv(0x30, &entries),
            forge::tlv(0xa0, &der(extensions)),
        ]);
        let crl = forge::seq(&[tbs, algorithm, forge::tlv(3, &[0, 0])]);
        LoadedCrl::load(&crl).unwrap()
    }

    /// The details of a failure that names `crl` and its entries for
    /// `serial`, the CRL alike as the unusable one of an unknown status.
    fn held(crl: LoadedCrl, serial: &[u8]) -> serde_json::Value {
        let place = crl.place_of(serial).unwrap();
        let crls = [crl];
        let named =
            |code| VerificationError::new(code, Stage::Revocation, "x").detail(CRL_INDEX, 0usize);
        let mut revoked = named(ErrorCode::CertificateRevoked).detail(CRL_LISTED_AT, place);
        report_crls(&mut revoked, &crls);
        let mut unknown =
            VerificationError::new(ErrorCode::RevocationUnknown, Stage::Revocation, "x")
                .detail("unusable_crl", named(ErrorCode::CrlExpired));
        report_crls(&mut unknown, &crls);
        let nested = &unknown.details["unusable_crl"]["details"];
        assert_eq!(nested["crl"], revoked.details["crl"]);
        assert_eq!(nested.as_object().unwrap().len(), 1);
        serde_json::to_value(&revoked.details).unwrap()
    }

    /// CRL-065: what a failure holds of a CRL is bounded whatever the CRL
    /// holds, at under half the 64 KiB the command line lets a failure's
    /// report take (LIMIT-007). Built at the most each part can be: 16
    /// entries, each with three extensions, and eight extensions of the CRL,
    /// under the longest OIDs, serial number and dates, with each value of
    /// the length that writes the most JSON; and the longest of the issuers
    /// of up to 256 octets tried. Only the digits of the 18 counts of what is
    /// left out and of the 48 lengths of an entry's values are not at their
    /// most, and are allowed for. CRL-065 gives the figures.
    #[test]
    fn what_a_failure_holds_of_a_crl_is_bounded() {
        const EMAIL: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 1];
        /// The longest serial number that decodes: 21 octets.
        const SERIAL: &[u8] = &[0x7f; 21];
        let size = |value: &serde_json::Value| value.to_string().len();
        let mut issuers = Vec::new();
        for oid in [CN, EMAIL, &[0x77, 0x7f, 0x7f], long_oid(0x7f).as_bytes()] {
            for tag in [0x0c, 0x13, 0x16, 0x1a, 0x1e, 0x04] {
                let longest = |names: &mut dyn Iterator<Item = Vec<u8>>| {
                    names
                        .filter(|der| der.len() <= 256)
                        .max_by_key(Vec::len)
                        .filter(|der| x509_cert::name::Name::from_der(der).is_ok())
                };
                for value in [&b""[..], b"\x01", b"\"\"", &[1; 100], &[b'"'; 100]] {
                    // As many attributes as fit.
                    issuers.extend(longest(
                        &mut (1..=32).map(|count| name_of(oid, tag, value, count)),
                    ));
                }
                // One attribute as long as fits.
                issuers.extend(longest(
                    &mut (1..=250).map(|len| name_of(oid, tag, &vec![1; len], 1)),
                ));
            }
        }
        assert!(issuers.len() > 100, "{}", issuers.len());
        let issuer = issuers
            .iter()
            .max_by_key(|der| {
                let name = x509_cert::name::Name::from_der(der).unwrap();
                let report = crate::domain::DistinguishedName::parse(&name);
                serde_json::to_string(&report).unwrap().len()
            })
            .unwrap();
        // Longer than the CRL reader reads (65,534 octets): a CRL it rejects
        // still revokes beside a usable one, so only the CRL's own length
        // bounds a value.
        const LONGEST: usize = 70_000;
        let largest = [256, 257, LONGEST]
            .into_iter()
            .flat_map(|crl| [32, 33, LONGEST].map(|entry| (crl, entry)))
            .map(|(crl_value, entry_value)| {
                let entry = padding(&[entry_value; 4]);
                let entries = [(SERIAL, entry.as_slice()); 17];
                held(
                    unsigned(issuer, &padding(&[crl_value; 9]), &entries),
                    SERIAL,
                )
            })
            .max_by_key(size)
            .unwrap();
        let (crl, entries) = (&largest["crl"], &largest[CRL_ENTRIES]);
        assert_eq!(entries.as_array().unwrap().len(), 16);
        assert_eq!(largest[CRL_ENTRIES_OMITTED], 1);
        let parts = [
            size(&entries[0]["extensions"][0]),
            size(&entries[0]),
            size(&crl["extensions"][0]),
            size(&crl["issuer"]),
            size(crl) - size(&crl["issuer"]) - size(&crl["extensions"]),
            size(&largest),
        ];
        assert_eq!(
            parts,
            [286, 992, 714, 4_495, 385, 26_537],
            "the figures CRL-065 gives"
        );
        // No count or length of a CRL's parts has more digits than the
        // longest DER the decoder reads, nine: eight more than each count
        // here, and four more than each length.
        assert_eq!(u32::from(::der::Length::MAX).to_string().len(), 9);
        assert!(size(&largest) + 18 * 8 + 48 * 4 < 31 * 1024);
    }

    /// CRL-065: each bound on what a failure holds of a CRL is met in full
    /// and cut one past it, the entries counted being the certificate's own.
    #[test]
    fn a_failure_cuts_a_crl_one_past_each_bound() {
        // A name of `len` octets: one attribute, whose value ends 17 before.
        let issuer = |len: usize| name_of(CN, 0x0c, &vec![b'a'; len - 17], 1);
        let digest =
            |octets: &[u8]| crate::domain::hex(&crate::crypto::Hash::Sha256.digest(octets));
        // Entries for serial numbers below and above the certificate's, of
        // which it and they are the first octets.
        let own: &[u8] = &[1, 0];
        let others: [&[u8]; 5] = [&[2], &[1, 0, 0], &[1], &[1, 1], &[0x7f; 20]];
        for past in [0, 1] {
            let (issuer, entry) = (issuer(256 + past), padding(&vec![32 + past; 3 + past]));
            assert_eq!(issuer.len(), 256 + past);
            let mut entries: Vec<(&[u8], &[Extension])> = vec![(own, &entry); 16 + past];
            for (at, other) in others.into_iter().enumerate() {
                entries.insert(at * 3, (other, &[]));
                entries.push((other, &[]));
            }
            let crl = padding(&vec![256 + past; 8 + past]);
            let details = held(unsigned(&issuer, &crl, &entries), own);
            let omitted = |value: &serde_json::Value, name: &str| {
                value.get(name).map(|more| more.as_u64().unwrap())
            };
            let more = (past > 0).then_some(1);
            let value = |extension: &serde_json::Value, octets: &[u8]| {
                let mut expected = serde_json::json!({
                    "oid": extension["oid"], "critical": false,
                });
                if past > 0 {
                    expected["value_length"] = octets.len().into();
                    expected["value_sha256"] = digest(octets).into();
                } else {
                    expected["value_der_hex"] = crate::domain::hex(octets).into();
                }
                assert_eq!(extension, &expected);
            };
            let listed = details[CRL_ENTRIES].as_array().unwrap();
            assert_eq!(listed.len(), 16);
            assert_eq!(omitted(&details, CRL_ENTRIES_OMITTED), more);
            for entry in listed {
                assert_eq!(entry["serial_number"], "0100");
                let extensions = entry["extensions"].as_array().unwrap();
                assert_eq!(extensions.len(), 3);
                assert_eq!(omitted(entry, "extensions_omitted"), more);
                extensions
                    .iter()
                    .for_each(|e| value(e, &vec![0x5a; 32 + past]));
            }
            let crl = &details["crl"];
            let extensions = crl["extensions"].as_array().unwrap();
            assert_eq!(extensions.len(), 8);
            assert_eq!(omitted(crl, "extensions_omitted"), more);
            extensions
                .iter()
                .for_each(|e| value(e, &vec![0x5a; 256 + past]));
            assert_eq!(crl.get("issuer").is_some(), past == 0);
            assert_eq!(
                omitted(crl, "issuer_length"),
                (past > 0).then_some(issuer.len() as u64)
            );
            assert_eq!(
                crl.get("issuer_sha256").cloned(),
                (past > 0).then(|| digest(&issuer).into())
            );
        }
    }

    /// CRL-065: an issuer named by its length and digest is named by its
    /// octets in the CRL, as a reader of the CRL finds them, where they are
    /// not what the decoded name encodes to: the decoder sorts an RDN's
    /// attributes, a SET OF, into DER's order.
    #[test]
    fn a_large_issuer_is_named_by_its_octets_in_the_crl() {
        let attribute = |last: u8| {
            let value = forge::tlv(0x0c, &[b'a'; 120]);
            forge::tlv(0x30, &[forge::tlv(6, &[0x55, 4, last]), value].concat())
        };
        let issuer = forge::tlv(
            0x30,
            &forge::tlv(0x31, &[attribute(10), attribute(3)].concat()),
        );
        assert!(issuer.len() > 256);
        let crl = unsigned(&issuer, &padding(&[1]), &[(&[1], &[])]);
        assert_ne!(crl.issuer.der(), issuer);
        let report = crl.failure_report();
        assert_eq!(report.issuer_length, Some(issuer.len() as u64));
        let digest = crate::crypto::Hash::Sha256.digest(&issuer);
        assert_eq!(report.issuer_sha256, Some(crate::domain::hex(&digest)));
    }

    /// CRL-065: a CRL that is over no bound is named by a failure as a
    /// result's `crls` lists it, and one over a bound by the same digest and
    /// dates; the issuer's length and digest are of its bytes in the CRL.
    #[test]
    fn a_failure_names_a_small_crl_as_a_result_lists_it() {
        let mut cut = Vec::new();
        for entry in
            std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures")).unwrap()
        {
            let name = entry.unwrap().file_name().into_string().unwrap();
            let Some(crl) = name
                .ends_with(".crl")
                .then(|| LoadedCrl::load(&fixture(&name)).ok())
                .flatten()
            else {
                continue;
            };
            let full = serde_json::to_value(crl.report()).unwrap();
            let held = serde_json::to_value(crl.failure_report()).unwrap();
            for same in ["sha256", "this_update", "next_update", "role"] {
                assert_eq!(held.get(same), full.get(same), "{name}");
            }
            let issuer = crate::der::tbs_issuer(&crl.bytes, 0x02, 1).unwrap();
            if held != full {
                if held.get("issuer").is_none() {
                    assert_eq!(held["issuer_length"], issuer.len(), "{name}");
                    let digest = crate::crypto::Hash::Sha256.digest(issuer);
                    assert_eq!(held["issuer_sha256"], crate::domain::hex(&digest));
                }
                cut.push(name);
            } else {
                assert!(issuer.len() <= 256, "{name}");
            }
        }
        for name in [
            "crl-root-past-report-bounds-expired.crl",
            "crl-root-past-report-bounds-revoked.crl",
        ] {
            assert!(cut.iter().any(|cut| cut == name), "{cut:?}");
        }
    }

    /// The one CRL that decides, releases or is discounted is never compared
    /// with itself: only another CRL's bytes can tell a copy.
    #[test]
    fn a_crl_is_not_compared_with_itself() {
        let root = forge::Cert::ca("R", 3, "R", 3).der();
        let leaf =
            DecodedCertificate::decode(&forge::Cert::leaf("signer", 1, "R", 3).der()).unwrap();
        let serial = &leaf.tbs_certificate.serial_number;
        counts::CRL_COMPARISONS.with(core::cell::Cell::take);
        for (code, signed_at) in [(4, None), (4, Some(AT - 61)), (8, None)] {
            let store = store(&root, &[&listing("R", 3, serial, code)]);
            let _ = searched(&store, &leaf, &[], signed_at, &Budget::default());
            let compared = counts::CRL_COMPARISONS.with(core::cell::Cell::take);
            assert_eq!(compared, 0, "{code} {signed_at:?}");
        }
    }

    /// Whether `entries`, all a CRL holds for a serial, release it, as CRL-016
    /// states it.
    fn scan_releases(entries: &[&RevokedCert]) -> bool {
        !entries.is_empty()
            && entries.iter().all(|entry| {
                entry
                    .crl_entry_extensions
                    .iter()
                    .flatten()
                    .any(|e| e.extn_id == REASON_CODE && e.extn_value.as_bytes() == [0x0a, 1, 8])
            })
    }

    /// The entries of `serial`, by a scan of the CRL's list.
    fn scanned<'a>(crl: &'a CrlContent, serial: &[u8]) -> Vec<&'a RevokedCert> {
        crl.tbs
            .revoked_certificates
            .iter()
            .flatten()
            .filter(|entry| entry.serial_number.as_bytes() == serial)
            .collect()
    }

    /// TIME-015 and TIME-017 asked of each of `entries` in turn, all a CRL
    /// issued at `issued` holds for a serial, for one signing time: the first
    /// entry when every one is dated after it.
    fn scan_after(
        entries: &[&RevokedCert],
        issued: u64,
        signed: SignedAt,
    ) -> Option<DiscountedEntry> {
        let mut first = None;
        for entry in entries {
            let values = |oid: ObjectIdentifier| -> Vec<&[u8]> {
                entry
                    .crl_entry_extensions
                    .iter()
                    .flatten()
                    .filter(|extension| extension.extn_id == oid)
                    .map(|extension| extension.extn_value.as_bytes())
                    .collect()
            };
            let code = match values(REASON_CODE)[..] {
                [[0x0a, 1, code]] => *code,
                _ => return None,
            };
            if !([3, 4, 5].contains(&code) || code == 0 && signed.tsa) {
                return None;
            }
            let invalid_at = match values(INVALIDITY_DATE)[..] {
                [] => None,
                [value] => Some(
                    ::der::asn1::GeneralizedTime::from_der(value)
                        .ok()?
                        .to_unix_duration()
                        .as_secs(),
                ),
                _ => return None,
            };
            let revoked_at = entry.revocation_date.to_unix_duration().as_secs();
            if [Some(revoked_at), invalid_at]
                .into_iter()
                .flatten()
                .any(|date| date <= signed.at || date > issued)
            {
                return None;
            }
            first.get_or_insert(DiscountedEntry {
                revoked_at,
                reason: code,
                invalid_at,
            });
        }
        first
    }

    /// What a CRL keeps of the entries of a serial answers each rule as those
    /// entries do, for a signer and a TSA at any time: for every list of one
    /// to three entries of these shapes, each a serial's in one CRL, asked
    /// twice at each time around their dates, and again beside an entry with
    /// a critical extension. The rules asked of the entries one by one
    /// (`scan_releases`, `scan_after`) are written apart from the ones
    /// checked.
    #[test]
    fn what_is_kept_of_a_serials_entries_answers_every_rule_as_they_do() {
        let invalid = |seconds: u64| {
            let time =
                ::der::asn1::GeneralizedTime::from_unix_duration(Duration::from_secs(seconds));
            extension("2.5.29.24", &time.unwrap().to_der().unwrap())
        };
        // The CRL is issued at AT - 50.
        let shapes = [
            (AT - 60, vec![reason(4)]),
            (AT - 62, vec![reason(5)]),
            (AT - 60, vec![reason(0)]),
            (AT - 60, vec![reason(1)]),
            (AT - 60, vec![reason(8)]),
            (AT - 60, vec![]),
            (AT - 50, vec![reason(3), invalid(AT - 61)]),
            (AT - 60, vec![reason(4), invalid(AT - 49)]),
            (AT - 49, vec![reason(4)]),
            (AT - 60, vec![reason(8), reason(4)]),
            (AT - 60, vec![reason(4), invalid(AT - 60), invalid(AT - 60)]),
            (AT - 60, vec![reason(4), extension("2.5.29.24", &[5, 0])]),
            (AT - 60, vec![reason(0), extension("1.2.3.4", &[5, 0])]),
        ];
        let mut lists: Vec<Vec<usize>> = vec![Vec::new()];
        let mut from = 0;
        for _ in 0..3 {
            let longer: Vec<Vec<usize>> = lists[from..]
                .iter()
                .flat_map(|list| (0..shapes.len()).map(|shape| [&list[..], &[shape]].concat()))
                .collect();
            from = lists.len();
            lists.extend(longer);
        }
        assert_eq!(lists.len(), 1 + 13 + 13 * 13 + 13 * 13 * 13);
        // The list at each place is the serial's of that place, the empty
        // one's not listed; the CRL lists each serial's first entry, then
        // each one's second, then each one's third.
        let serial = |place: usize| SerialNumber::from(0x1000 + u32::try_from(place).unwrap());
        let entries: Vec<RevokedCert> = (0..3)
            .flat_map(|nth| {
                lists
                    .iter()
                    .enumerate()
                    .filter_map(move |(place, list)| list.get(nth).map(|&shape| (place, shape)))
            })
            .map(|(place, shape)| RevokedCert {
                serial_number: serial(place),
                revocation_date: at(shapes[shape].0),
                crl_entry_extensions: Some(shapes[shape].1.clone()).filter(|e| !e.is_empty()),
            })
            .collect();
        let mut critical = reason(1);
        critical.critical = true;
        let beside = RevokedCert {
            serial_number: SerialNumber::from(1u8),
            revocation_date: at(AT - 60),
            crl_entry_extensions: Some(vec![critical]),
        };
        for beside in [None, Some(beside)] {
            let plain = beside.is_none();
            let crl = edited(REVOKING, |crl| {
                crl.tbs_cert_list.this_update = at(AT - 50);
                crl.tbs_cert_list.revoked_certificates =
                    Some(entries.iter().cloned().chain(beside).collect());
            });
            let (mut discounted, mut released) = (0, 0);
            // The second time, by what the first kept.
            for _ in 0..2 {
                for (place, list) in lists.iter().enumerate() {
                    let serial = serial(place);
                    let serial = serial.as_bytes();
                    let judged: Vec<&RevokedCert> = if plain {
                        scanned(&crl, serial)
                    } else {
                        Vec::new()
                    };
                    for at in [AT - 63, AT - 62, AT - 61, AT - 60, AT - 59, AT - 50, AT] {
                        for tsa in [false, true] {
                            let signed = SignedAt { at, tsa };
                            let kept = listed_after_signing(&crl, serial, signed);
                            assert_eq!(
                                kept,
                                scan_after(&judged, AT - 50, signed),
                                "{list:?} {signed:?}"
                            );
                            discounted += usize::from(kept.is_some());
                        }
                    }
                    let releases = lists_releasing(&crl, serial);
                    assert_eq!(releases, scan_releases(&judged), "{list:?}");
                    assert_eq!(lists_revoking(&crl, serial), !list.is_empty() && !releases);
                    released += usize::from(releases);
                }
            }
            // Every rule was met; beside a critical extension none discounts
            // or releases anything.
            assert_eq!(discounted > 100, plain, "{discounted}");
            // Of the shapes, two say removeFromCRL: 2 + 4 + 8 lists, twice.
            assert_eq!(released, if plain { 28 } else { 0 });
        }
    }
}

/// The rules asked of a CRL's fields each time, as before LIMIT-T046:
/// each finds the extension, decodes it and compares every name.
#[cfg(test)]
mod fresh_crl_scope {
    use super::*;
    use x509_cert::crl::TbsCertList;
    use x509_cert::ext::Extension;
    use x509_cert::ext::pkix::{
        CrlDistributionPoints, IssuerAltName,
        crl::dp::{DistributionPoint, IssuingDistributionPoint},
        name::DistributionPointName,
    };

    fn points(tbs: &TbsCertList) -> impl Iterator<Item = &Extension> {
        tbs.crl_extensions
            .iter()
            .flatten()
            .filter(|e| crate::oid::dotted(&e.extn_id) == "2.5.29.28")
    }

    /// The first point: `None` when the CRL has none, `Err` when it does
    /// not decode.
    fn point(tbs: &TbsCertList) -> Option<Result<IssuingDistributionPoint, ()>> {
        points(tbs)
            .next()
            .map(|e| IssuingDistributionPoint::from_der(e.extn_value.as_bytes()).map_err(|_| ()))
    }

    /// Whether any of `names` is one of `scope`.
    fn any_of(scope: &[PointName], names: &[PointName]) -> bool {
        names
            .iter()
            .any(|name| scope.iter().any(|named| named.matches(name)))
    }

    fn matches(
        point: &DistributionPoint,
        scope: &[PointName],
        cert: &Certificate,
        crl_issuer: &CanonicalName,
    ) -> bool {
        let base = match &point.crl_issuer {
            None => read_name(&cert.tbs_certificate.issuer),
            Some(names) => {
                let directories: Vec<CanonicalName> = names
                    .iter()
                    .filter_map(|name| match name {
                        GeneralName::DirectoryName(name) => Some(comparable(name)),
                        _ => None,
                    })
                    .collect();
                if !directories.iter().any(|name| name.matches(crl_issuer)) {
                    return false;
                }
                directories[0].clone()
            }
        };
        point
            .distribution_point
            .as_ref()
            .is_none_or(|name| any_of(scope, &point_names(name, base.der())))
    }

    fn names_issuer(scope: &[PointName], cert: &Certificate) -> Option<bool> {
        let issuer = PointName::Directory(read_name(&cert.tbs_certificate.issuer));
        if any_of(scope, &[issuer]) {
            return Some(true);
        }
        let alternatives = cert.tbs_certificate.get::<IssuerAltName>().ok()?;
        let alternatives: Vec<PointName> = alternatives
            .iter()
            .flat_map(|(_, names)| &names.0)
            .filter_map(PointName::of)
            .collect();
        Some(any_of(scope, &alternatives))
    }

    pub(super) fn listing_in_scope(
        tbs: &TbsCertList,
        cert: &Certificate,
        end_entity: bool,
    ) -> bool {
        let idp = match point(tbs) {
            None => return true,
            Some(Err(())) => return false,
            Some(Ok(idp)) => idp,
        };
        if idp.only_contains_ca_certs && end_entity || idp.only_contains_user_certs && !end_entity {
            return false;
        }
        let Some(name) = &idp.distribution_point else {
            return true;
        };
        let points = match cert.tbs_certificate.get::<CrlDistributionPoints>() {
            Ok(points) => points.map(|(_, points)| points.0).unwrap_or_default(),
            Err(_) => return true,
        };
        let crl_issuer = read_name(&tbs.issuer);
        let scope = point_names(name, crl_issuer.der());
        points
            .iter()
            .any(|point| matches(point, &scope, cert, &crl_issuer))
            || names_issuer(&scope, cert).unwrap_or(true)
    }

    pub(super) fn authority_for(
        tbs: &TbsCertList,
        cert: &Certificate,
        end_entity: bool,
    ) -> Option<bool> {
        let idp = match point(tbs) {
            None => return Some(true),
            Some(idp) => idp.ok()?,
        };
        if idp.only_contains_ca_certs && end_entity || idp.only_contains_user_certs && !end_entity {
            return Some(false);
        }
        let points = cert.tbs_certificate.get::<CrlDistributionPoints>().ok()?;
        let points = points.map(|(_, points)| points.0);
        let name = match (&idp.distribution_point, &points) {
            (Some(name @ DistributionPointName::FullName(_)), _) => name,
            (None, None) => return Some(true),
            _ => return None,
        };
        let crl_issuer = read_name(&tbs.issuer);
        let scope = point_names(name, crl_issuer.der());
        let matched: Vec<DistributionPoint> = points
            .into_iter()
            .flatten()
            .filter(|point| matches(point, &scope, cert, &crl_issuer))
            .collect();
        let plain = |p: &DistributionPoint| {
            p.reasons.is_none() && p.crl_issuer.is_none() && p.distribution_point.is_some()
        };
        if !matched.is_empty() {
            return Some(matched.iter().any(plain));
        }
        Some(names_issuer(&scope, cert).unwrap_or(false))
    }

    pub(super) fn names_distribution_point(tbs: &TbsCertList) -> bool {
        points(tbs).any(|e| {
            crate::der::one(e.extn_value.as_bytes(), 0x30)
                .and_then(|idp| idp.children())
                .map_or(true, |fields| fields.iter().any(|f| f.tag == 0xa0))
        })
    }

    pub(super) fn marks_crl_number_critical(tbs: &TbsCertList) -> bool {
        tbs.crl_extensions
            .iter()
            .flatten()
            .any(|e| e.critical && e.extn_id == CRL_NUMBER)
    }
}

/// LIMIT-T046: the extensions that say which certificates a CRL covers are
/// read once for a verification, and two CRLs' bytes compared once, however
/// many paths and searches judge them; what is kept answers as a fresh
/// reading does.
#[cfg(test)]
mod crl_scopes_read_once {
    use super::counts;
    use super::crls_read_whole_once::{extension, fixture, searched, store};
    use super::fresh_crl_scope as fresh;
    use super::revocation_reporting::{at, reason, signer};
    use super::rssig_path::tests::forge::{self, tlv};
    use super::*;
    use ::der::asn1::{BitString, ObjectIdentifier};
    use core::cell::Cell;
    use x509_cert::crl::{CertificateList, TbsCertList};
    use x509_cert::ext::Extension;

    const AT: u64 = 1_800_000_000;
    /// The paths each search is offered: one through each certificate of the
    /// signer's one issuer key.
    pub(super) const PATHS: u8 = 4;
    pub(super) const SEARCHES: usize = 3;

    /// A CRL of the CA `issuer` signed by its key `key`, current at [`AT`],
    /// with a cRLNumber and `extensions`, after `edit`.
    fn crl(
        issuer: &str,
        key: u8,
        extensions: Vec<Extension>,
        edit: impl FnOnce(&mut TbsCertList),
    ) -> Vec<u8> {
        crl_under(&forge::name(issuer), key, extensions, edit)
    }

    /// [`crl`] of the CA whose name, as DER, is `issuer`.
    pub(crate) fn crl_under(
        issuer: &[u8],
        key: u8,
        extensions: Vec<Extension>,
        edit: impl FnOnce(&mut TbsCertList),
    ) -> Vec<u8> {
        use p256::ecdsa::{Signature, signature::Signer};
        let algorithm = x509_cert::spki::AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        };
        let mut tbs = TbsCertList {
            version: x509_cert::Version::V2,
            signature: algorithm.clone(),
            issuer: x509_cert::name::Name::from_der(issuer).unwrap(),
            this_update: at(AT - 50),
            next_update: Some(at(AT + 1000)),
            revoked_certificates: None,
            crl_extensions: Some([vec![extension("2.5.29.20", &[2, 1, 1])], extensions].concat()),
        };
        edit(&mut tbs);
        let signature: Signature = forge::key(key).sign(&tbs.to_der().unwrap());
        CertificateList {
            tbs_cert_list: tbs,
            signature_algorithm: algorithm,
            signature: BitString::from_bytes(signature.to_der().as_bytes()).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    /// An issuingDistributionPoint extension of these octets.
    pub(super) fn point(value: &[u8]) -> Extension {
        Extension {
            critical: true,
            ..extension("2.5.29.28", value)
        }
    }

    /// A distributionPoint field whose fullName is `names`, each whole.
    pub(super) fn full_name(names: &[Vec<u8>]) -> Vec<u8> {
        tlv(0xa0, &tlv(0xa0, &names.concat()))
    }

    pub(super) fn uri(text: &str) -> Vec<u8> {
        tlv(0x86, text.as_bytes())
    }

    fn uris(count: usize) -> Vec<Vec<u8>> {
        (0..count).map(|n| uri(&format!("http://a/{n}"))).collect()
    }

    pub(super) fn directory(common_name: &str) -> Vec<u8> {
        tlv(0xa4, &forge::name(common_name))
    }

    /// The root `R`; the signer, issued by `X`, with `extensions` too; and the
    /// [`PATHS`] certificates of `X`.
    fn chain(extensions: &[Extension]) -> (Vec<u8>, DecodedCertificate, Vec<DecodedCertificate>) {
        chain_under(&forge::name("X"), PATHS, extensions)
    }

    /// [`chain`] with the signer's issuer named `issuer`, as DER, of `paths`
    /// certificates.
    pub(super) fn chain_under(
        issuer: &[u8],
        paths: u8,
        extensions: &[Extension],
    ) -> (Vec<u8>, DecodedCertificate, Vec<DecodedCertificate>) {
        let mut leaf = forge::Cert::leaf("signer", 1, "X", 2);
        leaf.issuer = issuer.to_vec();
        for extension in extensions {
            leaf = leaf.with(extension.to_der().unwrap());
        }
        let issuers = (1..=paths).map(|serial| {
            let mut ca = forge::Cert::ca("X", 2, "R", 3);
            ca.serial = tlv(2, &[1, serial]);
            ca.subject = issuer.to_vec();
            DecodedCertificate::decode(&ca.der()).unwrap()
        });
        (
            forge::Cert::ca("R", 3, "R", 3).der(),
            DecodedCertificate::decode(&leaf.der()).unwrap(),
            issuers.collect(),
        )
    }

    /// Every path of every search judges the CRL of the signer's issuer, and
    /// the first alone reads its extensions, decodes its
    /// issuingDistributionPoint and makes its names ready; so for the root's
    /// CRL, which has no point.
    #[test]
    fn a_crls_scope_is_read_once_for_every_path_and_search() {
        let (root, leaf, issuers) = chain(&[]);
        let others = (0..50).map(|n| extension(&format!("1.2.3.{n}"), &[5, 0]));
        let extensions = others.chain([point(&tlv(0x30, &full_name(&uris(200))))]);
        let scoped = crl("X", 2, extensions.collect(), |_| {});
        let store = store(&root, &[&scoped, &crl("R", 3, vec![], |_| {})]);
        let budget = Budget::default();
        counts::crl_scope_work();
        for search in 0..SEARCHES {
            let error = searched(&store, &leaf, &issuers, None, &budget).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidCrl);
            assert_eq!(error.details["reason"], "distribution_point_scope");
            let once = if search == 0 {
                (52 + 1, 1, 200)
            } else {
                (0, 0, 0)
            };
            assert_eq!(counts::crl_scope_work(), once, "search {search}");
        }
    }

    /// A certificate's names are found among a point's as entries are found by
    /// serial, not compared with each: here each judgement asks for the name
    /// of the certificate's one point and for its issuer's, for whether the
    /// CRL decides and for whether its listings count.
    #[test]
    fn a_certificates_name_is_not_compared_with_each_name_of_a_point() {
        const NAMES: usize = 1_000;
        let listed = tlv(0x30, &tlv(0x30, &full_name(&[uri("http://b/")])));
        let (root, leaf, issuers) = chain(&[extension("2.5.29.31", &listed)]);
        for name in [
            |n: usize| uri(&format!("http://a/{n}")),
            |n: usize| directory(&format!("{n}")),
        ] {
            let names: Vec<_> = (0..NAMES).map(name).collect();
            let scoped = crl("X", 2, vec![point(&tlv(0x30, &full_name(&names)))], |_| {});
            let store = store(&root, &[&scoped, &crl("R", 3, vec![], |_| {})]);
            counts::CRL_NAMES_COMPARED.with(Cell::take);
            let error = searched(&store, &leaf, &issuers, None, &Budget::default()).unwrap_err();
            // Set aside, as of another point: the signer has no CRL.
            assert_eq!(error.code, ErrorCode::RevocationUnknown);
            assert!(!error.details.contains_key("unusable_crl"));
            let compared = counts::CRL_NAMES_COMPARED.with(Cell::take);
            // Six questions at most, each a binary search's 10 and one more.
            assert!(
                compared <= usize::from(PATHS) * 6 * 11,
                "{compared} names compared"
            );
        }
    }

    /// Nor is the certificate an issuer has compared with each directoryName
    /// of an authorityKeyIdentifier, asked of a CRL its key did not sign: one
    /// that names the issuer's certificate is forged, one that names another
    /// is another's (CRL-043).
    #[test]
    fn an_issuer_is_not_compared_with_each_name_of_an_authority_key_identifier() {
        const NAMES: usize = 1_000;
        let (root, leaf, issuers) = chain(&[]);
        for (last, code) in [
            ("r", ErrorCode::InvalidCrlSignature),
            ("other", ErrorCode::RevocationUnknown),
        ] {
            let mut names: Vec<_> = (0..NAMES - 1).map(|n| directory(&format!("{n}"))).collect();
            names.push(directory(last));
            // The serial of the last of the issuer's certificates.
            let value = [tlv(0xa1, &names.concat()), tlv(0x82, &[1, PATHS])].concat();
            let named = extension("2.5.29.35", &tlv(0x30, &value));
            let foreign = crl("X", 5, vec![named], |_| {});
            let store = store(&root, &[&foreign, &crl("R", 3, vec![], |_| {})]);
            counts::CRL_NAMES_COMPARED.with(Cell::take);
            let issuers = &issuers[usize::from(PATHS) - 1..];
            let error = searched(&store, &leaf, issuers, None, &Budget::default()).unwrap_err();
            assert_eq!(error.code, code);
            let compared = counts::CRL_NAMES_COMPARED.with(Cell::take);
            assert!((1..=11).contains(&compared), "{compared} names compared");
        }
    }

    /// Two CRLs that only their bytes tell apart are compared once, whatever
    /// asks: which of two failures, of two usable CRLs, of two listings that
    /// revoke and of two TIME-016 names is named, and whether one is the
    /// other's copy. The smaller is named each time (CRL-058, CRL-059).
    #[test]
    fn two_crls_are_compared_once_for_every_path_and_search() {
        let (root, leaf, issuers) = chain(&[]);
        let serial = &leaf.tbs_certificate.serial_number;
        let listed = |code: Option<u8>| {
            code.map(|code| {
                vec![RevokedCert {
                    serial_number: serial.clone(),
                    revocation_date: at(AT - 60),
                    crl_entry_extensions: Some(vec![reason(code)]),
                }]
            })
        };
        for (code, next_update, signed_at, failure) in [
            (None, Some(AT - 1), None, Some(ErrorCode::CrlExpired)),
            (None, None, None, None),
            (
                Some(4),
                Some(AT + 1),
                None,
                Some(ErrorCode::CertificateRevoked),
            ),
            (
                Some(8),
                Some(AT + 1),
                None,
                Some(ErrorCode::CertificateRevoked),
            ),
            (Some(4), Some(AT + 1), Some(AT - 61), None),
        ] {
            // They differ in their last extension alone.
            let twin = |last: u8| {
                let last = extension("1.2.3.4", &[2, 1, last]);
                crl("X", 2, vec![last], |tbs| {
                    tbs.next_update = next_update.map(at);
                    tbs.revoked_certificates = listed(code);
                })
            };
            let (first, second) = (twin(1), twin(2));
            let smaller = crate::domain::hex(
                &crate::crypto::Hash::Sha256.digest(first.as_slice().min(&second)),
            );
            let root_crl = crl("R", 3, vec![], |_| {});
            for order in [[&first, &second], [&second, &first]] {
                let store = store(&root, &[order[0], order[1], &root_crl]);
                let budget = Budget::default();
                counts::CRL_COMPARISONS.with(Cell::take);
                for search in 0..SEARCHES {
                    let result = searched(&store, &leaf, &issuers, signed_at, &budget);
                    let named = match &result {
                        Ok(report) => {
                            assert!(failure.is_none());
                            let revocation = &report.revocation;
                            let without = &revocation.decided_without_next_update;
                            let after = &revocation.revoked_after_signing;
                            assert_eq!(without.len() + after.len(), 1);
                            let without = without.iter().map(|decided| &decided.crl_sha256);
                            let after = after.iter().map(|listed| &listed.crl_sha256);
                            without.chain(after).next().unwrap().as_str()
                        }
                        Err(error) => {
                            assert_eq!(Some(error.code), failure);
                            error.details["crl"]["sha256"].as_str().unwrap()
                        }
                    };
                    assert_eq!(named, smaller, "{code:?} {signed_at:?}");
                    let compared = counts::CRL_COMPARISONS.with(Cell::take);
                    assert_eq!(
                        compared,
                        usize::from(search == 0),
                        "{code:?} {signed_at:?}: search {search}"
                    );
                }
            }
        }
    }

    /// The octets of issuingDistributionPoints of every form the rules tell
    /// apart, with whether the CRL reader admits one: malformed at once or
    /// after a point, without a point, issuer-relative, with each role, with
    /// a flag that is unsupported, with other names.
    pub(super) fn points() -> Vec<Vec<u8>> {
        let relative = |common_name: &str| {
            let name = forge::name(common_name);
            // The name's one RDN, a SET, as [1] of a distributionPoint.
            tlv(0xa0, &tlv(0xa1, &name[4..]))
        };
        let user = [0x81, 1, 0xff];
        let ca = [0x82, 1, 0xff];
        let some_reasons = [0x83, 2, 6, 0x40];
        let indirect = [0x84, 1, 0xff];
        let attributes = [0x85, 1, 0xff];
        let listed = full_name(&[uri("http://b/")]);
        let bodies: Vec<Vec<u8>> = vec![
            vec![],
            listed.clone(),
            full_name(&uris(3)),
            full_name(&[uris(3), vec![uri("http://b/")]].concat()),
            full_name(&[directory("X")]),
            full_name(&[directory("x"), uri("http://a/")]),
            full_name(&[directory("other"), directory("  X ")]),
            full_name(&[directory("alt")]),
            full_name(&[tlv(0x82, b"b.example")]),
            // A directoryName and a URI of one another's octets.
            full_name(&[tlv(0x86, &forge::name("X"))]),
            full_name(&[]),
            relative("sub"),
            relative("other"),
            user.to_vec(),
            ca.to_vec(),
            [&listed[..], &user].concat(),
            [&listed[..], &ca].concat(),
            [&full_name(&[directory("X")])[..], &ca].concat(),
            [&listed[..], &some_reasons].concat(),
            [&listed[..], &indirect].concat(),
            [&listed[..], &attributes].concat(),
            // A form the decoder here does not read (an x400Address), and
            // octets that are no name.
            full_name(&[tlv(0xa3, &tlv(0x30, &[])), uri("http://b/")]),
            tlv(0xa0, &[5, 0]),
            [&listed[..], &[0x86, 1, 0xff]].concat(),
            [&user[..], &listed].concat(),
        ];
        let mut points: Vec<Vec<u8>> = bodies.iter().map(|body| tlv(0x30, body)).collect();
        points.extend([
            vec![5, 0],
            vec![],
            vec![0x30, 5, 0xa0],
            [tlv(0x30, &listed), vec![0]].concat(),
        ]);
        points
    }

    /// A CRL whose issuingDistributionPoint cannot be read, or is of a form
    /// not supported, fails alike each time it is asked about: in the
    /// verification's first search, in a later one that meets what the first
    /// kept, and alone.
    #[test]
    fn a_point_that_cannot_be_read_is_reported_alike_every_time() {
        let listed = tlv(0x30, &tlv(0x30, &full_name(&[uri("http://b/")])));
        let mut reasons = alloc::collections::BTreeMap::<String, usize>::new();
        for points_listed in [vec![], vec![extension("2.5.29.31", &listed)]] {
            let (root, leaf, issuers) = chain(&points_listed);
            for value in points() {
                let scoped = crl("X", 2, vec![point(&value)], |_| {});
                let store = store(&root, &[&scoped, &crl("R", 3, vec![], |_| {})]);
                let json = |budget: &Budget| {
                    searched(&store, &leaf, &issuers, None, budget)
                        .map(|report| serde_json::to_value(report).unwrap())
                        .map_err(|error| serde_json::to_value(error).unwrap())
                };
                let budget = Budget::default();
                let first = json(&budget);
                assert_eq!(json(&budget), first, "{value:02x?}");
                assert_eq!(json(&Budget::default()), first, "{value:02x?}");
                let said = match &first {
                    Ok(_) => "good".into(),
                    Err(error) => format!(
                        "{} {} {}",
                        error["code"].as_str().unwrap(),
                        error["details"]["reason"].as_str().unwrap_or("-"),
                        error["details"]["failure"].as_str().unwrap_or("-"),
                    ),
                };
                *reasons.entry(said).or_default() += 1;
            }
        }
        let reasons: Vec<(&str, usize)> = reasons.iter().map(|(k, n)| (k.as_str(), *n)).collect();
        assert_eq!(
            reasons,
            [
                ("good", 9),
                ("invalid_crl distribution_point_scope -", 22),
                ("invalid_crl indirect_crl -", 1),
                ("invalid_crl issuing_distribution_point -", 10),
                ("invalid_crl malformed_extensions -", 4),
                ("invalid_crl revocation_reasons_partitioning -", 1),
                ("invalid_crl unsupported_or_malformed bad_der", 1),
                ("invalid_crl unsupported_or_malformed trailing_data", 3),
                ("revocation_unknown - -", 7),
            ]
        );
    }

    /// What a CRL keeps of its scope answers each rule as a fresh reading of
    /// its extensions does, asked twice: for each form of
    /// issuingDistributionPoint, alone and beside a second one, and every
    /// committed CRL; for signers and CAs with points of each form, one that
    /// cannot be read among them, and the committed certificates that list
    /// points.
    #[test]
    fn what_is_kept_of_a_crls_scope_answers_every_rule_as_a_fresh_reading_does() {
        let plain = |names: &[Vec<u8>]| tlv(0x30, &full_name(names));
        let relative = tlv(0x30, &tlv(0xa0, &tlv(0xa1, &forge::name("sub")[4..])));
        let crl_issuer = |name: &str| {
            let fields = [full_name(&[uri("http://b/")]), tlv(0xa2, &directory(name))];
            tlv(0x30, &fields.concat())
        };
        let reasons = [full_name(&[uri("http://b/")]), vec![0x81, 2, 6, 0x40]].concat();
        let listed = |points: &[Vec<u8>]| extension("2.5.29.31", &tlv(0x30, &points.concat()));
        let alternative = extension(
            "2.5.29.18",
            &tlv(0x30, &[uri("http://a/1"), directory("alt")].concat()),
        );
        let mut certificates: Vec<(String, DecodedCertificate)> = [
            vec![],
            vec![listed(&[plain(&[uri("http://b/")])])],
            vec![listed(&[
                plain(&[uri("http://c/")]),
                plain(&[directory("OTHER")]),
            ])],
            vec![listed(&[relative])],
            vec![listed(&[crl_issuer("x")])],
            vec![listed(&[crl_issuer("other")])],
            vec![listed(&[tlv(0x30, &reasons)])],
            vec![listed(&[tlv(0x30, &tlv(0xa2, &directory("X")))])],
            vec![alternative],
            vec![extension("2.5.29.18", &[4, 0])],
            vec![extension("2.5.29.31", &[4, 0])],
        ]
        .into_iter()
        .map(|extensions| {
            let (_, leaf, _) = chain(&extensions);
            (format!("{extensions:?}"), leaf)
        })
        .collect();
        for name in [
            "crl-leaf-crl-dp.exe",
            "crl-leaf-crl-dp-crl-issuer-self.exe",
            "crl-leaf-crl-dp-dirname.exe",
            "crl-leaf-crl-dp-dns.exe",
            "crl-leaf-crl-dp-relative.exe",
            "crl-leaf-issuer-alt.exe",
            "good-path-basic.exe",
            "good-universal-names.exe",
        ] {
            let signer = DecodedCertificate::from_certificate(signer(&fixture(name)));
            certificates.push((name.into(), signer));
        }
        let mut crls: Vec<(String, Vec<u8>)> = Vec::new();
        for value in points() {
            let named = format!("{value:02x?}");
            crls.push((named.clone(), crl("X", 2, vec![point(&value)], |_| {})));
            // The first of two is the one judged, whichever names a point.
            for second in [vec![5, 0], tlv(0x30, &[]), plain(&[directory("X")])] {
                let two = vec![point(&value), point(&second)];
                crls.push((format!("{named} {second:02x?}"), crl("X", 2, two, |_| {})));
            }
        }
        crls.push((
            "a critical cRLNumber".into(),
            crl("X", 2, vec![], mark_crl_number_critical),
        ));
        crls.push((
            "no extension".into(),
            crl("X", 2, vec![], |tbs| tbs.crl_extensions = None),
        ));
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures");
        for entry in std::fs::read_dir(fixtures).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name.ends_with(".crl") {
                crls.push((name.clone(), fixture(&name)));
            }
        }
        // How often each answer was given: every one was met.
        let mut said = alloc::collections::BTreeMap::<_, usize>::new();
        for (name, der) in &crls {
            let Ok(crl) = LoadedCrl::load(der) else {
                continue;
            };
            for _ in 0..2 {
                let kept = (crl.scope().names_point, crl.scope().critical_number);
                assert_eq!(kept.0, fresh::names_distribution_point(&crl.tbs), "{name}");
                assert_eq!(kept.1, fresh::marks_crl_number_critical(&crl.tbs), "{name}");
                for (holder, cert) in &certificates {
                    for end_entity in [true, false] {
                        let coverage = cert.scope().coverage(cert, &crl, end_entity);
                        assert!(!coverage.too_many, "{name}: {holder}");
                        let (authority, covers) = (coverage.authority, coverage.covers);
                        assert_eq!(
                            (authority, covers),
                            (
                                fresh::authority_for(&crl.tbs, cert, end_entity),
                                fresh::listing_in_scope(&crl.tbs, cert, end_entity)
                            ),
                            "{name}: {holder} {end_entity}"
                        );
                        *said.entry((kept, authority, covers)).or_default() += 1;
                    }
                }
            }
        }
        for answer in [
            ((false, false), Some(true), true),
            ((false, true), Some(true), true),
            ((false, false), Some(false), false),
            ((false, false), None, true),
            ((true, false), Some(true), true),
            ((true, false), Some(false), true),
            ((true, false), Some(false), false),
            ((true, false), None, true),
            ((true, false), None, false),
        ] {
            assert!(
                said.get(&answer).is_some_and(|n| *n >= 10),
                "{answer:?}: {said:?}"
            );
        }
    }

    /// Two CRLs are ordered as their bytes are, whichever asks and however
    /// often, a CRL that is the start of another and a byte-identical copy
    /// included; and what one keeps of another never stands for a third,
    /// though that be loaded where the other was.
    #[test]
    fn the_order_kept_of_two_crls_is_that_of_their_bytes() {
        let numbered = |number: u8, age: u64| {
            crl("X", 2, vec![extension("1.2.3.4", &[2, 1, number])], |tbs| {
                tbs.this_update = at(AT - age);
            })
        };
        let load = |bytes: &[u8]| LoadedCrl::load(bytes).unwrap();
        let mut crls: Vec<LoadedCrl> = [(1, 50), (2, 50), (2, 51), (1, 50)]
            .map(|(number, age)| load(&numbered(number, age)))
            .into();
        let mut longer = load(&numbered(1, 50));
        longer.bytes.push(0);
        crls.push(longer);
        for _ in 0..2 {
            for a in &crls {
                for b in &crls {
                    assert_eq!(a.order(b), a.bytes.cmp(&b.bytes));
                    assert_eq!(a.same_bytes(b), a.bytes == b.bytes);
                }
            }
        }
        assert!(crls[0].same_bytes(&crls[3]) && !crls[0].same_bytes(&crls[4]));
        let held = load(&numbered(100, 50));
        let mut before = 0;
        for number in 0..200 {
            let other = load(&numbered(number, 50));
            let order = held.bytes.cmp(&other.bytes);
            assert_eq!(held.order(&other), order, "{number}");
            before += usize::from(order.is_lt());
        }
        assert!((10..190).contains(&before), "{before}");
    }
}

/// LIMIT-T018: a certificate's own points are read once for a verification,
/// however many CRLs, paths and searches ask; what is kept answers as a fresh
/// reading does; and more than 16 issuer-relative points are not matched with
/// a CRL's (CRL-010).
#[cfg(test)]
mod certificate_points_read_once {
    use super::counts;
    use super::crl_scopes_read_once::{
        PATHS, SEARCHES, chain_under, crl_under, directory, full_name, point, points, uri,
    };
    use super::crls_read_whole_once::{extension, fixture, searched, store};
    use super::fresh_crl_scope as fresh;
    use super::revocation_reporting::{at, reason};
    use super::rssig_path::tests::forge::{self, tlv};
    use super::*;
    use listed_points::MAX_RELATIVE_POINTS;
    use x509_cert::ext::Extension;

    const AT: u64 = 1_800_000_000;
    /// The most octets a certificate may be, header included
    /// (`rssig_path::reader::SIZE_LIMIT`).
    const MAX_CERTIFICATE: usize = 65_534 + 4;

    /// A DistributionPoint of `fields`, each whole.
    fn listed(fields: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &fields.concat())
    }

    fn point_of(name: Vec<u8>) -> Vec<u8> {
        listed(&[full_name(&[name])])
    }

    /// A distributionPoint field naming `CN=<common_name>` relative to the
    /// CRL issuer.
    fn relative(common_name: &str) -> Vec<u8> {
        tlv(0xa0, &tlv(0xa1, &forge::name(common_name)[4..]))
    }

    fn relatives(count: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|n| listed(&[relative(&n.to_string())]))
            .collect()
    }

    /// The cRLDistributionPoints extension of `points`.
    fn listing(points: &[Vec<u8>]) -> Extension {
        extension("2.5.29.31", &tlv(0x30, &points.concat()))
    }

    /// A name of `rdns` RDNs, each `CN=` an empty UTF8String: 11 octets.
    fn long_name(rdns: usize) -> Vec<u8> {
        let rdn = [0x31, 9, 0x30, 7, 6, 3, 0x55, 4, 3, 0x0c, 0];
        tlv(0x30, &rdn.repeat(rdns))
    }

    /// `make` of the most points that a signer `issuer` issued can list in
    /// [`MAX_CERTIFICATE`] octets.
    fn filling(issuer: &[u8], make: impl Fn(usize) -> Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let one = make(1).concat().len();
        // The rest of the certificate is under 400 octets; what is left of the
        // room is under ten more.
        let mut count = (MAX_CERTIFICATE - issuer.len()) / (one + 8);
        loop {
            let points = make(count + 1);
            let (_, leaf, _) = chain_under(issuer, 1, &[listing(&points)]);
            if leaf.der().len() > MAX_CERTIFICATE {
                return make(count);
            }
            count += 1 + (MAX_CERTIFICATE - leaf.der().len()) / (one + 8);
        }
    }

    /// The most RDNs of [`long_name`] a signer's issuer has room for beside
    /// 16 issuer-relative points.
    const LONGEST: usize = 5_880;

    /// A CRL of `issuer`, signed by its key `key`, that revokes each of the
    /// `count` certificates [`chain_under`] numbers but the last, so that a
    /// search offers every path through them and the last is good.
    fn revoking(issuer: &[u8], key: u8, count: u8) -> Vec<u8> {
        let revoked = (1..count).map(|serial| RevokedCert {
            serial_number: x509_cert::serial_number::SerialNumber::new(&[1, serial]).unwrap(),
            revocation_date: at(AT - 60),
            crl_entry_extensions: None,
        });
        crl_under(issuer, key, vec![], |tbs| {
            tbs.revoked_certificates = Some(revoked.collect());
        })
    }

    /// `count` CRLs of `issuer`, each its own point, one of whose names is
    /// `CN=shared`'s, and a full one, all current.
    fn partitions(issuer: &[u8], count: usize) -> Vec<Vec<u8>> {
        partitions_of(issuer, 2, count)
    }

    /// [`partitions`] of the issuer whose key is `key`.
    fn partitions_of(issuer: &[u8], key: u8, count: usize) -> Vec<Vec<u8>> {
        let scoped = (0..count).map(|n| {
            let names = [uri(&format!("http://a/{n}")), directory("shared")];
            let scope = tlv(0x30, &full_name(&names));
            crl_under(issuer, key, vec![point(&scope)], |_| {})
        });
        let full = crl_under(issuer, key, vec![], |_| {});
        let root = crl_under(&forge::name("R"), 3, vec![], |_| {});
        scoped.chain([full, root]).collect()
    }

    /// A form of signer: what it is, its issuer's name as DER and its points.
    type Worst = (&'static str, Vec<u8>, Vec<Vec<u8>>);

    /// The costliest certificates found: the most points of one URI each, one
    /// point of the most names, and the most issuer-relative points that are
    /// matched under the longest issuer they leave room for.
    fn worst_accepted() -> Vec<Worst> {
        let x = forge::name("X");
        let uris = filling(&x, |count| {
            (0..count)
                .map(|n| point_of(uri(&format!("{n:04x}"))))
                .collect()
        });
        let names = filling(&x, |count| {
            vec![listed(&[full_name(
                &(0..count)
                    .map(|n| uri(&format!("{n:04x}")))
                    .collect::<Vec<_>>(),
            )])]
        });
        let long = long_name(LONGEST);
        vec![
            ("URI points", x.clone(), uris),
            ("one point's names", x, names),
            ("relative points", long, relatives(MAX_RELATIVE_POINTS)),
        ]
    }

    /// Every CRL of the signer's issuer is judged for it on every path of
    /// every search, and the first judgement alone reads its points, which the
    /// check of the path's extensions has decoded once before (PATH-013,
    /// PATH-038), and makes their names ready.
    #[test]
    fn a_certificates_points_are_read_once_for_every_crl_path_and_search() {
        const CRLS: usize = 20;
        for (form, issuer, points) in worst_accepted() {
            let (root, leaf, issuers) = chain_under(&issuer, PATHS, &[listing(&points)]);
            assert!(leaf.der().len() <= MAX_CERTIFICATE);
            assert!(
                leaf.der().len() > MAX_CERTIFICATE - 700,
                "{form}: {}",
                leaf.der().len()
            );
            // Each path but the last is refused, its issuer's certificate
            // revoked, so every path is offered.
            let mut crls = partitions(&issuer, CRLS);
            *crls.last_mut().unwrap() = revoking(&forge::name("R"), 3, PATHS);
            let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
            let store = store(&root, &crls);
            let budget = Budget::default();
            let names = match form {
                "one point's names" => (points[0].len() - 12) / 6,
                _ => points.len(),
            };
            counts::certificate_scope_work();
            counts::CRL_NAMES_COMPARED.with(core::cell::Cell::take);
            for search in 0..SEARCHES {
                searched(&store, &leaf, &issuers, None, &budget).unwrap();
                let once = if search == 0 { (2, names) } else { (0, 0) };
                assert_eq!(counts::certificate_scope_work(), once, "{form}: {search}");
                // Each CRL's few names are looked up among the certificate's
                // once: in each point's, or in the one point's by halves.
                let compared = counts::CRL_NAMES_COMPARED.with(core::cell::Cell::take);
                if search == 0 {
                    assert!(
                        (1..=CRLS * (4 * names + 40)).contains(&compared),
                        "{form}: {compared}"
                    );
                } else {
                    assert_eq!(compared, 0, "{form}: {search}");
                }
            }
        }
    }

    /// A certificate full of issuer-relative points under a long issuer, more
    /// than are matched, is refused without making the name of one ready.
    #[test]
    fn no_name_of_too_many_relative_points_is_expanded() {
        let issuer = long_name(2_500);
        let points = filling(&issuer, relatives);
        assert!(points.len() > 1_500);
        let (root, leaf, issuers) = chain_under(&issuer, PATHS, &[listing(&points)]);
        let crls = partitions(&issuer, 20);
        let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
        let store = store(&root, &crls);
        let budget = Budget::default();
        counts::certificate_scope_work();
        for search in 0..SEARCHES {
            let error = searched(&store, &leaf, &issuers, None, &budget).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidCrl);
            assert_eq!(error.details["reason"], "certificate_distribution_points");
            assert_eq!(error.details["relative_points"], points.len());
            let once = if search == 0 { (2, 0) } else { (0, 0) };
            assert_eq!(counts::certificate_scope_work(), once, "{search}");
        }
    }

    /// What a certificate and a CRL say of each other, asked twice, as a
    /// fresh reading of both says it.
    fn assert_as_fresh(crl: &LoadedCrl, cert: &DecodedCertificate, named: &str) -> Coverage {
        let mut said = None;
        for _ in 0..2 {
            for end_entity in [true, false] {
                let kept = cert.scope().coverage(cert, crl, end_entity);
                let fresh = Coverage {
                    authority: fresh::authority_for(&crl.tbs, cert, end_entity),
                    covers: fresh::listing_in_scope(&crl.tbs, cert, end_entity),
                    too_many: false,
                };
                assert_eq!(kept, fresh, "{named} {end_entity}");
                if end_entity {
                    said = Some(kept);
                }
            }
        }
        said.unwrap()
    }

    /// An RDN of a commonName that is no Unicode text, a BMPString of three
    /// octets.
    const UNREAD: [u8; 14] = [0x31, 12, 0x30, 10, 6, 3, 0x55, 4, 3, 0x1e, 3, 0, 0x61, 0];

    fn unread_name() -> Vec<u8> {
        tlv(0xa4, &tlv(0x30, &UNREAD))
    }

    fn unread_relative() -> Vec<u8> {
        tlv(0xa0, &tlv(0xa1, &UNREAD[2..]))
    }

    /// The points a certificate may list, one list for each form CRL-010
    /// tells apart, and none that cannot be read among them.
    fn lists() -> Vec<Vec<Extension>> {
        let b = || full_name(&[uri("http://b/")]);
        let reasons = || vec![0x81, 2, 6, 0x40];
        let issued_by = |names: &[Vec<u8>]| tlv(0xa2, &names.concat());
        let x = || issued_by(&[directory("x")]);
        let other = || issued_by(&[directory("other")]);
        let mut forms = vec![
            listed(&[b()]),
            listed(&[full_name(&[uri("http://c/"), uri("http://a/2")])]),
            listed(&[full_name(&[tlv(0x82, b"b.example")])]),
            listed(&[full_name(&[directory("OTHER")])]),
            listed(&[full_name(&[directory("x"), uri("http://c/")])]),
            // A directoryName and a URI of one another's octets.
            listed(&[full_name(&[tlv(0x86, &forge::name("X"))])]),
            listed(&[full_name(&[])]),
            listed(&[relative("sub")]),
            listed(&[relative("SUB"), reasons()]),
            listed(&[relative("sub"), x()]),
            listed(&[relative("sub"), other()]),
            // Expanded under the first of two, whichever is the CRL's issuer.
            listed(&[
                relative("sub"),
                issued_by(&[directory("other"), directory("X")]),
            ]),
            listed(&[
                relative("sub"),
                issued_by(&[directory("X"), directory("other")]),
            ]),
            listed(&[b(), reasons()]),
            listed(&[b(), x()]),
            listed(&[b(), other()]),
            listed(&[b(), issued_by(&[directory("other"), directory("X")])]),
            listed(&[b(), issued_by(&[uri("http://b/")])]),
            listed(&[b(), reasons(), x()]),
            listed(&[x()]),
            listed(&[other()]),
            // Names that do not decode, which compare by their octets (PATH-040):
            // the RDN, the name it is relative to, and both.
            listed(&[unread_relative()]),
            listed(&[relative("sub"), issued_by(&[unread_name(), directory("X")])]),
            listed(&[
                unread_relative(),
                issued_by(&[unread_name(), directory("X")]),
            ]),
            listed(&[full_name(&[unread_name()])]),
            // Neither a name nor a cRLIssuer (PATH-038).
            listed(&[reasons()]),
            listed(&[]),
        ];
        let alone = forms.len();
        for first in 0..alone {
            for second in 0..alone {
                forms.push([forms[first].clone(), forms[second].clone()].concat());
            }
        }
        forms.push(relatives(MAX_RELATIVE_POINTS).concat());
        let mut at_most = relatives(MAX_RELATIVE_POINTS - 1);
        at_most.push(listed(&[relative("sub")]));
        forms.push(at_most.concat());
        let mut lists: Vec<Vec<Extension>> = forms
            .iter()
            .map(|form| vec![listing(core::slice::from_ref(form))])
            .collect();
        let alternative = tlv(0x30, &[uri("http://a/1"), directory("alt")].concat());
        for value in [&alternative[..], &[4, 0]] {
            lists.push(vec![extension("2.5.29.18", value)]);
            lists.push(vec![
                extension("2.5.29.18", value),
                listing(&[listed(&[b()])]),
            ]);
            lists.push(vec![
                extension("2.5.29.18", value),
                listing(&[listed(&[relative("no")])]),
            ]);
        }
        lists.extend([vec![], vec![listing(&[])]]);
        // Unreadable: no SEQUENCE, a name x509-cert does not read, twice.
        let unread = listed(&[full_name(&[tlv(0xa3, &tlv(0x30, &[])), uri("http://b/")])]);
        lists.extend([
            vec![extension("2.5.29.31", &[4, 0])],
            vec![listing(&[unread])],
            vec![listing(&[listed(&[b()])]), listing(&[listed(&[b()])])],
        ]);
        lists
    }

    /// The CRLs of `X` with each form of issuingDistributionPoint and none,
    /// and one named as each relative name above expands.
    fn scoped() -> Vec<LoadedCrl> {
        let expanded = |issuer: &str, last: &str| {
            let name = [&forge::name(issuer)[2..], &forge::name(last)[2..]].concat();
            tlv(0x30, &full_name(&[tlv(0xa4, &tlv(0x30, &name))]))
        };
        let x = &forge::name("X")[2..];
        let sub = &forge::name("sub")[2..];
        let of = |rdns: &[&[u8]]| tlv(0x30, &full_name(&[tlv(0xa4, &tlv(0x30, &rdns.concat()))]));
        points()
            .into_iter()
            .chain([
                of(&[x, &UNREAD]),
                of(&[&forge::name("x")[2..], &UNREAD]),
                of(&[&UNREAD, sub]),
                of(&[&UNREAD, &UNREAD]),
                of(&[&UNREAD]),
                of(&[sub]),
                of(&[x, x, sub]),
                expanded("X", "sub"),
                expanded("x", " Sub"),
                expanded("other", "sub"),
            ])
            .map(|value| vec![point(&value)])
            .chain([vec![]])
            .map(|extensions| crl_under(&forge::name("X"), 2, extensions, |_| {}))
            .map(|der| LoadedCrl::load(&der).unwrap())
            .collect()
    }

    /// What is kept of a certificate's points answers as the rules did when
    /// each judgement read them again (`fresh_crl_scope`): for every list of
    /// one and two points of each form, and what else says who covers it.
    #[test]
    fn what_is_kept_of_a_certificates_points_answers_as_a_fresh_reading_does() {
        let crls = scoped();
        let mut said = alloc::collections::BTreeMap::<_, usize>::new();
        for extensions in lists() {
            let (_, cert, _) = chain_under(&forge::name("X"), 1, &extensions);
            for crl in &crls {
                let named = format!("{extensions:02x?} {:02x?}", crl.tbs.crl_extensions);
                let coverage = assert_as_fresh(crl, &cert, &named);
                *said
                    .entry((coverage.authority, coverage.covers))
                    .or_default() += 1;
            }
        }
        for answer in [
            (Some(true), true),
            (Some(false), true),
            (Some(false), false),
            (None, true),
            (None, false),
        ] {
            assert!(
                said.get(&answer).is_some_and(|n| *n >= 10),
                "{answer:?}: {said:?}"
            );
        }
    }

    /// The same of the signer of every committed PE and every committed CRL
    /// with an issuingDistributionPoint, but for the one signer of more
    /// issuer-relative points than are matched.
    #[test]
    fn every_committed_signer_is_judged_as_a_fresh_reading_judges_it() {
        let (mut signers, mut crls) = (alloc::collections::BTreeMap::new(), Vec::new());
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures");
        for entry in std::fs::read_dir(fixtures).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name.ends_with(".exe") {
                let Some(certificates) = crate::parse::Pe::parse(&fixture(&name))
                    .ok()
                    .and_then(|pe| crate::parse::SignedData::parse(pe.signature().ok()?).ok())
                    .map(|sd| {
                        let held = sd.certificate_choices().iter();
                        held.filter_map(|choice| choice.x509().cloned())
                            .collect::<Vec<_>>()
                    })
                else {
                    continue;
                };
                for certificate in certificates {
                    if let Ok(der) = crate::universal_string::certificate_der(&certificate) {
                        signers.insert(der, (name.clone(), certificate));
                    }
                }
            } else if name.ends_with(".crl")
                && let Ok(crl) = LoadedCrl::load(&fixture(&name))
                && !matches!(crl.scope().point, IssuingPoint::Absent)
            {
                crls.push((name, crl));
            }
        }
        assert!(
            signers.len() > 100 && crls.len() > 20,
            "{} {}",
            signers.len(),
            crls.len()
        );
        let mut over = Vec::new();
        for (name, certificate) in signers.into_values() {
            let cert = DecodedCertificate::from_certificate(certificate);
            if cert.scope().relative_points(&cert) > MAX_RELATIVE_POINTS {
                over.push(name);
                continue;
            }
            for (crl_name, crl) in &crls {
                assert_as_fresh(crl, &cert, &format!("{name} {crl_name}"));
            }
        }
        assert_eq!(over, ["crl-leaf-crl-dp-relative-17.exe"]);
    }

    /// CRL-010 (owner, LIMIT-T018): which certificates of 17 issuer-relative
    /// points are refused for a partition, as OpenSSL's `crl_crldp_check`
    /// refuses them: by the points in order, up to the first that matches, for
    /// a CRL with an issuingDistributionPoint, named or not, that admits the
    /// role. OpenSSL 3a3f1356 (`openssl verify`) refused each of these that is
    /// refused here with "Too many relative dist points in certificate", and
    /// no other.
    #[test]
    fn a_name_of_too_many_relative_points_is_asked_for_as_openssl_asks() {
        let b = || full_name(&[uri("http://b/")]);
        let (plain, reasons) = (listed(&[b()]), listed(&[b(), vec![0x81, 2, 6, 0x40]]));
        let other = tlv(0xa2, &directory("other"));
        let elsewhere = |count: usize| -> Vec<Vec<u8>> {
            (0..count)
                .map(|n| listed(&[relative(&n.to_string()), other.clone()]))
                .collect()
        };
        let seventeen = || relatives(MAX_RELATIVE_POINTS + 1);
        let one = || relatives(1);
        let named = tlv(0x30, &b());
        let user = tlv(0x30, &[&b()[..], &[0x81, 1, 0xff]].concat());
        let ca = tlv(0x30, &[&b()[..], &[0x82, 1, 0xff]].concat());
        let unnamed = tlv(0x30, &[0x81, 1, 0xff]);
        let neither = tlv(0x30, &[&b()[..], &[0x81, 1, 0xff, 0x82, 1, 0xff]].concat());
        let issuers = tlv(0x30, &full_name(&[directory("X")]));
        let unreadable = tlv(0x30, &tlv(0xa0, &[5, 0]));
        let x = forge::name("X");
        // Whether a CRL of `scope` asks `cert` for a name it does not match.
        let assert_asks = |what: &str,
                           cert: &DecodedCertificate,
                           scope: Option<&Vec<u8>>,
                           end_entity: bool,
                           refused: bool| {
            let extensions = scope.iter().map(|value| point(value)).collect();
            let der = crl_under(&x, 2, extensions, |_| {});
            let crl = LoadedCrl::load(&der).unwrap();
            for _ in 0..2 {
                let coverage = cert.scope().coverage(cert, &crl, end_entity);
                assert_eq!(coverage.too_many, refused, "{what}");
                if refused {
                    assert_eq!(
                        (coverage.authority, coverage.covers),
                        (None, false),
                        "{what}"
                    );
                }
            }
            if !refused {
                let coverage = cert.scope().coverage(cert, &crl, end_entity);
                let authority = fresh::authority_for(&crl.tbs, cert, end_entity);
                let covers = fresh::listing_in_scope(&crl.tbs, cert, end_entity);
                assert_eq!(
                    (coverage.authority, coverage.covers),
                    (authority, covers),
                    "{what}"
                );
            }
        };
        for (what, points, scope, refused) in [
            (
                "sixteen",
                relatives(MAX_RELATIVE_POINTS),
                Some(&named),
                false,
            ),
            ("seventeen", seventeen(), Some(&named), true),
            ("the issuer's name", seventeen(), Some(&issuers), true),
            ("a role that admits it", seventeen(), Some(&user), true),
            ("a role that excludes it", seventeen(), Some(&ca), false),
            ("roles that exclude all", seventeen(), Some(&neither), false),
            ("a point without a name", seventeen(), Some(&unnamed), true),
            (
                "a point that is unreadable",
                seventeen(),
                Some(&unreadable),
                false,
            ),
            ("no point", seventeen(), None, false),
            (
                "a match first",
                [vec![plain.clone()], seventeen()].concat(),
                Some(&named),
                false,
            ),
            (
                "a match last",
                [seventeen(), vec![plain.clone()]].concat(),
                Some(&named),
                true,
            ),
            (
                "a mismatch first",
                [vec![point_of(uri("http://c/"))], seventeen()].concat(),
                Some(&named),
                true,
            ),
            (
                "any point first",
                [vec![point_of(uri("http://c/"))], seventeen()].concat(),
                Some(&unnamed),
                false,
            ),
            (
                "a match of some reasons first",
                [vec![reasons], seventeen()].concat(),
                Some(&named),
                false,
            ),
            ("another issuer's", elsewhere(17), Some(&named), false),
            (
                "sixteen of another issuer's",
                [elsewhere(16), one()].concat(),
                Some(&named),
                true,
            ),
            (
                "a match before those",
                [elsewhere(16), vec![plain], one()].concat(),
                Some(&named),
                false,
            ),
        ] {
            let (_, cert, _) = chain_under(&x, 1, &[listing(&points)]);
            assert_asks(what, &cert, scope, true, refused);
        }
        // A CA certificate of the same points, whose role the flags admit the
        // other way round.
        let ca_cert = forge::Cert::ca("Y", 4, "X", 2).with(listing(&seventeen()).to_der().unwrap());
        let ca_cert = DecodedCertificate::decode(&ca_cert.der()).unwrap();
        for (what, scope, refused) in [
            ("a CA's: any role", &named, true),
            ("a CA's: a role that admits it", &ca, true),
            ("a CA's: a role that excludes it", &user, false),
            ("a CA's: excluded without a name", &unnamed, false),
        ] {
            assert_asks(what, &ca_cert, Some(scope), false, refused);
        }
    }

    /// CRL-010: past a match with a point of some reasons, one of too many
    /// issuer-relative points that a partition names does not make it decide,
    /// as it would of sixteen; its listings count.
    #[test]
    fn one_of_too_many_relative_points_never_decides() {
        let x = forge::name("X");
        let expanded = [&x[2..], &forge::name("sub")[2..]].concat();
        let sub = full_name(&[tlv(0xa4, &tlv(0x30, &expanded))]);
        let der = crl_under(&x, 2, vec![point(&tlv(0x30, &sub))], |_| {});
        let crl = LoadedCrl::load(&der).unwrap();
        for (count, decides) in [(15, true), (16, false)] {
            let mut points = vec![listed(&[sub.clone(), vec![0x81, 2, 6, 0x40]])];
            points.push(listed(&[relative("sub")]));
            points.extend(relatives(count));
            let (_, cert, _) = chain_under(&x, 1, &[listing(&points)]);
            let coverage = Coverage {
                authority: Some(decides),
                covers: true,
                too_many: false,
            };
            assert_eq!(
                cert.scope().coverage(&cert, &crl, true),
                coverage,
                "{count}"
            );
        }
    }

    /// CRL-010: what a certificate of too many issuer-relative points fails
    /// with beside other CRLs: a revocation is still one, and names the CRL
    /// that lists it; a forged CRL is the failure when none is usable; of two
    /// partitions the smaller is named, in either order; nothing is asked of a
    /// source. It is the certificate's failure, an issuer's too, in each of a
    /// verification's searches.
    #[test]
    fn too_many_relative_points_fail_a_certificate_beside_other_crls() {
        let x = forge::name("X");
        let points = listing(&relatives(MAX_RELATIVE_POINTS + 1));
        let (root, leaf, issuers) = chain_under(&x, 1, core::slice::from_ref(&points));
        let root_crl = crl_under(&forge::name("R"), 3, vec![], |_| {});
        let partition = |uris: &[&str]| {
            let names: Vec<_> = uris.iter().map(|text| uri(text)).collect();
            crl_under(&x, 2, vec![point(&tlv(0x30, &full_name(&names)))], |_| {})
        };
        let listing_signer = |scope: Vec<Extension>, code: u8| {
            crl_under(&x, 2, scope, |tbs| {
                tbs.revoked_certificates = Some(vec![RevokedCert {
                    serial_number: leaf.tbs_certificate.serial_number.clone(),
                    revocation_date: at(AT - 60),
                    crl_entry_extensions: Some(vec![reason(code)]),
                }]);
            })
        };
        let small = partition(&["http://a/"]);
        let large = partition(&["http://a/", "http://b/"]);
        let full = crl_under(&x, 2, vec![], |_| {});
        let revoking = listing_signer(vec![], 1);
        let releasing = listing_signer(vec![], 8);
        let unscoped = listing_signer(vec![point(&tlv(0x30, &full_name(&[uri("http://a/")])))], 1);
        let forged = crl_under(&x, 5, vec![], |_| {});
        let expired = crl_under(&x, 2, vec![], |tbs| tbs.next_update = Some(at(AT - 1)));
        let dated = |this: u64, next: u64| {
            let scope = tlv(0x30, &full_name(&[uri("http://a/")]));
            crl_under(&x, 2, vec![point(&scope)], |tbs| {
                (tbs.this_update, tbs.next_update) = (at(this), Some(at(next)));
            })
        };
        // A partition that is out of date, or not yet in it, asks for a name
        // all the same.
        let old_partition = dated(AT - 50, AT - 1);
        let new_partition = dated(AT + 50, AT + 1000);
        // As stuck a failure as the cap's own, which is the one reported.
        let unsupported = {
            let mut crl = x509_cert::crl::CertificateList::from_der(&full).unwrap();
            let sha1 = ::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
            crl.signature_algorithm.oid = sha1;
            crl.tbs_cert_list.signature.oid = sha1;
            crl.to_der().unwrap()
        };
        let capped = "certificate_distribution_points";
        for (crls, code, reason, named) in [
            (
                vec![&old_partition, &full],
                ErrorCode::InvalidCrl,
                capped,
                &old_partition,
            ),
            (
                vec![&new_partition, &full],
                ErrorCode::InvalidCrl,
                capped,
                &new_partition,
            ),
            (
                vec![&unsupported],
                ErrorCode::InvalidCrl,
                "unsupported_signature_algorithm",
                &unsupported,
            ),
            (
                vec![&small, &unsupported],
                ErrorCode::InvalidCrl,
                capped,
                &small,
            ),
            (vec![&small], ErrorCode::InvalidCrl, capped, &small),
            (vec![&small, &full], ErrorCode::InvalidCrl, capped, &small),
            (vec![&small, &large], ErrorCode::InvalidCrl, capped, &small),
            (
                vec![&small, &expired],
                ErrorCode::InvalidCrl,
                capped,
                &small,
            ),
            (
                vec![&small, &releasing],
                ErrorCode::InvalidCrl,
                capped,
                &small,
            ),
            (
                vec![&unscoped, &full],
                ErrorCode::InvalidCrl,
                capped,
                &unscoped,
            ),
            (
                vec![&small, &revoking],
                ErrorCode::CertificateRevoked,
                "",
                &revoking,
            ),
            (
                vec![&small, &forged],
                ErrorCode::InvalidCrlSignature,
                "",
                &forged,
            ),
            (
                vec![&small, &forged, &full],
                ErrorCode::InvalidCrl,
                capped,
                &small,
            ),
        ] {
            for backwards in [false, true] {
                let mut der: Vec<&[u8]> = crls.iter().map(|crl| crl.as_slice()).collect();
                if backwards {
                    der.reverse();
                }
                der.push(&root_crl);
                let store = store(&root, &der);
                let budget = Budget::default();
                let json = |budget: &Budget| {
                    let error = searched(&store, &leaf, &issuers, None, budget).unwrap_err();
                    serde_json::to_value(error).unwrap()
                };
                let first = json(&budget);
                assert_eq!(json(&budget), first);
                assert_eq!(json(&Budget::default()), first);
                assert_eq!(first["code"], serde_json::to_value(code).unwrap());
                let details = &first["details"];
                assert_eq!(details["reason"].as_str().unwrap_or_default(), reason);
                assert_eq!(
                    details["crl"]["sha256"],
                    crate::domain::hex(&crate::crypto::Hash::Sha256.digest(named))
                );
                for asked in ["certificates_without_crl", WITH_REPLACEABLE_CRL] {
                    assert!(details.get(asked).is_none(), "{asked}");
                }
            }
        }
        // The issuer's own certificate, under a partition of the root's.
        let (root, leaf, _) = chain_under(&x, 1, &[]);
        let ca = forge::Cert::ca("X", 2, "R", 3).with(points.to_der().unwrap());
        let ca = DecodedCertificate::decode(&ca.der()).unwrap();
        let scope = point(&tlv(0x30, &full_name(&[uri("http://a/")])));
        let of_root = crl_under(&forge::name("R"), 3, vec![scope], |_| {});
        let store = store(&root, &[&full, &root_crl, &of_root]);
        let certificates = core::slice::from_ref(&ca);
        let error = searched(&store, &leaf, certificates, None, &Budget::default()).unwrap_err();
        assert_eq!(error.details["reason"], capped);
        assert_eq!(
            error.details["affected_certificate"],
            crate::domain::hex(&crate::crypto::Hash::Sha256.digest(ca.der()))
        );
        // An issuer that signs no CRL is reported before the cap; a CA beside
        // a partition of its issuer's for signers alone is not asked for one.
        let ca = |extensions: &[Extension]| {
            let ca = extensions
                .iter()
                .fold(forge::Cert::ca("X", 2, "R", 3), |ca, extension| {
                    ca.with(extension.to_der().unwrap())
                });
            DecodedCertificate::decode(&ca.der()).unwrap()
        };
        let (_, leaf, _) = chain_under(&x, 1, core::slice::from_ref(&points));
        let key_usage = extension("2.5.29.15", &[3, 2, 2, 4]);
        let of_x = self::store(&root, &[&small, &root_crl]);
        let budget = Budget::default();
        let error = searched(&of_x, &leaf, &[ca(&[key_usage])], None, &budget).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidKeyUsage);
        let (_, leaf, _) = chain_under(&x, 1, &[]);
        for (flag, refused) in [(0x81, false), (0x82, true)] {
            let scope = [&full_name(&[uri("http://a/")])[..], &[flag, 1, 0xff]].concat();
            let of_root = crl_under(
                &forge::name("R"),
                3,
                vec![point(&tlv(0x30, &scope))],
                |_| {},
            );
            let store = self::store(&root, &[&full, &root_crl, &of_root]);
            let found = searched(
                &store,
                &leaf,
                &[ca(core::slice::from_ref(&points))],
                None,
                &budget,
            );
            assert_eq!(found.is_err(), refused, "{flag:#x} {found:?}");
        }
    }

    /// CRL-010's Note: a CRL of the issuer that OpenSSL 3a3f1356 drops, or does
    /// not load, before it looks at a certificate's points asks for a name
    /// here, as rssig counts what each lists: it fails a signer of too many
    /// issuer-relative points beside a usable full CRL, and revokes the signer
    /// of a point it names that it lists. The first are in the order of
    /// `get_crl_score` and `crl_crldp_check` (`x509_vfy.c`), whose rows
    /// `openssl verify` accepts; the rest are those `crl_cb` and
    /// `crl_set_issuers` (`x_crl.c`) refuse to load.
    #[test]
    fn a_partition_openssl_does_not_match_still_asks_for_a_name() {
        let x = forge::name("X");
        let a = || full_name(&[uri("http://a/")]);
        let scope = |rest: &[u8]| point(&tlv(0x30, &[&a()[..], rest].concat()));
        let named = || scope(&[]);
        let identifier = |value: &[u8]| extension("2.5.29.35", &tlv(0x30, value));
        let of_another = [tlv(0xa1, &directory("R")), tlv(0x82, &[99])].concat();
        let entry_with = |oid: &str, value: &[u8]| Some(extension(oid, value));
        let no_time = tlv(0x17, b"270115080000Z");
        for (what, extensions, of_entry) in [
            (
                "roles that exclude each other",
                vec![scope(&[0x81, 1, 0xff, 0x85, 1, 0xff])],
                None,
            ),
            ("an empty point", vec![point(&[0x30, 0])], None),
            (
                "a delta",
                vec![named(), extension("2.5.29.27", &[2, 1, 1])],
                None,
            ),
            ("indirect", vec![scope(&[0x84, 1, 0xff])], None),
            ("some reasons", vec![scope(&[0x83, 2, 6, 0x40])], None),
            (
                "another key's identifier",
                vec![named(), identifier(&tlv(0x80, &[9; 4]))],
                None,
            ),
            (
                "another certificate's name",
                vec![named(), identifier(&of_another)],
                None,
            ),
            ("attributes alone", vec![scope(&[0x85, 1, 0xff])], None),
            ("two points", vec![named(), named()], None),
            (
                "no number",
                vec![named(), extension("2.5.29.20", &[5, 0])],
                None,
            ),
            (
                "two numbers",
                vec![named(), extension("2.5.29.20", &[2, 1, 1])],
                None,
            ),
            (
                "a delta of no number",
                vec![named(), extension("2.5.29.27", &[5, 0])],
                None,
            ),
            (
                "two deltas",
                vec![
                    named(),
                    extension("2.5.29.27", &[2, 1, 1]),
                    extension("2.5.29.27", &[2, 1, 1]),
                ],
                None,
            ),
            (
                "an entry of another issuer",
                vec![named()],
                entry_with("2.5.29.29", &tlv(0x30, &directory("R"))),
            ),
            (
                "an entry of no invalidityDate",
                vec![named()],
                entry_with("2.5.29.24", &no_time),
            ),
        ] {
            for (listed_points, serial, code) in [
                (
                    relatives(MAX_RELATIVE_POINTS + 1),
                    &[99][..],
                    ErrorCode::InvalidCrl,
                ),
                (
                    vec![listed(&[a()])],
                    &[1][..],
                    ErrorCode::CertificateRevoked,
                ),
            ] {
                let (root, leaf, issuers) = chain_under(&x, 1, &[listing(&listed_points)]);
                let entry = RevokedCert {
                    serial_number: x509_cert::serial_number::SerialNumber::new(serial).unwrap(),
                    revocation_date: at(AT - 60),
                    crl_entry_extensions: of_entry.clone().map(|extension| vec![extension]),
                };
                let asking = crl_under(&x, 2, extensions.clone(), |tbs| {
                    tbs.revoked_certificates = Some(vec![entry]);
                });
                let full = crl_under(&x, 2, vec![], |_| {});
                let root_crl = crl_under(&forge::name("R"), 3, vec![], |_| {});
                let store = store(&root, &[&asking, &full, &root_crl]);
                let error = searched(&store, &leaf, &issuers, None, &Budget::default());
                let error = error.unwrap_err();
                assert_eq!(error.code, code, "{what}: {error:?}");
                if code == ErrorCode::InvalidCrl {
                    assert_eq!(
                        error.details["reason"], "certificate_distribution_points",
                        "{what}"
                    );
                }
            }
        }
    }

    /// CRL-010's Note: a partition whose issuingDistributionPoint x509-cert
    /// cannot read, here for an x400Address, does not ask for a name, as what
    /// it lists does not count, where OpenSSL's does (CRL-T130).
    #[test]
    fn a_partition_whose_point_is_not_read_asks_for_no_name() {
        let x = forge::name("X");
        let scope = tlv(0x30, &full_name(&[tlv(0xa3, &[0x30, 0])]));
        let partition = crl_under(&x, 2, vec![point(&scope)], |_| {});
        let full = crl_under(&x, 2, vec![], |_| {});
        let root_crl = crl_under(&forge::name("R"), 3, vec![], |_| {});
        let points = listing(&relatives(MAX_RELATIVE_POINTS + 1));
        let (root, leaf, issuers) = chain_under(&x, 1, &[points]);
        let store = store(&root, &[&partition, &full, &root_crl]);
        searched(&store, &leaf, &issuers, None, &Budget::default()).unwrap();
    }

    /// A name a CRL's point shares with a certificate's points, or with its
    /// issuerAltName, is found wherever it stands in either list, whichever
    /// is the longer, and of either kind of name; without it nothing matches.
    #[test]
    fn a_shared_name_is_found_at_every_place_of_both_lists() {
        let x = forge::name("X");
        // `count` names in their sorted order, the one at `shared` common to
        // both sides, the others of `side` alone.
        let names = |side: &str, count: usize, shared: usize, kind: fn(&str) -> Vec<u8>| {
            (0..count)
                .map(|n| match n.cmp(&shared) {
                    core::cmp::Ordering::Less => kind(&format!("a{n}{side}")),
                    core::cmp::Ordering::Equal => kind("m00"),
                    core::cmp::Ordering::Greater => kind(&format!("z{n}{side}")),
                })
                .collect::<Vec<_>>()
        };
        for (kind, count, scoped) in [directory as fn(&str) -> Vec<u8>, uri]
            .into_iter()
            .flat_map(|kind| (1..=4).map(move |count| (kind, count)))
            .flat_map(|(kind, count)| (1..=4).map(move |scoped| (kind, count, scoped)))
        {
            for (at, scoped_at) in (0..=count).flat_map(|at| (0..=scoped).map(move |by| (at, by))) {
                let held = names("l", count, at, kind);
                let point_names = names("s", scoped, scoped_at, kind);
                let scope = point(&tlv(0x30, &full_name(&point_names)));
                let crl = LoadedCrl::load(&crl_under(&x, 2, vec![scope], |_| {})).unwrap();
                let shares = at < count && scoped_at < scoped;
                for (what, extension) in [
                    ("one point", listing(&[listed(&[full_name(&held)])])),
                    (
                        "a point each",
                        listing(&held.iter().cloned().map(point_of).collect::<Vec<_>>()),
                    ),
                    (
                        "issuerAltName",
                        extension("2.5.29.18", &tlv(0x30, &held.concat())),
                    ),
                ] {
                    let (_, cert, _) = chain_under(&x, 1, &[extension]);
                    let coverage = cert.scope().coverage(&cert, &crl, true);
                    assert_eq!(
                        (coverage.authority, coverage.covers),
                        (Some(shares), shares),
                        "{what}: {at} of {count}, {scoped_at} of {scoped}"
                    );
                }
            }
        }
    }

    /// What a verification keeps of a certificate, but for its decoded form
    /// and its report, is bounded by it: at most eight times its octets,
    /// whatever its names, those the path builder keeps of it (`TrustCache`)
    /// included; and two small entries for each CRL it was judged by, one of
    /// them only for a CRL with an issuingDistributionPoint, however often. Each input is the most of one kind of name found, on a
    /// certificate as long as one can be, but for the relative ones.
    #[test]
    fn no_certificate_keeps_more_than_eight_times_its_octets() {
        const CRLS: usize = 7;
        // A name of one TeletexString as long as `octets`, which prepares to
        // two octets for each of its own.
        let latin = |octets: usize| {
            let value = tlv(0x14, &vec![0xe9; octets]);
            let attribute = [&[6, 3, 0x55, 4, 3][..], &value].concat();
            tlv(0x30, &tlv(0x31, &tlv(0x30, &attribute)))
        };
        let short = |n: usize| tlv(0x86, &[(n >> 7) as u8 & 0x7f, n as u8 & 0x7f]);
        let relative_to = |n: usize, base: Vec<u8>| {
            listed(&[relative(&n.to_string()), tlv(0xa2, &tlv(0xa4, &base))])
        };
        // What the checks of a path ask of it besides, twice.
        let read_whole = |cert: &DecodedCertificate, crls: &[LoadedCrl]| {
            for _ in 0..2 {
                let scope = cert.scope();
                scope.issuer(cert).key();
                scope.subject(cert).key();
                scope.self_issued(cert);
                scope.sha256(cert);
                scope.identity(cert).unwrap();
                scope.reencoded(cert).unwrap();
                scope.subject_digest(cert).unwrap();
                for crl in crls {
                    scope.issuer_names(cert, crl);
                }
            }
        };
        let x = forge::name("X");
        let mut inputs = worst_accepted();
        inputs.extend([
            (
                "short names",
                x.clone(),
                vec![listed(&[full_name(
                    &(0..16_000).map(short).collect::<Vec<_>>(),
                )])],
            ),
            // Every name of three octets or fewer that reads, in each point:
            // the most a name keeps beyond its own octets.
            ("the shortest names", x.clone(), {
                let ascii = [0x81, 0x82, 0x86].map(|tag| (tag, 0..0x80));
                let names: Vec<_> = (ascii.into_iter().chain([(0x87, 0..0x100)]))
                    .flat_map(|(tag, values)| {
                        core::iter::once(tlv(tag, &[]))
                            .chain(values.map(move |value| tlv(tag, &[value as u8])))
                    })
                    .collect();
                filling(&x, |count| vec![listed(&[full_name(&names)]); count])
            }),
            ("points of one empty name", x.clone(), {
                filling(&x, |count| vec![point_of(tlv(0x86, &[])); count])
            }),
            ("points of an empty cRLIssuer", x.clone(), {
                let empty = listed(&[tlv(0xa2, &tlv(0xa4, &[0x30, 0]))]);
                filling(&x, |count| vec![empty.clone(); count])
            }),
            (
                "relative points under their own cRLIssuers",
                x.clone(),
                (0..16).map(|n| relative_to(n, latin(3_950))).collect(),
            ),
            (
                "an issuer that prepares longer",
                latin(64_000),
                relatives(16),
            ),
        ]);
        for (form, issuer, points) in inputs {
            let alternatives = tlv(0x30, &[uri("http://a/"), directory("alt")].concat());
            let extensions = [listing(&points), extension("2.5.29.18", &alternatives)];
            let (_, cert, _) = chain_under(&issuer, 1, &extensions);
            let octets = cert.der().len();
            assert!(
                (60_000..=MAX_CERTIFICATE + 64).contains(&octets),
                "{form}: {octets}"
            );
            assert!(!cert.scope().points_unreadable(&cert), "{form}");
            let crls: Vec<_> = partitions(&issuer, CRLS)
                .iter()
                .map(|crl| LoadedCrl::load(crl).unwrap())
                .collect();
            for _ in 0..3 {
                for crl in &crls {
                    cert.scope().coverage(&cert, crl, true);
                }
            }
            read_whole(&cert, &crls);
            let (scope, met) = cert.scope().kept();
            let names = rssig_path::Names::kept_for(cert.der());
            let kept = scope + names;
            std::println!("{form}: {kept} octets kept of {octets}, {names} by the path builder");
            assert!(kept <= 8 * octets, "{form}: {kept} of {octets}");
            assert!(kept > octets / 4, "{form}: {kept} of {octets}");
            assert_eq!(met, crls.len(), "{form}");
        }
        // Two names as long as they can be, on one that does not encode to its
        // bytes, as it writes `critical FALSE` out.
        let mut cert = forge::Cert::leaf("signer", 1, "X", 2);
        (cert.subject, cert.issuer) = (latin(31_999), latin(32_001));
        let written = [&[6, 3, 0x55, 0x1d, 0x23, 1, 1, 0][..], &tlv(4, &[0x30, 0])];
        cert.extensions.as_mut().unwrap()[1] = tlv(0x30, &written.concat());
        let cert = DecodedCertificate::decode(&cert.der()).unwrap();
        read_whole(&cert, &[]);
        let octets = cert.der().len();
        let names = rssig_path::Names::kept_for(cert.der());
        let kept = cert.scope().kept().0 + names;
        std::println!(
            "two long names: {kept} octets kept of {octets}, {names} by the path builder"
        );
        assert!(names > 2 * octets, "{names} of {octets}");
        assert!(kept <= 6 * octets + 1_024, "{kept} of {octets}");
        const { assert!(CertificateScope::PER_CRL <= 64) };
    }

    /// Runs each of `rows` in a process of its own, this test run again for it
    /// alone, so that the peak memory each prints is its own.
    pub(crate) fn each_in_its_own_process(test: &str, rows: &[&dyn Fn()]) {
        const ROW: &str = "RSSIG_FIGURE_ROW";
        if let Ok(row) = std::env::var(ROW) {
            return rows[row.parse::<usize>().unwrap()]();
        }
        for row in 0..rows.len() {
            let run = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--nocapture", "--exact", test])
                .env(ROW, row.to_string())
                .output()
                .unwrap();
            let printed = String::from_utf8_lossy(&run.stdout);
            assert!(run.status.success(), "{printed}");
            for line in printed
                .lines()
                .filter(|line| line.contains(" searches in "))
            {
                std::println!("{line}");
            }
        }
    }

    /// One search for each of `signers`, `rounds` times over, under one
    /// budget as a file's are: what they took, the peak memory of the process
    /// before them (the input, built and loaded) and after, and what the last
    /// said.
    #[cfg(feature = "path-differential")]
    fn print_figure(
        what: &str,
        store: &TrustStore,
        signers: &[DecodedCertificate],
        issuers: &[DecodedCertificate],
        rounds: usize,
        counters: bool,
    ) {
        let peak = || {
            let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            let line = status.lines().find(|line| line.starts_with("VmHWM"));
            let peak = line.and_then(|line| line.split_whitespace().nth(1)?.parse::<usize>().ok());
            peak.map_or("unknown".into(), |peak| format!("{} MB", peak / 1024))
        };
        let budget = if counters {
            Budget::default()
        } else {
            Budget::unlimited()
        };
        let before = peak();
        let start = std::time::Instant::now();
        let (mut searches, mut last) = (0, String::from("good"));
        for leaf in (0..rounds).flat_map(|_| signers) {
            searches += 1;
            if let Err(error) = searched(store, leaf, issuers, None, &budget) {
                last = format!("{:?}", error.code);
                if error.code == ErrorCode::ResourceLimitExceeded {
                    break;
                }
            }
        }
        std::println!(
            "{what}, {}: {searches} searches in {:.2?}, {:.2?} of it the differential's, peak {} \
             ({before} before), {last}",
            if counters {
                "the counters of today"
            } else {
                "no counters"
            },
            start.elapsed(),
            differential::SPENT.with(core::cell::Cell::take),
            peak(),
        );
    }

    /// `issuers` as [`chain_under`] makes them, but each issued by a CA named
    /// `long` that the root issued, with `extension`; that CA last.
    fn issuers_under(long: &[u8], count: u8, extension: &Extension) -> Vec<DecodedCertificate> {
        let decode = |cert: forge::Cert| DecodedCertificate::decode(&cert.der()).unwrap();
        let mut middle = forge::Cert::ca("L", 4, "R", 3);
        middle.subject = long.to_vec();
        (1..=count)
            .map(|serial| {
                let mut ca = forge::Cert::ca("X", 2, "L", 4).with(extension.to_der().unwrap());
                ca.serial = tlv(2, &[1, serial]);
                ca.issuer = long.to_vec();
                decode(ca)
            })
            .chain([decode(middle)])
            .collect()
    }

    /// The figures of `docs/tasks/limit-t018.md`: what the searches cost for
    /// the most points, beside the same certificates with as many octets and
    /// no point, with the counters of today and with none: 64 searches for one
    /// signer; one search of 30 CA certificates that list them; and one for
    /// each of 64 signers that do. Each line is of a process of its own; its
    /// peak is that process's, the input included.
    ///
    /// `cargo test --release --locked -p rssig-engine --lib certificate_point_figures -- --ignored --nocapture`
    #[cfg(feature = "path-differential")]
    #[test]
    #[ignore = "measures; run by hand in a release build"]
    fn certificate_point_figures() {
        let x = || forge::name("X");
        let uris = |count| {
            let one = |n| point_of(uri(&format!("http://b/{n:09}")));
            (0..count).map(one).collect::<Vec<_>>()
        };
        /// `points` on a certificate, or as many octets that are none.
        fn listed_or_not(points: &[Vec<u8>], with: bool) -> (Extension, &'static str) {
            let listed = listing(points);
            if with {
                (listed, "with their points")
            } else {
                let filler = extension("1.2.3.4", listed.extn_value.as_bytes());
                (filler, "without")
            }
        }
        let one_signer = |form: usize, with: bool, counters: bool| {
            let long = long_name(2_500);
            let (what, issuer, points, paths, count) = match form {
                0 => ("2,000 URI points, 1 CRL", x(), uris(2_000), 20, 1),
                1 => ("2,000 URI points, 10 CRLs", x(), uris(2_000), 20, 10),
                2 => ("2,450 URI points", x(), uris(2_450), 49, 62),
                3 => {
                    let over = filling(&long, relatives);
                    ("too many relative points", long, over, 49, 62)
                }
                form => {
                    let (what, issuer, points) = worst_accepted().swap_remove(form - 4);
                    (what, issuer, points, 49, 62)
                }
            };
            let (extension, said) = listed_or_not(&points, with);
            let (root, leaf, issuers) = chain_under(&issuer, paths, &[extension]);
            let mut crls = partitions(&issuer, count);
            *crls.last_mut().unwrap() = revoking(&forge::name("R"), 3, paths);
            let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
            let store = store(&root, &crls);
            let what = format!("one signer, {what}, {said}");
            print_figure(&what, &store, &[leaf], &issuers, 64, counters);
        };
        let many_issuers = |count: usize, with: bool, counters: bool| {
            const ISSUERS: u8 = 30;
            let long = long_name(LONGEST);
            let (extension, said) = listed_or_not(&relatives(MAX_RELATIVE_POINTS), with);
            let issuers = issuers_under(&long, ISSUERS, &extension);
            let (root, leaf, _) = chain_under(&x(), 1, &[]);
            // The CRLs of the CA that issued the 30, which its full one
            // revokes but for the last, and of theirs and the root.
            let mut crls = partitions_of(&long, 4, count);
            crls.truncate(count);
            crls.extend([
                revoking(&long, 4, ISSUERS),
                crl_under(&x(), 2, vec![], |_| {}),
                crl_under(&forge::name("R"), 3, vec![], |_| {}),
            ]);
            let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
            let store = store(&root, &crls);
            let what = format!("{ISSUERS} CA certificates, {count} CRLs, {said}");
            print_figure(&what, &store, &[leaf], &issuers, 1, counters);
        };
        let many_signers = |signers: u32, count: usize, with: bool, counters: bool| {
            let long = long_name(LONGEST);
            let (extension, said) = listed_or_not(&relatives(MAX_RELATIVE_POINTS), with);
            let (root, _, issuers) = chain_under(&long, 1, &[]);
            let leaves: Vec<_> = (0..signers)
                .map(|n| {
                    let mut leaf = forge::Cert::leaf("signer", 1, "X", 2);
                    leaf.serial = tlv(2, &[&[2][..], &n.to_be_bytes()].concat());
                    leaf.issuer = long.clone();
                    let leaf = leaf.with(extension.to_der().unwrap());
                    DecodedCertificate::decode(&leaf.der()).unwrap()
                })
                .collect();
            let crls = partitions(&long, count);
            let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
            let store = store(&root, &crls);
            let what = format!("{signers} signers, {count} CRLs, {said}");
            print_figure(&what, &store, &leaves, &issuers, 1, counters);
        };
        let mut rows: Vec<alloc::boxed::Box<dyn Fn() + '_>> = Vec::new();
        for counters in [true, false] {
            for (count, with) in [(1, false), (1, true), (62, false), (62, true)] {
                rows.push(alloc::boxed::Box::new(move || {
                    many_issuers(count, with, counters)
                }));
                rows.push(alloc::boxed::Box::new(move || {
                    many_signers(64, count, with, counters)
                }));
            }
        }
        for with in [false, true] {
            rows.push(alloc::boxed::Box::new(move || {
                many_signers(192, 62, with, false)
            }));
        }
        for form in 0..7 {
            for (with, counters) in [(false, true), (true, true), (false, false), (true, false)] {
                rows.push(alloc::boxed::Box::new(move || {
                    one_signer(form, with, counters)
                }));
            }
        }
        let rows: Vec<&dyn Fn()> = rows.iter().map(|row| &**row).collect();
        each_in_its_own_process(
            "trust::certificate_points_read_once::certificate_point_figures",
            &rows,
        );
    }

    /// A store of `root`, `crls` with the last replaced by a CRL of the root
    /// that revokes each of the `paths` issuers of [`chain_under`] but the
    /// last ([`revoking`]).
    fn all_paths_offered(root: &[u8], paths: u8, mut crls: Vec<Vec<u8>>) -> TrustStore {
        *crls.last_mut().unwrap() = revoking(&forge::name("R"), 3, paths);
        let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
        store(root, &crls)
    }

    /// The name of `count` RDNs of [`long_name`] in another string type, which
    /// is the same name (CRL-041).
    fn long_name_otherwise(rdns: usize) -> Vec<u8> {
        let rdn = [0x31, 9, 0x30, 7, 6, 3, 0x55, 4, 3, 0x13, 0];
        tlv(0x30, &rdn.repeat(rdns))
    }

    /// Every search of a verification, and every path it offers, asks the
    /// same of the certificates on it: only the first encodes their names
    /// again, hashes them and compares them with a CRL's issuer, and prepares a
    /// name, the path builder's included (`Names`).
    #[test]
    fn a_path_certificates_names_are_read_once_for_every_path_and_search() {
        const CRLS: usize = 5;
        let issuer = long_name(LONGEST);
        for of_crls in [&issuer, &long_name_otherwise(LONGEST)] {
            let (root, leaf, issuers) = chain_under(&issuer, PATHS, &[]);
            let store = all_paths_offered(&root, PATHS, partitions(of_crls, CRLS));
            let budget = Budget::default();
            let prepared = names_prepared;
            counts::certificate_work();
            prepared();
            for search in 0..SEARCHES {
                searched(&store, &leaf, &issuers, None, &budget).unwrap();
                let paths = usize::from(PATHS);
                // The signer's issuer, and it and its subject to tell whether
                // it is self-issued; the same and its subject, for the CRLs
                // that may apply, of each issuer; the root's two. Each but the
                // root is hashed; each issuer encoded whole; the key of each
                // and of the root read; each but the root compared
                // with every CRL, the partitions, the full one and the root's.
                let once = if search == 0 {
                    [
                        3 + 4 * paths + 2,
                        1 + paths,
                        paths,
                        paths + 1,
                        (1 + paths) * (CRLS + 2),
                    ]
                } else {
                    [0; 5]
                };
                assert_eq!(counts::certificate_work(), once, "{search}");
                // None but those of this build's own checks: three by the path
                // differential (`spells_a_name_otherwise`), and two by the
                // revocation cross-check of a CRL that spells it otherwise.
                let prepared = prepared();
                assert!(search == 0 || prepared <= 5, "{search}: {prepared}");
            }
        }
    }

    /// What a verification keeps of the names its path searches compare is
    /// bounded by them, each once: their octets, and their prepared forms,
    /// which take twice those of a TeletexString, the most found.
    #[test]
    fn the_names_kept_for_every_search_take_three_times_their_octets() {
        let latin = |n: u8, octets: usize| {
            let text = tlv(0x14, &[&[0xe0 + n][..], &vec![0xe9; octets]].concat());
            let attribute = [&[6, 3, 0x55, 4, 3][..], &text].concat();
            tlv(0x30, &tlv(0x31, &tlv(0x30, &attribute)))
        };
        let (root, leaf, mut issuers) = chain_under(&latin(0, 30_000), 1, &[]);
        issuers.extend((1..9).map(|n| {
            let mut ca = forge::Cert::ca("X", 2, "R", 3);
            (ca.subject, ca.issuer) = (latin(n, 30_000), latin(n + 9, 30_000));
            DecodedCertificate::decode(&ca.der()).unwrap()
        }));
        let budget = Budget::default();
        let store = store(&root, &[]);
        let request = || ChainRequest {
            leaf: &leaf,
            certificates: &issuers,
            eku: CODE_SIGNING,
            signing_time: None,
            now: AT,
            revocation: false,
            critical_tsa_eku: false,
            absent_eku: AbsentEku::Rejected,
        };
        store.verify(request(), &budget).unwrap();
        let first = budget.trust.names().borrow().kept();
        let (kept, octets) = first;
        assert!(octets > 17 * 30_000, "{octets}");
        assert!((2 * octets..=3 * octets).contains(&kept), "{kept} {octets}");
        store.verify(request(), &budget).unwrap();
        assert_eq!(budget.trust.names().borrow().kept(), first);
    }

    /// Whether a CRL may apply to a search is asked once for the CRL, however
    /// many candidates the search has, and the candidates' names are encoded
    /// for the first search alone. Every path is offered, and its issuer found
    /// among the candidates without comparing it with each; only the accepted
    /// path's is, once.
    #[test]
    fn a_crl_or_a_path_certificate_is_not_compared_with_every_candidate() {
        const CRLS: usize = 7;
        for candidates in [1, 40] {
            let (root, leaf, issuers) = chain_under(&forge::name("X"), candidates, &[]);
            let others = (0..CRLS).map(|n| {
                let other = forge::name(&format!("other {n}"));
                crl_under(&other, 5, vec![], |_| {})
            });
            let crls = others.chain(partitions(&forge::name("X"), 0)).collect();
            let store = all_paths_offered(&root, candidates, crls);
            let budget = Budget::default();
            for search in 0..SEARCHES {
                counts::CRLS_LOOKED_UP.with(core::cell::Cell::take);
                counts::CERTIFICATES_COMPARED.with(core::cell::Cell::take);
                counts::certificate_work();
                searched(&store, &leaf, &issuers, None, &budget).unwrap();
                let compared = counts::CERTIFICATES_COMPARED.with(core::cell::Cell::take);
                assert_eq!(compared, usize::from(candidates), "{search}");
                let looked_up = counts::CRLS_LOOKED_UP.with(core::cell::Cell::take);
                assert_eq!(looked_up, CRLS + 2, "{candidates} {search}");
                let encoded = counts::certificate_work()[0];
                assert!(search == 0 || encoded == 0, "{candidates} {search}");
            }
        }
    }

    /// What is kept of a certificate is what a fresh reading of it gives,
    /// asked twice: for the signer and the certificates of every committed PE,
    /// and for ones whose subject and issuer are spelled alike, otherwise and
    /// apart; and of each beside every committed CRL.
    #[test]
    fn what_is_kept_of_a_path_certificate_is_what_a_fresh_reading_gives() {
        let mut certificates = Vec::new();
        for (subject, issuer) in [
            (forge::name("X"), forge::name("X")),
            (forge::name("X"), forge::name(" x")),
            (forge::name("X"), forge::name("Y")),
            (long_name(300), long_name_otherwise(300)),
            (long_name(300), long_name(301)),
        ] {
            let mut cert = forge::Cert::ca("X", 2, "X", 2);
            (cert.subject, cert.issuer) = (subject, issuer);
            certificates.push(cert.der());
        }
        // One that does not encode to its bytes: `critical FALSE` written out.
        let written = tlv(
            0x30,
            &[
                &[6, 3, 0x55, 0x1d, 0x23, 1, 1, 0][..],
                &tlv(4, &tlv(0x30, &tlv(0x80, &[2]))),
            ]
            .concat(),
        );
        let mut cert = forge::Cert::leaf("signer", 1, "X", 2);
        cert.extensions.as_mut().unwrap()[1] = written;
        certificates.push(cert.der());
        let mut crls = vec![
            crl_under(&forge::name("x "), 2, vec![], |_| {}),
            crl_under(&long_name(300), 2, vec![], |_| {}),
        ];
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures");
        for entry in std::fs::read_dir(fixtures).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name.ends_with(".exe") {
                let bytes = fixture(&name);
                let read = crate::parse::Pe::parse(&bytes)
                    .ok()
                    .and_then(|pe| crate::parse::SignedData::parse(pe.signature().ok()?).ok());
                for choice in read.iter().flat_map(|read| read.certificate_choices()) {
                    if let Some(certificate) = choice.x509() {
                        certificates
                            .extend(crate::universal_string::certificate_der(certificate).ok());
                    }
                }
            } else if name.ends_with(".crl") {
                crls.push(fixture(&name));
            }
        }
        certificates.sort_unstable();
        certificates.dedup();
        let crls: Vec<LoadedCrl> = crls
            .iter()
            .filter_map(|crl| LoadedCrl::load(crl).ok())
            .collect();
        assert!(certificates.len() > 100 && crls.len() > 100);
        let (mut self_issued, mut reencoded, mut otherwise) = (0, 0, 0);
        for der in &certificates {
            let cert = DecodedCertificate::decode(der).unwrap();
            let (kept, tbs) = (cert.scope(), &cert.tbs_certificate);
            let subject = crate::universal_string::name_der(&tbs.subject).unwrap();
            let issuer = crate::universal_string::name_der(&tbs.issuer).unwrap();
            let same =
                CanonicalName::new(subject.clone()).matches(&CanonicalName::new(issuer.clone()));
            let identity = issuer_identity(&cert).unwrap();
            for _ in 0..2 {
                assert_eq!(kept.subject(&cert).der(), subject);
                assert_eq!(kept.issuer(&cert).der(), issuer);
                assert_eq!(kept.self_issued(&cert), same);
                assert_eq!(
                    kept.sha256(&cert),
                    crate::domain::hex(&crate::crypto::Hash::Sha256.digest(der))
                );
                let of_key = kept.identity(&cert).unwrap();
                assert_eq!(of_key.key_id, identity.key_id);
                assert_eq!(of_key.spki, identity.spki);
                assert_eq!(
                    kept.reencoded(&cert).unwrap(),
                    crate::crypto::Hash::Sha256
                        .digest(&crate::universal_string::certificate_der(&cert).unwrap())
                );
                for crl in &crls {
                    let names = kept.issuer_names(&cert, crl);
                    let fresh = CanonicalName::new(crl.issuer.der().to_vec());
                    assert_eq!(
                        names.same,
                        fresh.matches(&CanonicalName::new(issuer.clone()))
                    );
                    assert_eq!(names.alike, crl.issuer.der() == issuer);
                    otherwise += usize::from(names.same && !names.alike);
                }
            }
            self_issued += usize::from(same);
            reencoded += usize::from(
                kept.reencoded(&cert).unwrap() != crate::crypto::Hash::Sha256.digest(der),
            );
        }
        assert!(
            self_issued > 3 && reencoded > 0 && otherwise > 3,
            "{self_issued} {reencoded} {otherwise}"
        );
    }

    /// The figures of `docs/tasks/limit-t048.md`: what 64 searches of 49
    /// paths cost for the costliest signers found: under the longest issuer
    /// name, of CRLs that spell it so and otherwise, and that name the
    /// issuer's certificate under another key; and, as the rest of the cost,
    /// under a short name, alone and with the longest certificatePolicies.
    /// Then those of 500 candidates of two long names each, beside CRLs of
    /// short names and of names as long; those beside bodies that did not load
    /// and claim other names as long; those beside 400 roots of
    /// long names; 192 searches of the most candidates an RDP file holds; and one search for each of 64 and of 192
    /// signers under issuers of their own, which stand among the candidates of
    /// each.
    ///
    /// `cargo test --release --locked -p rssig-engine --lib path_name_figures -- --ignored --nocapture`
    #[cfg(feature = "path-differential")]
    #[test]
    #[ignore = "measures; run by hand in a release build"]
    fn path_name_figures() {
        const ISSUERS: u8 = 49;
        const CRLS: usize = 62;
        let short = forge::name("X");
        let long = long_name(LONGEST);
        let otherwise = long_name_otherwise(LONGEST);
        // One policy and a CPS URI in as many qualifiers as fit.
        let qualifier = tlv(
            0x30,
            &[&[6, 8, 0x2b, 6, 1, 5, 5, 7, 2, 1][..], &[0x16, 1, b'a']].concat(),
        );
        let policy = [
            &[6, 3, 0x2a, 3, 4][..],
            &tlv(0x30, &qualifier.repeat(4_300)),
        ]
        .concat();
        let policies = extension("2.5.29.32", &tlv(0x30, &tlv(0x30, &policy)));
        let filler = extension("1.2.3.4", policies.extn_value.as_bytes());
        let relative = listing(&relatives(MAX_RELATIVE_POINTS));
        let unlisted = extension("1.2.3.4", relative.extn_value.as_bytes());
        let of_one_issuer = |what: &str, counters: bool| {
            let (issuer, of_crls, extension) = match what {
                "a short issuer name" => (&short, &short, &filler),
                "the longest certificatePolicies" => (&short, &short, &policies),
                "the longest issuer name" => (&long, &long, &unlisted),
                "the longest, with points" => (&long, &long, &relative),
                "the CRLs' spelled otherwise" => (&long, &otherwise, &unlisted),
                "spelled otherwise, with points" => (&long, &otherwise, &relative),
                _ => unreachable!("{what}"),
            };
            let (root, leaf, issuers) =
                chain_under(issuer, ISSUERS, core::slice::from_ref(extension));
            let store = all_paths_offered(&root, ISSUERS, partitions(of_crls, CRLS));
            print_figure(what, &store, &[leaf], &issuers, 64, counters);
        };
        // CRLs no key on the path signed, that name the issuer's last
        // certificate by its issuer and serial.
        let another_key = |counters: bool| {
            let points = core::slice::from_ref(&relative);
            let (root, leaf, issuers) = chain_under(&long, ISSUERS, points);
            let named = [tlv(0xa1, &directory("R")), tlv(0x82, &[1, ISSUERS])].concat();
            let named = extension("2.5.29.35", &tlv(0x30, &named));
            let mut crls: Vec<_> = (0..CRLS)
                .map(|n| {
                    let number = extension("1.2.3.4", &[2, 1, n as u8]);
                    crl_under(&long, 5, vec![named.clone(), number], |_| {})
                })
                .collect();
            crls.extend([crl_under(&long, 2, vec![], |_| {}), Vec::new()]);
            let store = all_paths_offered(&root, ISSUERS, crls);
            let what = "CRLs of another key";
            print_figure(what, &store, &[leaf], &issuers, 64, counters);
        };
        // `rdns` RDNs that other names share, then one of its own.
        let ending_in = |rdns: usize, own: &str| {
            let own = forge::name(own);
            tlv(0x30, &[&long_name(rdns)[4..], &own[2..]].concat())
        };
        // The bodies a source returned that did not load, none of which claims
        // the signer's issuer.
        let refused_bodies = |counters: bool| {
            let issuer = ending_in(LONGEST, "issuer");
            let (root, leaf, issuers) =
                chain_under(&issuer, ISSUERS, core::slice::from_ref(&unlisted));
            let mut store = all_paths_offered(&root, ISSUERS, partitions(&issuer, 1));
            store.refused = (0..CRLS)
                .map(|n| RefusedCrl {
                    issuer: ending_in(LONGEST, &format!("body{n:02}")),
                    this_update: None,
                    next_update: None,
                    blocks: None,
                })
                .collect();
            let what = "bodies that did not load";
            print_figure(what, &store, &[leaf], &issuers, 64, counters);
        };
        // Signers each under an issuer of its own, beside a CRL of each of
        // the first.
        let own_issuers = |signers: u32, counters: bool| {
            let name = |n: u32| ending_in(LONGEST, &format!("{n:04}"));
            let decode = |cert: forge::Cert| DecodedCertificate::decode(&cert.der()).unwrap();
            let (leaves, issuers): (Vec<_>, Vec<_>) = (0..signers)
                .map(|n| {
                    let mut leaf = forge::Cert::leaf("signer", 1, "X", 2);
                    leaf.issuer = name(n);
                    let mut ca = forge::Cert::ca("X", 2, "R", 3);
                    ca.subject = name(n);
                    (decode(leaf), decode(ca))
                })
                .unzip();
            let (root, _, _) = chain_under(&short, 1, &[]);
            let mut crls: Vec<_> = (0..60)
                .map(|n| crl_under(&name(n), 2, vec![], |_| {}))
                .collect();
            crls.push(crl_under(&forge::name("R"), 3, vec![], |_| {}));
            let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
            let store = store(&root, &crls);
            let what = format!("{signers} signers of as many issuers");
            print_figure(&what, &store, &leaves, &issuers, 1, counters);
        };
        // As many octets of candidates as an RDP file holds (12 MB in 16 MiB
        // of base64), read by the 192 searches its 64 signers may make: of
        // long names, and of as many extensions as fit.
        let read_again = |extensions: bool, counters: bool| {
            let (root, leaf, mut issuers) = chain_under(&short, 1, &[]);
            issuers.extend((0..185u8).map(|n| {
                let mut ca = forge::Cert::ca("X", 5, "R", 3);
                ca.serial = tlv(2, &[1, n]);
                if extensions {
                    let one = vec![0x30, 7, 6, 3, 0x2a, 3, 4, 4, 0];
                    ca.extensions.as_mut().unwrap().extend(vec![one; 7_200]);
                } else {
                    ca.subject = ending_in(LONGEST, &format!("{n}"));
                }
                DecodedCertificate::decode(&ca.der()).unwrap()
            }));
            let store = all_paths_offered(&root, 1, partitions(&short, 1));
            let what = if extensions {
                "12 MB of candidates' extensions"
            } else {
                "12 MB of candidates' names"
            };
            print_figure(what, &store, &[leaf], &issuers, 192, counters);
        };
        // Roots no path ends at, before the one it does.
        let long_roots = |counters: bool| {
            let (root, leaf, issuers) = chain_under(&short, 1, &[]);
            let mut store = store(&root, &[]);
            let more = (0..400).map(|n| {
                let mut other = forge::Cert::ca("X", 4, "X", 4);
                other.subject = ending_in(2_800, &format!("root{n:03}"));
                other.issuer = other.subject.clone();
                CertificateDer::from(other.der())
            });
            store.roots = Arc::new(more.chain([CertificateDer::from(root)]).collect());
            for crl in partitions(&short, 1) {
                store.add_crl(&crl).unwrap();
            }
            let what = "400 roots of long names";
            print_figure(what, &store, &[leaf], &issuers, 64, counters);
        };
        // Candidates no path goes through, beside CRLs of the signer's issuer
        // or of other names as long.
        let long_candidates = |of_crls: bool, counters: bool| {
            let (root, leaf, mut issuers) = chain_under(&short, 1, &[]);
            issuers.extend((0..500u16).map(|n| {
                let name = |role: &str| ending_in(2_800, &format!("{role}{n}"));
                let mut ca = forge::Cert::ca("X", 2, "R", 3);
                (ca.subject, ca.issuer) = (name("s"), name("i"));
                DecodedCertificate::decode(&ca.der()).unwrap()
            }));
            let others = (0..if of_crls { CRLS } else { 0 })
                .map(|n| crl_under(&ending_in(2_800, &format!("c{n}")), 5, vec![], |_| {}));
            let crls = others.chain(partitions(&short, 1)).collect();
            let store = all_paths_offered(&root, 1, crls);
            let what = if of_crls {
                "500 candidates beside as long CRLs"
            } else {
                "500 candidates of long names"
            };
            print_figure(what, &store, &[leaf], &issuers, 64, counters);
        };
        let of_one_issuer = &of_one_issuer;
        let mut rows: Vec<alloc::boxed::Box<dyn Fn() + '_>> = Vec::new();
        for counters in [true, false] {
            for what in [
                "a short issuer name",
                "the longest certificatePolicies",
                "the longest issuer name",
                "the longest, with points",
                "the CRLs' spelled otherwise",
                "spelled otherwise, with points",
            ] {
                rows.push(alloc::boxed::Box::new(move || {
                    of_one_issuer(what, counters)
                }));
            }
            let (another_key, long_candidates) = (&another_key, &long_candidates);
            rows.push(alloc::boxed::Box::new(move || another_key(counters)));
            for of_crls in [false, true] {
                rows.push(alloc::boxed::Box::new(move || {
                    long_candidates(of_crls, counters)
                }));
            }
            let (refused_bodies, own_issuers) = (&refused_bodies, &own_issuers);
            let (long_roots, read_again) = (&long_roots, &read_again);
            for extensions in [false, true] {
                rows.push(alloc::boxed::Box::new(move || {
                    read_again(extensions, counters)
                }));
            }
            rows.push(alloc::boxed::Box::new(move || long_roots(counters)));
            rows.push(alloc::boxed::Box::new(move || refused_bodies(counters)));
            for signers in [64, 192] {
                rows.push(alloc::boxed::Box::new(move || {
                    own_issuers(signers, counters)
                }));
            }
        }
        let rows: Vec<&dyn Fn()> = rows.iter().map(|row| &**row).collect();
        each_in_its_own_process(
            "trust::certificate_points_read_once::path_name_figures",
            &rows,
        );
    }
}

#[cfg(test)]
mod revocation_reporting {
    use super::*;

    /// A timestamped signer's signing time `at` (TIME-015).
    fn signer_at(at: u64) -> SignedAt {
        SignedAt { at, tsa: false }
    }
    use x509_cert::crl::CertificateList;

    fn evidence(sha: &str, outcome: Outcome) -> CertificateEvidence {
        on_path(0, sha, outcome)
    }
    pub(super) fn on_path(path: usize, sha: &str, outcome: Outcome) -> CertificateEvidence {
        let der = include_bytes!("../../tests/fixtures/path-issuer.der");
        let certificate = DecodedCertificate::decode(der).unwrap();
        CertificateEvidence {
            path,
            path_viable: true,
            ignored_listings: 0,
            released: false,
            revoked_after_signing: None,
            other_discounted: 0,
            sha256: sha.into(),
            certificate,
            outcome,
        }
    }
    fn failed(rank: u8, code: ErrorCode) -> Outcome {
        Outcome::Missing(Some((rank, revocation_error("x", code, "test"))))
    }

    /// A search the builder stopped at one of its limits is reported as that
    /// limit, even beside a path a CRL could complete: the search did not
    /// finish, so no other path's status is final. The same evidence with
    /// the builder's own failure reports the completable path.
    #[test]
    fn a_search_limit_is_never_replaced_by_a_completable_path() {
        let state = PathState {
            outcomes: vec![evidence("a", Outcome::Missing(None))],
            ..PathState::default()
        };
        let requirements = SignerRequirements {
            eku_oid: "1.3.6.1.5.5.7.3.3".parse().unwrap(),
            lifetime_signing: false,
            eku_free: false,
            validation_time: 1_800_000_000,
            lifetime_signed_at: None,
            now: 1_800_000_000,
        };
        let leaf = DecodedCertificate::decode(include_bytes!("../../tests/fixtures/path-leaf.der"))
            .unwrap();
        let leaf_report = CertificateReport::parse(&leaf);
        let reported = |decisive| {
            let failure = SearchFailure {
                rejections: Vec::new(),
                decisive,
                report: VerificationError::new(
                    ErrorCode::CertificateChainInvalid,
                    Stage::CertificateChain,
                    "the builder's report",
                ),
            };
            path_error(&failure, &state, &[], &requirements, None, &leaf_report)
        };
        let limit = reported(Decisive::SearchLimit);
        assert_eq!(limit.code, ErrorCode::CertificateChainInvalid);
        assert_eq!(limit.message, "the builder's report");
        let finished = reported(Decisive::Builder);
        assert_eq!(finished.code, ErrorCode::RevocationUnknown);
    }

    /// PATH-035: a search left with an unknown issuer is reported as the
    /// missing keyCertSign when any path rssig's check rejected lacked it,
    /// wherever that rejection stands among the others, naming only the
    /// signer. Without such a rejection, when the search kept another
    /// failure, or when a search limit decided, the builder's report stands.
    #[test]
    fn a_missing_key_cert_sign_on_any_rejected_path_replaces_an_unknown_issuer() {
        use PathRejection::{AnchorWithoutRoot, LacksCertSign};
        let requirements = SignerRequirements {
            eku_oid: "1.3.6.1.5.5.7.3.3".parse().unwrap(),
            lifetime_signing: false,
            eku_free: false,
            validation_time: 1_800_000_000,
            lifetime_signed_at: None,
            now: 1_800_000_000,
        };
        let leaf = DecodedCertificate::decode(include_bytes!("../../tests/fixtures/path-leaf.der"))
            .unwrap();
        let leaf_report = CertificateReport::parse(&leaf);
        let reported = |rejections: &[PathRejection], decisive| {
            let failure = SearchFailure {
                rejections: rejections.to_vec(),
                decisive,
                report: VerificationError::new(
                    ErrorCode::UntrustedRoot,
                    Stage::CertificateChain,
                    "the builder's report",
                ),
            };
            path_error(
                &failure,
                &PathState::default(),
                &[],
                &requirements,
                None,
                &leaf_report,
            )
        };
        for rejections in [
            &[LacksCertSign][..],
            &[AnchorWithoutRoot, LacksCertSign],
            &[LacksCertSign, AnchorWithoutRoot],
        ] {
            let error = reported(rejections, Decisive::UnknownIssuer);
            assert_eq!(error.code, ErrorCode::InvalidKeyUsage, "{rejections:?}");
            assert_eq!(error.stage, Stage::CertificateChain);
            assert_eq!(
                error.message,
                "intermediate certificate KeyUsage lacks keyCertSign"
            );
            let details = serde_json::to_value(&error.details).unwrap();
            assert_eq!(details["certificate"]["sha256"], leaf_report.sha256);
            for key in ["failure", "reason", "certificate_sha256"] {
                assert!(details.get(key).is_none(), "{key}: {details}");
            }
        }
        for (rejections, decisive) in [
            (&[][..], Decisive::UnknownIssuer),
            (&[AnchorWithoutRoot], Decisive::UnknownIssuer),
            (&[LacksCertSign], Decisive::Builder),
            (&[LacksCertSign], Decisive::SearchLimit),
        ] {
            let error = reported(rejections, decisive);
            assert_eq!(error.code, ErrorCode::UntrustedRoot, "{rejections:?}");
            assert_eq!(error.message, "the builder's report");
        }
    }

    /// A revocation's entries are those of the CRL the error names, read at
    /// their place in that CRL (LIMIT-T044): a rejected path keeps the place
    /// alone, and here another CRL, as new and smaller so tried first, lists
    /// the certificate at another place.
    #[test]
    fn a_revocations_entries_are_read_from_the_crl_it_names() {
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let serial = cert.tbs_certificate.serial_number.clone();
        const REMOVED: &[u8] = include_bytes!("../../tests/fixtures/crl-root-remove-from-crl.crl");
        let revoking = edited(REMOVED, |crl| {
            let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
            entries[0].crl_entry_extensions = Some(vec![reason(1)]);
            let mut other = entries[0].clone();
            other.serial_number = x509_cert::serial_number::SerialNumber::from(0u32);
            entries.insert(0, other);
        });
        let crls = [LoadedCrl::load(REMOVED).unwrap(), revoking];
        assert!(crls[0].bytes < crls[1].bytes);
        assert_ne!(
            crls[0].place_of(serial.as_bytes()),
            crls[1].place_of(serial.as_bytes())
        );
        let Outcome::Revoked(mut error) = evaluated(&cert, true, &crls) else {
            panic!("not revoked");
        };
        assert_eq!(error.details[CRL_INDEX].as_u64(), Some(1));
        report_crls(&mut error, &crls);
        let entries = error.details[CRL_ENTRIES].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0]["serial_number"],
            crate::domain::hex(serial.as_bytes())
        );
    }

    /// CRL-016 (CRL-T078): a usable CRL whose entries for the certificate are
    /// all removeFromCRL releases it when no other CRL is usable and no other
    /// listing counts, whatever the order of the CRLs; any revoking entry for
    /// the serial, another usable CRL, or a counting listing elsewhere keeps
    /// it revoked (CRL-T022).
    #[test]
    fn a_remove_from_crl_listing_releases_only_when_its_crl_alone_decides() {
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        const REMOVED: &[u8] = include_bytes!("../../tests/fixtures/crl-root-remove-from-crl.crl");
        let removed = || LoadedCrl::load(REMOVED).unwrap();
        let good = |crls: &[LoadedCrl]| matches!(evaluated(&cert, true, crls), Outcome::Good(0));
        let revoked =
            |crls: &[LoadedCrl]| matches!(evaluated(&cert, true, crls), Outcome::Revoked(_));
        // The fixtures' ages, which the cases below rest on.
        let this_update = |crl: &LoadedCrl| crl.tbs.this_update.to_unix_duration();
        let listing = LoadedCrl::load(REVOKING).unwrap();
        assert_eq!(this_update(&removed()), this_update(&listing));
        assert!(listing.tbs.next_update.is_none());
        assert!(good(&[removed()]));
        // The same CRL loaded twice is not another CRL.
        assert!(good(&[removed(), removed()]));
        // A reason other than removeFromCRL revokes.
        let held = edited(REMOVED, |crl| {
            crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
                Some(vec![crl_extension("2.5.29.21", false, &[0x0a, 1, 6])]);
        });
        assert!(revoked(&[held]));
        // A critical extension on the entry, the reasonCode itself or
        // another, keeps it revoking: OpenSSL fails such a CRL.
        let critical = edited(REMOVED, |crl| {
            crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
                Some(vec![crl_extension("2.5.29.21", true, &[0x0a, 1, 8])]);
        });
        assert!(revoked(&[critical]));
        let invalidity = edited(REMOVED, |crl| {
            crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0]
                .crl_entry_extensions
                .as_mut()
                .unwrap()
                .push(crl_extension(
                    "2.5.29.24",
                    true,
                    &[
                        0x18, 15, b'2', b'0', b'2', b'7', b'0', b'1', b'0', b'1', b'0', b'0', b'0',
                        b'0', b'0', b'0', b'Z',
                    ],
                ));
        });
        assert!(revoked(&[invalidity]));
        // Any critical entry extension blocks a release, certificateIssuer
        // included: rssig matches entries by serial alone (CRL-T076).
        let issuer_entry = edited(REMOVED, |crl| {
            let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
            let mut other = entries[0].clone();
            other.serial_number = x509_cert::serial_number::SerialNumber::from(3u32);
            other.crl_entry_extensions = Some(vec![crl_extension("2.5.29.29", true, &[0x30, 0])]);
            entries.insert(0, other);
        });
        let serial = cert.tbs_certificate.serial_number.as_bytes();
        assert!(lists_releasing(&removed(), serial));
        assert!(!lists_releasing(&issuer_entry, serial));
        assert!(lists_revoking(&issuer_entry, serial));
        // So does a critical extension on another serial's entry: OpenSSL
        // fails the whole CRL.
        let beside_critical = edited(REMOVED, |crl| {
            let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
            let mut other = entries[0].clone();
            other.serial_number = x509_cert::serial_number::SerialNumber::from(3u32);
            other.crl_entry_extensions = Some(vec![crl_extension(
                "2.5.29.24",
                true,
                &[
                    0x18, 15, b'2', b'0', b'2', b'7', b'0', b'1', b'0', b'1', b'0', b'0', b'0',
                    b'0', b'0', b'0', b'Z',
                ],
            )]);
            entries.push(other);
        });
        assert!(revoked(&[beside_critical]));
        // A second entry for the serial that revokes counts.
        let twice = edited(REMOVED, |crl| {
            let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
            let mut plain = entries[0].clone();
            plain.crl_entry_extensions = None;
            entries.push(plain);
        });
        assert!(revoked(&[twice]));
        // A listing as new in a CRL without nextUpdate counts beside it
        // (CRL-004), in either order.
        assert!(revoked(&[removed(), LoadedCrl::load(REVOKING).unwrap()]));
        assert!(revoked(&[LoadedCrl::load(REVOKING).unwrap(), removed()]));
        // An older one is superseded (CRL-016), but it is usable (CRL-002):
        // beside another usable CRL the removeFromCRL listing counts and
        // revokes, as beside `revoked.crl` below (CRL-T022).
        let older = || edited(REVOKING, |crl| crl.tbs_cert_list.this_update = at(AT - 80));
        assert!(revoked(&[removed(), older()]));
        assert!(revoked(&[older(), removed()]));
        // Another usable CRL, listing the certificate or not, keeps the
        // listing counting (CRL-T022).
        for beside in [
            include_bytes!("../../tests/fixtures/good.crl").as_slice(),
            include_bytes!("../../tests/fixtures/revoked.crl").as_slice(),
        ] {
            assert!(revoked(&[removed(), LoadedCrl::load(beside).unwrap()]));
            assert!(revoked(&[LoadedCrl::load(beside).unwrap(), removed()]));
        }
        // The error names the newest counting listing, preferring one that
        // revokes to a removeFromCRL one as new, in either order.
        let named = |crls: &[LoadedCrl]| match evaluated(&cert, true, crls) {
            Outcome::Revoked(error) => error.details[CRL_INDEX].as_u64(),
            _ => None,
        };
        let as_new = || LoadedCrl::load(REVOKING).unwrap();
        assert_eq!(named(&[removed(), as_new()]), Some(1));
        assert_eq!(named(&[as_new(), removed()]), Some(0));
        // A critical removeFromCRL listing as new revokes, so it is named.
        let critical_as_new = || {
            edited(REVOKING, |crl| {
                crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
                    Some(vec![crl_extension("2.5.29.21", true, &[0x0a, 1, 8])]);
            })
        };
        assert_eq!(named(&[removed(), critical_as_new()]), Some(1));
        assert_eq!(named(&[critical_as_new(), removed()]), Some(0));
        // An older usable CRL's listing is superseded (CRL-016), so the
        // removeFromCRL listing, counting beside it, is the cause.
        let older = || LoadedCrl::load(include_bytes!("../../tests/fixtures/revoked.crl")).unwrap();
        assert_eq!(named(&[removed(), older()]), Some(0));
        assert_eq!(named(&[older(), removed()]), Some(1));
        // A newer usable CRL decides on its own (CRL-016): good when it
        // leaves the certificate out, revoked when it lists it.
        let newer = |base: &[u8]| edited(base, |crl| crl.tbs_cert_list.this_update = at(AT - 10));
        assert!(matches!(
            evaluated(
                &cert,
                true,
                &[
                    removed(),
                    newer(include_bytes!("../../tests/fixtures/good.crl"))
                ]
            ),
            Outcome::Good(1)
        ));
        assert!(revoked(&[
            removed(),
            newer(include_bytes!("../../tests/fixtures/revoked.crl"))
        ]));
        // An unusable CRL beside it is not used (CRL-012).
        let expired = LoadedCrl::load(include_bytes!("../../tests/fixtures/expired.crl")).unwrap();
        assert!(good(&[removed(), expired]));
    }

    /// A CRL without nextUpdate revokes alone under webpki's other rules and
    /// CRL-052: not when it is a delta, indirect or reason-partitioned CRL,
    /// carries another critical extension or a critical cRLNumber, or its
    /// entry is critical or removeFromCRL (which releases, CRL-016).
    #[test]
    fn a_crl_without_next_update_revokes_only_when_usable() {
        use ::der::Decode;
        let crl = x509_cert::crl::CertificateList::from_der(include_bytes!(
            "../../tests/fixtures/crl-root-no-next-update-revoked.crl"
        ))
        .unwrap();
        let outer = crl.clone();
        let base = crl.tbs_cert_list;
        // Whether the test signer, listed by the CRL, is revoked by it alone:
        // `evaluate_crls` decides, with every condition it applies.
        let signer_cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let load = |tbs: &x509_cert::crl::TbsCertList| {
            let mut list = outer.clone();
            list.tbs_cert_list = tbs.clone();
            LoadedCrl::load(&list.to_der().unwrap()).unwrap()
        };
        let revokes_without_next_update = |tbs: &x509_cert::crl::TbsCertList| {
            matches!(
                evaluated(&signer_cert, true, &[load(tbs)]),
                Outcome::Revoked(_)
            )
        };
        // Whether the CRL is usable apart from the missing nextUpdate
        // (webpki's rules and CRL-052). A scoped CRL is judged this way: the signer lists no
        // point, so it would be a scope miss before it could revoke.
        let admitted = |tbs: &x509_cert::crl::TbsCertList| load(tbs).admits();
        assert!(revokes_without_next_update(&base));
        let extension = |oid: &str, critical: bool, value: &[u8]| x509_cert::ext::Extension {
            extn_id: ::der::asn1::ObjectIdentifier::new_unwrap(oid),
            critical,
            extn_value: ::der::asn1::OctetString::new(value).unwrap(),
        };
        let with_crl_extension = |e: x509_cert::ext::Extension| {
            let mut tbs = base.clone();
            tbs.crl_extensions.get_or_insert_with(Vec::new).push(e);
            tbs
        };
        // Delta, indirect, reasons partition, another critical extension.
        for (oid, critical, value) in [
            ("2.5.29.27", true, &[2u8, 1, 1][..]),
            ("2.5.29.28", true, &[0x30, 3, 0x84, 1, 0xff][..]),
            ("2.5.29.28", true, &[0x30, 4, 0x83, 2, 0x07, 0x80][..]),
            ("1.2.3.4", true, &[5, 0][..]),
        ] {
            let tbs = with_crl_extension(extension(oid, critical, value));
            assert!(!revokes_without_next_update(&tbs), "{oid} {value:?}");
        }
        // webpki rejects a v1 CRL.
        let mut v1 = base.clone();
        v1.version = x509_cert::Version::V1;
        assert!(!revokes_without_next_update(&v1));
        // Each issuingDistributionPoint condition on its own, with a fullName
        // point: plain is accepted; indirect, reasons, attribute-only are not.
        let point = [
            0xa0, 0x0c, 0xa0, 0x0a, 0x86, 0x08, b'h', b't', b't', b'p', b':', b'/', b'/', b'a',
        ];
        let idp = |extra: &[u8]| {
            let mut body = point.to_vec();
            body.extend_from_slice(extra);
            let mut der = vec![0x30, body.len() as u8];
            der.extend(body);
            der
        };
        let plain = with_crl_extension(extension("2.5.29.28", true, &idp(&[])));
        assert!(admitted(&plain));
        for extra in [
            &[0x84u8, 1, 0xff][..],
            &[0x83, 2, 0x07, 0x80][..],
            &[0x85, 1, 0xff][..],
        ] {
            let tbs = with_crl_extension(extension("2.5.29.28", true, &idp(extra)));
            assert!(!admitted(&tbs), "{extra:?}");
        }
        // A malformed cRLNumber.
        let mut number = base.clone();
        for e in number.crl_extensions.iter_mut().flatten() {
            if e.extn_id.to_string() == "2.5.29.20" {
                e.extn_value = ::der::asn1::OctetString::new([0x02, 1, 0xff]).unwrap();
            }
        }
        assert!(!revokes_without_next_update(&number));
        // A well-formed cRLNumber marked critical, which webpki accepts
        // (CRL-052).
        let mut critical_number = base.clone();
        mark_crl_number_critical(&mut critical_number);
        assert!(!revokes_without_next_update(&critical_number));
        // Another entry webpki rejects makes the whole CRL unusable.
        let mut other = base.clone();
        let mut indirect_entry = other.revoked_certificates.as_ref().unwrap()[0].clone();
        indirect_entry.serial_number = x509_cert::serial_number::SerialNumber::from(4242u32);
        indirect_entry.crl_entry_extensions = Some(vec![extension("2.5.29.29", false, &[0x30, 0])]);
        other
            .revoked_certificates
            .as_mut()
            .unwrap()
            .push(indirect_entry);
        assert!(!revokes_without_next_update(&other));
        // No crlExtensions at all, which webpki requires.
        let mut bare = base.clone();
        bare.crl_extensions = None;
        assert!(!revokes_without_next_update(&bare));
        // A tbsCertList signature algorithm that differs from the outer one.
        let mut mismatched = base.clone();
        mismatched.signature.oid = ::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
        assert!(!revokes_without_next_update(&mismatched));
        // A duplicate issuingDistributionPoint.
        let mut twice = with_crl_extension(extension("2.5.29.28", true, &idp(&[])));
        twice
            .crl_extensions
            .as_mut()
            .unwrap()
            .push(extension("2.5.29.28", true, &idp(&[])));
        assert!(!revokes_without_next_update(&twice));
        // A role-only issuingDistributionPoint, which webpki 0.103 rejects.
        let role_only = with_crl_extension(extension("2.5.29.28", true, &[0x30, 3, 0x81, 1, 0xff]));
        assert!(!admitted(&role_only));
        // A non-critical unknown extension is ignorable.
        let tbs = with_crl_extension(extension("1.2.3.4", false, &[5, 0]));
        assert!(revokes_without_next_update(&tbs));
        let with_entry_extension = |e: x509_cert::ext::Extension| {
            let mut tbs = base.clone();
            tbs.revoked_certificates.as_mut().unwrap()[0]
                .crl_entry_extensions
                .get_or_insert_with(Vec::new)
                .push(e);
            tbs
        };
        let removed = with_entry_extension(extension("2.5.29.21", false, &[0x0a, 1, 8]));
        assert!(!revokes_without_next_update(&removed));
        let held = with_entry_extension(extension("2.5.29.21", false, &[0x0a, 1, 6]));
        assert!(revokes_without_next_update(&held));
        let critical = with_entry_extension(extension("1.2.3.4", true, &[5, 0]));
        assert!(!revokes_without_next_update(&critical));
        // webpki understands a critical reasonCode and invalidityDate.
        let compromised = with_entry_extension(extension("2.5.29.21", true, &[0x0a, 1, 1]));
        assert!(revokes_without_next_update(&compromised));
        let invalidity = with_entry_extension(extension(
            "2.5.29.24",
            true,
            &[
                0x18, 15, b'2', b'0', b'2', b'7', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0',
                b'0', b'0', b'Z',
            ],
        ));
        assert!(revokes_without_next_update(&invalidity));
        // An undefined reason, and a certificateIssuer (indirect), do not.
        let unused = with_entry_extension(extension("2.5.29.21", false, &[0x0a, 1, 7]));
        assert!(!revokes_without_next_update(&unused));
        let indirect = with_entry_extension(extension("2.5.29.29", false, &[0x30, 0]));
        assert!(!revokes_without_next_update(&indirect));
    }

    /// A revocation beside a path with a replaceable CRL names that path's
    /// certificate, and not one beside a path whose CRL cannot be replaced.
    #[test]
    fn a_revocation_names_a_path_with_a_replaceable_crl() {
        let revoked = || {
            Outcome::Revoked(revocation_error(
                "r",
                ErrorCode::CertificateRevoked,
                "revoked",
            ))
        };
        let error = revocation_failure(&[
            on_path(0, "r", revoked()),
            on_path(1, "u", failed(NOT_YET_VALID, ErrorCode::CrlNotYetValid)),
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert!(error.details.contains_key(WITH_REPLACEABLE_CRL));
        let error = revocation_failure(&[
            on_path(0, "r", revoked()),
            on_path(1, "f", failed(FORGED, ErrorCode::InvalidCrlSignature)),
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert!(!error.details.contains_key(WITH_REPLACEABLE_CRL));
    }

    #[test]
    fn only_a_replaceable_crl_failure_names_its_certificate() {
        for (rank, code) in [
            (NOT_YET_VALID, ErrorCode::CrlNotYetValid),
            (REPLACEABLE, ErrorCode::InvalidCrl),
        ] {
            let error = revocation_failure(&[evidence("a", failed(rank, code))]).unwrap();
            assert_eq!(error.code, code);
            assert!(error.details.contains_key(WITH_REPLACEABLE_CRL));
            assert!(!error.details.contains_key("certificates_with_expired_crl"));
            assert!(completable_path(&[evidence("a", failed(rank, code))]).is_some());
        }
        for (rank, code) in [
            (UNUSABLE, ErrorCode::InvalidCrl),
            (NO_CRL_SIGN, ErrorCode::InvalidCrl),
            (FORGED, ErrorCode::InvalidCrlSignature),
        ] {
            let error = revocation_failure(&[evidence("a", failed(rank, code))]).unwrap();
            assert_eq!(error.code, code);
            assert!(!error.details.contains_key(WITH_REPLACEABLE_CRL));
            assert!(completable_path(&[evidence("a", failed(rank, code))]).is_none());
        }
        // A certificate without a CRL beside one with a replaceable CRL:
        // unknown status naming both.
        let error = revocation_failure(&[
            evidence("a", Outcome::Missing(None)),
            evidence("b", failed(REPLACEABLE, ErrorCode::InvalidCrl)),
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::RevocationUnknown);
        assert!(error.details.contains_key("certificates_without_crl"));
        assert!(error.details.contains_key(WITH_REPLACEABLE_CRL));
    }

    #[test]
    fn a_path_a_source_could_complete_is_reported_over_a_stuck_paths_failure() {
        let expired = || failed(EXPIRED, ErrorCode::CrlExpired);
        let forged = || failed(FORGED, ErrorCode::InvalidCrlSignature);
        // Path 0's CRL is forged (no refresh fixes it); path 1 only has an
        // expired CRL: path 1 is reported, so a source can refresh it.
        let outcomes = [on_path(0, "f", forged()), on_path(1, "e", expired())];
        let error = revocation_failure(&outcomes).unwrap();
        assert_eq!(error.code, ErrorCode::CrlExpired);
        assert!(error.details.contains_key("certificates_with_expired_crl"));
        let error = completable_path(&outcomes).unwrap();
        assert_eq!(error.code, ErrorCode::CrlExpired);
        // A stuck path's certificate without a CRL is not named.
        let outcomes = [
            on_path(0, "f", forged()),
            on_path(0, "m", Outcome::Missing(None)),
            on_path(1, "e", expired()),
        ];
        let error = revocation_failure(&outcomes).unwrap();
        assert_eq!(error.code, ErrorCode::CrlExpired);
        // Every path stuck: the most specific failure decides, as before.
        let error = revocation_failure(&[on_path(0, "f", forged())]).unwrap();
        assert_eq!(error.code, ErrorCode::InvalidCrlSignature);
        assert!(completable_path(&[on_path(0, "f", forged())]).is_none());
    }

    #[test]
    fn a_revocation_names_only_paths_a_source_could_complete() {
        let revoked =
            || Outcome::Revoked(revocation_error("r", ErrorCode::CertificateRevoked, "x"));
        let expired = || failed(EXPIRED, ErrorCode::CrlExpired);
        // Path 1 only lacks or has expired CRLs: both named.
        let error = revocation_failure(&[
            on_path(0, "r", revoked()),
            on_path(1, "m", Outcome::Missing(None)),
            on_path(1, "e", expired()),
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert!(error.details.contains_key("certificates_without_crl"));
        assert!(error.details.contains_key("certificates_with_expired_crl"));
        // Path 1 also has a forged CRL that no refresh fixes: nothing on it
        // is named, so no source is asked.
        let error = revocation_failure(&[
            on_path(0, "r", revoked()),
            on_path(1, "m", Outcome::Missing(None)),
            on_path(1, "e", expired()),
            on_path(1, "f", failed(FORGED, ErrorCode::InvalidCrlSignature)),
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert!(!error.details.contains_key("certificates_without_crl"));
        assert!(!error.details.contains_key("certificates_with_expired_crl"));
    }

    #[test]
    fn a_revocation_then_a_missing_crl_then_the_most_specific_failure_decides() {
        // A certificate without any CRL outranks one whose CRL is unusable, so
        // that it can still be retrieved.
        let error = revocation_failure(&[
            evidence("a", failed(FORGED, ErrorCode::InvalidCrlSignature)),
            evidence("b", Outcome::Missing(None)),
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::RevocationUnknown);
        assert_eq!(
            error.details["certificates_without_crl"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // The unusable CRL is not hidden: it is reported beside the gap.
        assert_eq!(
            error.details["unusable_crl"]["code"],
            "invalid_crl_signature"
        );
        // Without one, the highest-ranked failure decides.
        let error = revocation_failure(&[
            evidence("a", failed(EXPIRED, ErrorCode::CrlExpired)),
            evidence("b", failed(UNUSABLE, ErrorCode::InvalidCrl)),
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::InvalidCrl);
        // A revocation outranks everything.
        let revoked = reported_revocation_error("c", RevocationFailure::Revoked);
        let error = revocation_failure(&[
            evidence("a", Outcome::Missing(None)),
            evidence("c", Outcome::Revoked(revoked)),
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert_eq!(error.details["affected_certificate"], "c");
    }

    #[test]
    fn a_revocation_decides_and_names_what_another_path_still_lacks() {
        let revoked =
            || Outcome::Revoked(reported_revocation_error("r", RevocationFailure::Revoked));
        let without = |error: &VerificationError| {
            error
                .details
                .get("certificates_without_crl")
                .map(|v| v.as_array().unwrap().len())
        };
        // One path revoked, another only lacking a CRL: the revocation
        // decides, and the other path's gap is named for a CRL source.
        let error = revocation_failure(&[
            on_path(0, "leaf", Outcome::Good(0)),
            on_path(0, "r", revoked()),
            on_path(1, "leaf", Outcome::Good(0)),
            on_path(1, "m", Outcome::Missing(None)),
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert_eq!(without(&error), Some(1));
        // Every path revoked: nothing is named.
        let error = revocation_failure(&[
            on_path(0, "r", revoked()),
            on_path(1, "m", Outcome::Missing(None)),
            on_path(1, "r", revoked()),
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert_eq!(without(&error), None);
        // A path that only lacks a CRL but fails other path checks (here,
        // keyCertSign) could not be completed: nothing is named.
        let mut blocked = on_path(1, "m", Outcome::Missing(None));
        blocked.path_viable = false;
        let error = revocation_failure(&[on_path(0, "r", revoked()), blocked]).unwrap();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert_eq!(without(&error), None);
        // A path with no revocation problem (rejected for another reason)
        // names nothing either.
        let error = revocation_failure(&[
            on_path(0, "r", revoked()),
            on_path(1, "leaf", Outcome::Good(0)),
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::CertificateRevoked);
        assert_eq!(without(&error), None);
    }

    #[test]
    fn only_paths_that_pass_other_checks_decide_an_unknown_status() {
        let revoked =
            || Outcome::Revoked(reported_revocation_error("r", RevocationFailure::Revoked));
        // Path 0 could verify but its CRL is unusable; path 1 fails other
        // path checks and lacks a CRL. The usable path's failure decides,
        // and path 1's certificate is not offered for retrieval.
        let mut blocked = on_path(1, "m", Outcome::Missing(None));
        blocked.path_viable = false;
        let error = revocation_failure(&[
            on_path(0, "a", failed(EXPIRED, ErrorCode::CrlExpired)),
            blocked,
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::CrlExpired);
        // When no path passes other checks, every tried path decides.
        let mut first = on_path(0, "a", failed(EXPIRED, ErrorCode::CrlExpired));
        first.path_viable = false;
        let mut second = on_path(1, "m", Outcome::Missing(None));
        second.path_viable = false;
        let error = revocation_failure(&[first, second]).unwrap();
        assert_eq!(error.code, ErrorCode::RevocationUnknown);
        // ... but names nothing for retrieval: no CRL could make it verify.
        assert_eq!(
            error.details["certificates_without_crl"],
            serde_json::json!([])
        );
        // A specific CRL failure on such paths carries no such list.
        let mut first = on_path(0, "a", failed(EXPIRED, ErrorCode::CrlExpired));
        first.path_viable = false;
        let error = revocation_failure(&[first]).unwrap();
        assert_eq!(error.code, ErrorCode::CrlExpired);
        assert!(!error.details.contains_key("certificates_without_crl"));
        // A revocation on a path failing other checks does not hide the
        // usable path's own failure.
        let mut blocked = on_path(1, "r", revoked());
        blocked.path_viable = false;
        let error = revocation_failure(&[
            on_path(0, "a", failed(EXPIRED, ErrorCode::CrlExpired)),
            blocked,
        ])
        .unwrap();
        assert_eq!(error.code, ErrorCode::CrlExpired);
    }

    #[test]
    fn a_crl_issuer_written_out_of_der_order_still_matches_the_chain() {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag, body.len() as u8];
            out.extend_from_slice(body);
            out
        }
        let atv = |oid_last: u8, value: &[u8]| {
            tlv(
                0x30,
                &[tlv(0x06, &[0x55, 0x04, oid_last]), tlv(0x0c, value)].concat(),
            )
        };
        // One RDN with O before CN: valid BER, not DER order.
        let (cn, o) = (atv(0x03, b"b"), atv(0x0a, b"a"));
        let raw = tlv(0x30, &tlv(0x31, &[o.clone(), cn.clone()].concat()));
        let sorted = tlv(0x30, &tlv(0x31, &[cn, o].concat()));
        // tbsCertList: version, signature algorithm, issuer.
        let algorithm = tlv(
            0x30,
            &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
        );
        let tbs = tlv(0x30, &[tlv(0x02, &[1]), algorithm, raw.clone()].concat());
        let crl = tlv(0x30, &tbs);
        // The chain's names are re-encoded, so sorted.
        let reencoded = x509_cert::name::Name::from_der(&raw)
            .unwrap()
            .to_der()
            .unwrap();
        assert_eq!(reencoded, sorted);
        let issuer = crl_issuer(&crl);
        assert!(issuer.is_some());
        let issuer = issuer.map(|issuer| issuer.digest());
        for (name, applies) in [(sorted, true), (b"other".to_vec(), false)] {
            let name = CanonicalName::new(name).digest();
            assert_eq!(
                crl_may_apply(issuer.as_ref(), &BTreeSet::from([&name])),
                applies
            );
        }
        assert!(crl_may_apply(None, &BTreeSet::new()));
    }

    /// The signer of a committed PE fixture.
    pub(super) fn signer(pe: &[u8]) -> Certificate {
        let pe = crate::parse::Pe::parse(pe).unwrap();
        let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
        sd.certificate_choices()[0].x509().unwrap().clone()
    }
    /// [`Coverage::of`] a certificate by a CRL's fields.
    fn coverage(
        tbs: &x509_cert::crl::TbsCertList,
        cert: &Certificate,
        end_entity: bool,
    ) -> Coverage {
        let issuer = read_name(&tbs.issuer);
        let cert = DecodedCertificate::from_certificate(cert.clone());
        let coverage = Coverage::of(&CrlScope::of(tbs, &issuer), &issuer, &cert, end_entity);
        assert!(!coverage.too_many);
        coverage
    }
    /// Whether a listing in a CRL of these fields counts.
    fn listing_in_scope(
        tbs: &x509_cert::crl::TbsCertList,
        cert: &Certificate,
        end_entity: bool,
    ) -> bool {
        coverage(tbs, cert, end_entity).covers
    }
    /// Whether a CRL of these fields decides alone.
    fn authority_for(
        tbs: &x509_cert::crl::TbsCertList,
        cert: &Certificate,
        end_entity: bool,
    ) -> Option<bool> {
        coverage(tbs, cert, end_entity).authority
    }
    fn tbs(crl: &[u8]) -> x509_cert::crl::TbsCertList {
        CertificateList::from_der(crl).unwrap().tbs_cert_list
    }

    /// The validation time of the direct `evaluate_crls` tests below.
    const AT: u64 = 1_800_000_000;
    pub(super) const REVOKING: &[u8] =
        include_bytes!("../../tests/fixtures/crl-root-no-next-update-revoked.crl");

    pub(super) fn at(seconds: u64) -> x509_cert::time::Time {
        x509_cert::time::Time::UtcTime(
            ::der::asn1::UtcTime::from_unix_duration(core::time::Duration::from_secs(seconds))
                .unwrap(),
        )
    }
    fn crl_extension(oid: &str, critical: bool, value: &[u8]) -> x509_cert::ext::Extension {
        x509_cert::ext::Extension {
            extn_id: ::der::asn1::ObjectIdentifier::new_unwrap(oid),
            critical,
            extn_value: ::der::asn1::OctetString::new(value).unwrap(),
        }
    }
    /// A committed CRL after `edit`, loaded as production loads it. Its
    /// signature no longer verifies; these tests stand in for that check.
    pub(super) fn edited(base: &[u8], edit: impl FnOnce(&mut CertificateList)) -> LoadedCrl {
        let mut crl = CertificateList::from_der(base).unwrap();
        edit(&mut crl);
        LoadedCrl::load(&crl.to_der().unwrap()).unwrap()
    }
    /// The outcome for `cert` as an end entity, every CRL counting as
    /// authenticated under its issuer's key.
    fn evaluated(cert: &Certificate, crl_sign: bool, crls: &[LoadedCrl]) -> Outcome {
        evaluated_with(cert, crl_sign, crls, &[])
    }
    /// [`evaluated`] with the bodies a source returned that did not load.
    fn evaluated_with(
        cert: &Certificate,
        crl_sign: bool,
        crls: &[LoadedCrl],
        refused: &[RefusedCrl],
    ) -> Outcome {
        evidence_signed_at(cert, crl_sign, crls, refused, None).outcome
    }
    /// The evidence for `cert` as an end entity, timestamped at `signed_at`
    /// if given (TIME-015).
    pub(super) fn evidence_signed_at(
        cert: &Certificate,
        crl_sign: bool,
        crls: &[LoadedCrl],
        refused: &[RefusedCrl],
        signed_at: Option<u64>,
    ) -> CertificateEvidence {
        evidence_verified(
            cert,
            crl_sign,
            crls,
            refused,
            signed_at.map(signer_at),
            &mut |_, _| Ok(Some(true)),
        )
    }
    /// [`evidence_signed_at`] with each CRL's signature check given.
    fn evidence_verified(
        cert: &Certificate,
        crl_sign: bool,
        crls: &[LoadedCrl],
        refused: &[RefusedCrl],
        signed_at: Option<SignedAt>,
        verify: &mut dyn FnMut(usize, &LoadedCrl) -> SignatureCheck,
    ) -> CertificateEvidence {
        let issuer = IssuerKey {
            spki: Vec::new(),
            key_id: None,
            certificates: Vec::new(),
            other_key_ids: Vec::new(),
            undisprovable: false,
            crl_sign,
            key_usage_malformed: None,
            key_usage_omits: false,
        };
        let cert = DecodedCertificate::from_certificate(cert.clone());
        evaluate_crls(
            &cert,
            Position::Signer { signed_at },
            &issuer,
            crls,
            loading::RefusedCrls {
                bodies: refused,
                names: &Default::default(),
            },
            AT,
            verify,
        )
        .unwrap()
    }

    /// A REVOKING CRL issued at `this_update` whose one entry, for the
    /// signer, is dated `revoked_at` with these entry extensions.
    fn listing(
        this_update: u64,
        revoked_at: u64,
        extensions: Vec<x509_cert::ext::Extension>,
    ) -> LoadedCrl {
        edited(REVOKING, |crl| {
            crl.tbs_cert_list.this_update = at(this_update);
            let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
            entry.revocation_date = at(revoked_at);
            entry.crl_entry_extensions = (!extensions.is_empty()).then_some(extensions);
        })
    }
    pub(super) fn reason(code: u8) -> x509_cert::ext::Extension {
        crl_extension("2.5.29.21", false, &[0x0a, 1, code])
    }
    fn invalid_at(seconds: u64) -> x509_cert::ext::Extension {
        let time = ::der::asn1::GeneralizedTime::from_unix_duration(
            core::time::Duration::from_secs(seconds),
        )
        .unwrap();
        crl_extension("2.5.29.24", false, &time.to_der().unwrap())
    }

    /// TIME-015: only affiliationChanged, superseded and cessationOfOperation
    /// dated after the signing time set a listing aside; the revocationDate
    /// and an invalidityDate must both be later; every entry for the serial
    /// must qualify; a reasonCode of another shape revokes.
    #[test]
    fn listed_after_signing_reads_every_reason_and_both_dates() {
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let serial = cert.tbs_certificate.serial_number.as_bytes().to_vec();
        let read =
            |crl: &LoadedCrl, signed: u64| listed_after_signing(crl, &serial, signer_at(signed));
        for code in [0u8, 1, 2, 3, 4, 5, 6, 8, 9, 10] {
            let crl = listing(AT - 50, AT - 60, vec![reason(code)]);
            let expected = [3, 4, 5].contains(&code).then_some(DiscountedEntry {
                revoked_at: AT - 60,
                reason: code,
                invalid_at: None,
            });
            assert_eq!(read(&crl, AT - 61), expected, "reasonCode {code}");
            // A TSA's own certificate at its token's time reads unspecified
            // by date too (TIME-017), and every other reason alike.
            let tsa = SignedAt {
                at: AT - 61,
                tsa: true,
            };
            let tsa_expected = [0, 3, 4, 5].contains(&code).then_some(DiscountedEntry {
                revoked_at: AT - 60,
                reason: code,
                invalid_at: None,
            });
            assert_eq!(
                listed_after_signing(&crl, &serial, tsa),
                tsa_expected,
                "TSA reasonCode {code}"
            );
            assert_eq!(
                listed_after_signing(&crl, &serial, SignedAt { at: AT - 60, ..tsa }),
                None,
                "TSA reasonCode {code}"
            );
            // At the signing time, and before it, every reason revokes.
            assert_eq!(read(&crl, AT - 60), None, "reasonCode {code}");
            assert_eq!(read(&crl, AT - 59), None, "reasonCode {code}");
        }
        // No reasonCode revokes whatever the date.
        assert_eq!(read(&listing(AT - 50, AT - 60, vec![]), AT - 61), None);
        // An invalidityDate at or before the signing time revokes; a later
        // one does not.
        for (invalid, expected) in [
            (AT - 62, None),
            (AT - 61, None),
            (
                AT - 60,
                Some(DiscountedEntry {
                    revoked_at: AT - 60,
                    reason: 4,
                    invalid_at: Some(AT - 60),
                }),
            ),
        ] {
            let crl = listing(AT - 50, AT - 60, vec![reason(4), invalid_at(invalid)]);
            assert_eq!(read(&crl, AT - 61), expected, "invalidityDate {invalid}");
        }
        // A reasonCode of another shape is not read as superseded.
        let long = crl_extension("2.5.29.21", false, &[0x0a, 2, 0, 4]);
        let crl = edited(REVOKING, |crl| {
            let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
            entry.revocation_date = at(AT - 60);
            entry.crl_entry_extensions = Some(vec![long]);
        });
        assert_eq!(
            listed_after_signing(&crl, &serial, signer_at(AT - 61)),
            None
        );
        // Two entries for the serial: both must qualify.
        let twice = |second: u8| {
            edited(REVOKING, |crl| {
                let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
                entries[0].revocation_date = at(AT - 60);
                entries[0].crl_entry_extensions = Some(vec![reason(4)]);
                let mut other = entries[0].clone();
                other.crl_entry_extensions = Some(vec![reason(second)]);
                entries.push(other);
            })
        };
        assert_eq!(
            listed_after_signing(&twice(5), &serial, signer_at(AT - 61)).map(|e| e.reason),
            Some(4)
        );
        assert_eq!(
            listed_after_signing(&twice(1), &serial, signer_at(AT - 61)),
            None
        );
        // Another serial's entry is not read.
        assert_eq!(
            listed_after_signing(&twice(5), &[0x7f], signer_at(AT - 61)),
            None
        );
        // An entry is read only as the rule reads it, or it revokes: a
        // repeated reasonCode (keyCompromise, then superseded), a repeated
        // invalidityDate, a critical reasonCode, and another critical entry
        // extension each revoke, though the reader admits the critical
        // reasonCode (CRL-T067).
        let read_with = |extensions: Vec<x509_cert::ext::Extension>| {
            read(&listing(AT - 50, AT - 60, extensions), AT - 61)
        };
        assert_eq!(read_with(vec![reason(1), reason(4)]), None);
        assert_eq!(read_with(vec![reason(4), reason(4)]), None);
        assert_eq!(
            read_with(vec![reason(4), invalid_at(AT - 62), invalid_at(AT - 60)]),
            None
        );
        assert_eq!(
            read_with(vec![crl_extension("2.5.29.21", true, &[0x0a, 1, 4])]),
            None
        );
        assert_eq!(
            read_with(vec![reason(4), crl_extension("1.2.3.4", true, &[5, 0])]),
            None
        );
        // An entry dated after its own CRL's thisUpdate revokes, by its
        // revocationDate or its invalidityDate; one at thisUpdate does not.
        assert_eq!(
            read(&listing(AT - 60, AT - 59, vec![reason(4)]), AT - 61),
            None
        );
        assert!(read(&listing(AT - 60, AT - 60, vec![reason(4)]), AT - 61).is_some());
        assert_eq!(
            read(
                &listing(AT - 60, AT - 60, vec![reason(4), invalid_at(AT - 59)]),
                AT - 61
            ),
            None
        );
        // A critical extension on another serial's entry: nothing in that
        // CRL is discounted, as CRL-016 releases nothing from it.
        let beside_critical = edited(REVOKING, |crl| {
            let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
            entries[0].revocation_date = at(AT - 60);
            entries[0].crl_entry_extensions = Some(vec![reason(4)]);
            let mut other = entries[0].clone();
            other.serial_number = x509_cert::serial_number::SerialNumber::from(0x7f_u8);
            other.crl_entry_extensions =
                Some(vec![crl_extension("2.5.29.21", true, &[0x0a, 1, 1])]);
            entries.push(other);
        });
        assert_eq!(read(&beside_critical, AT - 61), None);
        // A non-critical extension the rule does not read is left alone.
        assert!(read_with(vec![reason(4), crl_extension("1.2.3.4", false, &[5, 0])]).is_some());
    }

    /// TIME-015 and TIME-016: a CRL whose listing is discounted decides the
    /// status as one that does not list the certificate, and is named. Any
    /// other listing that counts keeps every listing counting: a newer or an
    /// older keyCompromise one, and one in a CRL that is not usable (a
    /// repeated reasonCode, which the reader rejects, or another entry's
    /// critical extension). Without a signing time the listing revokes.
    #[test]
    fn a_listing_after_the_signing_time_clears_and_is_named() {
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let signed = Some(AT - 61);
        let after = || listing(AT - 50, AT - 60, vec![reason(4)]);
        let evidence = evidence_signed_at(&cert, true, &[after()], &[], signed);
        assert!(matches!(evidence.outcome, Outcome::Good(0)));
        let discounted = evidence.revoked_after_signing.expect("named");
        assert_eq!(
            (
                discounted.crl,
                discounted.entry.revoked_at,
                discounted.entry.reason
            ),
            (0, AT - 60, 4)
        );
        // Untimestamped: the same listing revokes.
        let evidence = evidence_signed_at(&cert, true, &[after()], &[], None);
        assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
        assert!(evidence.revoked_after_signing.is_none());
        // TIME-017: an unspecified listing after the time clears a TSA, at
        // its token's time, and is named; it revokes a timestamped signer.
        let unspecified = || listing(AT - 50, AT - 60, vec![reason(0)]);
        let tsa = Some(SignedAt {
            at: AT - 61,
            tsa: true,
        });
        let evidence = evidence_verified(&cert, true, &[unspecified()], &[], tsa, &mut |_, _| {
            Ok(Some(true))
        });
        assert!(matches!(evidence.outcome, Outcome::Good(0)));
        assert_eq!(
            evidence
                .revoked_after_signing
                .map(|named| named.entry.reason),
            Some(0)
        );
        let evidence = evidence_signed_at(&cert, true, &[unspecified()], &[], signed);
        assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
        assert!(evidence.revoked_after_signing.is_none());
        // A newer CRL listing it for keyCompromise revokes, in either order.
        let compromised = || listing(AT - 40, AT - 60, vec![reason(1)]);
        for crls in [[after(), compromised()], [compromised(), after()]] {
            let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
            assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
            assert!(evidence.revoked_after_signing.is_none());
        }
        // An older keyCompromise listing keeps the newer CRL's listing
        // counting, so it revokes, in either order, though CRL-004 would
        // not count the older listing beside a newer CRL that left the
        // certificate out.
        let older = || listing(AT - 70, AT - 80, vec![reason(1)]);
        for crls in [[after(), older()], [older(), after()]] {
            let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
            assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
            assert!(evidence.revoked_after_signing.is_none());
        }
        // A CRL the reader rejects for a repeated reasonCode (keyCompromise,
        // then superseded) beside a usable CRL that leaves the certificate
        // out still revokes, as before TIME-015 (CRL-T022), in either order.
        let clear_at = |this_update: u64| {
            edited(REVOKING, move |crl| {
                crl.tbs_cert_list.this_update = at(this_update);
                crl.tbs_cert_list.revoked_certificates = None;
            })
        };
        let repeated = || listing(AT - 50, AT - 60, vec![reason(1), reason(4)]);
        assert!(repeated().rejection().is_some());
        for crls in [
            [clear_at(AT - 50), repeated()],
            [repeated(), clear_at(AT - 50)],
        ] {
            let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
            assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
        }
        // A CRL whose own listing qualifies but that is not usable, for a
        // critical cRLNumber (CRL-052), keeps it counting too.
        let unusable = || {
            edited(REVOKING, |crl| {
                crl.tbs_cert_list.this_update = at(AT - 50);
                let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
                entry.revocation_date = at(AT - 60);
                entry.crl_entry_extensions = Some(vec![reason(4)]);
                // A critical cRLNumber, which CRL-052 makes unusable.
                let extensions = crl
                    .tbs_cert_list
                    .crl_extensions
                    .get_or_insert_with(Vec::new);
                extensions.retain(|e| crate::oid::dotted(&e.extn_id) != "2.5.29.20");
                extensions.push(crl_extension("2.5.29.20", true, &[0x02, 0x01, 0x05]));
            })
        };
        assert!(unusable().rejection().is_some());
        assert!(
            listed_after_signing(
                &unusable(),
                cert.tbs_certificate.serial_number.as_bytes(),
                signer_at(AT - 61)
            )
            .is_some()
        );
        for crls in [
            [clear_at(AT - 50), unusable()],
            [unusable(), clear_at(AT - 50)],
        ] {
            let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
            assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
        }
        // Beside an equally new aACompromise listing, the revocation names
        // that CRL, not the one TIME-015 would have discounted, in either
        // order, though the discounted one is the smaller encoding (CRL-059).
        let compromised_alike = || listing(AT - 50, AT - 60, vec![reason(10)]);
        assert!(after().bytes < compromised_alike().bytes);
        for (crls, cause) in [
            ([after(), compromised_alike()], 1),
            ([compromised_alike(), after()], 0),
        ] {
            let Outcome::Revoked(error) =
                evidence_signed_at(&cert, true, &crls, &[], signed).outcome
            else {
                panic!("revoked");
            };
            assert_eq!(error.details[CRL_INDEX].as_u64(), Some(cause));
        }
        // An authenticated, current keyCompromise listing in a CRL whose
        // issuingDistributionPoint does not decode, so that its scope cannot
        // be read and the listing does not count, still keeps the other
        // listing counting, in either order.
        let unscoped = || {
            edited(REVOKING, |crl| {
                crl.tbs_cert_list.this_update = at(AT - 70);
                let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
                entry.revocation_date = at(AT - 80);
                entry.crl_entry_extensions = Some(vec![reason(1)]);
                crl.tbs_cert_list
                    .crl_extensions
                    .get_or_insert_with(Vec::new)
                    .push(crl_extension("2.5.29.28", true, &[0x30, 0x02, 0xff, 0x00]));
            })
        };
        for crls in [[after(), unscoped()], [unscoped(), after()]] {
            let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
            assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
        }
        // A CRL of the issuer's name that another of its keys signed (its
        // authorityKeyIdentifier names that key, so CRL-018 leaves it to that
        // key's path) and that lists the signer for keyCompromise keeps the
        // listing counting on this path, in either order.
        let other_key = || {
            edited(REVOKING, |crl| {
                crl.tbs_cert_list.this_update = at(AT - 70);
                let entry = &mut crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0];
                entry.revocation_date = at(AT - 80);
                entry.crl_entry_extensions = Some(vec![reason(1)]);
                crl.tbs_cert_list
                    .crl_extensions
                    .get_or_insert_with(Vec::new)
                    .push(crl_extension(
                        "2.5.29.35",
                        false,
                        &[0x30, 0x03, 0x80, 0x01, 0x02],
                    ));
            })
        };
        let issuer = IssuerKey {
            spki: Vec::new(),
            key_id: Some(vec![1]),
            certificates: Vec::new(),
            other_key_ids: Vec::new(),
            undisprovable: false,
            crl_sign: true,
            key_usage_malformed: None,
            key_usage_omits: false,
        };
        let decoded = DecodedCertificate::from_certificate(cert.clone());
        let judged = |crls: &[LoadedCrl], other: usize| {
            evaluate_crls(
                &decoded,
                Position::Signer {
                    signed_at: signed.map(signer_at),
                },
                &issuer,
                crls,
                loading::RefusedCrls {
                    bodies: &[],
                    names: &Default::default(),
                },
                AT,
                &mut |j, _| Ok(Some(j != other)),
            )
            .unwrap()
            .outcome
        };
        for (crls, other) in [([after(), other_key()], 1), ([other_key(), after()], 0)] {
            assert!(matches!(judged(&crls, other), Outcome::Revoked(_)));
        }
        // Without its listing, the other key's CRL leaves the discount alone.
        let other_clear = || {
            edited(REVOKING, |crl| {
                crl.tbs_cert_list.this_update = at(AT - 70);
                crl.tbs_cert_list.revoked_certificates = None;
                crl.tbs_cert_list
                    .crl_extensions
                    .get_or_insert_with(Vec::new)
                    .push(crl_extension(
                        "2.5.29.35",
                        false,
                        &[0x30, 0x03, 0x80, 0x01, 0x02],
                    ));
            })
        };
        assert!(matches!(
            judged(&[after(), other_clear()], 1),
            Outcome::Good(0)
        ));
        // Nothing is discounted beside a listing rssig cannot read: an older
        // CRL of the issuer that lists it and cannot be authenticated (an
        // algorithm the engine cannot verify, or forged), or an older,
        // current body a source returned that did not load and claims the
        // issuer; the discounted listing then revokes, in either order.
        for check in [None, Some(false)] {
            for (crls, unread) in [([after(), older()], 1), ([older(), after()], 0)] {
                let evidence = evidence_verified(
                    &cert,
                    true,
                    &crls,
                    &[],
                    signed.map(signer_at),
                    &mut |j, _| Ok(if j == unread { check } else { Some(true) }),
                );
                assert!(matches!(evidence.outcome, Outcome::Revoked(_)), "{check:?}");
            }
        }
        let issuer = after().tbs.issuer.to_der().unwrap();
        let body = |this_update: u64, next_update: u64| RefusedCrl {
            issuer: issuer.clone(),
            this_update: Some(this_update),
            next_update: Some(next_update),
            blocks: None,
        };
        let evidence =
            evidence_signed_at(&cert, true, &[after()], &[body(AT - 70, AT + 1000)], signed);
        assert!(matches!(evidence.outcome, Outcome::Revoked(_)));
        // An expired body says nothing current, as CRL-061 reads it.
        let evidence =
            evidence_signed_at(&cert, true, &[after()], &[body(AT - 70, AT - 1)], signed);
        assert!(matches!(evidence.outcome, Outcome::Good(0)));
        // An older CRL of the issuer that cannot be authenticated and does
        // not list the certificate leaves the discounted listing alone.
        let evidence = evidence_verified(
            &cert,
            true,
            &[after(), clear_at(AT - 70)],
            &[],
            signed.map(signer_at),
            &mut |j, _| Ok(if j == 1 { None } else { Some(true) }),
        );
        assert!(matches!(evidence.outcome, Outcome::Good(0)));
        // A newer CRL that does not list it decides; the older discounted
        // listing is not named.
        let evidence = evidence_signed_at(&cert, true, &[after(), clear_at(AT - 40)], &[], signed);
        assert!(matches!(evidence.outcome, Outcome::Good(1)));
        assert!(evidence.revoked_after_signing.is_none());
        // ... and is logged as a listing that did not decide; the named one
        // is not.
        assert_eq!(
            (evidence.ignored_listings, evidence.other_discounted),
            (1, 0)
        );
        let evidence = evidence_signed_at(&cert, true, &[after()], &[], signed);
        assert_eq!(
            (evidence.ignored_listings, evidence.other_discounted),
            (0, 0)
        );
        // Two equally new CRLs whose listings are both discounted: the
        // smaller encoding is named, the other is logged as discounted too,
        // not as one that did not decide, in either order.
        let cessation = || listing(AT - 50, AT - 60, vec![reason(5)]);
        let smaller = if after().bytes < cessation().bytes {
            4
        } else {
            5
        };
        for crls in [[after(), cessation()], [cessation(), after()]] {
            let evidence = evidence_signed_at(&cert, true, &crls, &[], signed);
            assert!(matches!(evidence.outcome, Outcome::Good(_)));
            let named = evidence.revoked_after_signing.expect("named");
            assert_eq!(named.entry.reason, smaller);
            assert_eq!(
                (evidence.ignored_listings, evidence.other_discounted),
                (0, 1)
            );
        }
    }
    /// CRL-061: a body that did not load but claims the certificate's issuer
    /// leaves a status that a usable CRL decided unknown, unless the deciding
    /// CRL is newer than it; with no usable CRL, or a revocation, nothing
    /// changes.
    #[test]
    fn a_refused_crl_makes_a_good_status_unknown_unless_a_newer_crl_decides() {
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let good = || LoadedCrl::load(include_bytes!("../../tests/fixtures/good.crl")).unwrap();
        let decided = good().tbs.this_update.to_unix_duration().as_secs();
        let issuer = good().tbs.issuer.to_der().unwrap();
        let body = |this_update: Option<u64>| RefusedCrl {
            issuer: issuer.clone(),
            this_update,
            next_update: Some(AT + 1000),
            blocks: None,
        };
        let outcome = |refused: &[RefusedCrl]| evaluated_with(&cert, true, &[good()], refused);
        assert!(matches!(outcome(&[]), Outcome::Good(0)));
        // No newer than the deciding CRL: unknown, as with no CRL at all.
        for this_update in [Some(decided), Some(decided + 1), Some(AT), None] {
            assert!(
                matches!(outcome(&[body(this_update)]), Outcome::Missing(None)),
                "{this_update:?}"
            );
        }
        // Older: the deciding CRL is newer and decides.
        assert!(matches!(
            outcome(&[body(Some(decided - 1))]),
            Outcome::Good(0)
        ));
        // Any one body that counts is enough, in any order.
        let older = body(Some(decided - 1));
        assert!(matches!(
            outcome(&[older.clone(), body(Some(decided))]),
            Outcome::Missing(None)
        ));
        assert!(matches!(
            outcome(&[body(Some(decided)), older]),
            Outcome::Missing(None)
        ));
        // No usable CRL: the status was unknown already, and keeps its reason.
        assert!(matches!(
            evaluated_with(&cert, true, &[], &[body(Some(decided))]),
            Outcome::Missing(None)
        ));
    }

    /// CRL-061: a body counts only while a loaded CRL's listing would (current
    /// at the validation time) and only for the issuer it claims.
    #[test]
    fn a_refused_crl_counts_only_while_it_is_current_and_for_its_issuer() {
        use core::str::FromStr;
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let good = || LoadedCrl::load(include_bytes!("../../tests/fixtures/good.crl")).unwrap();
        let decided = good().tbs.this_update.to_unix_duration().as_secs();
        let issuer = good().tbs.issuer.to_der().unwrap();
        let refused = |issuer: &[u8], this_update, next_update| RefusedCrl {
            issuer: issuer.to_vec(),
            this_update,
            next_update,
            blocks: None,
        };
        let outcome = |body: RefusedCrl| evaluated_with(&cert, true, &[good()], &[body]);
        // Expired, or not yet current: no listing of it would count.
        assert!(matches!(
            outcome(refused(&issuer, Some(decided), Some(AT))),
            Outcome::Good(0)
        ));
        assert!(matches!(
            outcome(refused(&issuer, Some(AT + 1), Some(AT + 1000))),
            Outcome::Good(0)
        ));
        // One that never expires, or whose nextUpdate does not read, counts.
        assert!(matches!(
            outcome(refused(&issuer, Some(decided), None)),
            Outcome::Missing(None)
        ));
        // Another issuer's name: not this certificate's issuer's.
        let other = x509_cert::name::Name::from_str("CN=another issuer").unwrap();
        assert!(matches!(
            outcome(refused(&other.to_der().unwrap(), Some(decided), None)),
            Outcome::Good(0)
        ));
        // The issuer's name written another way, as CRL-041 compares names.
        let upper = x509_cert::name::Name::from_str("CN=RSSIG TEST ROOT").unwrap();
        assert!(matches!(
            outcome(refused(&upper.to_der().unwrap(), Some(decided), None)),
            Outcome::Missing(None)
        ));
    }

    /// The name a refused body claims is prepared once for a verification,
    /// however many certificates it is compared with (LIMIT-T048).
    #[test]
    fn the_issuer_a_refused_body_claims_is_prepared_once() {
        let name = |text: &str| CanonicalName::new(super::rssig_path::tests::forge::name(text));
        let body = |claimed: &str| RefusedCrl {
            issuer: name(claimed).der().to_vec(),
            this_update: None,
            next_update: None,
            blocks: None,
        };
        let refused = loading::RefusedCrls {
            bodies: &[body("CN=A"), body("CN= a"), body("CN=B")],
            names: &Default::default(),
        };
        // Two of the bodies' and one of the certificate's; then the last's.
        for (issuer, counts, prepared) in [
            ("CN=a", true, 2),
            ("CN=C", false, 3),
            ("CN=b", true, 1),
            ("CN=C", false, 1),
        ] {
            let issuer = name(issuer);
            names_prepared();
            assert_eq!(refused.could_count(&issuer, 0, AT), counts);
            assert_eq!(names_prepared(), prepared);
        }
    }

    /// A name that does not encode is kept as one of no bytes: no certificate
    /// that decodes has one, and each caller that meets one fails, where two of
    /// them, or none, would match.
    #[test]
    fn a_name_that_does_not_encode_fails_every_caller_closed() {
        let nameless = || {
            let der = include_bytes!("../../tests/fixtures/root.der");
            let cert = DecodedCertificate::decode(der).unwrap();
            cert.scope().without_names();
            cert
        };
        let cert = nameless();
        // The CRLs of its issuer, and what names an issuer's certificate.
        let issuer = IssuerKey::of(&DecodedCertificate::decode(cert.der()).unwrap(), true).unwrap();
        let good = LoadedCrl::load(include_bytes!("../../tests/fixtures/good.crl")).unwrap();
        let bodies = [RefusedCrl {
            issuer: Vec::new(),
            this_update: None,
            next_update: None,
            blocks: None,
        }];
        let refused = loading::RefusedCrls {
            bodies: &bodies,
            names: &Default::default(),
        };
        let evidence = evaluate_crls(
            &cert,
            Position::Ca,
            &issuer,
            &[good],
            refused,
            AT,
            &mut |_, _| Ok(Some(true)),
        );
        assert!(evidence.is_none());
        assert!(CertificateName::of(&cert).is_err());
        assert!(IssuerKey::of(&cert, false).is_err());
        // The anchor's roots: as the one the path ends at, and beside it.
        let whole = DecodedCertificate::decode(cert.der()).unwrap();
        let without_subject = DecodedCertificate::decode(cert.der()).unwrap();
        without_subject.scope().without_subject();
        for (roots, reads) in [
            ([nameless(), whole.clone()], false),
            ([without_subject, whole.clone()], false),
            ([whole, nameless()], true),
        ] {
            let budget = Budget::default();
            let evaluator = PathEvaluator {
                signer: &cert,
                embedded: &[],
                eku_free: false,
                roots_with_eku: &[],
                anchor_certificates: &roots,
                anchor_crl_sign: &[RootCrlSign::of(&roots[0]), RootCrlSign::of(&roots[1])],
                crls: &[],
                refused,
                now: AT,
                revocation: true,
                lifetime_signed_at: None,
                signer_signed_at: None,
                fractional_at: None,
                policy_inputs: &PolicyInputs::RSSIG,
                policy_steps: Default::default(),
                budget: &budget,
                state: Default::default(),
            };
            assert_eq!(evaluator.anchor_key(&[0]).is_ok(), reads);
        }
    }

    /// CRL-061: a body that did not load never turns a revocation into
    /// unknown, nor a revoked certificate good.
    #[test]
    fn a_refused_crl_never_overrides_a_revocation() {
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let listing = LoadedCrl::load(REVOKING).unwrap();
        let issuer = listing.tbs.issuer.to_der().unwrap();
        let body = RefusedCrl {
            issuer,
            this_update: None,
            next_update: None,
            blocks: None,
        };
        assert!(matches!(
            evaluated_with(&cert, true, &[listing], &[body]),
            Outcome::Revoked(_)
        ));
    }

    /// CRL-061: the bodies kept for one issuer are bounded; past the bound they
    /// become one that always counts, so the status stays unknown.
    #[cfg(feature = "retrieval")]
    #[test]
    fn refused_bodies_are_bounded_per_issuer_and_then_always_count() {
        let mut store = TrustStore::default();
        let body = |issuer: &[u8], this_update| RefusedCrl {
            issuer: issuer.to_vec(),
            this_update: Some(this_update),
            next_update: Some(AT + 1000),
            blocks: None,
        };
        for t in 0..MAX_REFUSED_PER_ISSUER as u64 {
            store.note_refused(body(b"a", t));
            store.note_refused(body(b"a", t));
        }
        store.note_refused(body(b"b", 1));
        assert_eq!(store.refused().len(), MAX_REFUSED_PER_ISSUER + 1);
        store.note_refused(body(b"a", 1_000));
        let always =
            |refused: &RefusedCrl| refused.this_update.is_none() && refused.next_update.is_none();
        assert_eq!(
            store.refused().iter().filter(|r| r.issuer == b"a").count(),
            1
        );
        assert!(
            store
                .refused()
                .iter()
                .filter(|r| r.issuer == b"a")
                .all(always)
        );
        // Another issuer keeps its own; later ones add nothing to the one
        // that always counts.
        assert_eq!(
            store.refused().iter().filter(|r| r.issuer == b"b").count(),
            1
        );
        store.note_refused(body(b"a", 2_000));
        assert_eq!(store.refused().len(), 2);
        // CRL-062: noting says whether more of that issuer's bodies can still
        // change anything, which the reader of a body it did not load stops on.
        let mut markers = Vec::new();
        for t in 0..MAX_REFUSED_PER_ISSUER as u64 {
            assert!(note_refused_in(&mut markers, body(b"a", t)), "{t}");
        }
        assert!(!note_refused_in(&mut markers, body(b"a", 1_000)));
        assert!(!note_refused_in(&mut markers, body(b"a", 2_000)));
        assert!(note_refused_in(&mut markers, body(b"b", 1)));
        // It counts against any deciding CRL while it is current.
        let counts = store.refused().iter().find(|r| r.issuer == b"a").unwrap();
        assert!(counts.could_count(u64::MAX - 1, 5));
    }

    /// CRL-061: one marker stands for each block that shares its times; it goes
    /// when every one of those has loaded, and never when it stands for more
    /// than `MAX_BLOCKS_PER_MARKER`.
    #[cfg(feature = "retrieval")]
    #[test]
    fn a_marker_stands_for_each_of_its_blocks_until_all_have_loaded() {
        let digest = |der: &[u8]| crate::crypto::Hash::Sha256.digest(der);
        let (a, b) = (b"first".to_vec(), b"second".to_vec());
        let body = |der: &[u8]| RefusedCrl {
            issuer: b"i".to_vec(),
            this_update: Some(7),
            next_update: None,
            blocks: Some(vec![digest(der)]),
        };
        let mut store = TrustStore::default();
        store.note_refused(body(&a));
        store.note_refused(body(&b));
        store.note_refused(body(&b));
        assert_eq!(store.refused().len(), 1);
        assert_eq!(store.refused()[0].blocks.as_ref().unwrap().len(), 2);
        // One of them loads: the marker still stands for the other.
        store.crls.push(a.clone().into());
        store.forget_loaded(0);
        assert_eq!(store.refused().len(), 1);
        // The other loads: nothing is left to guess at.
        store.crls.push(b.clone().into());
        store.forget_loaded(1);
        assert!(store.refused().is_empty());
        // Past the bound a marker is never cleared by a load.
        for i in 0..=MAX_BLOCKS_PER_MARKER {
            store.note_refused(body(format!("block {i}").as_bytes()));
        }
        assert_eq!(store.refused().len(), 1);
        assert_eq!(store.refused()[0].blocks, None);
        for i in 0..=MAX_BLOCKS_PER_MARKER {
            store.crls.push(format!("block {i}").into_bytes().into());
        }
        store.forget_loaded(2);
        assert_eq!(store.refused().len(), 1);
    }

    /// The rank and `details.reason` (or the code) of an unusable-CRL outcome.
    fn unusable(outcome: &Outcome) -> (u8, String) {
        match outcome {
            Outcome::Missing(Some((rank, error))) => (
                *rank,
                error
                    .details
                    .get("reason")
                    .and_then(|r| r.as_str())
                    .map_or_else(
                        || {
                            String::from(
                                serde_json::to_value(error.code).unwrap().as_str().unwrap(),
                            )
                        },
                        String::from,
                    ),
            ),
            Outcome::Missing(None) => panic!("no CRL failure was recorded"),
            Outcome::Good(_) => panic!("good"),
            Outcome::Revoked(_) => panic!("revoked"),
        }
    }
    /// An issuingDistributionPoint whose fullName is one URI.
    fn named_point(uri: &str) -> Vec<u8> {
        let der = |tag: u8, body: &[u8]| {
            let mut out = vec![tag, body.len() as u8];
            out.extend_from_slice(body);
            out
        };
        der(0x30, &der(0xa0, &der(0xa0, &der(0x86, uri.as_bytes()))))
    }

    /// A CRL whose issuer equals the certificate's only under CRL-041 and
    /// whose signature algorithm cannot be verified is set aside, not this
    /// issuer's unsupported CRL; an exactly named one is reported unusable.
    #[test]
    fn a_loosely_named_crl_that_cannot_be_verified_is_set_aside() {
        let cert = DecodedCertificate::from_certificate(signer(include_bytes!(
            "../../tests/fixtures/good-pe64.exe"
        )));
        let issuer = IssuerKey {
            spki: Vec::new(),
            key_id: None,
            certificates: Vec::new(),
            other_key_ids: Vec::new(),
            undisprovable: false,
            crl_sign: true,
            key_usage_malformed: None,
            key_usage_omits: false,
        };
        let outcome = |bytes: &[u8]| {
            let crls = [LoadedCrl::load(bytes).unwrap()];
            evaluate_crls(
                &cert,
                Position::Signer { signed_at: None },
                &issuer,
                &crls,
                loading::RefusedCrls {
                    bodies: &[],
                    names: &Default::default(),
                },
                AT,
                &mut |_, _| Ok(None),
            )
            .unwrap()
            .outcome
        };
        let loose = outcome(include_bytes!(
            "../../tests/fixtures/crl-root-issuer-case-space.crl"
        ));
        assert!(matches!(loose, Outcome::Missing(None)));
        let exact = outcome(include_bytes!("../../tests/fixtures/good.crl"));
        assert_eq!(unusable(&exact).0, UNUSABLE);
    }

    /// A CRL without nextUpdate is judged as one with nextUpdate still to
    /// come (CRL-002): one that lists the certificate revokes alone only when
    /// every condition holds; with another defect, that defect is reported
    /// as it would be with nextUpdate present, and is replaceable.
    #[test]
    fn a_crl_without_next_update_is_judged_by_its_other_defects() {
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let alone = |edit: &dyn Fn(&mut CertificateList)| {
            evaluated(&cert, true, &[edited(REVOKING, |crl| edit(crl))])
        };
        assert!(matches!(alone(&|_| {}), Outcome::Revoked(_)));
        // From an issuer without cRLSign nothing revokes.
        let unsigned = evaluated(&cert, false, &[edited(REVOKING, |_| {})]);
        assert_eq!(unusable(&unsigned).0, NO_CRL_SIGN);
        // A delta CRL: webpki would reject it with nextUpdate too.
        let delta = alone(&|crl| {
            let extensions = crl
                .tbs_cert_list
                .crl_extensions
                .get_or_insert_with(Vec::new);
            extensions.push(crl_extension("2.5.29.27", true, &[2, 1, 1]));
        });
        assert_eq!(unusable(&delta), (REPLACEABLE, "delta_crl".into()));
        // The entry is removeFromCRL: no other defect, so the CRL is usable
        // (CRL-002) and alone it releases the certificate (CRL-016).
        let released = alone(&|crl| {
            crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
                Some(vec![crl_extension("2.5.29.21", false, &[0x0a, 1, 8])]);
        });
        assert!(matches!(released, Outcome::Good(0)));
        // A critical removeFromCRL, or a critical extension on another
        // entry, does not release (CRL-016): the listing revokes.
        let critical = alone(&|crl| {
            crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
                Some(vec![crl_extension("2.5.29.21", true, &[0x0a, 1, 8])]);
        });
        assert!(matches!(critical, Outcome::Revoked(_)));
        let beside_critical = alone(&|crl| {
            let entries = crl.tbs_cert_list.revoked_certificates.as_mut().unwrap();
            entries[0].crl_entry_extensions =
                Some(vec![crl_extension("2.5.29.21", false, &[0x0a, 1, 8])]);
            let mut other = entries[0].clone();
            other.serial_number = x509_cert::serial_number::SerialNumber::from(3u32);
            other.crl_entry_extensions =
                Some(vec![crl_extension("2.5.29.21", true, &[0x0a, 1, 1])]);
            entries.push(other);
        });
        assert!(matches!(beside_critical, Outcome::Revoked(_)));
        // Beside another CRL without nextUpdate, as new and revoking,
        // the released listing does not stop the revocation, in either order.
        let releasing = || {
            edited(REVOKING, |crl| {
                crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].crl_entry_extensions =
                    Some(vec![crl_extension("2.5.29.21", false, &[0x0a, 1, 8])]);
            })
        };
        let revoking = || LoadedCrl::load(REVOKING).unwrap();
        for crls in [[releasing(), revoking()], [revoking(), releasing()]] {
            assert!(matches!(evaluated(&cert, true, &crls), Outcome::Revoked(_)));
        }
        // Not yet valid.
        let early = alone(&|crl| crl.tbs_cert_list.this_update = at(AT + 100));
        assert_eq!(
            unusable(&early),
            (NOT_YET_VALID, "crl_not_yet_valid".into())
        );
        // Scoped to a point, for a certificate that lists none.
        let scoped = alone(&|crl| {
            let extensions = crl
                .tbs_cert_list
                .crl_extensions
                .get_or_insert_with(Vec::new);
            extensions.push(crl_extension(
                "2.5.29.28",
                true,
                &named_point("http://crl.invalid/root.crl"),
            ));
        });
        assert_eq!(
            unusable(&scoped),
            (REPLACEABLE, "distribution_point_scope".into())
        );
        // A malformed authorityKeyIdentifier is another defect: reported and
        // replaceable, as for the same CRL with nextUpdate, which alone does
        // not revoke either.
        let malformed = |crl: &mut CertificateList| {
            let extensions = crl
                .tbs_cert_list
                .crl_extensions
                .get_or_insert_with(Vec::new);
            extensions.push(crl_extension("2.5.29.35", false, &[0x04, 0x00]));
        };
        assert_eq!(
            unusable(&alone(&malformed)),
            (REPLACEABLE, "malformed_authority_key_identifier".into())
        );
        let with_next_update = alone(&|crl| {
            crl.tbs_cert_list.next_update = Some(at(AT + 1000));
            malformed(crl);
        });
        assert_eq!(
            unusable(&with_next_update),
            (REPLACEABLE, "malformed_authority_key_identifier".into())
        );
    }

    /// CRL-002 (CRL-T098): `decided_without_next_update` names each
    /// certificate of the accepted path whose deciding CRL lacks nextUpdate,
    /// in path order, signer first, and nothing from another path or from a
    /// CRL with nextUpdate.
    #[test]
    fn the_report_names_each_certificate_a_crl_without_next_update_decided() {
        let without = || LoadedCrl::load(REVOKING).unwrap();
        let dated = || LoadedCrl::load(include_bytes!("../../tests/fixtures/good.crl")).unwrap();
        let crls = [without(), dated()];
        let crl_sha = crate::domain::hex(&crate::crypto::Hash::Sha256.digest(&crls[0].bytes));
        let state = PathState {
            outcomes: vec![
                revocation_reporting::on_path(0, "other", Outcome::Good(0)),
                revocation_reporting::on_path(1, "leaf", Outcome::Good(0)),
                revocation_reporting::on_path(1, "middle", Outcome::Good(1)),
                revocation_reporting::on_path(1, "issuer", Outcome::Good(0)),
            ],
            accepted_path: Some(1),
            ..PathState::default()
        };
        let named: Vec<(String, String)> = state
            .decided_without_next_update(&crls)
            .into_iter()
            .map(|d| (d.certificate_sha256, d.crl_sha256))
            .collect();
        assert_eq!(
            named,
            [
                (String::from("leaf"), crl_sha.clone()),
                (String::from("issuer"), crl_sha)
            ]
        );
    }

    /// CRL-059 (CRL-T101): among usable CRLs with one thisUpdate that agree on
    /// naming the issuer's key, the one without nextUpdate and then the
    /// smallest DER decides, and the CRL a revocation names is the smallest
    /// of the equally new listings that revoke, in every order.
    #[test]
    fn equally_new_crls_are_chosen_by_content_not_by_order() {
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let tied = |crl: &mut CertificateList, next_update: Option<u64>, other_serial: u32| {
            crl.tbs_cert_list.this_update = at(AT - 50);
            crl.tbs_cert_list.next_update = next_update.map(at);
            crl.tbs_cert_list.revoked_certificates = Some(vec![x509_cert::crl::RevokedCert {
                serial_number: x509_cert::serial_number::SerialNumber::from(other_serial),
                revocation_date: at(AT - 60),
                crl_entry_extensions: None,
            }]);
        };
        // Four CRLs of one instant that list another certificate, so each
        // is a distinct usable CRL that does not revoke the signer.
        let make = || {
            [
                edited(REVOKING, |crl| tied(crl, Some(AT + 1000), 9)),
                edited(REVOKING, |crl| tied(crl, None, 10)),
                edited(REVOKING, |crl| tied(crl, None, 11)),
                edited(REVOKING, |crl| tied(crl, Some(AT + 2000), 12)),
            ]
        };
        let expected = {
            let crls = make();
            // Without nextUpdate first, then the smaller bytes.
            let mut without: Vec<&Vec<u8>> = crls[1..3].iter().map(|c| &c.bytes).collect();
            without.sort();
            without[0].clone()
        };
        for order in orders(4) {
            let crls: Vec<LoadedCrl> = {
                let mut made: Vec<Option<LoadedCrl>> = make().into_iter().map(Some).collect();
                order.iter().map(|&i| made[i].take().unwrap()).collect()
            };
            match evaluated(&cert, true, &crls) {
                Outcome::Good(index) => assert_eq!(crls[index].bytes, expected, "{order:?}"),
                _ => panic!("the signer is not listed: {order:?}"),
            }
        }
        // Equally new listings that revoke: the error names the smallest.
        let revoking = || {
            [
                edited(REVOKING, |crl| {
                    crl.tbs_cert_list.this_update = at(AT - 50);
                    crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].revocation_date =
                        at(AT - 61);
                }),
                edited(REVOKING, |crl| {
                    crl.tbs_cert_list.this_update = at(AT - 50);
                    crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].revocation_date =
                        at(AT - 62);
                }),
            ]
        };
        let smallest = revoking().iter().map(|c| c.bytes.clone()).min().unwrap();
        for order in orders(2) {
            let mut made: Vec<Option<LoadedCrl>> = revoking().into_iter().map(Some).collect();
            let crls: Vec<LoadedCrl> = order.iter().map(|&i| made[i].take().unwrap()).collect();
            let Outcome::Revoked(error) = evaluated(&cert, true, &crls) else {
                panic!("a listing that revokes must revoke: {order:?}");
            };
            let named = error.details[CRL_INDEX].as_u64().unwrap() as usize;
            assert_eq!(crls[named].bytes, smallest, "{order:?}");
        }
    }

    /// A CRL of the `REVOKING` issuer from one instant, listing only other
    /// certificates (`serials`), so it is usable and does not revoke the
    /// signer. It names `key` in an authorityKeyIdentifier when given.
    fn tied_crl(next_update: Option<u64>, serials: &[u32], key: Option<&[u8]>) -> LoadedCrl {
        edited(REVOKING, |crl| {
            crl.tbs_cert_list.this_update = at(AT - 50);
            crl.tbs_cert_list.next_update = next_update.map(at);
            crl.tbs_cert_list.revoked_certificates = Some(
                serials
                    .iter()
                    .map(|&serial| x509_cert::crl::RevokedCert {
                        serial_number: x509_cert::serial_number::SerialNumber::from(serial),
                        revocation_date: at(AT - 60),
                        crl_entry_extensions: None,
                    })
                    .collect(),
            );
            if let Some(key) = key {
                let mut value = vec![0x30, key.len() as u8 + 2, 0x80, key.len() as u8];
                value.extend_from_slice(key);
                crl.tbs_cert_list
                    .crl_extensions
                    .get_or_insert_with(Vec::new)
                    .push(crl_extension("2.5.29.35", false, &value));
            }
        })
    }

    /// Every order of `0..n`.
    fn orders(n: usize) -> Vec<Vec<usize>> {
        fn go(rest: &mut Vec<usize>, built: &mut Vec<usize>, all: &mut Vec<Vec<usize>>) {
            if rest.is_empty() {
                all.push(built.clone());
            }
            for i in 0..rest.len() {
                let next = rest.remove(i);
                built.push(next);
                go(rest, built, all);
                built.pop();
                rest.insert(i, next);
            }
        }
        let mut all = Vec::new();
        go(&mut (0..n).collect(), &mut Vec::new(), &mut all);
        all
    }

    /// CRL-058 and CRL-059 (CRL-T101): the CRL that names no key, and then the
    /// one without nextUpdate, decide whatever their encodings' order, so the
    /// preferred CRL is the larger one here: an order by bytes alone, or one
    /// that drops either preference, picks the other.
    #[test]
    fn the_tie_prefers_no_key_then_no_next_update_before_the_smaller_bytes() {
        let cert = DecodedCertificate::from_certificate(signer(include_bytes!(
            "../../tests/fixtures/good-pe64.exe"
        )));
        const KEY: &[u8] = &[1, 2, 3, 4];
        let issuer = IssuerKey {
            spki: Vec::new(),
            key_id: Some(KEY.to_vec()),
            certificates: Vec::new(),
            other_key_ids: Vec::new(),
            undisprovable: false,
            crl_sign: true,
            key_usage_malformed: None,
            key_usage_omits: false,
        };
        let decided = |make: &dyn Fn() -> [LoadedCrl; 2], preferred: usize| {
            let [first, second] = make();
            let expected = [&first, &second][preferred].bytes.clone();
            let other = [&first, &second][1 - preferred].bytes.clone();
            // The preferred CRL is the larger one, so bytes alone would not
            // choose it.
            assert!(expected > other);
            for order in orders(2) {
                let mut made: Vec<Option<LoadedCrl>> = make().into_iter().map(Some).collect();
                let crls: Vec<LoadedCrl> = order.iter().map(|&i| made[i].take().unwrap()).collect();
                let outcome = evaluate_crls(
                    &cert,
                    Position::Signer { signed_at: None },
                    &issuer,
                    &crls,
                    loading::RefusedCrls {
                        bodies: &[],
                        names: &Default::default(),
                    },
                    AT,
                    &mut |_, _| Ok(Some(true)),
                )
                .unwrap()
                .outcome;
                match outcome {
                    Outcome::Good(index) => assert_eq!(crls[index].bytes, expected, "{order:?}"),
                    _ => panic!("the signer is not listed: {order:?}"),
                }
            }
        };
        // One names the issuer's key, one names none: the one that names none
        // decides, though it is larger.
        decided(
            &|| {
                [
                    tied_crl(None, &[9, 10, 11, 12, 13], None),
                    tied_crl(None, &[9], Some(KEY)),
                ]
            },
            0,
        );
        let [naming, silent] = [tied_crl(None, &[9], Some(KEY)), tied_crl(None, &[9], None)];
        assert!(names_issuer_key(&naming, &issuer) && !names_issuer_key(&silent, &issuer));
        // Alike on the key, one with nextUpdate and one without: the one
        // without decides, though it is larger.
        decided(
            &|| {
                [
                    tied_crl(None, &[9, 10, 11, 12, 13], None),
                    tied_crl(Some(AT + 1000), &[9], None),
                ]
            },
            0,
        );
    }

    /// CRL-059 (CRL-T101): equally new listings that all release the signer
    /// by removeFromCRL, beside each other, revoke (CRL-016) and the error
    /// names the smallest encoding, in either order.
    #[test]
    fn equally_new_remove_from_crl_listings_name_the_smallest() {
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        const REMOVED: &[u8] = include_bytes!("../../tests/fixtures/crl-root-remove-from-crl.crl");
        let make = || {
            [
                edited(REMOVED, |crl| {
                    crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].revocation_date =
                        at(AT - 61);
                }),
                edited(REMOVED, |crl| {
                    crl.tbs_cert_list.revoked_certificates.as_mut().unwrap()[0].revocation_date =
                        at(AT - 62);
                }),
            ]
        };
        let [first, second] = make();
        assert_ne!(first.bytes, second.bytes);
        assert_eq!(first.tbs.this_update, second.tbs.this_update);
        let smallest = first.bytes.clone().min(second.bytes.clone());
        for order in orders(2) {
            let mut made: Vec<Option<LoadedCrl>> = make().into_iter().map(Some).collect();
            let crls: Vec<LoadedCrl> = order.iter().map(|&i| made[i].take().unwrap()).collect();
            let Outcome::Revoked(error) = evaluated(&cert, true, &crls) else {
                panic!("two usable CRLs beside each other do not release: {order:?}");
            };
            let named = error.details[CRL_INDEX].as_u64().unwrap() as usize;
            assert_eq!(crls[named].bytes, smallest, "{order:?}");
        }
    }

    /// CRL-059 (CRL-T102): with no usable CRL, the error names the equally
    /// ranked CRL with the smallest encoding in every order. (That a higher
    /// ranked failure still wins over a smaller CRL is guarded by the spec
    /// cases that pair CRLs of different ranks.)
    #[test]
    fn the_error_of_a_certificate_with_no_usable_crl_names_the_smallest() {
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let expired = |lag: u64| {
            edited(REVOKING, move |crl| {
                crl.tbs_cert_list.next_update = Some(at(AT - lag));
                crl.tbs_cert_list.revoked_certificates = None;
            })
        };
        let make = || [expired(10), expired(11)];
        let [first, second] = make();
        assert_ne!(first.bytes, second.bytes);
        let smallest = first.bytes.clone().min(second.bytes.clone());
        for order in orders(2) {
            let mut made: Vec<Option<LoadedCrl>> = make().into_iter().map(Some).collect();
            let crls: Vec<LoadedCrl> = order.iter().map(|&i| made[i].take().unwrap()).collect();
            let Outcome::Missing(Some((rank, error))) = evaluated(&cert, true, &crls) else {
                panic!("expired CRLs leave the certificate without one: {order:?}");
            };
            assert_eq!(rank, EXPIRED, "{order:?}");
            assert_eq!(error.code, ErrorCode::CrlExpired, "{order:?}");
            let named = error.details[CRL_INDEX].as_u64().unwrap() as usize;
            assert_eq!(crls[named].bytes, smallest, "{order:?}");
        }
    }

    /// CRL-059 names, of equally ranked unusable CRLs, the one with the smallest
    /// encoding, and the test above shows it for one rank. This one makes every
    /// rank have a spec case with a `-reversed` twin (CRL-T107): a rank constant
    /// added to the list above `FORGED` without an entry here fails, naming the
    /// constant, so that the new rank is not left to share the code path unpinned.
    #[test]
    fn every_failure_rank_has_a_case_naming_the_smallest_crl_in_both_orders() {
        // The rank constants as the source declares them.
        let source = include_str!("trust.rs");
        let block = source
            .split("// The ranks of unusable-CRL failures")
            .nth(1)
            .and_then(|rest| rest.split("const _: () = assert!(").next())
            .expect("the rank block");
        let declared: Vec<&str> = block
            .lines()
            .filter_map(|line| line.strip_prefix("const "))
            .filter_map(|rest| rest.split_once(": u8 = ").map(|(name, _)| name))
            .collect();
        // Rank, the error code and `details.reason` its failure reports (the
        // reason where two ranks share a code), and its case.
        let pinned = [
            (
                "EXPIRED",
                EXPIRED,
                "crl_expired",
                None,
                "crl-059-expired-crls-name-the-smallest",
            ),
            (
                "NOT_YET_VALID",
                NOT_YET_VALID,
                "crl_not_yet_valid",
                None,
                "crl-059-not-yet-valid-crls-name-the-smallest",
            ),
            (
                "REPLACEABLE",
                REPLACEABLE,
                "invalid_crl",
                Some("malformed_authority_key_identifier"),
                "crl-059-unusable-crls-of-one-rank-name-the-smallest-with-its-reason",
            ),
            (
                "UNUSABLE",
                UNUSABLE,
                "invalid_crl",
                Some("unsupported_signature_algorithm"),
                "crl-059-unsupported-signature-crls-name-the-smallest",
            ),
            (
                "NO_CRL_SIGN",
                NO_CRL_SIGN,
                "invalid_key_usage",
                None,
                "crl-059-crls-of-an-issuer-without-crl-sign-name-the-smallest",
            ),
            (
                "FORGED",
                FORGED,
                "invalid_crl_signature",
                None,
                "crl-059-forged-crls-name-the-smallest",
            ),
        ];
        assert_eq!(
            declared,
            pinned.map(|(name, ..)| name),
            "a rank was added, removed or moved: pin it with a case and its -reversed twin"
        );
        // Whatever form a declaration takes, a rank a failure is recorded
        // with is one of them.
        let call = concat!("fail(", "index, ");
        for used in source.split(call).skip(1) {
            let rank = used.split(',').next().unwrap().trim();
            assert!(
                declared.contains(&rank),
                "a failure is recorded with `{rank}`, which is no pinned rank constant"
            );
        }
        assert!(pinned.windows(2).all(|pair| pair[0].1 < pair[1].1));
        let cases: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../tests/cases.json")).unwrap();
        let find = |id: &str| {
            cases["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["id"] == id)
                .unwrap_or_else(|| panic!("no case {id}"))
        };
        let crls = |case: &serde_json::Value| -> Vec<String> {
            let command = case["command"].as_array().unwrap();
            command
                .windows(2)
                .filter(|pair| pair[0] == "--crl")
                .map(|pair| pair[1].as_str().unwrap().to_string())
                .collect()
        };
        for (name, _, code, reason, id) in pinned {
            let (first, second) = (find(id), find(&format!("{id}-reversed")));
            for case in [first, second] {
                assert_eq!(case["decision"], "CRL-059", "{id}");
                let error = &case["expect"]["json"]["results"][0]["error"];
                assert_eq!(error["code"], code, "{name}: {id}");
                if let Some(reason) = reason {
                    assert_eq!(error["details"]["reason"], reason, "{name}: {id}");
                }
                assert!(error["details"]["crl"]["sha256"].is_string(), "{id}");
            }
            // The twin is the case with the two tied CRLs swapped and nothing
            // else moved: exactly two positions differ, each holding the
            // other's CRL, so each order shows the verifier the tie both ways.
            let (straight, swapped) = (crls(first), crls(second));
            assert_eq!(straight.len(), swapped.len(), "{id}");
            let moved: Vec<usize> = (0..straight.len())
                .filter(|&i| straight[i] != swapped[i])
                .collect();
            assert_eq!(moved.len(), 2, "{id}: the twin swaps the two tied CRLs");
            let (x, y) = (moved[0], moved[1]);
            assert!(
                straight[x] == swapped[y] && straight[y] == swapped[x],
                "{id}"
            );
            // The same CRL is named in both orders.
            assert_eq!(
                first["expect"]["json"]["results"][0]["error"]["details"],
                second["expect"]["json"]["results"][0]["error"]["details"],
                "{id}: the same CRL named in both orders"
            );
        }
    }

    /// A newer CRL clears an older listing in a CRL without nextUpdate only
    /// if it is current, covers the certificate, and is otherwise usable.
    #[test]
    fn only_a_usable_covering_crl_clears_a_listing_without_next_update() {
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let beside = |edit: &dyn Fn(&mut CertificateList)| {
            let newer = edited(REVOKING, |crl| {
                crl.tbs_cert_list.revoked_certificates = None;
                crl.tbs_cert_list.this_update = at(AT - 10);
                edit(crl);
            });
            evaluated(&cert, true, &[edited(REVOKING, |_| {}), newer])
        };
        // A newer CRL without nextUpdate is usable (CRL-002): it decides.
        let cleared = beside(&|_| {});
        assert!(matches!(cleared, Outcome::Good(1)));
        // Not current.
        let early = beside(&|crl| crl.tbs_cert_list.this_update = at(AT + 100));
        assert!(matches!(early, Outcome::Revoked(_)));
        // One webpki would reject apart from nextUpdate.
        let delta = beside(&|crl| {
            let extensions = crl
                .tbs_cert_list
                .crl_extensions
                .get_or_insert_with(Vec::new);
            extensions.push(crl_extension("2.5.29.27", true, &[2, 1, 1]));
        });
        assert!(matches!(delta, Outcome::Revoked(_)));
        // A malformed authorityKeyIdentifier.
        let malformed = beside(&|crl| {
            let extensions = crl
                .tbs_cert_list
                .crl_extensions
                .get_or_insert_with(Vec::new);
            extensions.push(crl_extension("2.5.29.35", false, &[0x04, 0x00]));
        });
        assert!(matches!(malformed, Outcome::Revoked(_)));
        // A partition for a point, when the certificate lists none.
        let scoped = beside(&|crl| {
            let extensions = crl
                .tbs_cert_list
                .crl_extensions
                .get_or_insert_with(Vec::new);
            extensions.push(crl_extension(
                "2.5.29.28",
                true,
                &named_point("http://crl.invalid/root.crl"),
            ));
        });
        assert!(matches!(scoped, Outcome::Revoked(_)));

        // A partition whose match cannot be read (the certificate's own
        // points do not decode) cannot clear a listing in a full CRL.
        let mut leaf = signer(include_bytes!("../../tests/fixtures/crl-leaf-crl-dp.exe"));
        let serial = leaf.tbs_certificate.serial_number.clone();
        let listing = |crl: &mut CertificateList| {
            crl.tbs_cert_list.next_update = None;
            crl.tbs_cert_list.this_update = at(AT - 50);
            crl.tbs_cert_list.revoked_certificates = Some(vec![x509_cert::crl::RevokedCert {
                serial_number: serial.clone(),
                revocation_date: at(AT - 60),
                crl_entry_extensions: None,
            }]);
        };
        let full = include_bytes!("../../tests/fixtures/path-issuer.crl");
        let partition = include_bytes!("../../tests/fixtures/crl-issuer-idp-other.crl");
        let newer_partition = |crl: &mut CertificateList| {
            crl.tbs_cert_list.next_update = None;
            crl.tbs_cert_list.this_update = at(AT - 10);
        };
        // Readable points: the partition is for another point and is set
        // aside, so the listing revokes.
        let readable = evaluated(
            &leaf,
            true,
            &[edited(full, listing), edited(partition, newer_partition)],
        );
        assert!(matches!(readable, Outcome::Revoked(_)));
        leaf.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e.extn_id.to_string() == "2.5.29.31")
            .unwrap()
            .extn_value = ::der::asn1::OctetString::new(vec![0x04, 0x00]).unwrap();
        let unreadable = evaluated(
            &leaf,
            true,
            &[edited(full, listing), edited(partition, newer_partition)],
        );
        assert!(matches!(unreadable, Outcome::Revoked(_)));
    }

    /// A CRL without nextUpdate known to cover another point is set aside
    /// like one with nextUpdate, but only if webpki would otherwise admit it.
    #[test]
    fn a_crl_without_next_update_for_another_point_is_set_aside_if_admitted() {
        let leaf = signer(include_bytes!("../../tests/fixtures/crl-leaf-crl-dp.exe"));
        let partition = include_bytes!("../../tests/fixtures/crl-issuer-idp-other.crl");
        let set_aside = evaluated(
            &leaf,
            true,
            &[edited(partition, |crl| {
                crl.tbs_cert_list.next_update = None
            })],
        );
        assert!(matches!(set_aside, Outcome::Missing(None)));
        let delta = evaluated(
            &leaf,
            true,
            &[edited(partition, |crl| {
                crl.tbs_cert_list.next_update = None;
                let extensions = crl
                    .tbs_cert_list
                    .crl_extensions
                    .get_or_insert_with(Vec::new);
                extensions.push(crl_extension("2.5.29.27", true, &[2, 1, 1]));
            })],
        );
        assert_eq!(unusable(&delta), (REPLACEABLE, "delta_crl".into()));
    }

    /// CRL-052: a CRL that marks its cRLNumber critical is unusable, though
    /// webpki accepts it: alone it is replaceable `unknown_critical_extension`
    /// whatever its nextUpdate, its listing does not revoke alone, it does
    /// not clear an older listing as a newer usable CRL would, and a
    /// partition for another point is still set aside.
    #[test]
    fn a_crl_marking_its_crl_number_critical_is_unusable() {
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let critical_number =
            |crl: &mut CertificateList| mark_crl_number_critical(&mut crl.tbs_cert_list);
        let current = |crl: &mut CertificateList| {
            crl.tbs_cert_list.next_update = Some(at(AT + 1000));
        };
        // webpki accepts both forms, with or without nextUpdate: the
        // rejection is rssig's own.
        let listing = edited(REVOKING, |crl| {
            current(crl);
            critical_number(crl);
        });
        assert_eq!(listing.reading, CrlReading::Admitted);
        assert!(!listing.admits());
        let without_next_update = edited(REVOKING, critical_number);
        assert_eq!(without_next_update.reading, CrlReading::Admitted);
        assert!(!without_next_update.admits());
        let reason = (REPLACEABLE, String::from("unknown_critical_extension"));
        assert_eq!(unusable(&evaluated(&cert, true, &[listing])), reason);
        assert_eq!(
            unusable(&evaluated(&cert, true, &[without_next_update])),
            reason
        );
        // A newer CRL that does not list the certificate clears an older
        // listing only when it is usable.
        let older = || edited(REVOKING, current);
        let newer = |critical: bool| {
            edited(REVOKING, |crl| {
                current(crl);
                crl.tbs_cert_list.this_update = at(AT - 10);
                crl.tbs_cert_list.revoked_certificates = None;
                if critical {
                    critical_number(crl);
                }
            })
        };
        assert!(matches!(
            evaluated(&cert, true, &[older(), newer(false)]),
            Outcome::Good(_)
        ));
        assert!(matches!(
            evaluated(&cert, true, &[older(), newer(true)]),
            Outcome::Revoked(_)
        ));
        // The same for an older listing without nextUpdate (CRL-028).
        let older_without_next_update = || edited(REVOKING, |_| {});
        assert!(matches!(
            evaluated(&cert, true, &[older_without_next_update(), newer(false)]),
            Outcome::Good(_)
        ));
        assert!(matches!(
            evaluated(&cert, true, &[older_without_next_update(), newer(true)]),
            Outcome::Revoked(_)
        ));
        // A partition for another point is set aside, as a usable one is: a
        // critical cRLNumber does not make its scope untrusted. One with an
        // unknown critical extension, which webpki rejects, is reported.
        let leaf = signer(include_bytes!("../../tests/fixtures/crl-leaf-crl-dp.exe"));
        let partition = include_bytes!("../../tests/fixtures/crl-issuer-idp-other.crl");
        let other_point = |edit: &dyn Fn(&mut CertificateList)| {
            evaluated(&leaf, true, &[edited(partition, |crl| edit(crl))])
        };
        assert!(matches!(other_point(&|_| {}), Outcome::Missing(None)));
        assert!(matches!(
            other_point(&critical_number),
            Outcome::Missing(None)
        ));
        let unknown = other_point(&|crl| {
            let extensions = crl.tbs_cert_list.crl_extensions.as_mut().unwrap();
            extensions.push(crl_extension("1.2.3.4", true, &[5, 0]));
        });
        assert_eq!(unusable(&unknown), reason);
    }

    /// CRL-T094: a CRL without nextUpdate whose stand-in copy does not
    /// encode is not judged, and is reported as what it is, not as a CRL that
    /// does not re-encode. The verdict is the same: malformed, replaceable.
    /// No verification reaches it (`stand_in_overflow_is_out_of_reach`), so
    /// the reading is set here; `a_crl_too_large_for_its_stand_in_is_not_judged_for_that`
    /// (`rssig_crl/tests.rs`) reaches it from a real CRL.
    #[test]
    fn a_crl_whose_stand_in_does_not_encode_is_reported_as_such() {
        let mut crl = LoadedCrl::load(REVOKING).unwrap();
        assert_eq!(crl.reading, CrlReading::Admitted);
        crl.reading = CrlReading::NotJudged(Unjudged::StandInDoesNotEncode);
        assert!(!crl.admits());
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let outcome = evaluated(&cert, true, &[crl]);
        assert_eq!(
            unusable(&outcome),
            (REPLACEABLE, "unsupported_or_malformed".into())
        );
        let Outcome::Missing(Some((_, error))) = &outcome else {
            unreachable!()
        };
        assert_eq!(error.code, ErrorCode::InvalidCrl);
        assert_eq!(
            error.message,
            "CRL without nextUpdate cannot be judged: its copy with a stand-in nextUpdate \
             does not encode as DER, which the verification's size limits should prevent"
        );
    }

    /// CRL-T094: no verification hands the CRL reader a CRL whose stand-in
    /// copy does not encode. The smallest such CRL has `DER_MAX - 16`
    /// octets (a GeneralizedTime thisUpdate, 17 octets, makes the copy one
    /// octet too long). A loaded CRL that large spends the verification
    /// budget (`charge_loaded`, eight times its length) before any CRL is
    /// read, and a retrieved one is over `MAX_CRL_BYTES`. This test fails
    /// when either stops being true, and the branch becomes reachable.
    #[test]
    fn stand_in_overflow_is_out_of_reach() {
        let smallest = rssig_crl::DER_MAX - 16;
        let mut trust = TrustStore::default();
        trust
            .add_roots(include_bytes!("../../tests/fixtures/root.der"))
            .unwrap();
        // Zeros: only the length is charged, and a CRL read before the charge
        // would fail to decode instead.
        trust.crls.push(vec![0; smallest].into());
        let error = crate::verify(
            include_bytes!("../../tests/fixtures/good-pe64.exe"),
            &crate::VerifyOptions::trusted(&trust, AT),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::ResourceLimitExceeded, "{error:?}");
        assert_eq!(error.details["resource"], "decoded_bytes", "{error:?}");
        #[cfg(feature = "retrieval")]
        const _: () = assert!(crate::retrieval::MAX_CRL_BYTES < rssig_crl::DER_MAX - 16);
    }

    /// webpki judges a CRL without nextUpdate on a re-encoded copy, so one
    /// that does not re-encode to its own bytes is not judged: here a
    /// cRLNumber extension with an explicitly encoded `critical FALSE`,
    /// which x509-cert accepts and drops when encoding.
    #[test]
    fn a_crl_that_does_not_reencode_to_its_bytes_is_not_judged() {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            match body.len() {
                n if n < 0x80 => out.push(n as u8),
                n if n < 0x100 => out.extend([0x81, n as u8]),
                n => out.extend([0x82, (n >> 8) as u8, n as u8]),
            }
            out.extend_from_slice(body);
            out
        }
        let outer = crate::der::one(REVOKING, 0x30).unwrap().children().unwrap();
        let fields = crate::der::one(outer[0].full, 0x30)
            .unwrap()
            .children()
            .unwrap();
        let (wrapper, before) = fields.split_last().unwrap();
        assert_eq!(wrapper.tag, 0xa0);
        let extensions = crate::der::one(wrapper.body, 0x30)
            .unwrap()
            .children()
            .unwrap();
        let mut rebuilt = Vec::new();
        for extension in &extensions {
            let parts = extension.children().unwrap();
            // extnID, then an explicit BOOLEAN FALSE, then extnValue.
            let mut body = parts[0].full.to_vec();
            body.extend([0x01, 0x01, 0x00]);
            body.extend(parts[1..].iter().flat_map(|p| p.full.to_vec()));
            rebuilt.extend(tlv(0x30, &body));
        }
        let mut tbs: Vec<u8> = before.iter().flat_map(|f| f.full.to_vec()).collect();
        tbs.extend(tlv(0xa0, &tlv(0x30, &rebuilt)));
        let mut whole = tlv(0x30, &tbs);
        whole.extend(outer[1..].iter().flat_map(|p| p.full.to_vec()));
        let bytes = tlv(0x30, &whole);
        assert_ne!(bytes, REVOKING);

        let crl = LoadedCrl::load(&bytes).unwrap();
        assert_eq!(crl.reading, CrlReading::NotJudged(Unjudged::NotCanonical));
        assert!(!crl.admits());
        // Its report is still that of its own bytes (LIMIT-T044).
        assert_eq!(
            serde_json::to_value(crl.report()).unwrap(),
            serde_json::to_value(CrlReport::parse(&bytes).unwrap()).unwrap()
        );
        // The canonical CRL is judged and revokes; this one does neither, and
        // is reported as malformed (replaceable), as it would be with
        // nextUpdate.
        assert_eq!(
            LoadedCrl::load(REVOKING).unwrap().reading,
            CrlReading::Admitted
        );
        let cert = signer(include_bytes!("../../tests/fixtures/good-pe64.exe"));
        let outcome = evaluated(&cert, true, &[crl]);
        assert_eq!(
            unusable(&outcome),
            (REPLACEABLE, "unsupported_or_malformed".into())
        );
        let Outcome::Missing(Some((_, error))) = &outcome else {
            unreachable!()
        };
        assert_eq!(
            error.message,
            "CRL without nextUpdate does not re-encode to its own bytes, so it cannot be judged"
        );
    }

    #[test]
    fn a_listing_counts_only_on_a_positive_scope_match() {
        // The signer lists http://crl.invalid/sec10-a.crl.
        let listed = signer(include_bytes!("../../tests/fixtures/crl-leaf-crl-dp.exe"));
        let plain = signer(include_bytes!("../../tests/fixtures/good-path-basic.exe"));
        let matching = tbs(include_bytes!(
            "../../tests/fixtures/crl-issuer-idp-match-revoked.crl"
        ));
        let other = tbs(include_bytes!(
            "../../tests/fixtures/crl-issuer-idp-other-revoked.crl"
        ));
        let relative = tbs(include_bytes!(
            "../../tests/fixtures/crl-issuer-idp-relative.crl"
        ));
        let role_only = tbs(include_bytes!(
            "../../tests/fixtures/crl-root-idp-user-certs-revoked.crl"
        ));
        let full = tbs(include_bytes!("../../tests/fixtures/path-issuer.crl"));
        assert!(listing_in_scope(&full, &listed, true));
        assert!(listing_in_scope(&matching, &listed, true));
        assert!(!listing_in_scope(&other, &listed, true));
        // An issuer-relative name expanded is CN=SEC-06 issuer, CN=sec10,
        // which no name of the signer's point is.
        assert!(!listing_in_scope(&relative, &listed, true));
        // A certificate that lists no point is in a partition named after
        // its issuer only (`a_listing_counts_on_every_name_rfc_5280_matches`).
        assert!(!listing_in_scope(&matching, &plain, true));
        // A role-only partition admits its role and nothing else.
        assert!(listing_in_scope(&role_only, &plain, true));
        assert!(!listing_in_scope(&role_only, &plain, false));
    }

    #[test]
    fn a_listing_counts_on_every_name_rfc_5280_matches() {
        // CRL-010: the forms the spec cases run, and the ones they cannot.
        let crl = |bytes: &[u8]| tbs(bytes);
        let relative = crl(include_bytes!(
            "../../tests/fixtures/crl-issuer-idp-relative-revoked.crl"
        ));
        let expanded = crl(include_bytes!(
            "../../tests/fixtures/crl-issuer-idp-relative-expanded-revoked.crl"
        ));
        let issuer_named = crl(include_bytes!(
            "../../tests/fixtures/crl-issuer-idp-issuer-name-revoked.crl"
        ));
        let matching = crl(include_bytes!(
            "../../tests/fixtures/crl-issuer-idp-match-revoked-forms.crl"
        ));
        let dirname = signer(include_bytes!(
            "../../tests/fixtures/crl-leaf-crl-dp-dirname.exe"
        ));
        let relative_point = signer(include_bytes!(
            "../../tests/fixtures/crl-leaf-crl-dp-relative.exe"
        ));
        let plain = signer(include_bytes!("../../tests/fixtures/good-path-basic.exe"));
        for (partition, cert) in [
            (&relative, &dirname),
            (&relative, &relative_point),
            (&expanded, &dirname),
            (&expanded, &relative_point),
            (&issuer_named, &plain),
            // A certificate that lists points is in a partition named after
            // its issuer too (OpenSSL `idp_check_issuer`).
            (&issuer_named, &dirname),
        ] {
            assert!(listing_in_scope(partition, cert, true));
        }
        // The role flags still decide first.
        let mut ca_only = issuer_named.clone();
        let idp = ca_only
            .crl_extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e.extn_id.to_string() == "2.5.29.28")
            .unwrap();
        let mut value = idp.extn_value.as_bytes().to_vec();
        value.extend([0x82, 0x01, 0xff]);
        value[1] += 3;
        idp.extn_value = ::der::asn1::OctetString::new(value).unwrap();
        assert!(!listing_in_scope(&ca_only, &plain, true));
        assert!(listing_in_scope(&ca_only, &plain, false));
        // A point's cRLIssuer: a directoryName naming the CRL's issuer
        // matches, as does a point with only such a cRLIssuer and no name;
        // one naming another issuer, or holding no directoryName, does not.
        let with_points = |points: Vec<u8>| {
            let mut cert = plain.clone();
            cert.tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .push(x509_cert::ext::Extension {
                    extn_id: "2.5.29.31".parse().unwrap(),
                    critical: false,
                    extn_value: ::der::asn1::OctetString::new(points).unwrap(),
                });
            // Read, so that no match below rests on unreadable points
            // failing closed.
            assert!(matches!(
                cert.tbs_certificate
                    .get::<x509_cert::ext::pkix::CrlDistributionPoints>(),
                Ok(Some(_))
            ));
            cert
        };
        let seq = |body: &[u8]| [&[0x30, u8::try_from(body.len()).unwrap()][..], body].concat();
        let ctx =
            |tag: u8, body: &[u8]| [&[tag, u8::try_from(body.len()).unwrap()][..], body].concat();
        let issuer = plain.tbs_certificate.issuer.to_der().unwrap();
        let other = <x509_cert::name::Name as core::str::FromStr>::from_str("CN=SEC-06 upper")
            .unwrap()
            .to_der()
            .unwrap();
        let uri = ctx(0x86, b"http://crl.invalid/sec10-a.crl");
        let named_point = |crl_issuer: Vec<u8>| {
            seq(&seq(
                &[ctx(0xa0, &ctx(0xa0, &uri)), ctx(0xa2, &crl_issuer)].concat()
            ))
        };
        assert!(listing_in_scope(
            &matching,
            &with_points(named_point(ctx(0xa4, &issuer))),
            true
        ));
        // Another issuer first, then this one: any of its directoryNames.
        assert!(listing_in_scope(
            &matching,
            &with_points(named_point(
                [ctx(0xa4, &other), ctx(0xa4, &issuer)].concat()
            )),
            true
        ));
        assert!(!listing_in_scope(
            &matching,
            &with_points(named_point(ctx(0xa4, &other))),
            true
        ));
        assert!(!listing_in_scope(
            &matching,
            &with_points(named_point(ctx(0x86, b"http://crl.invalid/sec10-a.crl"))),
            true
        ));
        assert!(listing_in_scope(
            &matching,
            &with_points(seq(&seq(&ctx(0xa2, &ctx(0xa4, &issuer))))),
            true
        ));
        // An issuer-relative point under a cRLIssuer expands under it: CN=sec10
        // under the issuer is the expanded partition's name, under another
        // issuer it is not (that point is not this CRL's in any case).
        let rdn = [0x31, 0x0e, 0x30, 0x0c, 6, 3, 0x55, 4, 3, 0x0c, 5]
            .iter()
            .copied()
            .chain(*b"sec10")
            .collect::<Vec<u8>>();
        let relative_under = |crl_issuer: &[u8]| {
            with_points(seq(&seq(&[
                ctx(0xa0, &ctx(0xa1, &rdn[2..])),
                ctx(0xa2, &ctx(0xa4, crl_issuer)),
            ]
            .concat())))
        };
        assert!(listing_in_scope(&expanded, &relative_under(&issuer), true));
        assert!(!listing_in_scope(&expanded, &relative_under(&other), true));
        // An issuerAltName that does not decode here fails closed: the
        // issuer's own name still matches, and any other named partition's
        // listing counts, as a match with an entry cannot be ruled out; it
        // never decides on it.
        let mut broken_alt = plain.clone();
        broken_alt
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(x509_cert::ext::Extension {
                extn_id: "2.5.29.18".parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(vec![0x04, 0x00]).unwrap(),
            });
        assert!(listing_in_scope(&issuer_named, &broken_alt, true));
        assert!(listing_in_scope(&matching, &broken_alt, true));
        assert_eq!(authority_for(&issuer_named, &broken_alt, true), Some(true));
        assert_eq!(authority_for(&matching, &broken_alt, true), Some(false));
    }

    #[test]
    fn a_partition_decides_on_a_plain_point_or_the_issuer_name() {
        // CRL-010 and CRL-009 (owner, CRL-T126).
        let fixture = |name: &str| {
            std::fs::read(alloc::format!(
                "{}/../tests/fixtures/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        };
        let crl = |name: &str| tbs(&fixture(name));
        let cert = |name: &str| signer(&fixture(name));
        let decides =
            |partition: &str, signer: &str| authority_for(&crl(partition), &cert(signer), true);
        for (partition, signer) in [
            ("crl-issuer-idp-dns.crl", "crl-leaf-crl-dp-dns.exe"),
            (
                "crl-issuer-idp-relative-expanded.crl",
                "crl-leaf-crl-dp-dirname.exe",
            ),
            (
                "crl-issuer-idp-relative-expanded.crl",
                "crl-leaf-crl-dp-relative.exe",
            ),
            ("crl-issuer-idp-issuer-name.crl", "good-path-basic.exe"),
            ("crl-issuer-idp-issuer-name.crl", "crl-leaf-crl-dp.exe"),
            ("crl-issuer-idp-issuer-alt.crl", "crl-leaf-issuer-alt.exe"),
        ] {
            assert_eq!(
                decides(partition, signer),
                Some(true),
                "{partition} {signer}"
            );
        }
        // A point with reasons or a cRLIssuer, even one naming this CRL's
        // issuer, never makes its partition decide; nor does another point,
        // nor an issuerAltName partition for a certificate without one.
        for (partition, signer) in [
            ("crl-issuer-idp-match.crl", "crl-leaf-crl-dp-reasons.exe"),
            ("crl-issuer-idp-match.crl", "crl-leaf-crl-dp-crl-issuer.exe"),
            (
                "crl-issuer-idp-match.crl",
                "crl-leaf-crl-dp-crl-issuer-self.exe",
            ),
            ("crl-issuer-idp-other.crl", "crl-leaf-crl-dp.exe"),
            ("crl-issuer-idp-issuer-alt.crl", "good-path-basic.exe"),
        ] {
            assert_eq!(
                decides(partition, signer),
                Some(false),
                "{partition} {signer}"
            );
        }
        // An issuer-relative partition the reader rejects has no scope here.
        assert_eq!(
            decides(
                "crl-issuer-idp-relative.crl",
                "crl-leaf-crl-dp-relative.exe"
            ),
            None
        );
        assert_eq!(
            decides("crl-issuer-idp-relative.crl", "good-path-basic.exe"),
            None
        );
    }

    #[test]
    fn a_matched_point_keeps_the_issuer_name_from_deciding() {
        // CRL-010, CRL-009 (CRL-T126 review): a point that matches the
        // partition with reasons limits what it covers, so the issuer or
        // issuerAltName point RFC 5280 6.3.3 assumes, which is only for a
        // CRL no point names, does not make it decide (OpenSSL reaches
        // `idp_check_issuer` only when no point matched). Its listing counts.
        let issuer_named = tbs(include_bytes!(
            "../../tests/fixtures/crl-issuer-idp-issuer-name.crl"
        ));
        let reasons_point = signer(include_bytes!(
            "../../tests/fixtures/crl-leaf-crl-dp-issuer-name-reasons.exe"
        ));
        assert_eq!(
            authority_for(&issuer_named, &reasons_point, true),
            Some(false)
        );
        assert!(listing_in_scope(&issuer_named, &reasons_point, true));
        // The issuerAltName signer with a point naming its issuerAltName URI
        // with reasons.
        let alt_named = tbs(include_bytes!(
            "../../tests/fixtures/crl-issuer-idp-issuer-alt.crl"
        ));
        let alt = signer(include_bytes!(
            "../../tests/fixtures/crl-leaf-issuer-alt.exe"
        ));
        assert_eq!(authority_for(&alt_named, &alt, true), Some(true));
        let seq = |body: &[u8]| [&[0x30, u8::try_from(body.len()).unwrap()][..], body].concat();
        let ctx =
            |tag: u8, body: &[u8]| [&[tag, u8::try_from(body.len()).unwrap()][..], body].concat();
        let uri = ctx(0x86, b"http://crl.invalid/sec10-issuer-alt.crl");
        let points = seq(&seq(&[
            ctx(0xa0, &ctx(0xa0, &uri)),
            alloc::vec![0x81, 2, 6, 0x40],
        ]
        .concat()));
        let mut with_reasons = alt.clone();
        with_reasons
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(x509_cert::ext::Extension {
                extn_id: "2.5.29.31".parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(points).unwrap(),
            });
        assert!(matches!(
            with_reasons
                .tbs_certificate
                .get::<x509_cert::ext::pkix::CrlDistributionPoints>(),
            Ok(Some(_))
        ));
        assert_eq!(authority_for(&alt_named, &with_reasons, true), Some(false));
        assert!(listing_in_scope(&alt_named, &with_reasons, true));
    }

    #[test]
    fn an_issuer_alt_name_x509_cert_cannot_read_fails_closed() {
        // CRL-T126 review, round 2: an issuerAltName holding an x400Address,
        // which x509-cert does not read and OpenSSL does, beside the URI the
        // issuerAltName partition names. The signer lists another point.
        let alt_named = tbs(include_bytes!(
            "../../tests/fixtures/crl-issuer-idp-issuer-alt-revoked.crl"
        ));
        let mut cert = signer(include_bytes!(
            "../../tests/fixtures/crl-leaf-issuer-alt.exe"
        ));
        let ctx =
            |tag: u8, body: &[u8]| [&[tag, u8::try_from(body.len()).unwrap()][..], body].concat();
        let uri = ctx(0x86, b"http://crl.invalid/sec10-issuer-alt.crl");
        let alternatives = ctx(0x30, &[ctx(0xa3, &ctx(0x30, &[])), uri].concat());
        let other = ctx(0x86, b"http://crl.invalid/sec10-b.crl");
        let points = ctx(0x30, &ctx(0x30, &ctx(0xa0, &ctx(0xa0, &other))));
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions
            .iter_mut()
            .find(|e| e.extn_id.to_string() == "2.5.29.18")
            .unwrap()
            .extn_value = ::der::asn1::OctetString::new(alternatives).unwrap();
        extensions.push(x509_cert::ext::Extension {
            extn_id: "2.5.29.31".parse().unwrap(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(points).unwrap(),
        });
        assert!(
            cert.tbs_certificate
                .get::<x509_cert::ext::pkix::IssuerAltName>()
                .is_err()
        );
        assert!(matches!(
            cert.tbs_certificate
                .get::<x509_cert::ext::pkix::CrlDistributionPoints>(),
            Ok(Some(_))
        ));
        assert!(listing_in_scope(&alt_named, &cert, true));
        assert_eq!(authority_for(&alt_named, &cert, true), Some(false));
    }

    #[test]
    fn a_partition_naming_the_issuer_in_a_private_tag_does_not_cover() {
        // CRL-T126 review, round 2: the issuer's commonName as UCS-4 bytes
        // under the tag that stands for a UniversalString once a name is read
        // (0xdc), in the partition's own name: not the issuer's.
        let partition = tbs(include_bytes!(
            "../../tests/fixtures/crl-issuer-idp-issuer-name-private.crl"
        ));
        let plain = signer(include_bytes!("../../tests/fixtures/good-path-basic.exe"));
        assert!(!listing_in_scope(&partition, &plain, true));
        assert_eq!(authority_for(&partition, &plain, true), Some(false));
    }

    #[test]
    fn a_name_that_could_not_be_encoded_matches_nothing() {
        // CRL-T126 review, round 5: names that failed to encode are held as
        // no bytes; two of them must not match each other.
        let failed = || PointName::Directory(CanonicalName::new(Vec::new()));
        assert!(!failed().matches(&failed()));
        let kept = || ScopeNames::from_iter([failed()]);
        assert!(!kept().meets(&kept()) && !kept().names(&CanonicalName::new(Vec::new())));
        let issuer = signer(include_bytes!("../../tests/fixtures/good-path-basic.exe"))
            .tbs_certificate
            .issuer;
        assert!(!failed().matches(&PointName::Directory(read_name(&issuer))));
        assert!(
            PointName::Directory(read_name(&issuer))
                .matches(&PointName::Directory(read_name(&issuer)))
        );
    }

    #[test]
    fn a_universal_string_issuer_matches_its_scope_names() {
        // CRL-T126 review: the signer's issuer holds a UniversalString, kept
        // as a placeholder once decoded (PATH-034); the CRL's issuer spells
        // the same name in UTF8String. They match as `evaluate_crls` matches
        // a CRL to the certificate, and so as a scope name.
        let crl = tbs(include_bytes!("../../tests/fixtures/good-intermediate.crl"));
        let universal = DecodedCertificate::from_certificate(signer(include_bytes!(
            "../../tests/fixtures/good-universal-names.exe"
        )));
        assert!(
            CanonicalName::new(crate::universal_string::name_der(&crl.issuer).unwrap()).matches(
                &CanonicalName::new(
                    crate::universal_string::name_der(&universal.tbs_certificate.issuer).unwrap()
                )
            )
        );
        assert_ne!(
            crl.issuer.to_der().unwrap(),
            universal.tbs_certificate.issuer.to_der().unwrap()
        );
        let scope = ScopeNames::from_iter([PointName::Directory(read_name(&crl.issuer))]);
        assert_eq!(listed_points::names_issuer(&scope, &universal), Some(true));
        assert!(read_name(&crl.issuer).matches(&read_name(&universal.tbs_certificate.issuer)));
        // The same name in an extension, its value tagged as the placeholder
        // (0xdc, PRIVATE 28), was never read as a UniversalString: it is not
        // the issuer's name (round 2 of the CRL-T126 review).
        let mut placeholder = universal.tbs_certificate.issuer.to_der().unwrap();
        assert!(placeholder.contains(&0xdc));
        let restored =
            crate::universal_string::name_der(&universal.tbs_certificate.issuer).unwrap();
        assert_ne!(placeholder, restored);
        let as_extension_name =
            <x509_cert::name::Name as ::der::Decode>::from_der(&placeholder).unwrap();
        let scope = ScopeNames::from_iter([PointName::Directory(comparable(&as_extension_name))]);
        assert_eq!(listed_points::names_issuer(&scope, &universal), Some(false));
        placeholder.clear();
    }

    #[test]
    fn unreadable_certificate_points_never_discard_a_partition() {
        // One name x509-cert cannot decode fails the whole extension: the
        // match is unknown, so the partition is neither set aside as out of
        // scope nor are its listings dropped.
        let mut cert = signer(include_bytes!("../../tests/fixtures/crl-leaf-crl-dp.exe"));
        cert.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|e| e.extn_id.to_string() == "2.5.29.31")
            .unwrap()
            .extn_value = ::der::asn1::OctetString::new(vec![0x04, 0x00]).unwrap();
        let matching = tbs(include_bytes!(
            "../../tests/fixtures/crl-issuer-idp-match-revoked.crl"
        ));
        assert_eq!(authority_for(&matching, &cert, true), None);
        assert!(listing_in_scope(&matching, &cert, true));
    }

    #[test]
    fn a_crl_algorithm_identifier_the_adapter_rejects_is_unsupported() {
        let good = include_bytes!("../../tests/fixtures/good.crl");
        assert!(LoadedCrl::load(good).unwrap().algorithm_accepted);
        // The same ECDSA OID with NULL parameters, inner and outer: webpki's
        // adapter matches the whole identifier and rejects it, so it must
        // not be ranked as a verifiable CRL.
        let mut crl = CertificateList::from_der(good).unwrap();
        let null = ::der::Any::from_der(&[0x05, 0x00]).unwrap();
        crl.signature_algorithm.parameters = Some(null.clone());
        crl.tbs_cert_list.signature.parameters = Some(null);
        let loaded = LoadedCrl::load(&crl.to_der().unwrap()).unwrap();
        assert!(!loaded.algorithm_accepted);
    }

    #[test]
    fn a_crl_signature_that_is_not_whole_octets_is_invalid_not_unsupported() {
        let crl = LoadedCrl::load(include_bytes!("../../tests/fixtures/good.crl")).unwrap();
        let spki = Certificate::from_der(include_bytes!("../../tests/fixtures/root.der"))
            .unwrap()
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap();
        let digest = &mut |hash: crate::crypto::Hash| hash.digest(&crl.signed);
        assert_eq!(
            signed_by(&spki, &crl.algorithm, &crl.signature, digest),
            Some(true)
        );
        let bits = ::der::asn1::BitString::new(3, crl.signature.raw_bytes()).unwrap();
        assert_eq!(signed_by(&spki, &crl.algorithm, &bits, digest), Some(false));
    }

    #[test]
    fn crl_indices_become_reports_only_in_the_returned_error() {
        let crls = [LoadedCrl::load(include_bytes!("../../tests/fixtures/good.crl")).unwrap()];
        let inner = revocation_error("a", ErrorCode::CrlExpired, "x").detail(CRL_INDEX, 0);
        let mut error = revocation_error("a", ErrorCode::RevocationUnknown, "y")
            .detail(CRL_INDEX, 0)
            .detail("unusable_crl", inner);
        report_crls(&mut error, &crls);
        assert!(!error.details.contains_key(CRL_INDEX));
        assert!(error.details["crl"]["sha256"].is_string());
        let nested = &error.details["unusable_crl"]["details"];
        assert!(nested.get(CRL_INDEX).is_none());
        assert!(nested["crl"]["sha256"].is_string());
    }

    #[test]
    fn a_crl_report_that_does_not_serialize_is_recorded_as_a_marker() {
        // LIB-T025: a report whose serialization fails is no absent report:
        // `crl` holds the `serialization_error` marker, here and in the
        // unusable CRL's details, never nothing and never `null`.
        struct Fails;
        impl serde::Serialize for Fails {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("refused"))
            }
        }
        let crls = [LoadedCrl::load(include_bytes!("../../tests/fixtures/good.crl")).unwrap()];
        let inner = revocation_error("a", ErrorCode::CrlExpired, "x").detail(CRL_INDEX, 0);
        let mut error = revocation_error("a", ErrorCode::RevocationUnknown, "y")
            .detail(CRL_INDEX, 0)
            .detail("unusable_crl", inner);
        report_crls_with(&mut error, &crls, |_| Fails);
        let marker = serde_json::json!({"serialization_error": "refused"});
        assert!(!error.details.contains_key(CRL_INDEX));
        assert_eq!(error.details.get("crl"), Some(&marker));
        let nested = &error.details["unusable_crl"]["details"];
        assert!(nested.get(CRL_INDEX).is_none(), "{nested}");
        assert_eq!(nested.get("crl"), Some(&marker));
    }

    #[test]
    fn a_crl_index_with_no_report_leaves_crl_out() {
        // LIB-T012: an index no loaded CRL answers writes no `crl: null`.
        let crls = [LoadedCrl::load(include_bytes!("../../tests/fixtures/good.crl")).unwrap()];
        let inner = revocation_error("a", ErrorCode::CrlExpired, "x").detail(CRL_INDEX, 7);
        let mut error = revocation_error("a", ErrorCode::RevocationUnknown, "y")
            .detail(CRL_INDEX, 7)
            .detail("unusable_crl", inner);
        report_crls(&mut error, &crls);
        assert!(!error.details.contains_key(CRL_INDEX));
        assert!(!error.details.contains_key("crl"), "{:?}", error.details);
        let nested = &error.details["unusable_crl"]["details"];
        assert!(nested.get(CRL_INDEX).is_none());
        assert!(nested.get("crl").is_none(), "{nested}");
        // An index that is no number. (A loaded CRL always reports: its
        // report is made from its loaded form and cannot fail.)
        for (crls, index) in [
            (
                vec![LoadedCrl::load(include_bytes!("../../tests/fixtures/good.crl")).unwrap()],
                serde_json::json!("0"),
            ),
            // Past the end, and on a 32-bit target past `usize`: it must not
            // wrap round to the first CRL.
            (
                vec![LoadedCrl::load(include_bytes!("../../tests/fixtures/good.crl")).unwrap()],
                serde_json::json!(1u64 << 32),
            ),
        ] {
            let inner =
                revocation_error("a", ErrorCode::CrlExpired, "x").detail(CRL_INDEX, index.clone());
            let mut error = revocation_error("a", ErrorCode::RevocationUnknown, "y")
                .detail(CRL_INDEX, index)
                .detail("unusable_crl", inner);
            report_crls(&mut error, &crls);
            assert!(!error.details.contains_key(CRL_INDEX));
            assert!(!error.details.contains_key("crl"), "{:?}", error.details);
            let nested = &error.details["unusable_crl"]["details"];
            assert!(nested.get(CRL_INDEX).is_none(), "{nested}");
            assert!(nested.get("crl").is_none(), "{nested}");
        }
    }

    #[test]
    fn a_path_needing_only_a_fresh_crl_is_completable() {
        // An expired CRL on the path that otherwise verifies: retrieval can
        // refresh it, so it is reported ahead of another path's error.
        let error =
            completable_path(&[on_path(0, "a", failed(EXPIRED, ErrorCode::CrlExpired))]).unwrap();
        assert_eq!(error.code, ErrorCode::CrlExpired);
        assert!(error.details.contains_key("certificates_with_expired_crl"));
        // A CRL that cannot be replaced is not something a source fixes.
        assert!(
            completable_path(&[on_path(0, "a", failed(UNUSABLE, ErrorCode::InvalidCrl))]).is_none()
        );
        // Nor is a path that fails other path checks.
        let mut blocked = on_path(0, "a", failed(EXPIRED, ErrorCode::CrlExpired));
        blocked.path_viable = false;
        assert!(completable_path(&[blocked]).is_none());
    }

    #[test]
    fn only_a_differing_key_identifier_sets_a_failed_crl_aside() {
        let named = vec![1u8, 2];
        let issuer = |key_id: Option<Vec<u8>>, others: Vec<Vec<u8>>| IssuerKey {
            spki: Vec::new(),
            key_id,
            certificates: Vec::new(),
            other_key_ids: others,
            undisprovable: false,
            crl_sign: true,
            key_usage_malformed: None,
            key_usage_omits: false,
        };
        assert!(names_another_key(
            Some(&named),
            &issuer(Some(vec![3]), vec![])
        ));
        assert!(!names_another_key(
            Some(&named),
            &issuer(Some(vec![1, 2]), vec![])
        ));
        // An issuer without a subjectKeyIdentifier cannot disprove the match.
        assert!(!names_another_key(Some(&named), &issuer(None, vec![])));
        assert!(!names_another_key(None, &issuer(Some(vec![3]), vec![])));
        assert!(!names_another_key(None, &issuer(None, vec![])));
        // Another configured root with the same key may carry the identifier
        // the CRL names.
        let same_key = issuer(Some(vec![3]), vec![vec![1, 2]]);
        assert!(!names_another_key(Some(&named), &same_key));
        assert!(same_key.names(&[3]) && same_key.names(&[1, 2]) && !same_key.names(&[9]));
        // One same-key root with no identifier: a different one cannot be
        // disproved, but the identifiers that are known still match.
        let mut partial = issuer(Some(vec![3]), vec![vec![1, 2]]);
        partial.undisprovable = true;
        assert!(!names_another_key(Some(&vec![9]), &partial));
        assert!(partial.names(&[1, 2]));
        // The first root has no identifier but a later one does.
        let mut first_bare = issuer(None, vec![vec![1, 2]]);
        first_bare.undisprovable = true;
        assert!(first_bare.names(&[1, 2]));
        // Either order of a bare root and one with an identifier gives the
        // same answer: a CRL naming a different key is not disproved.
        assert!(!names_another_key(Some(&vec![9]), &first_bare));
        let mut bare_later = issuer(Some(vec![1, 2]), vec![]);
        bare_later.undisprovable = true;
        assert!(!names_another_key(Some(&vec![9]), &bare_later));
        assert!(bare_later.names(&[1, 2]));
    }

    #[test]
    fn a_failed_crl_naming_another_certificate_by_issuer_and_serial_is_set_aside() {
        use core::str::FromStr;
        use x509_cert::name::Name;
        let name = |text: &str| CanonicalName::new(Name::from_str(text).unwrap().to_der().unwrap());
        let issuer = IssuerKey {
            spki: Vec::new(),
            key_id: Some(vec![1]),
            certificates: vec![CertificateName {
                issuer: name("CN=Root").into(),
                serial: vec![1],
            }],
            other_key_ids: Vec::new(),
            undisprovable: false,
            crl_sign: true,
            key_usage_malformed: None,
            key_usage_omits: false,
        };
        let names = |issuer: Option<CanonicalName>, serial: Option<Vec<u8>>| AuthorityCert {
            issuers: issuer.into_iter().collect(),
            serial,
        };
        let another = |named: &AuthorityCert, key: Option<&Vec<u8>>| {
            names_another_certificate(key, Some(named), &issuer)
        };
        // The certificate itself, the name compared as in CRL-041: not another's.
        assert!(!another(&names(Some(name("CN=Root")), Some(vec![1])), None));
        assert!(!another(&names(Some(name("CN=root")), Some(vec![1])), None));
        // Another serial or another issuer name is.
        assert!(another(&names(Some(name("CN=Root")), Some(vec![2])), None));
        assert!(another(&names(Some(name("CN=Other")), Some(vec![1])), None));
        // With several issuer names, any one may be the issuer's.
        let several = AuthorityCert {
            issuers: [name("CN=Other"), name("CN=Root")].into_iter().collect(),
            serial: Some(vec![1]),
        };
        assert!(!another(&several, None));
        // Only one of the two fields, which RFC 5280 forbids, names nothing.
        assert!(!another(&names(None, Some(vec![2])), None));
        assert!(!another(&names(Some(name("CN=Other")), None), None));
        // Nothing named, or a key identifier named, is judged elsewhere.
        assert!(!another(&names(None, None), None));
        assert!(!another(&names(None, Some(vec![2])), Some(&vec![9])));
        assert!(!names_another_certificate(None, None, &issuer));
        // A configured root that is the same anchor may be the one named.
        let mut same_anchor = issuer.clone();
        same_anchor.certificates.push(CertificateName {
            issuer: name("CN=Root").into(),
            serial: vec![2],
        });
        assert!(!names_another_certificate(
            None,
            Some(&names(Some(name("CN=Root")), Some(vec![2]))),
            &same_anchor
        ));
        assert!(names_another_certificate(
            None,
            Some(&names(Some(name("CN=Root")), Some(vec![3]))),
            &same_anchor
        ));
    }
}

/// PATH-027 and PATH-029: how a path's certificates are handed to policy
/// processing, and what one search's paths spend of its step cap.
#[cfg(test)]
mod path_policies {
    use super::*;

    /// A certificate is self-issued only when both names encode and are the
    /// same name as OpenSSL compares names (PATH-037): ASCII case, white
    /// space and the string type do not tell two names apart, a non-ASCII
    /// letter's case does.
    #[test]
    fn names_that_do_not_encode_are_not_the_same() {
        let ok = |v: &[u8]| Ok::<_, ()>(v.to_vec());
        let cn = |tag: u8, text: &str| {
            let value = [&[tag, text.len() as u8][..], text.as_bytes()].concat();
            let attribute = [&[0x06, 0x03, 0x55, 0x04, 0x03][..], &value].concat();
            let attribute = [&[0x30, attribute.len() as u8][..], &attribute].concat();
            let rdn = [&[0x31, attribute.len() as u8][..], &attribute].concat();
            [&[0x30, rdn.len() as u8][..], &rdn].concat()
        };
        assert!(super::same_name(ok(&[1]), ok(&[1])));
        assert!(!super::same_name(ok(&[1]), ok(&[2])));
        assert!(!super::same_name(Err(()), Err(())));
        assert!(!super::same_name(ok(&[1]), Err(())));
        let utf8 = cn(0x0c, "rssig CA");
        assert!(super::same_name(ok(&utf8), ok(&cn(0x13, "RSSIG  ca "))));
        assert!(!super::same_name(ok(&utf8), ok(&cn(0x0c, "rssig CB"))));
        assert!(!super::same_name(
            ok(&cn(0x0c, "zoë")),
            ok(&cn(0x0c, "ZOË"))
        ));
    }

    /// CRL-T035: CRL-008 takes two certificates' issuers as one name
    /// whenever CRL-041 could match one CRL to both, which includes every
    /// pair the path builder links (PATH-037): ASCII case and white space; a
    /// non-ASCII letter's case (CRL-T127) or another text is another name.
    #[test]
    fn crl_008_compares_issuer_names_as_crl_041_matches_them() {
        let cn = |text: &str| {
            let value = [&[0x0c, text.len() as u8][..], text.as_bytes()].concat();
            let attribute = [&[0x06, 0x03, 0x55, 0x04, 0x03][..], &value].concat();
            let attribute = [&[0x30, attribute.len() as u8][..], &attribute].concat();
            let rdn = [&[0x31, attribute.len() as u8][..], &attribute].concat();
            [&[0x30, rdn.len() as u8][..], &rdn].concat()
        };
        let chosen = |index: usize, key: u8, issuer: &str| ChosenCrl {
            index,
            names_issuer: false,
            issuer_spki: alloc::vec![key],
            issuer_name: CanonicalName::new(cn(issuer)),
        };
        for (first, second, one_name) in [
            ("Zoë CA", "Zoë CA", true),
            ("rssig CA", "RSSIG  ca", true),
            // A non-ASCII letter's case is another name (CRL-T127).
            ("Zoë CA", "ZOË CA", false),
            ("Zoë CA", "ZOë ca", true),
            ("rssig CA", "rssig CB", false),
        ] {
            let path = [chosen(0, 1, first), chosen(1, 2, second)];
            assert_eq!(ambiguous_issuer_keys(&path), one_name, "{first} {second}");
        }
    }

    /// PATH-037: `policy_cert` takes a certificate whose subject and issuer
    /// differ only in ASCII case as self-issued (as OpenSSL sets
    /// `EXFLAG_SI`), and one that differs in its text as not, so a self-issued
    /// CA spelled so keeps RFC 5280 section 6.1.4 (h)'s exemption.
    #[test]
    fn a_certificate_whose_names_differ_only_in_ascii_case_is_self_issued() {
        use core::str::FromStr;
        let der = std::fs::read(alloc::format!(
            "{}/../tests/fixtures/root.der",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let mut cert = crate::oid::certificate_from_der(&der).unwrap();
        let self_issued_as = |cert: &Certificate| {
            policy_cert(&DecodedCertificate::from_certificate(cert.clone())).self_issued
        };
        assert!(self_issued_as(&cert));
        let subject = cert.tbs_certificate.subject.to_string();
        for (issuer, self_issued) in [
            (subject.to_uppercase(), true),
            (alloc::format!("{subject}x"), false),
        ] {
            cert.tbs_certificate.issuer = x509_cert::name::Name::from_str(&issuer).unwrap();
            assert_ne!(cert.tbs_certificate.issuer, cert.tbs_certificate.subject);
            assert_eq!(self_issued_as(&cert), self_issued, "{issuer}");
        }
    }

    /// PATH-028 (PATH-T042): a policy extension the tree finds malformed,
    /// here a certificatePolicies that names a policy twice, always names
    /// its certificate, so the path's rejection is that certificate's
    /// extension defect and its message names the rule broken; the
    /// `Malformed` arm of `policy_error`, which has no extension value to
    /// judge, is reached by no path while this holds.
    #[test]
    fn a_malformed_policy_extension_is_rejected_as_its_certificates_defect() {
        let der = |name: &str| {
            let path = alloc::format!("{}/../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
            DecodedCertificate::decode(&std::fs::read(&path).unwrap()).unwrap()
        };
        for (path, at) in [
            (vec![der("path-policy-leaf-repeated-policy.der")], 0),
            (
                vec![
                    der("path-policy-leaf-two-policies.der"),
                    der("path-policy-repeated-policy-ca.der"),
                ],
                1,
            ),
        ] {
            let (failure, named) = path_policy_failure(
                &path,
                &PolicyInputs::RSSIG,
                &core::cell::Cell::new(0),
                &Budget::default(),
            )
            .unwrap();
            assert!(matches!(failure, PolicyFailure::Malformed { .. }));
            assert_eq!(named, Some(at));
            let PathRejection::ExtensionDefect(cert, defect) =
                policy_rejection(&path, failure, named)
            else {
                panic!("a malformed policy extension is not an extension defect");
            };
            let error = extension_defect_error(&cert, defect);
            assert_eq!(
                error.message,
                "certificate extension 2.5.29.32 names a policy twice"
            );
            assert_eq!(error.details["reason"], "malformed_extension");
        }
    }

    /// PATH-028: the words of the tree's Malformed failure are those of the
    /// extension it names, whatever defect another policy extension before
    /// it in the certificate has: here an empty policyConstraints written
    /// before a certificatePolicies that names a policy twice, which the
    /// tree reads first.
    #[test]
    fn a_malformed_policy_failure_is_worded_by_the_extension_it_names() {
        let path = alloc::format!(
            "{}/../tests/fixtures/path-policy-repeated-policy-ca.der",
            env!("CARGO_MANIFEST_DIR")
        );
        let mut cert: Certificate =
            (*DecodedCertificate::decode(&std::fs::read(&path).unwrap()).unwrap()).clone();
        cert.tbs_certificate.extensions.as_mut().unwrap().insert(
            0,
            x509_cert::ext::Extension {
                extn_id: "2.5.29.36".parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new([0x30, 0x00]).unwrap(),
            },
        );
        let path = [DecodedCertificate::from_certificate(cert)];
        let failure = PolicyFailure::Malformed {
            index: 0,
            extension: policy::PolicyExtension::CertificatePolicies,
        };
        let PathRejection::ExtensionDefect(cert, defect) =
            policy_rejection(&path, failure, Some(0))
        else {
            panic!("a malformed policy extension is not an extension defect");
        };
        assert_eq!(
            extension_defect_error(&cert, defect).message,
            "certificate extension 2.5.29.32 names a policy twice"
        );
    }

    /// PATH-029: the policy steps of every candidate path one search checks
    /// add up in the search's count, which `PathEvaluator::check` hands each
    /// path; once they would pass `MAX_POLICY_VISITS`, a path that passes on
    /// its own fails `TreeTooLarge`, so the work a search can make rssig do
    /// is bounded whatever the number of candidates it offers.
    #[test]
    fn the_paths_of_one_search_share_the_policy_step_cap() {
        let der = |name: &str| {
            let path = alloc::format!("{}/../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
            DecodedCertificate::decode(&std::fs::read(&path).unwrap()).unwrap()
        };
        // 998 mappings: the largest tree the node cap admits.
        let path = [
            der("path-policy-node-cap-leaf.der"),
            der("path-policy-node-cap-ca.der"),
        ];
        let check = |steps: &core::cell::Cell<usize>| {
            path_check_failure(
                &path,
                None,
                None,
                &PolicyInputs::RSSIG,
                steps,
                &Budget::default(),
            )
            .unwrap()
        };
        let steps = core::cell::Cell::new(0);
        assert!(check(&steps).is_none());
        let one = steps.get();
        assert!(one > 0);
        let fit = policy::MAX_POLICY_VISITS / one;
        for _ in 1..fit {
            assert!(check(&steps).is_none());
        }
        assert_eq!(steps.get(), fit * one);
        assert!(matches!(
            check(&steps),
            Some(PathCheckFailure::Policy(PolicyFailure::TreeTooLarge, None))
        ));
        // A fresh search starts again from nothing.
        assert!(check(&core::cell::Cell::new(0)).is_none());
    }

    /// LIMIT-001: each allowance is the number of searches a verification
    /// may make times one search's own limit, so searches within their own
    /// limits never exhaust it, and a change to one without the other fails.
    #[test]
    fn the_allowances_are_the_searches_worth_of_each_own_limit() {
        let budget = Budget::default();
        let searches = budget.path_searches.limit();
        assert_eq!(searches, 64);
        assert_eq!(
            budget.path_work.limit(),
            searches * rssig_path::MAX_PATH_BUILD_CALLS
        );
        assert_eq!(
            budget.name_constraint_comparisons.limit(),
            searches * rssig_path::MAX_NAME_CONSTRAINT_COMPARISONS
        );
        assert_eq!(
            budget.policy_steps.limit(),
            searches * policy::MAX_POLICY_VISITS
        );
    }

    /// LIMIT-T015: the steps a policy tree takes are charged to the
    /// verification's `policy_steps` as they are taken, besides the search's
    /// own count (PATH-029); a batch the budget refuses fails the path as the
    /// cap does, and the counter keeps the refusal for the verification to
    /// report.
    #[test]
    fn policy_steps_are_charged_to_the_budget() {
        let der = |name: &str| {
            let path = alloc::format!("{}/../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
            DecodedCertificate::decode(&std::fs::read(&path).unwrap()).unwrap()
        };
        let path = [
            der("path-policy-node-cap-leaf.der"),
            der("path-policy-node-cap-ca.der"),
        ];
        let run = |budget: &Budget| {
            let steps = core::cell::Cell::new(0);
            let failure =
                path_check_failure(&path, None, None, &PolicyInputs::RSSIG, &steps, budget)
                    .unwrap();
            (failure, steps.get())
        };
        let budget = Budget::default();
        let (failure, taken) = run(&budget);
        assert!(failure.is_none());
        assert!(taken > 1);
        assert_eq!(budget.policy_steps.used(), taken);
        assert!(!budget.policy_steps.refused());
        // A budget one step short refuses the tree its last step.
        let short = Budget {
            policy_steps: crate::verify::budget::Counter::new("policy_steps", taken - 1),
            ..Budget::default()
        };
        let (failure, _) = run(&short);
        assert!(matches!(
            failure,
            Some(PathCheckFailure::Policy(PolicyFailure::TreeTooLarge, None))
        ));
        assert!(short.policy_steps.refused());
        assert!(short.path_refusals() == [false, false, true]);
        assert_eq!(
            short
                .check_path()
                .unwrap_err()
                .downcast_ref::<VerificationError>()
                .unwrap()
                .details["resource"],
            "policy_steps"
        );
    }
}

/// TIME-005: which certificates are compared with a fractional signing time.
#[cfg(test)]
mod fractional_expiry {
    use super::*;

    /// TIME-005: only the path's anchor is left out of the comparison. An
    /// embedded certificate used as an intermediate is compared even when it
    /// is a copy of a configured root, as when the comparison ran on the
    /// selected chain.
    #[test]
    fn the_signer_and_every_intermediate_are_compared_with_the_fraction() {
        let root =
            DecodedCertificate::decode(include_bytes!("../../tests/fixtures/root.der")).unwrap();
        let pe = crate::parse::Pe::parse(include_bytes!(
            "../../tests/fixtures/time-root-not-after-fraction.exe"
        ))
        .unwrap();
        let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
        let leaf = DecodedCertificate::decode(sd.certificate_choices()[0].as_der()).unwrap();
        let at = not_after(&root).as_secs();
        assert!(not_after(&leaf).as_secs() > at);
        let path = [leaf, root];
        assert!(matches!(
            path_check_failure(&path, None, Some(at), &PolicyInputs::RSSIG, &Default::default(), &Budget::default()),
            Ok(Some(PathCheckFailure::ExpiredAtFraction(cert, time)))
                if time == at && cert == &path[1]
        ));
        assert!(matches!(
            path_check_failure(
                &path[..1],
                None,
                Some(at),
                &PolicyInputs::RSSIG,
                &Default::default(),
                &Budget::default()
            ),
            Ok(None)
        ));
        // The signer itself is compared.
        assert!(matches!(
            path_check_failure(&path[1..], None, Some(at), &PolicyInputs::RSSIG, &Default::default(), &Budget::default()),
            Ok(Some(PathCheckFailure::ExpiredAtFraction(cert, _))) if cert == &path[1]
        ));
        // A path whose policies also fail is rejected for its policies, not
        // the fraction: TIME-014 reports the fractional expiry only of a path
        // that passed every other check (PATH-027).
        let signer =
            DecodedCertificate::decode(include_bytes!("../../tests/fixtures/path-leaf.der"))
                .unwrap();
        let requiring = DecodedCertificate::decode(include_bytes!(
            "../../tests/fixtures/path-policy-require-explicit-critical-ca.der"
        ))
        .unwrap();
        let at = not_after(&requiring).as_secs();
        let policies_fail = [signer, requiring];
        assert!(matches!(
            path_check_failure(
                &policies_fail,
                None,
                Some(at),
                &PolicyInputs::RSSIG,
                &Default::default(),
                &Budget::default()
            ),
            Ok(Some(PathCheckFailure::Policy(
                PolicyFailure::NoValidPolicy,
                None
            )))
        ));
        // Without a fraction nothing is compared here; webpki's whole-second
        // check is the only one.
        assert!(matches!(
            path_check_failure(
                &path,
                None,
                None,
                &PolicyInputs::RSSIG,
                &Default::default(),
                &Budget::default()
            ),
            Ok(None)
        ));
    }
}

/// PATH-001 before PATH-013 and PATH-014: a store without a configured root
/// reports `untrusted_root` before the signer's extensions are judged, also
/// for a caller that judges them before `verify` (RDP-T005).
#[cfg(test)]
mod signer_without_roots {
    use super::*;

    #[test]
    fn check_signer_reports_untrusted_root_first() {
        let bytes = include_bytes!("../../tests/fixtures/bad-rdp-malformed-eku.rdp");
        let rdp = crate::parse::Rdp::parse(bytes).unwrap();
        let sd = crate::parse::SignedData::parse(rdp.signature()).unwrap();
        let leaf = DecodedCertificate::decode(sd.certificate_choices()[0].as_der()).unwrap();
        let error = TrustStore::default()
            .check_signer(&leaf, &Budget::default())
            .unwrap_err();
        let error = error.downcast_ref::<VerificationError>().unwrap();
        assert_eq!(error.code, ErrorCode::UntrustedRoot);
        assert_eq!(error.stage, Stage::CertificateChain);
        assert_eq!(error.message, "no trust anchors configured");
    }
}

/// PATH-013: which extensions are judged, and what decodes.
#[cfg(test)]
mod malformed_extensions {
    use super::*;

    #[test]
    fn only_the_extensions_rssig_or_webpki_decode_are_judged() {
        let issuer = include_bytes!("../../tests/fixtures/path-issuer.der");
        let issuer = Certificate::from_der(issuer).unwrap();
        assert_eq!(malformed_extension(&issuer), None);
        let with = |oid: &str, value: &[u8]| {
            let mut cert = issuer.clone();
            let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
            extensions.retain(|e| e.extn_id.to_string() != oid);
            extensions.push(x509_cert::ext::Extension {
                extn_id: oid.parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(value).unwrap(),
            });
            cert
        };
        let malformed = [0x30, 0x02, 0x05, 0x00];
        for oid in [
            "2.5.29.19",
            "2.5.29.15",
            "2.5.29.37",
            "2.5.29.17",
            "2.5.29.30",
            "2.5.29.31",
            "2.5.29.14",
            "2.5.29.35",
            // PATH-028: the policy extensions.
            "2.5.29.32",
            "2.5.29.33",
            "2.5.29.36",
            "2.5.29.54",
        ] {
            assert_eq!(
                malformed_extension(&with(oid, &malformed)),
                Some((oid.parse().unwrap(), policy::DOES_NOT_DECODE)),
                "{oid}"
            );
        }
        // A policy extension that is DER of its type but breaks a rule of RFC
        // 5280 is found by the same read that names the rule (PATH-028).
        let one_policy = [0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x01];
        let twice = [&[0x30, 0x0e][..], &one_policy, &one_policy].concat();
        assert_eq!(
            malformed_extension(&with("2.5.29.32", &twice)),
            Some(("2.5.29.32".parse().unwrap(), "names a policy twice"))
        );
        assert_eq!(
            malformed_extension(&with("2.5.29.36", &[0x30, 0x00])),
            Some(("2.5.29.36".parse().unwrap(), "is an empty SEQUENCE"))
        );
        // PATH-038: a cRLDistributionPoints that decodes but holds a point
        // with neither a distributionPoint nor a cRLIssuer that names
        // something is found by the same read, whichever point it is; a
        // point with either, or an empty fullName, passes.
        let crldp = "2.5.29.31";
        let nameless = Some((crldp.parse().unwrap(), NAMELESS_DISTRIBUTION_POINT));
        let full_name = [0x30, 0x06, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00];
        let crl_issuer = [0x30, 0x04, 0xa2, 0x02, 0x86, 0x00];
        for (points, expected) in [
            (&[0x30, 0x02, 0x30, 0x00][..], nameless),
            (&[0x30, 0x04, 0x30, 0x02, 0xa2, 0x00][..], nameless),
            (
                &[0x30, 0x06, 0x30, 0x04, 0x81, 0x02, 0x06, 0x40][..],
                nameless,
            ),
            (
                &[&[0x30, 0x0c][..], &full_name, &[0x30, 0x02, 0xa2, 0x00]].concat(),
                nameless,
            ),
            (&[&[0x30, 0x08][..], &full_name].concat(), None),
            (&[&[0x30, 0x06][..], &crl_issuer].concat(), None),
            // A name beside an empty cRLIssuer in one point is a name.
            (
                &[
                    0x30, 0x0a, 0x30, 0x08, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00, 0xa2, 0x00,
                ][..],
                None,
            ),
            // A name with an empty reasons is not judged here.
            (
                &[
                    0x30, 0x0b, 0x30, 0x09, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00, 0x81, 0x01, 0x00,
                ][..],
                None,
            ),
            (&[0x30, 0x06, 0x30, 0x04, 0xa0, 0x02, 0xa0, 0x00][..], None),
        ] {
            assert_eq!(
                malformed_extension(&with(crldp, points)),
                expected,
                "{points:02x?}"
            );
        }
        // Critical or not.
        let mut critical = with(crldp, &[0x30, 0x02, 0x30, 0x00]);
        for extension in critical.tbs_certificate.extensions.iter_mut().flatten() {
            if extension.extn_id.to_string() == crldp {
                extension.critical = true;
            }
        }
        assert_eq!(malformed_extension(&critical), nameless);
        assert_eq!(
            extension_defect(&critical),
            nameless.map(|(oid, words)| ExtensionDefect::Malformed(oid, words))
        );
        // An extension neither decodes is PATH-006's, however malformed.
        for oid in ["1.3.6.1.5.5.7.1.1", "1.2.3.4.5"] {
            assert_eq!(malformed_extension(&with(oid, &malformed)), None, "{oid}");
        }
        // Well-formed values of the judged extensions pass.
        let ski = with("2.5.29.14", &[0x04, 0x01, 0x07]);
        let san = with("2.5.29.17", &[0x30, 0x03, 0x82, 0x01, b'a']);
        assert_eq!(malformed_extension(&ski), None);
        assert_eq!(malformed_extension(&san), None);
        // An IA5String holds 7-bit characters only.
        let non_ascii = with("2.5.29.17", &[0x30, 0x03, 0x81, 0x01, 0xe9]);
        assert!(malformed_extension(&non_ascii).is_some());
        // x509-cert bounds what OpenSSL does not (PATH-013, "Not followed"):
        // an authorityCertSerialNumber of 25 octets. A ReasonFlags bit past
        // aACompromise still decodes, as in OpenSSL.
        let mut aki = vec![
            0x30, 0x21, 0xa1, 0x04, 0xa4, 0x02, 0x30, 0x00, 0x82, 0x19, 0x01,
        ];
        aki.extend([0x02; 24]);
        assert!(malformed_extension(&with("2.5.29.35", &aki)).is_some());
        let mut short = vec![
            0x30, 0x0d, 0xa1, 0x04, 0xa4, 0x02, 0x30, 0x00, 0x82, 0x05, 0x01,
        ];
        short.extend([0x02; 4]);
        assert_eq!(malformed_extension(&with("2.5.29.35", &short)), None);
        // Each point names a CRL too, which PATH-038 asks of it.
        let reasons = |last: u8| {
            [
                0x30, 0x0d, 0x30, 0x0b, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00, 0x81, 0x03, 0x07, 0x00,
                last,
            ]
        };
        assert_eq!(
            malformed_extension(&with("2.5.29.31", &reasons(0x80))),
            None
        );
        let past = [
            0x30, 0x0d, 0x30, 0x0b, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00, 0x81, 0x03, 0x06, 0x00,
            0x40,
        ];
        assert_eq!(malformed_extension(&with("2.5.29.31", &past)), None);
        // x509-cert has no x400Address [3] choice, which OpenSSL reads
        // (PATH-T012).
        let x400 = with("2.5.29.17", &[0x30, 0x04, 0xa3, 0x02, 0x30, 0x00]);
        assert!(malformed_extension(&x400).is_some());
    }

    /// PATH-006: a critical extension is judged unless rssig or webpki
    /// processes it on a path, and rssig rejects at least every critical
    /// extension the resolved webpki rejects, so it never accepts one webpki
    /// would not.
    #[test]
    fn only_the_extensions_rssig_or_webpki_process_may_be_critical() {
        let issuer = include_bytes!("../../tests/fixtures/path-issuer.der");
        let issuer = Certificate::from_der(issuer).unwrap();
        assert_eq!(unknown_critical_extension(&issuer), None);
        assert_eq!(extension_defect(&issuer), None);
        // The fixture marks a processed extension critical, so the check
        // above reads the flag.
        assert!(
            issuer
                .tbs_certificate
                .extensions
                .iter()
                .flatten()
                .any(|e| e.critical)
        );
        // A value of the type rssig (PATH-013) or webpki reads it as, where
        // either does (an empty SEQUENCE is an authorityKeyIdentifier; webpki
        // 0.103.17 reads an SCT list as an OCTET STRING), so only the
        // critical flag is judged.
        let with = |oid: &str, critical: bool| {
            let mut cert = issuer.clone();
            let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
            extensions.retain(|e| e.extn_id.to_string() != oid);
            let value: &[u8] = match oid {
                "2.5.29.14" => &[0x04, 0x01, 0x07],
                // digitalSignature.
                "2.5.29.15" => &[0x03, 0x02, 0x07, 0x80],
                "1.3.6.1.4.1.11129.2.4.2" => &[0x04, 0x00],
                // One policy, 1.2.3; 1.2.3 mapped to 1.3; inhibitAnyPolicy 0;
                "2.5.29.32" => &[0x30, 0x06, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03],
                "2.5.29.33" => &[0x30, 0x08, 0x30, 0x06, 0x06, 0x01, 0x2a, 0x06, 0x01, 0x2b],
                "2.5.29.54" => &[0x02, 0x01, 0x00],
                // requireExplicitPolicy 0.
                "2.5.29.36" => &[0x30, 0x03, 0x80, 0x01, 0x00],
                _ => &[0x30, 0x00],
            };
            extensions.push(x509_cert::ext::Extension {
                extn_id: oid.parse().unwrap(),
                critical,
                extn_value: ::der::asn1::OctetString::new(value).unwrap(),
            });
            cert
        };
        let processed = [
            "2.5.29.19",
            "2.5.29.15",
            "2.5.29.37",
            "2.5.29.17",
            "2.5.29.30",
            "2.5.29.31",
            "2.5.29.32",
            "2.5.29.33",
            "2.5.29.36",
            "2.5.29.54",
        ];
        assert_eq!(
            PROCESSED_EXTENSIONS.map(|oid| oid.to_string()),
            processed.map(|oid| oid.to_string())
        );
        let webpki_parse = |cert: &Certificate| {
            webpki::EndEntityCert::try_from(&CertificateDer::from(cert.to_der().unwrap()))
                .map(|_| ())
        };
        for oid in processed {
            let critical = with(oid, true);
            assert_eq!(unknown_critical_extension(&critical), None, "{oid}");
            assert_eq!(extension_defect(&critical), None, "{oid}");
            // webpki accepts the first six critical too. The four policy
            // extensions, which rssig's check processes (PATH-027), it
            // rejects critical: the path differential's predicted difference,
            // the one critical extension rssig accepts that webpki does not.
            let policy = ["2.5.29.32", "2.5.29.33", "2.5.29.36", "2.5.29.54"];
            let expected = if policy.contains(&oid) {
                Err(webpki::Error::UnsupportedCriticalExtension)
            } else {
                Ok(())
            };
            assert_eq!(webpki_parse(&critical), expected, "{oid}");
        }
        for oid in [
            // Decoded by rssig only to match CRLs, and never critical (RFC
            // 5280 sections 4.2.1.1 and 4.2.1.2).
            "2.5.29.14",
            "2.5.29.35",
            // subjectDirectoryAttributes, freshestCRL.
            "2.5.29.9",
            "2.5.29.46",
            // authorityInfoAccess, subjectInfoAccess, an RFC 3779 address
            // block, proxyCertInfo, OCSP no-check.
            "1.3.6.1.5.5.7.1.1",
            "1.3.6.1.5.5.7.1.11",
            "1.3.6.1.5.5.7.1.7",
            "1.3.6.1.5.5.7.1.14",
            "1.3.6.1.5.5.7.48.1.5",
            // The SCT list and the precertificate poison (RFC 6962).
            "1.3.6.1.4.1.11129.2.4.2",
            "1.3.6.1.4.1.11129.2.4.3",
            // Netscape certificate type, and an OID nothing knows.
            "2.16.840.1.113730.1.1",
            "1.2.3.4.5",
        ] {
            let critical = with(oid, true);
            assert_eq!(
                unknown_critical_extension(&critical),
                Some(oid.parse().unwrap()),
                "{oid}"
            );
            assert_eq!(
                extension_defect(&critical),
                Some(ExtensionDefect::UnknownCritical(oid.parse().unwrap())),
                "{oid}"
            );
            assert_eq!(unknown_critical_extension(&with(oid, false)), None, "{oid}");
            // webpki rejects it as an unsupported critical extension, the
            // value aside, so an intermediate with it fails in webpki with
            // that message before the path callback (PATH-006). webpki
            // 0.103.17 accepts a critical SCT list, which rssig rejects all
            // the same; 0.103.16 rejects it too.
            let parsed = webpki_parse(&critical);
            if oid == "1.3.6.1.4.1.11129.2.4.2" {
                assert!(
                    matches!(
                        parsed,
                        Ok(()) | Err(webpki::Error::UnsupportedCriticalExtension)
                    ),
                    "{oid}: {parsed:?}"
                );
            } else {
                assert_eq!(
                    parsed,
                    Err(webpki::Error::UnsupportedCriticalExtension),
                    "{oid}"
                );
            }
        }
        // A value that does not decode is reported first (PATH-013), and a
        // repeat before that (PATH-014).
        let mut both = with("1.2.3.4.5", true);
        let extensions = both.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != "2.5.29.14");
        extensions.push(x509_cert::ext::Extension {
            extn_id: "2.5.29.14".parse().unwrap(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new([0x05, 0x00]).unwrap(),
        });
        assert_eq!(
            extension_defect(&both),
            Some(ExtensionDefect::Malformed(
                "2.5.29.14".parse().unwrap(),
                policy::DOES_NOT_DECODE
            ))
        );
        let last = both.tbs_certificate.extensions.as_ref().unwrap()[0].clone();
        both.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(last.clone());
        assert_eq!(
            extension_defect(&both),
            Some(ExtensionDefect::Repeated(last.extn_id))
        );
    }

    /// PATH-006 for an intermediate: rssig's check rejects an intermediate
    /// with a critical extension rssig does not process through
    /// `extension_defect`, as PATH-013's, and `path_error` names it. webpki
    /// 0.103.16 rejects such an intermediate itself before the callback, so
    /// no fixture reaches this branch with the locked webpki; 0.103.17 does
    /// for a critical SCT list (`path-006-bad-ca-critical-sct`).
    #[test]
    fn an_intermediate_with_an_unknown_critical_extension_is_named() {
        let issuer = include_bytes!("../../tests/fixtures/path-issuer.der");
        let leaf = include_bytes!("../../tests/fixtures/path-leaf.der");
        let (mut intermediate, leaf) = (
            Certificate::from_der(issuer).unwrap(),
            DecodedCertificate::decode(leaf).unwrap(),
        );
        let oid: ::der::asn1::ObjectIdentifier = "1.3.6.1.4.1.11129.2.4.2".parse().unwrap();
        intermediate
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(x509_cert::ext::Extension {
                extn_id: oid,
                critical: true,
                extn_value: ::der::asn1::OctetString::new([0x04, 0x00]).unwrap(),
            });
        let defect = extension_defect(&intermediate).unwrap();
        assert_eq!(defect, ExtensionDefect::UnknownCritical(oid));
        let failure = SearchFailure {
            rejections: vec![PathRejection::ExtensionDefect(
                Box::new(DecodedCertificate::from_certificate(intermediate.clone())),
                defect,
            )],
            decisive: Decisive::Rejection(0),
            report: VerificationError::new(ErrorCode::UntrustedRoot, Stage::CertificateChain, "x"),
        };
        let requirements = SignerRequirements {
            eku_oid: "1.3.6.1.5.5.7.3.3".parse().unwrap(),
            lifetime_signing: false,
            eku_free: false,
            validation_time: 1_800_000_000,
            lifetime_signed_at: None,
            now: 1_800_000_000,
        };
        let leaf_report = CertificateReport::parse(&leaf);
        let error = path_error(
            &failure,
            &PathState::default(),
            &[],
            &requirements,
            None,
            &leaf_report,
        );
        assert_eq!(error.code, ErrorCode::CertificateChainInvalid);
        assert_eq!(error.stage, Stage::CertificateChain);
        let details = serde_json::to_value(&error.details).unwrap();
        assert_eq!(details["reason"], "unknown_critical_extension");
        assert_eq!(details["extension"], oid.to_string());
        let sha256 = crate::domain::hex(
            &crate::crypto::Hash::Sha256.digest(&intermediate.to_der().unwrap()),
        );
        assert_eq!(details["certificate_sha256"], sha256);
        // details.certificate is the signer, as in every error a failed path
        // search reports but the signing-time and fractional-expiry ones
        // (TIME-013).
        assert_eq!(details["certificate"]["sha256"], leaf_report.sha256);
        assert_ne!(leaf_report.sha256, sha256);
        assert_eq!(details["required_eku"], "1.3.6.1.5.5.7.3.3");
    }

    /// PATH-014: any OID an earlier extension carries, whatever the values.
    #[test]
    fn a_repeat_of_any_extension_is_found_and_reported_first() {
        use ExtensionDefect::{Malformed, Repeated};
        let issuer = include_bytes!("../../tests/fixtures/path-issuer.der");
        let issuer = Certificate::from_der(issuer).unwrap();
        assert_eq!(extension_defect(&issuer), None);
        let adding = |added: &[(&str, &[u8])]| {
            let mut cert = issuer.clone();
            let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
            for (oid, value) in added {
                extensions.push(x509_cert::ext::Extension {
                    extn_id: oid.parse().unwrap(),
                    critical: false,
                    extn_value: ::der::asn1::OctetString::new(*value).unwrap(),
                });
            }
            cert
        };
        let oid = |text: &str| text.parse::<::der::asn1::ObjectIdentifier>().unwrap();
        let null: &[u8] = &[0x05, 0x00];
        // One noncritical instance of an unfamiliar extension is no defect
        // (PATH-006 judges only a critical one; `adding` adds noncritical).
        assert_eq!(extension_defect(&adding(&[("1.2.3.4.5", null)])), None);
        // Two are a repeat, with equal values or different ones.
        for second in [null, &[0x04, 0x00]] {
            assert_eq!(
                extension_defect(&adding(&[("1.2.3.4.5", null), ("1.2.3.4.5", second)])),
                Some(Repeated(oid("1.2.3.4.5")))
            );
        }
        // An extension the certificate already has, repeated once.
        let has = |cert: &Certificate, id: &str| {
            let extensions = cert.tbs_certificate.extensions.as_ref().unwrap();
            extensions.iter().filter(|e| e.extn_id == oid(id)).count()
        };
        assert_eq!(has(&issuer, "2.5.29.14"), 1);
        let ski: &[u8] = &[0x04, 0x01, 0x07];
        assert_eq!(
            extension_defect(&adding(&[("2.5.29.14", ski)])),
            Some(Repeated(oid("2.5.29.14")))
        );
        // The repeat is reported before a value that does not decode,
        // wherever each sits; without a repeat the malformed value is.
        let malformed: &[u8] = &[0x30, 0x02, 0x05, 0x00];
        assert_eq!(has(&issuer, "2.5.29.30"), 0);
        assert_eq!(
            extension_defect(&adding(&[("2.5.29.30", malformed)])),
            Some(Malformed(oid("2.5.29.30"), policy::DOES_NOT_DECODE))
        );
        assert_eq!(
            extension_defect(&adding(&[
                ("2.5.29.30", malformed),
                ("1.2.3.4.5", null),
                ("1.2.3.4.5", null),
            ])),
            Some(Repeated(oid("1.2.3.4.5")))
        );
        assert_eq!(
            extension_defect(&adding(&[
                ("2.5.29.30", malformed),
                ("2.5.29.30", malformed)
            ])),
            Some(Repeated(oid("2.5.29.30")))
        );
        // PATH-038: a cRLDistributionPoints with a point that names no CRL
        // is judged in the same read, by the certificate's extension order:
        // before an extKeyUsage that does not decode after it, after one
        // before it, and after a repeat wherever it sits.
        let nameless: &[u8] = &[0x30, 0x02, 0x30, 0x00];
        let nameless_point = Some(Malformed(oid("2.5.29.31"), NAMELESS_DISTRIBUTION_POINT));
        assert_eq!(has(&issuer, "2.5.29.31"), 0);
        assert_eq!(has(&issuer, "2.5.29.37"), 0);
        assert_eq!(
            extension_defect(&adding(&[
                ("2.5.29.31", nameless),
                ("2.5.29.37", malformed)
            ])),
            nameless_point
        );
        assert_eq!(
            extension_defect(&adding(&[
                ("2.5.29.37", malformed),
                ("2.5.29.31", nameless)
            ])),
            Some(Malformed(oid("2.5.29.37"), policy::DOES_NOT_DECODE))
        );
        assert_eq!(
            extension_defect(&adding(&[
                ("2.5.29.31", nameless),
                ("1.2.3.4.5", null),
                ("1.2.3.4.5", null),
            ])),
            Some(Repeated(oid("1.2.3.4.5")))
        );
    }
}

/// The webpki boundary's guard (CRL-T083, PATH-T029).
#[cfg(test)]
mod boundary_tests {
    use alloc::vec::Vec;

    /// What lets `source` (a module's text) name webpki outside tests: the
    /// shadow must be declared, and nothing that no shadow can stop may
    /// appear: a path from the crate root (`::` before the crate's name, or
    /// a use tree there), or an `extern` crate item, which can alias the crate.
    fn findings(source: &str) -> Vec<&'static str> {
        let mut found = Vec::new();
        // The guard's declaration: an empty module that shadows the webpki
        // crate in this module's code outside tests, on unindented lines, so
        // it is an item of this module, not of one nested in it. It carries
        // that one cfg: another attribute above it could remove it from
        // builds outside tests. Read by lines, whatever their endings.
        let lines: Vec<&str> = source.lines().collect();
        let shadowed = lines.windows(2).enumerate().any(|(i, pair)| {
            pair == ["#[cfg(not(test))]", "mod webpki {}"]
                && !(i > 0 && lines[i - 1].trim_start().starts_with("#["))
        });
        if !shadowed {
            found.push("no shadow");
        }
        if crate_root_paths(source) {
            found.push("crate-root path");
        }
        if source.contains(concat!("extern ", "crate")) {
            found.push("extern-crate item");
        }
        if untested_inline_modules(source) {
            found.push("inline module");
        }
        found
    }

    /// Whether `source` declares an inline module outside tests other than
    /// the shadow: the shadow does not reach into one, so its code could
    /// name webpki. Every inline `mod <name> {`, at any indentation and
    /// one-line or not, must follow an unindented `#[cfg(test)]` line: so
    /// none outside tests, and none nested in a test module.
    fn untested_inline_modules(source: &str) -> bool {
        let lines: Vec<&str> = source.lines().collect();
        lines.iter().enumerate().any(|(i, line)| {
            // After any visibility, and before any trailing comment.
            let item = without_visibility(line.trim_start());
            let code = item.split("//").next().unwrap_or(item).trim_end();
            let inline = item.starts_with("mod ") && code.contains('{');
            let shadow = *line == "mod webpki {}";
            inline && !shadow && (i == 0 || lines[i - 1] != "#[cfg(test)]")
        })
    }

    /// `line` after any visibility (`pub`, `pub(...)`).
    fn without_visibility(line: &str) -> &str {
        line.strip_prefix("pub")
            .map_or(line, |rest| match rest.strip_prefix('(') {
                Some(scoped) => scoped.split_once(')').map_or(rest, |(_, after)| after),
                None => rest,
            })
            .trim_start()
    }

    /// Whether `source` has a path from the crate root that may name the
    /// webpki crate: `::` before the crate's name, or before a use tree
    /// (`{`), which can name or alias it. Not a segment such as
    /// `error::webpki_error`, whose `::` follows a name, nor a longer name
    /// such as `webpki_path` after `::`.
    fn crate_root_paths(source: &str) -> bool {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        source.match_indices("::").any(|(at, _)| {
            let before = source[..at].chars().next_back();
            // `<T as Trait>::` is a qualified path, but `->::` and `=>::`
            // start one at the crate root.
            let qualified = before == Some('>')
                && !matches!(source[..at - 1].chars().next_back(), Some('-' | '='));
            if before.is_some_and(ident) || qualified {
                return false;
            }
            let rest = source[at + 2..].trim_start();
            let rest = rest.strip_prefix("r#").unwrap_or(rest);
            rest.starts_with('{')
                || rest
                    .strip_prefix("webpki")
                    .is_some_and(|after| !after.chars().next().is_some_and(ident))
        })
    }

    /// Whether `source` (a child module's text) can re-export a webpki item
    /// to this module: a visible `use` of one, a visible type alias that
    /// names one anywhere, or an alias of the crate itself, through which a
    /// visible `use` would not name it.
    fn reexports(source: &str) -> bool {
        let crate_alias = [concat!("use ", "webpki as"), concat!("use ::", "webpki as")];
        source.lines().map(str::trim_start).any(|line| {
            let visible = line.starts_with("pub");
            let visible_use = visible
                && [
                    concat!("use ", "webpki"),
                    concat!("use ::", "webpki"),
                    concat!("{", "webpki"),
                ]
                .iter()
                .any(|form| line.contains(form));
            let visible_type =
                visible && line.contains("type ") && line.contains(concat!("webpki", "::"));
            visible_use || visible_type || crate_alias.iter().any(|form| line.contains(form))
        })
    }

    /// The modules `source` (this module's text) declares in files:
    /// `mod <name>;` with any visibility.
    fn file_modules(source: &str) -> Vec<&str> {
        source
            .lines()
            .filter(|line| !line.starts_with(char::is_whitespace))
            .filter_map(|line| {
                without_visibility(line)
                    .strip_prefix("mod ")?
                    .strip_suffix(';')
            })
            .collect()
    }

    #[test]
    fn no_child_module_reexports_webpki() {
        // Every module this one declares in a file, by name, and its text.
        let children = [
            ("cache", include_str!("trust/cache.rs")),
            (
                "crl_differential",
                include_str!("trust/crl_differential.rs"),
            ),
            ("crl_reading", include_str!("trust/crl_reading.rs")),
            ("crosscheck", include_str!("trust/crosscheck.rs")),
            ("differential", include_str!("trust/differential.rs")),
            ("error", include_str!("trust/error.rs")),
            ("listed_points", include_str!("trust/listed_points.rs")),
            ("loading", include_str!("trust/loading.rs")),
            ("names", include_str!("trust/names.rs")),
            ("path", include_str!("trust/path.rs")),
            ("policy", include_str!("trust/policy.rs")),
            ("rssig_crl", include_str!("trust/rssig_crl.rs")),
            ("rssig_path", include_str!("trust/rssig_path/mod.rs")),
            ("webpki_crl", include_str!("trust/webpki_crl.rs")),
            ("webpki_path", include_str!("trust/webpki_path.rs")),
        ];
        for (name, source) in children {
            assert!(!reexports(source), "{name}");
        }
        // The list scanned is exactly the modules this one declares.
        let mut declared = file_modules(include_str!("trust.rs"));
        declared.sort_unstable();
        let scanned: Vec<&str> = children.iter().map(|(name, _)| *name).collect();
        assert_eq!(declared, scanned);
        assert_eq!(
            file_modules(
                "mod a;\npub(crate) mod b;\npub(super) mod e;\npub mod f;\nmod c {}\n    mod d;\n"
            ),
            ["a", "b", "e", "f"]
        );
        // Negative cases: each form is a re-export; a private import, an
        // associated type and an rssig item are not.
        for line in [
            concat!("pub(super) use ", "webpki::Error as E;"),
            concat!("pub(crate) use ::", "webpki::Error;"),
            concat!("pub use ", "webpki;"),
            concat!("pub(super) use ::", "{webpki as w};"),
            concat!("pub(super) type E = ", "webpki::Error;"),
            concat!("pub(super) type P = Result<(), ", "webpki::Error>;"),
            concat!("use ", "webpki as w;"),
        ] {
            assert!(reexports(line), "{line}");
        }
        for line in [
            concat!("    use ", "webpki::Error as W;"),
            concat!("    type Signer<'a> = ", "webpki::EndEntityCert<'a>;"),
            "pub(super) use crl_reading::CrlReading;",
            "pub(crate) use error::webpki_error;",
        ] {
            assert!(!reexports(line), "{line}");
        }
    }

    /// `line` without a trailing `//` comment. A line with any quote is kept
    /// whole: its `//` may be in a string, one opened on this line or closed
    /// on it, so a guard reading it may see more than the code, never less.
    #[cfg(feature = "std")]
    pub(crate) fn code_of(line: &str) -> &str {
        match line.find("//") {
            Some(at) if !line.contains('"') => &line[..at],
            _ => line,
        }
    }

    /// Whether `source` names the webpki crate in code (not a comment): a
    /// path or use tree that starts with it, or an alias of it.
    #[cfg(feature = "std")]
    fn names_webpki(source: &str) -> bool {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        source.lines().any(|line| {
            let code = code_of(line);
            code.match_indices("webpki").any(|(at, _)| {
                let before = code[..at].chars().next_back();
                let rest = &code[at + "webpki".len()..];
                let after = rest.trim_start();
                !before.is_some_and(|c| ident(c) || c == '"')
                    && !rest.starts_with(ident)
                    && (after.starts_with("::")
                        || after.starts_with(';')
                        || after.starts_with(',')
                        || after.starts_with('}')
                        || after.starts_with("as "))
            })
        })
    }

    /// The test-only modules that name webpki, each with its declaration in
    /// this module: a cfg that only tests and the test-only features meet.
    #[cfg(feature = "std")]
    const TEST_ONLY: [(&str, &str); 5] = [
        (
            "webpki_path",
            "#[cfg(any(test, feature = \"path-differential\"))]\nmod webpki_path;",
        ),
        (
            "differential",
            "#[cfg(feature = \"path-differential\")]\npub(crate) mod differential;",
        ),
        (
            "crosscheck",
            "#[cfg(all(feature = \"revocation-crosscheck\", debug_assertions))]\nmod crosscheck;",
        ),
        (
            "crl_differential",
            "#[cfg(feature = \"crl-differential\")]\nmod crl_differential;",
        ),
        (
            "webpki_crl",
            "#[cfg(any(\n    test,\n    feature = \"crl-differential\",\n    all(feature = \"revocation-crosscheck\", debug_assertions)\n))]\nmod webpki_crl;",
        ),
    ];

    /// The engine's features that only tests and the detached test crates
    /// enable (`engine/Cargo.toml`), the only ones that may enable webpki.
    #[cfg(feature = "std")]
    const TEST_FEATURES: [&str; 3] = [
        "revocation-crosscheck",
        "path-differential",
        "crl-differential",
    ];

    /// CRL-T093's boundary: no production module names webpki. webpki is an
    /// optional dependency that only the test-only features enable
    /// (`webpki_is_a_test_only_dependency`), so a product build that names it
    /// does not compile; and in a build with those features, every file that
    /// names it is a test-only module (declared under a cfg only tests and
    /// the test-only features meet), a test file, or a production module
    /// whose code outside tests the shadow keeps from naming it.
    #[test]
    #[cfg(feature = "std")]
    fn no_production_module_names_webpki() {
        use alloc::string::String;
        let this = include_str!("trust.rs").replace("\r\n", "\n");
        for (module, declaration) in TEST_ONLY {
            assert_eq!(this.matches(declaration).count(), 1, "{declaration}");
            // Declared nowhere else, under no other cfg.
            let item = declaration.rsplit('\n').next().unwrap();
            assert_eq!(
                this.matches(&alloc::format!("\n{item}\n")).count(),
                1,
                "{module}"
            );
            let attribute = &declaration[..declaration.len() - item.len()];
            assert!(test_only_attribute(attribute), "{module}: {attribute}");
        }
        for (attribute, expected) in [
            ("#[cfg(test)]\n", true),
            ("#[cfg(feature = \"path-differential\")]\n", true),
            ("#[cfg(any(test, feature = \"crl-differential\"))]\n", true),
            (
                "#[cfg(all(feature = \"crl-differential\", feature = \"std\"))]\n",
                true,
            ),
            ("#[cfg(any(test, feature = \"verify\"))]\n", false),
            ("#[cfg(feature = \"std\")]\n", false),
            ("#[cfg(not(test))]\n", false),
            (
                "#[cfg(any(test, not(feature = \"crl-differential\")))]\n",
                false,
            ),
            ("#[allow(dead_code)]\n", false),
        ] {
            assert_eq!(test_only_attribute(attribute), expected, "{attribute}");
        }
        // Every `#[path]` module is a test module: one could otherwise bring
        // a file into production under a name the scan below skips.
        let mut unchecked_paths = Vec::new();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut pending = vec![root.clone()];
        let mut files = Vec::new();
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    files.push(path);
                }
            }
        }
        let mut unguarded = Vec::new();
        let mut named = Vec::new();
        for path in files {
            let name: String = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let source = std::fs::read_to_string(&path)
                .unwrap()
                .replace("\r\n", "\n");
            if path_attribute_outside_tests(&source) {
                unchecked_paths.push(name.clone());
            }
            if !names_webpki(&source) {
                continue;
            }
            named.push(name.clone());
            let test_file = test_module_parent(&name).is_some_and(|parent| {
                let source = std::fs::read_to_string(root.join(&parent)).unwrap_or_default();
                declares_tests_for_tests_only(&source)
            });
            let test_only = TEST_ONLY
                .iter()
                .any(|(module, _)| name == alloc::format!("trust/{module}.rs"));
            if test_file || test_only {
                continue;
            }
            if !findings(&source).is_empty() {
                unguarded.push(name);
            }
        }
        assert_eq!(unguarded, Vec::<String>::new());
        assert_eq!(unchecked_paths, Vec::<String>::new());
        assert!(path_attribute_outside_tests(
            "#[path = \"tests/x.rs\"]\nmod x;\n"
        ));
        assert!(path_attribute_outside_tests(
            "#[allow(dead_code)]\n#[path = \"x.rs\"]\nmod x;\n"
        ));
        assert!(!path_attribute_outside_tests(
            "#[cfg(all(test, feature = \"verify-core\"))]\n#[path = \"tests/x.rs\"]\nmod x;\n"
        ));
        assert!(!path_attribute_outside_tests(
            "#[path = \"tests/x.rs\"]\n#[cfg(test)]\nmod x;\n"
        ));
        assert!(!path_attribute_outside_tests(
            "#[cfg(doctest)]\n#[path = \"tests/x.rs\"]\nmod x;\n"
        ));
        assert!(path_attribute_outside_tests(
            "#[cfg(any(doctest, feature = \"std\"))]\n#[path = \"x.rs\"]\nmod x;\n"
        ));
        // Each test file is skipped only through the declaration above it.
        for (file, parent) in [
            ("trust/rssig_path/tests.rs", "trust/rssig_path/mod.rs"),
            ("trust/differential/tests.rs", "trust/differential.rs"),
            ("tests/certificate_paths.rs", "lib.rs"),
        ] {
            assert_eq!(test_module_parent(file).as_deref(), Some(parent));
        }
        assert_eq!(test_module_parent("trust/loading.rs"), None);
        // The scan finds what it must: the test-only modules, and the
        // production modules whose tests name webpki.
        for name in [
            "trust/webpki_crl.rs",
            "trust/webpki_path.rs",
            "trust/error.rs",
            "trust.rs",
        ] {
            assert!(named.iter().any(|n| n == name), "{name}: {named:?}");
        }
        // The detector: paths, use trees and aliases name the crate; a
        // comment, a longer name or a string does not.
        for line in [
            concat!("use ", "webpki::Error;"),
            concat!("fn f(_: ", "webpki::Error) {}"),
            concat!("use ", "webpki;"),
            concat!("use {", "webpki, x};"),
            concat!("use ", "webpki as w;"),
            // A `//` in a string does not hide the code after it.
            concat!("const U: &str = \"a//b\"; use ", "webpki::Error;"),
            // Nor one in a string closed on this line.
            concat!("   https://x\", ", "webpki::Error::BadDer)"),
        ] {
            assert!(names_webpki(line), "{line}");
        }
        for line in [
            concat!("// ", "webpki::Error"),
            "use super::webpki_crl;",
            "let x = error::webpki_error(e);",
            "mod webpki_path;",
            "\"webpki\"",
        ] {
            assert!(!names_webpki(line), "{line}");
        }
    }

    /// Whether `attribute` (attribute lines, each ending in a newline) is one
    /// `#[cfg(...)]` that only tests or a test-only feature can meet: every
    /// predicate it names is `test`, `debug_assertions`, `feature = "std"`
    /// or a test-only feature, combined with `any` and `all`, and at least
    /// one alternative needs `test` or a test-only feature. `not` and any
    /// other attribute fail it.
    #[cfg(feature = "std")]
    fn test_only_attribute(attribute: &str) -> bool {
        let Some(predicate) = attribute
            .strip_prefix("#[cfg(")
            .and_then(|rest| rest.strip_suffix(")]\n"))
        else {
            return false;
        };
        let predicate: alloc::string::String = predicate.split_whitespace().collect();
        test_only_predicate(&predicate)
    }

    /// [`test_only_attribute`]'s predicate, without whitespace: whether every
    /// way it holds needs `test` or a test-only feature.
    #[cfg(feature = "std")]
    fn test_only_predicate(predicate: &str) -> bool {
        let gate = |p: &str| {
            p == "test"
                || TEST_FEATURES
                    .iter()
                    .any(|f| p == alloc::format!("feature=\"{f}\""))
        };
        let neutral = |p: &str| p == "debug_assertions" || p == "feature=\"std\"";
        if let Some(inner) = predicate
            .strip_prefix("any(")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            return split_top(inner).iter().all(|p| test_only_predicate(p));
        }
        if let Some(inner) = predicate
            .strip_prefix("all(")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            let parts = split_top(inner);
            return parts
                .iter()
                .all(|p| neutral(p) || gate(p) || test_only_predicate(p))
                && parts.iter().any(|p| gate(p) || test_only_predicate(p));
        }
        gate(predicate)
    }

    /// `list` split at its top-level commas.
    #[cfg(feature = "std")]
    fn split_top(list: &str) -> Vec<&str> {
        let (mut parts, mut depth, mut from) = (Vec::new(), 0usize, 0);
        for (at, c) in list.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    parts.push(&list[from..at]);
                    from = at + 1;
                }
                _ => {}
            }
        }
        parts.push(&list[from..]);
        parts.retain(|p| !p.is_empty());
        parts
    }

    /// The items of each `name = [ ... ]` in `manifest`'s `[features]`
    /// table, quotes removed, comments skipped.
    #[cfg(feature = "std")]
    fn features(manifest: &str) -> Vec<(String, Vec<String>)> {
        use alloc::string::String;
        let unquote = |text: &str| -> String { text.trim_matches(['"', '\'']).into() };
        let mut header = String::new();
        let mut table = Vec::new();
        for code in toml_lines(manifest) {
            if code.starts_with('[') {
                header = code;
                continue;
            }
            let Some((name, value)) = code.split_once('=') else {
                continue;
            };
            if header != "[features]" {
                continue;
            }
            let items = value
                .trim_start_matches('[')
                .trim_end_matches(']')
                .split(',')
                .map(unquote)
                .filter(|item| !item.is_empty())
                .collect();
            table.push((unquote(name), items));
        }
        table
    }

    /// The packages a `Cargo.lock` lists as depending on `name`, sorted.
    #[cfg(feature = "std")]
    fn dependents(lock: &str, name: &str) -> Vec<String> {
        let mut found: Vec<String> = lock
            .split("[[package]]")
            .filter(|block| {
                block
                    .split_once("dependencies = [")
                    .is_some_and(|(_, list)| {
                        list.split(']').next().unwrap_or("").split(',').any(|item| {
                            let item = item.trim().trim_matches('"');
                            item == name || item.starts_with(&alloc::format!("{name} "))
                        })
                    })
            })
            .filter_map(|block| {
                let line = block.lines().find(|line| line.starts_with("name = "))?;
                Some(line["name = ".len()..].trim_matches('"').into())
            })
            .collect();
        found.sort_unstable();
        found
    }

    /// `manifest`'s logical TOML lines, without white space or comments: a
    /// `#` outside a string starts a comment, and a value whose brackets or
    /// braces are open goes on to the lines that close them. Enough TOML for
    /// [`product_dependency_findings`] to read every form a key, a header
    /// or an inline table can take; it panics on what it cannot read.
    #[cfg(feature = "std")]
    fn toml_lines(manifest: &str) -> Vec<String> {
        // A multi-line string is not read: quotes inside one could put the
        // reader out of step and back, hiding the lines between.
        assert!(
            !manifest.contains("\"\"\"") && !manifest.contains("'''"),
            "toml_lines cannot read this manifest: it has a multi-line string"
        );
        let mut lines = Vec::new();
        let mut line = String::new();
        let (mut quote, mut escaped, mut comment, mut depth) = (None, false, false, 0i32);
        for c in manifest.chars().chain(core::iter::once('\n')) {
            if let Some(q) = quote {
                line.push(c);
                if escaped {
                    escaped = false;
                } else if c == '\\' && q == '"' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
                continue;
            }
            if comment && c != '\n' {
                continue;
            }
            match c {
                '\n' => {
                    comment = false;
                    if depth <= 0 {
                        depth = 0;
                        if !line.is_empty() {
                            lines.push(core::mem::take(&mut line));
                        }
                    }
                }
                '#' => comment = true,
                '"' | '\'' => {
                    quote = Some(c);
                    line.push(c);
                }
                '[' | '{' => {
                    depth += 1;
                    line.push(c);
                }
                ']' | '}' => {
                    depth -= 1;
                    line.push(c);
                }
                c if c.is_whitespace() => {}
                c => line.push(c),
            }
        }
        // A manifest this reader ends inside a string or an open value of
        // (an unclosed quote or bracket) is one it cannot read: fail rather
        // than check nothing after that point.
        assert!(
            quote.is_none() && depth <= 0 && line.is_empty(),
            "toml_lines cannot read this manifest: it ends inside a string or value"
        );
        lines
    }

    /// What lets a product build of `manifest` compile webpki or a test-only
    /// feature through a dependency table: in every table that is not a
    /// dev-dependency table (`[dependencies]`, `[build-dependencies]`, each
    /// `[target.*.dependencies]`, a dotted `[dependencies.<name>]`), a line or
    /// header naming webpki, other than `allowed` in `[dependencies]`, and a
    /// line naming a test-only feature. A line that inherits from
    /// `workspace`'s `[workspace.dependencies]` (`workspace = true`) is read
    /// with the entry it inherits, which is otherwise only a declaration.
    /// Comments are skipped.
    #[cfg(feature = "std")]
    fn product_dependency_findings(
        manifest: &str,
        workspace: &str,
        allowed: Option<&str>,
    ) -> Vec<String> {
        // A line without its comment or any white space, so every spacing
        // reads alike.
        // The key a line sets, unquoted: `name = ...` or a dotted
        // `name.key = ...`.
        let key = |code: &str| -> String {
            code.split(['=', '.'])
                .next()
                .unwrap_or("")
                .trim_matches(['"', '\''])
                .into()
        };
        // The dependency a dotted table header names
        // (`[dependencies.<name>]`, `[target.*.dependencies.<name>]`).
        let dotted = |header: &str| -> Option<String> {
            header
                .strip_suffix(']')?
                .split_once("dependencies.")
                .map(|(_, name)| name.trim_matches(['"', '\'']).into())
        };
        // Each `[workspace.dependencies]` entry, by name, inline or dotted.
        let mut inherited: alloc::collections::BTreeMap<String, String> =
            alloc::collections::BTreeMap::new();
        let mut header = String::new();
        for code in toml_lines(workspace) {
            if code.starts_with('[') {
                header = code;
                continue;
            }
            let name = if header == "[workspace.dependencies]" {
                key(&code)
            } else if header.starts_with("[workspace.dependencies.") {
                dotted(&header).unwrap_or_default()
            } else {
                continue;
            };
            inherited.entry(name).or_default().push_str(&code);
        }
        let allowed = allowed.and_then(|line| toml_lines(line).pop());
        let mut found = Vec::new();
        let mut header = String::new();
        for code in toml_lines(manifest) {
            if code.starts_with('[') {
                header = code;
                if header.contains("webpki") && !header.contains("dev-dependencies") {
                    found.push(header.clone());
                }
                continue;
            }
            // `[workspace.dependencies]` declares versions; it is no
            // package's dependency until a package inherits from it.
            let dependency_table =
                header.contains("dependencies") && !header.starts_with("[workspace");
            if !dependency_table || header.contains("dev-dependencies") || code.is_empty() {
                continue;
            }
            let name = dotted(&header).unwrap_or_else(|| key(&code));
            let entry = if code.contains("workspace=true") {
                inherited.get(&name).cloned().unwrap_or_default()
            } else {
                String::new()
            };
            let text = alloc::format!("{code} {entry}");
            let webpki = name.starts_with("webpki") || text.contains("rustls-webpki");
            if webpki && !(header == "[dependencies]" && Some(&code) == allowed.as_ref()) {
                found.push(alloc::format!("{header} {code}"));
            }
            if TEST_FEATURES.iter().any(|feature| text.contains(feature)) {
                found.push(alloc::format!("{header} {code}"));
            }
        }
        found
    }

    /// CRL-T093: webpki is an optional dependency of the engine that only
    /// its test-only features enable, and no feature enables one of those;
    /// no dependency table of either package outside its dev-dependencies
    /// names webpki or enables a test-only feature, nor does any feature of
    /// the application.
    #[test]
    #[cfg(feature = "std")]
    fn webpki_is_a_test_only_dependency() {
        let engine = include_str!("../Cargo.toml").replace("\r\n", "\n");
        let dependency = engine
            .split("\n[dependencies]\n")
            .nth(1)
            .and_then(|rest| rest.split("\n[").next())
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("webpki "))
            .collect::<Vec<_>>();
        assert_eq!(
            dependency,
            ["webpki = { workspace = true, optional = true }"]
        );
        let table = features(&engine);
        assert!(table.len() > 5, "{table:?}");
        let enabling: Vec<&str> = table
            .iter()
            .filter(|(_, items)| {
                items
                    .iter()
                    .any(|i| i == "dep:webpki" || i.starts_with("webpki"))
            })
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(enabling, TEST_FEATURES);
        for (name, items) in &table {
            for feature in TEST_FEATURES {
                assert!(
                    !items.iter().any(|i| i == feature),
                    "{name} enables {feature}"
                );
            }
        }
        // The application: its dependency on the engine and its features.
        let application =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.toml"))
                .unwrap()
                .replace("\r\n", "\n");
        let normal = application
            .split("\n[dependencies]\n")
            .nth(1)
            .and_then(|rest| rest.split("\n[").next())
            .unwrap();
        let engine_line: Vec<&str> = normal
            .lines()
            .filter(|line| line.starts_with("rssig-engine "))
            .collect();
        assert_eq!(engine_line.len(), 1);
        for (name, items) in features(&application)
            .iter()
            .map(|(n, i)| (n.as_str(), i))
            .chain(core::iter::once(("[dependencies]", &Vec::new())))
        {
            for feature in TEST_FEATURES {
                assert!(
                    !items
                        .iter()
                        .any(|i| i.ends_with(&alloc::format!("/{feature}"))),
                    "{name} enables {feature}"
                );
                assert!(!engine_line[0].contains(feature), "{feature}");
            }
            assert!(!items.iter().any(|i| i.contains("webpki")), "{name}");
        }
        assert!(!normal.lines().any(|line| line.starts_with("webpki ")));
        // Every dependency table of both packages, target-specific and build
        // ones included.
        assert_eq!(
            product_dependency_findings(&engine, &application, Some(dependency[0])),
            Vec::<String>::new()
        );
        assert_eq!(
            product_dependency_findings(&application, &application, None),
            Vec::<String>::new()
        );
        // The detector: each way a product build could reach webpki or a
        // test-only feature is a finding; dev-dependencies, comments and a
        // workspace declaration no package inherits are not.
        const WORKSPACE: &str = "[workspace.dependencies]\nwebpki = { package = \"rustls-webpki\" }\ne = { path = \"e\", features = [\"crl-differential\"] }\nw2 = { package = \"rustls-webpki\" }\nplain = \"1\"\nm = { path = \"m\", features = [\n    \"crl-differential\",\n] }\n[workspace.dependencies.d]\npath = \"d\"\nfeatures = [\"path-differential\"]\n";
        const ALLOWED: &str = "webpki = { workspace = true, optional = true }";
        for manifest in [
            "[dependencies]\ne = { workspace = true, features = [\"verify\"] }\n",
            "[dependencies]\nw2 = { workspace = true }\n",
            "[target.'cfg(unix)'.dependencies.e]\nworkspace = true\n",
            "[dependencies]\ne.workspace = true\n",
            "[dependencies]\ne = { workspace=true }\n",
            "[dependencies]\nd.workspace = true\n",
            "[dependencies]\nm = { workspace = true }\n",
            "[build-dependencies]\n\"w2\" = { workspace = true }\n",
            "[dependencies.\"webpki\"]\nversion = \"1\"\n",
            "[dependencies]\nx = { git = \"https://e/x#main\", features = [\"crl-differential\"] }\n",
            "[dependencies]\nx = { path = \"x\", features = [\n    \"verify\", # a note\n    \"crl-differential\",\n] }\n",
            "[target.'cfg(unix)'.dependencies]\nrssig-engine = { path = \"e\", features = [\"crl-differential\"] }\n",
            "[build-dependencies]\nwebpki = { workspace = true }\n",
            "[dependencies]\nw = { package = \"rustls-webpki\", version = \"1\" }\n",
            "[dependencies.webpki]\nversion = \"1\"\n",
            "[dependencies]\nwebpki = { workspace = true }\n",
            "[target.'cfg(unix)'.dependencies.rssig-engine]\nfeatures = [\"path-differential\"]\n",
        ] {
            assert!(
                !product_dependency_findings(manifest, WORKSPACE, Some(ALLOWED)).is_empty(),
                "{manifest}"
            );
        }
        for manifest in [
            "[dev-dependencies]\nwebpki = { workspace = true }\nrssig-engine = { features = [\"crl-differential\"] }\n",
            "[target.'cfg(unix)'.dev-dependencies]\nwebpki = { workspace = true }\n",
            "[dependencies]\n# webpki = {}  crl-differential\nwebpki = { workspace = true, optional = true }\n",
            "[features]\nx = [\"crl-differential\"]\n",
            "[workspace.dependencies]\nwebpki = { package = \"rustls-webpki\" }\n",
            "[dependencies]\nx = { path = \"x\" } # crl-differential, webpki\n",
            "[dependencies]\nplain = { workspace = true }\nwebpki = { workspace = true, optional = true }\n",
        ] {
            assert_eq!(
                product_dependency_findings(manifest, WORKSPACE, Some(ALLOWED)),
                Vec::<String>::new(),
                "{manifest}"
            );
        }
        // The reader of lines drops comments outside strings only, keeps an
        // escaped quote inside one, and joins a value across lines.
        assert_eq!(
            toml_lines("a = \"x#y\" # z\nb = [\n  1, # c\n  2,\n]\n[t] # h\nc = \"q\\\"#\"\n"),
            ["a=\"x#y\"", "b=[1,2,]", "[t]", "c=\"q\\\"#\""]
        );
        // The resolved graph (`Cargo.lock`): only the engine (optional) and
        // the application (a dev-dependency) depend on webpki, so no other
        // package brings it into a product build.
        let lock =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock")).unwrap();
        assert_eq!(
            dependents(&lock, "rustls-webpki"),
            ["rssig", "rssig-engine"]
        );
        assert_eq!(
            dependents(
                "[[package]]\nname = \"a\"\ndependencies = [\n \"rustls-webpki\",\n]\n\n[[package]]\nname = \"rustls-webpki\"\n\n[[package]]\nname = \"b\"\ndependencies = [\n \"rustls-webpki 0.103.16\",\n \"x\",\n]\n",
                "rustls-webpki"
            ),
            ["a", "b"]
        );
        // The reader of features reads every form the manifests use.
        assert_eq!(
            features(
                "x\n[features]\na = []\n# c = [\"d\"]\nb = [\n    \"x\", # note\n    \"dep:y\",\n]\n[deps]\n"
            ),
            [
                ("a".into(), Vec::<String>::new()),
                ("b".into(), alloc::vec!["x".into(), "dep:y".into()])
            ]
        );
        assert_eq!(
            features(
                "[features]\nfast =[\"e/crl-differential\"]\n\"q\"=[\"z\"]\n[x]\ny = [\"w\"]\n"
            ),
            [
                ("fast".into(), alloc::vec!["e/crl-differential".into()]),
                ("q".into(), alloc::vec!["z".into()])
            ]
        );
    }

    /// Whether the item after `before` (text ending just before it) is
    /// plainly ungated: above its doc comment and blank lines, if any, comes
    /// the end of another item (a line ending `;` or `}`), not an attribute,
    /// a comment or the continuation of a multi-line attribute. Anything
    /// else counts as gated, so a guard using this fails rather than passes
    /// when the layout changes.
    fn plainly_ungated(before: &str) -> bool {
        let mut lines = before
            .lines()
            .rev()
            .map(str::trim_end)
            .skip_while(|line| line.trim_start().starts_with("///") || line.trim().is_empty());
        lines.next().is_some_and(|line| {
            !line.trim_start().starts_with('#')
                && !line.trim_start().starts_with("//")
                && (line.ends_with(';') || line.ends_with('}'))
        })
    }

    /// The file that declares the test module `name` (a path under `src`)
    /// is in or under, when `name` is a `tests.rs` or under a `tests/`
    /// directory: `lib.rs`, `<dir>.rs` or `<dir>/mod.rs`.
    #[cfg(feature = "std")]
    fn test_module_parent(name: &str) -> Option<alloc::string::String> {
        use alloc::string::String;
        let dir = if name == "tests.rs" || name.starts_with("tests/") {
            ""
        } else if let Some(dir) = name.strip_suffix("/tests.rs") {
            dir
        } else {
            name.split_once("/tests/")?.0
        };
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        Some(if dir.is_empty() {
            String::from("lib.rs")
        } else if root.join(alloc::format!("{dir}.rs")).is_file() {
            alloc::format!("{dir}.rs")
        } else {
            alloc::format!("{dir}/mod.rs")
        })
    }

    /// Whether `source` declares its module's tests for tests only: it has an
    /// unindented `mod tests;` (any visibility), and every unindented one is
    /// right below a `#[cfg(...)]` that requires `test` ([`test_only_cfg`]).
    /// An indented declaration belongs to a nested module and is not read.
    fn declares_tests_for_tests_only(source: &str) -> bool {
        let lines: Vec<&str> = source.lines().map(str::trim_end).collect();
        // Every unindented `mod tests;`, an item of the file's own module,
        // sits right below a cfg that requires `test`; and there is one.
        let mut declarations = lines.iter().enumerate().filter(|(_, line)| {
            !line.starts_with(char::is_whitespace) && without_visibility(line) == "mod tests;"
        });
        let mut any = false;
        declarations.all(|(i, _)| {
            any = true;
            i > 0 && test_only_cfg(lines[i - 1])
        }) && any
    }

    /// Whether `line`, as given (callers decide whether to trim it), is a
    /// `#[cfg(...)]` that requires `test`: `#[cfg(test)]` or
    /// `#[cfg(all(test, ...))]`.
    fn test_only_cfg(line: &str) -> bool {
        line == "#[cfg(test)]" || line.starts_with("#[cfg(all(test,")
    }

    /// Whether `source` has a `#[path]` attribute whose run of attributes,
    /// above and below it up to its item, holds no `cfg` that requires
    /// `test`, or `doctest`, which only rustdoc sets, when it builds doc
    /// tests (the documents' examples, TEST-T050).
    #[cfg(feature = "std")]
    fn path_attribute_outside_tests(source: &str) -> bool {
        let lines: Vec<&str> = source.lines().map(str::trim).collect();
        let attribute = |line: &&&str| line.starts_with("#[");
        lines.iter().enumerate().any(|(i, line)| {
            line.starts_with("#[path")
                && !lines[..i]
                    .iter()
                    .rev()
                    .take_while(attribute)
                    .chain(lines[i + 1..].iter().take_while(attribute))
                    .any(|other| test_only_cfg(other) || *other == "#[cfg(doctest)]")
        })
    }

    /// A value left open leaves the reader inside it: it fails rather than
    /// skip the rest of the manifest.
    #[test]
    #[cfg(feature = "std")]
    #[should_panic(expected = "it ends inside a string or value")]
    fn the_manifest_reader_fails_on_what_it_cannot_read() {
        toml_lines("b = [\n1,\n[dependencies]\nwebpki = { workspace = true }\n");
    }

    /// The same with an escaped quote after the multi-line string, which
    /// would put a reader of single quotes back in step, ending outside it.
    #[test]
    #[cfg(feature = "std")]
    #[should_panic(expected = "it has a multi-line string")]
    fn the_manifest_reader_refuses_a_multi_line_string() {
        toml_lines(
            "[package]\nd = \"\"\"a \"b\"\"\"\n[dependencies]\nwebpki = { workspace = true }\nf = \"q\\\"r\"\n",
        );
    }

    /// A string in single quotes is read: the guard reads the manifests.
    #[test]
    #[cfg(feature = "std")]
    fn the_manifest_reader_reads_single_quoted_strings() {
        assert_eq!(toml_lines("a = 'x#\"'\n"), ["a='x#\"'"]);
    }

    #[test]
    fn a_test_file_counts_only_when_declared_for_tests_only() {
        assert!(declares_tests_for_tests_only(
            "#[cfg(test)]\npub(super) mod tests;\n"
        ));
        assert!(declares_tests_for_tests_only(
            "#[cfg(all(test, feature = \"verify\"))]\nmod tests;\n"
        ));
        assert!(!declares_tests_for_tests_only("pub(super) mod tests;\n"));
        assert!(!declares_tests_for_tests_only(
            "#[cfg(feature = \"x\")]\nmod tests;\n"
        ));
        assert!(!declares_tests_for_tests_only(
            "#[cfg(test)]\nmod helpers;\nmod tests;\n"
        ));
        // A nested test-gated declaration does not stand for an ungated one.
        assert!(!declares_tests_for_tests_only(
            "mod inner {\n    #[cfg(test)]\n    mod tests;\n}\nmod tests;\n"
        ));
        assert!(!declares_tests_for_tests_only(
            "mod inner {\n    #[cfg(test)]\n    mod tests;\n}\n"
        ));
    }

    /// PATH-T029: production builds every path with rssig's builder, and,
    /// since CRL-T093, reads every CRL with rssig's reader. webpki's builder
    /// and CRL reading are compiled only for tests and the test-only
    /// features (`no_production_module_names_webpki` pins their
    /// declarations), so a product build cannot name either.
    #[test]
    fn production_builds_paths_with_rssigs_builder() {
        let this = include_str!("trust.rs").replace("\r\n", "\n");
        assert_eq!(this.matches("\ntype Builder =").count(), 1);
        // Neither the builder type nor rssig's builder's module is gated, and
        // the module gates nothing of itself.
        for item in [
            "\ntype Builder = rssig_path::Rssig;\n",
            "\nmod rssig_path;\n",
            "\nmod rssig_crl;\n",
        ] {
            let at = this.find(item).unwrap_or_else(|| panic!("{item}"));
            assert!(plainly_ungated(&this[..at]), "{item}");
        }
        assert!(!include_str!("trust/rssig_path/mod.rs").contains("#![cfg"));
        for gated in [
            "mod a;\n#[cfg(feature = \"x\")]\n/// doc\n/// more",
            "mod a;\n/// doc\n#[cfg(test)]",
            "mod a;\n#[cfg(any(\n    test,\n    feature = \"x\"\n))]",
            "mod a;\n#[cfg(test)]\n// note",
            "mod a;\n#[cfg(test)]\n\n",
        ] {
            assert!(!plainly_ungated(gated), "{gated}");
        }
        assert!(plainly_ungated("mod other;\n/// doc\n/// (PATH-T029)."));
        assert!(plainly_ungated("fn f() {\n}\n"));
        // Every CRL is read with rssig's reader, and this module's code names
        // webpki's CRL reading nowhere.
        assert_eq!(this.matches(concat!("rssig_crl::", "read(")).count(), 1);
        assert!(this.contains(concat!("let reading = rssig_crl::", "read(&crl, bytes);")));
        assert!(!this.contains(concat!("webpki_crl", "::")));
    }

    #[test]
    fn this_module_shadows_webpki_outside_tests() {
        assert_eq!(findings(include_str!("trust.rs")), Vec::<&str>::new());
        // Negative cases: each finding fires alone.
        assert_eq!(findings("mod webpki_path;\n"), ["no shadow"]);
        assert_eq!(
            findings(concat!(
                "\n#[cfg(not(test))]\nmod webpki {}\nuse ::",
                "webpki::Error;\n"
            )),
            ["crate-root path"]
        );
        assert_eq!(
            findings(concat!(
                "\n#[cfg(not(test))]\nmod webpki {}\nfn f(_: &::",
                "webpki::Error) {}\n"
            )),
            ["crate-root path"]
        );
        // Neither a segment nor a longer name is a crate-root path.
        assert!(!crate_root_paths(
            "use error::webpki_error;\nuse super::webpki_crl;\n"
        ));
        assert!(!crate_root_paths(concat!("use ::", "webpki_path;\n")));
        assert!(!crate_root_paths(concat!("<T as Trait>::", "webpki\n")));
        assert_eq!(
            findings(concat!(
                "\n#[cfg(not(test))]\nmod webpki {}\nuse ::",
                "{webpki as w};\n"
            )),
            ["crate-root path"]
        );
        assert_eq!(
            findings(concat!(
                "\n#[cfg(not(test))]\nmod webpki {}\nextern ",
                "crate webpki as w;\n"
            )),
            ["extern-crate item"]
        );
        assert_eq!(
            findings(concat!(
                "\n#[cfg(not(test))]\nmod webpki {}\nfn f(_: &::r#",
                "webpki::Error) {}\n"
            )),
            ["crate-root path"]
        );
        assert_eq!(
            findings(concat!(
                "\n#[cfg(not(test))]\nmod webpki {}\nfn f()->::",
                "webpki::Error {}\n"
            )),
            ["crate-root path"]
        );
        // An inline module outside tests is out of the shadow's reach,
        // whatever its visibility or a trailing comment; one in tests is not.
        for module in [
            "mod helpers {",
            "pub mod helpers {",
            "pub(crate) mod helpers {",
            "pub(super) mod helpers { // note",
            "fn f() {\n    pub mod helpers {",
        ] {
            let source = alloc::format!("\n#[cfg(not(test))]\nmod webpki {{}}\n{module}\n}}\n");
            assert_eq!(findings(&source), ["inline module"], "{module}");
        }
        assert_eq!(
            findings("\n#[cfg(not(test))]\nmod webpki {}\n#[cfg(test)]\nmod helpers {\n}\n"),
            Vec::<&str>::new()
        );
        assert_eq!(
            findings(concat!(
                "\n#[cfg(not(test))]\nmod webpki {}\nmod w { pub(super) use ",
                "webpki::Error; }\n"
            )),
            ["inline module"]
        );
        // Another attribute above the shadow could remove it outside tests.
        assert_eq!(
            findings("\n#[cfg(feature = \"x\")]\n#[cfg(not(test))]\nmod webpki {}\n"),
            ["no shadow"]
        );
        // Line endings do not matter.
        assert_eq!(
            findings("\r\n#[cfg(not(test))]\r\nmod webpki {}\r\n"),
            Vec::<&str>::new()
        );
        // A shadow nested in another module shadows nothing here.
        assert_eq!(
            findings("mod inner {\n    #[cfg(not(test))]\n    mod webpki {}\n}\n"),
            ["no shadow", "inline module"]
        );
        // The shadow must be test-gated as written: an ungated one would
        // also hide webpki from this module's tests.
        assert_eq!(findings("mod webpki {}\n"), ["no shadow"]);
    }

    // LIB-T032: what rssig's path builder and CRL reader may name outside
    // `trust/`. The scans read the sources (comments, strings and the items a
    // test-only `cfg` gates left out), so a new `crate::` path or external
    // crate in the builder's or the reader's code fails the test until the
    // lists below say so.

    #[cfg(feature = "std")]
    fn ident_char(c: char) -> bool {
        c.is_alphanumeric() || c == '_'
    }

    /// `source` with its comments blanked, and the insides of its string and
    /// character literals too when `strings`: as many characters, newlines
    /// kept, so a character keeps its offset.
    #[cfg(feature = "std")]
    fn blanked(source: &str, strings: bool) -> alloc::string::String {
        let chars: Vec<char> = source.chars().collect();
        let mut out = alloc::string::String::new();
        let mut i = 0;
        while i < chars.len() {
            let end = literal_or_comment_end(&chars, i);
            if end == i || (!strings && chars[i] != '/') {
                out.extend(&chars[i..end.max(i + 1)]);
                i = end.max(i + 1);
            } else {
                out.extend(
                    chars[i..end]
                        .iter()
                        .map(|&c| if c == '\n' { c } else { ' ' }),
                );
                i = end;
            }
        }
        out
    }

    /// Where the comment or literal that starts at `chars[i]` ends: `i` when
    /// none starts there.
    #[cfg(feature = "std")]
    fn literal_or_comment_end(chars: &[char], i: usize) -> usize {
        let at = |k: usize| chars.get(k).copied();
        // A raw string starts at its `r`, after an optional `b` or `c`.
        let free = |k: usize| !k.checked_sub(1).is_some_and(|b| ident_char(chars[b]));
        let raw = free(i) || (i > 0 && matches!(chars[i - 1], 'b' | 'c') && free(i - 1));
        match (chars[i], at(i + 1)) {
            ('/', Some('/')) => (i..chars.len())
                .find(|&k| chars[k] == '\n')
                .unwrap_or(chars.len()),
            ('/', Some('*')) => {
                let (mut k, mut depth) = (i, 0);
                while k < chars.len() {
                    match (chars[k], at(k + 1)) {
                        ('/', Some('*')) => (depth, k) = (depth + 1, k + 2),
                        ('*', Some('/')) => (depth, k) = (depth - 1, k + 2),
                        _ => k += 1,
                    }
                    if depth == 0 {
                        break;
                    }
                }
                k.min(chars.len())
            }
            ('"', _) => {
                let mut k = i + 1;
                while k < chars.len() && chars[k] != '"' {
                    k += if chars[k] == '\\' { 2 } else { 1 };
                }
                (k + 1).min(chars.len())
            }
            ('r', _) if raw => {
                let hashes = chars[i + 1..].iter().take_while(|&&c| c == '#').count();
                if at(i + 1 + hashes) != Some('"') {
                    return i;
                }
                let close: Vec<char> = core::iter::once('"')
                    .chain(core::iter::repeat_n('#', hashes))
                    .collect();
                (i + 2 + hashes..chars.len())
                    .find(|&k| chars[k..].starts_with(&close))
                    .map_or(chars.len(), |k| k + close.len())
            }
            ('\'', Some('\\')) => (i + 3..chars.len())
                .find(|&k| chars[k] == '\'')
                .map_or(chars.len(), |k| k + 1),
            ('\'', Some(c)) if c != '\'' && at(i + 2) == Some('\'') => i + 3,
            _ => i,
        }
    }

    /// Where the item or statement that starts at `text[from..]` ends: after
    /// its closing brace (with an `else` branch, and a `;` right after it) or
    /// at its first `;` outside brackets.
    #[cfg(feature = "std")]
    fn item_end(text: &[char], from: usize) -> usize {
        let skip_whitespace = |mut at: usize| {
            while at < text.len() && text[at].is_whitespace() {
                at += 1;
            }
            at
        };
        let mut at = from;
        // Attributes between the `cfg` and the item.
        loop {
            at = skip_whitespace(at);
            if !text[at..].starts_with(&['#', '[']) {
                break;
            }
            let mut depth = 0;
            while at < text.len() {
                depth += match text[at] {
                    '[' => 1,
                    ']' => -1,
                    _ => 0,
                };
                at += 1;
                if depth == 0 {
                    break;
                }
            }
        }
        // A field, a variant or a match arm ends at its comma; what starts
        // with an item keyword, a statement or a block does not.
        let word_at = |k: usize| -> alloc::string::String {
            text[k..].iter().take_while(|&&c| ident_char(c)).collect()
        };
        let mut first = word_at(at);
        if first == "pub" {
            at = skip_whitespace(at + 3);
            if text.get(at) == Some(&'(') {
                at = skip_whitespace(
                    (at..text.len())
                        .find(|&k| text[k] == ')')
                        .map_or(text.len(), |k| k + 1),
                );
            }
            first = word_at(at);
        }
        const STARTS: [&str; 17] = [
            "async", "const", "enum", "extern", "fn", "for", "if", "impl", "let", "loop", "match",
            "mod", "static", "struct", "trait", "type", "unsafe",
        ];
        let comma_ends = !STARTS.contains(&first.as_str())
            && !["union", "use", "while", "macro_rules"].contains(&first.as_str())
            && text.get(at) != Some(&'{');
        let (mut braces, mut brackets) = (0i32, 0i32);
        while at < text.len() {
            match text[at] {
                // The last parameter or field of a list the item sits in.
                ')' | ']' if brackets == 0 => return at,
                '(' | '[' => brackets += 1,
                ')' | ']' => brackets -= 1,
                '{' => braces += 1,
                ',' if comma_ends && braces == 0 && brackets == 0 => return at + 1,
                '}' if braces == 0 => return at,
                '}' => {
                    braces -= 1;
                    if braces == 0 && brackets == 0 {
                        at += 1;
                        let next = skip_whitespace(at);
                        let word = |k: usize| {
                            text[k..].starts_with(&['e', 'l', 's', 'e'])
                                && !text.get(k + 4).is_some_and(|&c| ident_char(c))
                        };
                        if word(next) {
                            at = next + 4;
                            continue;
                        }
                        while at < text.len() && text[at] == ' ' {
                            at += 1;
                        }
                        return if text.get(at) == Some(&';') {
                            at + 1
                        } else {
                            at
                        };
                    }
                }
                ';' if braces == 0 && brackets == 0 => return at + 1,
                _ => {}
            }
            at += 1;
        }
        text.len()
    }

    /// `source` as a product build compiles it: blanked as above, and
    /// without any item or statement that a `#[cfg(...)]`, wherever it
    /// stands, limits to tests and the test-only features
    /// (`test_only_attribute`).
    #[cfg(feature = "std")]
    fn production_text(source: &str) -> alloc::string::String {
        let mut code: Vec<char> = blanked(source, true).chars().collect();
        // The attributes are read with their strings.
        let attributes: Vec<char> = blanked(source, false).chars().collect();
        let mut i = 0;
        while i < code.len() {
            if !(code[i] == '#' && code.get(i + 1) == Some(&'[')) {
                i += 1;
                continue;
            }
            let mut depth = 0;
            let mut end = i + 1;
            while end < code.len() {
                depth += match code[end] {
                    '[' => 1,
                    ']' => -1,
                    _ => 0,
                };
                end += 1;
                if depth == 0 {
                    break;
                }
            }
            let attribute: alloc::string::String = attributes[i..end].iter().collect();
            if !test_only_attribute(&alloc::format!("{attribute}\n")) {
                i = end;
                continue;
            }
            let item = item_end(&code, end);
            for c in &mut code[i..item] {
                if *c != '\n' {
                    *c = ' ';
                }
            }
            i = item;
        }
        code.into_iter().collect()
    }

    /// The elements of the use tree whose `{` is `chars[open]`, each as its
    /// characters, and where the tree ends.
    #[cfg(feature = "std")]
    fn use_group(chars: &[char], open: usize) -> (Vec<Vec<char>>, usize) {
        let (mut depth, mut elements, mut current) = (0, Vec::new(), Vec::new());
        for (k, &c) in chars.iter().enumerate().skip(open) {
            match c {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                elements.push(current);
                return (elements, k + 1);
            }
            if c == ',' && depth == 1 {
                elements.push(core::mem::take(&mut current));
            } else if !(c == '{' && depth == 1) {
                current.push(c);
            }
        }
        panic!("a use tree without its closing brace");
    }

    /// Every path the use tree or path at `chars[*at..]` names, appended to
    /// `found` after `segments`: one for a path, one for each element of a
    /// tree, nested or not (`domain::{ErrorCode, Stage}` is `domain::ErrorCode`
    /// and `domain::Stage`), `*` for a glob. `*at` is left after the path.
    #[cfg(feature = "std")]
    fn read_paths(
        chars: &[char],
        at: &mut usize,
        mut segments: Vec<alloc::string::String>,
        found: &mut alloc::collections::BTreeSet<alloc::string::String>,
    ) {
        loop {
            while chars.get(*at).is_some_and(|c| c.is_whitespace()) {
                *at += 1;
            }
            match chars.get(*at) {
                Some('{') => {
                    let (elements, end) = use_group(chars, *at);
                    for element in elements {
                        read_paths(&element, &mut 0, segments.clone(), found);
                    }
                    *at = end;
                    return;
                }
                Some('*') => {
                    segments.push("*".into());
                    *at += 1;
                }
                _ => {
                    let start = *at;
                    while chars.get(*at).is_some_and(|&c| ident_char(c)) {
                        *at += 1;
                    }
                    if *at > start {
                        segments.push(chars[start..*at].iter().collect());
                    }
                }
            }
            if chars[*at..].starts_with(&[':', ':', '<']) || !chars[*at..].starts_with(&[':', ':'])
            {
                break;
            }
            *at += 2;
        }
        if segments.last().is_some_and(|last| last == "self") {
            segments.pop();
        }
        if !segments.is_empty() {
            found.insert(segments.join("::"));
        }
    }

    /// The paths `text` writes that start with `prefix` (such as `crate::`),
    /// without it, as [`read_paths`] reads them.
    #[cfg(feature = "std")]
    fn paths_after(
        text: &str,
        prefix: &str,
    ) -> alloc::collections::BTreeSet<alloc::string::String> {
        let chars: Vec<char> = text.chars().collect();
        let needle: Vec<char> = prefix.chars().collect();
        let mut found = alloc::collections::BTreeSet::new();
        let mut i = 0;
        while i < chars.len() {
            let own = chars[i..].starts_with(&needle)
                && !i.checked_sub(1).is_some_and(|b| ident_char(chars[b]));
            if own {
                i += needle.len();
                read_paths(&chars, &mut i, Vec::new(), &mut found);
            } else {
                i += 1;
            }
        }
        found
    }

    /// `text` with each `use` statement blanked, and the statements.
    #[cfg(feature = "std")]
    fn without_uses(text: &str) -> (alloc::string::String, Vec<alloc::string::String>) {
        let mut chars: Vec<char> = text.chars().collect();
        let mut uses = Vec::new();
        let mut i = 0;
        while i + 4 < chars.len() {
            let keyword = chars[i..].starts_with(&['u', 's', 'e'])
                && chars[i + 3].is_whitespace()
                && !i
                    .checked_sub(1)
                    .is_some_and(|b| ident_char(chars[b]) || chars[b] == ':');
            if !keyword {
                i += 1;
                continue;
            }
            let end = (i..chars.len())
                .find(|&k| chars[k] == ';')
                .expect("a use statement");
            uses.push(chars[i + 3..end].iter().collect());
            chars[i..=end].fill(' ');
            i = end;
        }
        (chars.into_iter().collect(), uses)
    }

    /// The first name of every path `text` names, as a crate or a module
    /// would be: in a use statement, after a leading `::`, or before `::`
    /// where no path precedes it; not a `Type::` (uppercase), a primitive's
    /// `u64::from`, `Self`, `crate`, `super`, `self`, a keyword, or a module
    /// a `use` of `core`, `alloc`, `std`, `super`, `self` or `crate` brings
    /// in (`use core::fmt;`, then `fmt::Formatter`).
    #[cfg(feature = "std")]
    fn path_roots(text: &str) -> alloc::collections::BTreeSet<alloc::string::String> {
        const KEYWORDS: [&str; 24] = [
            "as", "break", "const", "continue", "dyn", "else", "fn", "for", "if", "impl", "in",
            "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "static",
            "unsafe", "where", "while",
        ];
        let (code, uses) = without_uses(text);
        let mut roots = alloc::collections::BTreeSet::new();
        let mut bound = alloc::collections::BTreeSet::new();
        let mut used = alloc::collections::BTreeSet::new();
        // Roots written with a leading `::` are crates whatever else binds
        // their name.
        let mut rooted = alloc::collections::BTreeSet::new();
        for statement in &uses {
            // `use core::fmt as f;` binds `f`, and `use a::b;` binds `b`.
            let words: Vec<&str> = statement
                .split(|c: char| !ident_char(c))
                .filter(|w| !w.is_empty())
                .collect();
            bound.extend(
                words
                    .windows(2)
                    .filter(|pair| pair[0] == "as")
                    .map(|pair| pair[1].to_owned()),
            );
            // The names it aliases: `b` in `b as c`, and the name before
            // `self` in `a::{self as c}`.
            let mut aliased: Vec<&str> = Vec::new();
            for (k, word) in words.iter().enumerate() {
                if *word == "as" && k >= 1 {
                    aliased.push(words[k - 1]);
                    if words[k - 1] == "self" && k >= 2 {
                        aliased.push(words[k - 2]);
                    }
                }
            }
            let chars: Vec<char> = statement.trim().trim_start_matches("::").chars().collect();
            let mut paths = alloc::collections::BTreeSet::new();
            read_paths(&chars, &mut 0, Vec::new(), &mut paths);
            for path in paths {
                let mut segments = path.split("::");
                let root = segments.next().unwrap();
                roots.insert(root.to_owned());
                used.insert(root.to_owned());
                // `use a::b;` binds `b`, unless the statement aliases that
                // name (`use a::b as c;`, `use a::{self as c};`).
                bound.extend(
                    segments
                        .last()
                        .filter(|last| !aliased.contains(last))
                        .map(|last| (*last).to_owned()),
                );
            }
        }
        let chars: Vec<char> = code.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if !(chars[i].is_alphabetic() || chars[i] == '_')
                || i.checked_sub(1)
                    .is_some_and(|b| ident_char(chars[b]) || chars[b] == '\'')
            {
                i += 1;
                continue;
            }
            let start = i;
            while i < chars.len() && ident_char(chars[i]) {
                i += 1;
            }
            let after = i + chars[i..].iter().take_while(|c| c.is_whitespace()).count();
            if !chars[after..].starts_with(&[':', ':']) || chars.get(after + 2) == Some(&'<') {
                continue;
            }
            // What stands right before the name: a path segment (`a::`,
            // `<T>::`) makes it a middle one; a `::` after anything else (a
            // space, `->`, `(`) starts a crate-root path.
            let before = &chars[..start];
            if before.ends_with(&[':', ':']) {
                let beyond = &before[..before.len() - 2];
                let arrow = beyond.ends_with(&['-', '>']) || beyond.ends_with(&['=', '>']);
                if beyond
                    .last()
                    .is_some_and(|&c| ident_char(c) || (c == '>' && !arrow))
                {
                    continue;
                }
                rooted.insert(chars[start..i].iter().collect::<alloc::string::String>());
            }
            roots.insert(chars[start..i].iter().collect());
        }
        const PRIMITIVES: [&str; 17] = [
            "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
            "f32", "f64", "bool", "char", "str",
        ];
        roots.retain(|r| {
            !["crate", "super", "self", "Self"].contains(&r.as_str())
                && !r.starts_with(char::is_uppercase)
                && !PRIMITIVES.contains(&r.as_str())
                && !KEYWORDS.contains(&r.as_str())
                && !["clippy", "rustdoc", "rustfmt", "rust_analyzer"].contains(&r.as_str())
                && (!bound.contains(r) || used.contains(r) || rooted.contains(r))
        });
        roots
    }

    /// Whether `text` imports the crate root, `super` or `trust` itself as a
    /// module (`use crate as c;`, `use super::{self as t};`,
    /// `use crate::trust;`): what it then names through the alias is not
    /// seen as a path from `crate` or `trust`.
    #[cfg(feature = "std")]
    fn imports_a_root_module(text: &str) -> bool {
        let (_, uses) = without_uses(text);
        uses.iter().any(|statement| {
            let chars: Vec<char> = statement.trim().trim_start_matches("::").chars().collect();
            let mut paths = alloc::collections::BTreeSet::new();
            read_paths(&chars, &mut 0, Vec::new(), &mut paths);
            paths.iter().any(|path| {
                path == "crate::trust"
                    || path
                        .split("::")
                        .all(|s| ["crate", "super", "self"].contains(&s))
            })
        })
    }

    /// How many `super` a path in `text` climbs, at most: `super::super::x`
    /// is 2, as is `super::{super::x}`.
    #[cfg(feature = "std")]
    fn climb(text: &str) -> usize {
        fn from(chars: &[char], mut at: usize) -> usize {
            let mut count = 0;
            loop {
                while chars.get(at).is_some_and(|c| c.is_whitespace()) {
                    at += 1;
                }
                if !chars[at..].starts_with(&['s', 'u', 'p', 'e', 'r'])
                    || chars.get(at + 5).is_some_and(|&c| ident_char(c))
                {
                    return count;
                }
                count += 1;
                at += 5;
                while chars.get(at).is_some_and(|c| c.is_whitespace()) {
                    at += 1;
                }
                if !chars[at..].starts_with(&[':', ':']) {
                    return count;
                }
                at += 2;
                while chars.get(at).is_some_and(|c| c.is_whitespace()) {
                    at += 1;
                }
                if chars.get(at) == Some(&'{') {
                    let (elements, _) = use_group(chars, at);
                    return count + elements.iter().map(|e| from(e, 0)).max().unwrap_or(0);
                }
            }
        }
        let chars: Vec<char> = text.chars().collect();
        (0..chars.len())
            .filter(|&i| !i.checked_sub(1).is_some_and(|b| ident_char(chars[b])))
            .map(|i| from(&chars, i))
            .max()
            .unwrap_or(0)
    }

    /// Whether `text` brings the module `module` in under another name
    /// (`use super::rssig_path as p;`).
    #[cfg(feature = "std")]
    fn aliases(text: &str, module: &str) -> bool {
        text.match_indices(module).any(|(at, _)| {
            let rest = text[at + module.len()..].trim_start();
            // `m as p`, or `m::{self as p}`.
            let tree = rest
                .strip_prefix("::")
                .and_then(|tree| tree.strip_prefix('{'))
                .and_then(|tree| tree.split('}').next())
                .is_some_and(|tree| tree.split(',').any(|e| e.trim().starts_with("self ")));
            !text[..at].ends_with(ident_char) && (rest.starts_with("as ") || tree)
        })
    }

    /// One unit of rssig's builder or reader: what its code names outside
    /// `trust/` and, as external crates, anywhere.
    #[cfg(feature = "std")]
    struct Unit {
        /// The unit's files under `src/trust` (a directory ends in `/`),
        /// without its `tests.rs`, which a test-only declaration compiles.
        files: &'static str,
        /// Whether the unit declares a `tests` module, for tests only.
        tests: bool,
        /// Every path the code names that starts with `crate::`, outside
        /// `trust`, without the `crate::`.
        crate_paths: &'static [&'static str],
        /// Every first name the code takes from `trust` itself by `super`:
        /// a sibling module, or an item or an import of `trust.rs`.
        trust_names: &'static [&'static str],
        /// Every external crate it names (`core` and `alloc` included).
        externals: &'static [&'static str],
    }

    /// The units (LIB-T032, the table in `docs/tasks/lib-t032.md`).
    /// `rssig_path/` and `rssig_crl.rs` are the builder and the reader
    /// themselves; `path.rs` is the seam they sit behind.
    #[cfg(feature = "std")]
    const UNITS: [Unit; 3] = [
        Unit {
            files: "rssig_path/",
            tests: true,
            crate_paths: &[
                // The builder charges its work (LIMIT-T015).
                "verify::budget::Budget",
                "crypto::BudgetedAlgorithm",
                // `error.rs` writes the path reports of the JSON contract
                // (LIB-T021).
                "domain::ErrorCode",
                "domain::Stage",
                "domain::VerificationError",
                "domain::hex",
                // A path error names an OID from its octets.
                "oid::exact_oid",
            ],
            // An issuer is found by OpenSSL's name comparison, `names`
            // (PATH-037).
            trust_names: &["names", "not_after", "not_before", "path"],
            externals: &["alloc", "anyhow", "core", "rustls_pki_types", "serde_json"],
        },
        Unit {
            files: "rssig_crl.rs",
            tests: true,
            // The reader re-encodes the CRL and its stand-in copy.
            crate_paths: &["universal_string::crl_der"],
            trust_names: &["crl_reading", "rssig_path"],
            externals: &["alloc", "der", "x509_cert"],
        },
        Unit {
            files: "path.rs",
            tests: false,
            crate_paths: &["domain::VerificationError", "verify::budget::Budget"],
            trust_names: &["DecodedCertificate", "ExtensionDefect", "policy"],
            externals: &["alloc", "anyhow", "core", "rustls_pki_types"],
        },
    ];

    /// What is wrong with `files` (name and text) of a unit, one line each:
    /// a `crate::` path, a name taken from `trust` by `super` or an external
    /// crate they name that the unit does not list, one it lists that they no
    /// longer name, and a form the scans cannot read (a glob import, an
    /// extern-crate item, an `include!`, an inline module, a `#[path]`
    /// outside tests, a `super::` that climbs past `trust`).
    #[cfg(feature = "std")]
    fn unit_findings(
        files: &[(alloc::string::String, alloc::string::String)],
        listed: (&[&str], &[&str], &[&str]),
        local_modules: &[&str],
    ) -> Vec<alloc::string::String> {
        use alloc::collections::BTreeSet;
        let (crate_paths, trust_names, externals) = listed;
        let mut findings = Vec::new();
        let (mut named_paths, mut named_trust, mut named_roots) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for (name, source) in files {
            let text = production_text(source);
            // How deep the file's module is under `trust`: `super` climbs
            // that many modules at most, and the last is `trust` itself.
            let module = name.trim_end_matches(".rs");
            let module = module.strip_suffix("/mod").unwrap_or(module);
            let limit = module.split('/').count();
            if climb(&text) > limit {
                findings.push(alloc::format!("{name}: a `super::` that leaves trust"));
            }
            // What the file takes from `trust` by `super::`, whatever the
            // spelling (`super::super::x`, `super::{super::x}`).
            named_trust.extend(
                paths_after(&text, "super::")
                    .into_iter()
                    .filter_map(|path| {
                        let segments: Vec<&str> = path.split("::").collect();
                        let up = segments.iter().take_while(|s| **s == "super").count();
                        segments
                            .get(limit - 1)
                            .filter(|_| up == limit - 1)
                            .map(|s| (*s).to_owned())
                    }),
            );
            for (form, found) in [
                ("a glob import of a crate or module", text.contains("::*")),
                (
                    "an extern-crate item",
                    text.contains(concat!("extern ", "crate")),
                ),
                ("an include! macro", text.contains("include!")),
                (
                    "an import of the crate root, `super` or `trust` as a module",
                    imports_a_root_module(&text),
                ),
                ("an inline module", untested_inline_modules(source)),
                (
                    "a #[path] attribute outside tests",
                    path_attribute_outside_tests(source),
                ),
            ] {
                if found {
                    findings.push(alloc::format!("{name}: {form}"));
                }
            }
            named_paths.extend(paths_after(&text, "crate::"));
            named_roots.extend(path_roots(&text));
        }
        // `crate::trust::x` is a name taken from `trust` too.
        named_trust.extend(named_paths.iter().filter_map(|path| {
            let rest = path.strip_prefix("trust::")?;
            Some(rest.split("::").next().unwrap().to_owned())
        }));
        named_paths.retain(|p| p.split("::").next() != Some("trust"));
        named_roots.retain(|r| !local_modules.contains(&r.as_str()));
        for (kind, named, listed) in [
            ("crate path", &named_paths, crate_paths),
            ("name from trust by super", &named_trust, trust_names),
            ("external crate", &named_roots, externals),
        ] {
            for new in named.iter().filter(|n| !listed.contains(&n.as_str())) {
                findings.push(alloc::format!("{kind} named, not listed: {new}"));
            }
            for stale in listed.iter().filter(|l| !named.contains(**l)) {
                findings.push(alloc::format!("{kind} listed, not named: {stale}"));
            }
        }
        findings
    }

    /// The `.rs` files of `unit`, as (path under `src/trust`, text).
    #[cfg(feature = "std")]
    fn unit_files(unit: &Unit) -> Vec<(alloc::string::String, alloc::string::String)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/trust");
        let mut found = Vec::new();
        let mut pending = vec![root.join(unit.files)];
        while let Some(path) = pending.pop() {
            if path.is_dir() {
                for entry in std::fs::read_dir(&path).unwrap() {
                    let path = entry.unwrap().path();
                    // The unit's own `tests.rs` or `tests/` is left out;
                    // `declares_tests_for_tests_only` holds it to a
                    // test-only declaration.
                    let name = path.file_name().unwrap().to_string_lossy().into_owned();
                    if !(path.parent() == Some(&root.join(unit.files))
                        && (name == "tests" || name == "tests.rs"))
                    {
                        pending.push(path);
                    }
                }
            } else if path.extension().is_some_and(|e| e == "rs") {
                let name = path
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let source = std::fs::read_to_string(&path)
                    .unwrap()
                    .replace("\r\n", "\n");
                found.push((name, source));
            }
        }
        found.sort();
        found
    }

    /// The names of `manifest`'s dependencies, with `-` as `_`, in the
    /// `dependencies` tables, whatever form the key takes (`a = ...`,
    /// `a.workspace = true`).
    #[cfg(feature = "std")]
    fn dependency_names(manifest: &str) -> Vec<alloc::string::String> {
        let mut names = Vec::new();
        let mut in_dependencies = false;
        for line in manifest.lines().map(str::trim) {
            if line.starts_with('[') {
                in_dependencies = line.contains("dependencies");
                // `[dependencies.name]`
                if let Some((_, name)) = line.trim_matches(['[', ']']).split_once("dependencies.") {
                    names.push(name.replace('-', "_"));
                    in_dependencies = false;
                }
            } else if in_dependencies && !line.starts_with('#') && line.contains('=') {
                let key: alloc::string::String = line
                    .chars()
                    .take_while(|c| !c.is_whitespace() && !matches!(c, '=' | '.'))
                    .collect();
                names.push(key.replace('-', "_"));
            }
        }
        names
    }

    /// LIB-T032: the path builder (`rssig_path/`) and the CRL reader
    /// (`rssig_crl.rs`), with the seam they sit behind (`path.rs`), name
    /// outside `trust/` only the `crate::` paths, the names taken from
    /// `trust` by `super` and the external crates of [`UNITS`]. A new one
    /// fails here, so the dependency on the rest of the engine cannot grow
    /// unseen (LIB-T033 narrows it, LIB-T034 asks whether it becomes a
    /// package).
    #[test]
    #[cfg(feature = "std")]
    fn the_path_builder_and_crl_reader_name_only_what_is_listed() {
        let dependencies = dependency_names(include_str!("../Cargo.toml"));
        assert!(
            dependencies.iter().any(|d| d == "anyhow"),
            "{dependencies:?}"
        );
        for unit in &UNITS {
            let files = unit_files(unit);
            assert!(!files.is_empty(), "{}", unit.files);
            let main_name = if unit.files.ends_with('/') {
                alloc::format!("{}mod.rs", unit.files)
            } else {
                unit.files.into()
            };
            let main = &files.iter().find(|(name, _)| *name == main_name).unwrap().1;
            // The module's tests are compiled for tests only, so the scan
            // may leave their file out.
            if unit.tests {
                assert!(declares_tests_for_tests_only(main), "{}", unit.files);
            }
            // A unit of one file has no child module but its tests, whose
            // file the scan would not read.
            let local: Vec<&str> = file_modules(main);
            if !unit.files.ends_with('/') {
                let allowed: &[&str] = if unit.tests { &["tests"] } else { &[] };
                assert!(local.iter().all(|m| allowed.contains(m)), "{}", unit.files);
            }
            // A child module of the unit is not a crate: its name is not
            // one a dependency has.
            for module in &local {
                assert!(
                    !dependencies.iter().any(|d| d == module)
                        && !["core", "alloc", "std"].contains(module),
                    "{module} is a dependency's name"
                );
            }
            let findings = unit_findings(
                &files,
                (unit.crate_paths, unit.trust_names, unit.externals),
                &local,
            );
            assert_eq!(
                findings,
                Vec::<alloc::string::String>::new(),
                "{}",
                unit.files
            );
        }
    }

    /// What each test-only module (`TEST_ONLY`) names of rssig's builder and
    /// reader outside tests: its reach into their internals (LIB-T032).
    /// Each is declared under a cfg only tests and the test-only features
    /// meet (`no_production_module_names_webpki`), so none of it is in a
    /// product build.
    #[cfg(feature = "std")]
    const DIFFERENTIAL_REACH: [(&str, &[&str]); 5] = [
        (
            "crl_differential.rs",
            &[
                "rssig_crl::read",
                "rssig_crl::reading",
                "rssig_crl::verdict",
                "rssig_crl::webpki_reading",
            ],
        ),
        (
            "crosscheck.rs",
            &["rssig_crl::reading", "rssig_path::has_predicted_difference"],
        ),
        (
            "differential.rs",
            &[
                "rssig_path::PathError",
                "rssig_path::Prediction",
                "rssig_path::Rssig",
                // PATH-T033: which name-constraint rules of rssig's search,
                // ones webpki lacks, a search's certificates and roots meet.
                "rssig_path::constraint_rules",
                // PATH-T032: which signer and candidates meet the
                // key-identifier rule of rssig's search, which webpki lacks.
                "rssig_path::key_identifier_rules",
                "rssig_path::purpose_text",
                "rssig_path::readings",
                "rssig_path::spells_a_name_otherwise",
            ],
        ),
        ("webpki_crl.rs", &[]),
        (
            "webpki_path.rs",
            &[
                "rssig_path::algorithm_oid",
                "rssig_path::purpose_text",
                "rssig_path::required_eku_message",
            ],
        ),
    ];

    /// Every item the differentials reach, the file of `src/trust` that
    /// declares it and whether a product build compiles it. An item only a
    /// test-only module needs is declared behind a cfg that only tests and
    /// the test-only features meet, so a product build cannot name it.
    #[cfg(feature = "std")]
    const REACHED: [(&str, &str, bool); 15] = [
        // The builder and the reader themselves.
        ("rssig_path::PathError", "rssig_path/mod.rs", true),
        ("rssig_path::Rssig", "rssig_path/mod.rs", true),
        ("rssig_crl::read", "rssig_crl.rs", true),
        ("rssig_crl::reading", "rssig_crl.rs", true),
        ("rssig_crl::verdict", "rssig_crl.rs", true),
        // Only the test-only modules read what these give.
        ("rssig_crl::webpki_reading", "rssig_crl.rs", false),
        ("rssig_path::Prediction", "rssig_path/mod.rs", false),
        ("rssig_path::algorithm_oid", "rssig_path/mod.rs", false),
        ("rssig_path::constraint_rules", "rssig_path/mod.rs", false),
        (
            "rssig_path::key_identifier_rules",
            "rssig_path/mod.rs",
            false,
        ),
        (
            "rssig_path::has_predicted_difference",
            "rssig_path/mod.rs",
            false,
        ),
        ("rssig_path::purpose_text", "rssig_path/mod.rs", false),
        ("rssig_path::readings", "rssig_path/mod.rs", false),
        (
            "rssig_path::spells_a_name_otherwise",
            "rssig_path/mod.rs",
            false,
        ),
        (
            "rssig_path::required_eku_message",
            "rssig_path/mod.rs",
            false,
        ),
    ];

    /// Whether `text` declares `name`: as a function or a struct, or in a
    /// `use`.
    #[cfg(feature = "std")]
    fn declares(text: &str, name: &str) -> bool {
        let word = |at: usize, in_text: &str| {
            !in_text[..at].chars().next_back().is_some_and(ident_char)
                && !in_text[at + name.len()..]
                    .chars()
                    .next()
                    .is_some_and(ident_char)
        };
        let named = |in_text: &str| in_text.match_indices(name).any(|(at, _)| word(at, in_text));
        let (code, uses) = without_uses(text);
        uses.iter().any(|statement| named(statement))
            || code.lines().any(|line| {
                let item = without_visibility(line.trim_start());
                ["fn ", "struct "].iter().any(|kind| {
                    item.strip_prefix(kind).is_some_and(|rest| {
                        rest.starts_with(name)
                            && !rest[name.len()..].chars().next().is_some_and(ident_char)
                    })
                })
            })
    }

    /// LIB-T032: the test-only modules reach into the builder and the reader
    /// only as [`DIFFERENTIAL_REACH`] lists, and each item they reach is
    /// where [`REACHED`] says and compiled in a product build only if it
    /// says so.
    #[test]
    #[cfg(feature = "std")]
    fn the_test_only_modules_reach_only_the_listed_builder_internals() {
        use alloc::collections::BTreeSet;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/trust");
        let read = |file: &str| {
            std::fs::read_to_string(root.join(file))
                .unwrap()
                .replace("\r\n", "\n")
        };
        // Every test-only module is scanned.
        assert_eq!(DIFFERENTIAL_REACH.len(), TEST_ONLY.len());
        let mut reached = BTreeSet::new();
        for (file, listed) in DIFFERENTIAL_REACH {
            // The file is a test-only module.
            assert!(
                TEST_ONLY
                    .iter()
                    .any(|(module, _)| alloc::format!("{module}.rs") == file),
                "{file}"
            );
            let text = production_text(&read(file));
            let mut named = BTreeSet::new();
            for module in ["rssig_path", "rssig_crl"] {
                for path in paths_after(&text, &alloc::format!("{module}::")) {
                    named.insert([module, path.split("::").next().unwrap()].join("::"));
                }
            }
            let listed: BTreeSet<alloc::string::String> =
                listed.iter().map(|item| (*item).into()).collect();
            assert_eq!(named, listed, "{file}");
            // A module brought in under another name hides what it names.
            assert!(
                !aliases(&text, "rssig_path") && !aliases(&text, "rssig_crl"),
                "{file}"
            );
            reached.extend(named);
        }
        let rows: BTreeSet<alloc::string::String> =
            REACHED.iter().map(|(item, _, _)| (*item).into()).collect();
        assert_eq!(reached, rows);
        for (item, home, product) in REACHED {
            let name = item.split_once("::").unwrap().1;
            let source = read(home);
            assert!(declares(&blanked(&source, true), name), "{item} in {home}");
            assert_eq!(declares(&production_text(&source), name), product, "{item}");
        }
        // The detector: a declaration is one, a call or a longer name is not.
        for (text, name, expected) in [
            ("pub(crate) fn readings(\n", "readings", true),
            ("pub(crate) struct Prediction;\n", "Prediction", true),
            (
                "pub(crate) use error::{algorithm_oid, purpose_text};\n",
                "purpose_text",
                true,
            ),
            (
                "fn readings_of() {}\nuse e::Prediction2;\nlet _ = readings(x);\n",
                "readings",
                false,
            ),
            (
                "fn readings_of() {}\nuse e::Prediction2;\n",
                "Prediction",
                false,
            ),
        ] {
            assert_eq!(declares(text, name), expected, "{text}");
        }
    }

    /// The scans find what they must (LIB-T032): a new `crate::` path or
    /// external crate, planted in the real sources, is a finding; a comment,
    /// a string and an item only tests compile are not.
    #[test]
    #[cfg(feature = "std")]
    fn the_boundary_scans_read_what_they_must() {
        use alloc::collections::BTreeSet;
        fn texts(set: &BTreeSet<alloc::string::String>) -> Vec<&str> {
            set.iter().map(String::as_str).collect()
        }
        // What the scans leave out of the text, and what they keep.
        let source = concat!(
            "// chrono::Utc\n/* a::b /* c::d */ */\nfn a() { let _ = \"e::f\"; let _ = 'g'; }\n",
            "fn b<'a>(x: &'a str) -> &'a str { x }\nconst R: &str = r#\"h::i \" j::k\"#;\n",
        );
        assert_eq!(
            blanked(source, true).split_whitespace().collect::<Vec<_>>(),
            [
                "fn", "a()", "{", "let", "_", "=", ";", "let", "_", "=", ";", "}", "fn",
                "b<'a>(x:", "&'a", "str)", "->", "&'a", "str", "{", "x", "}", "const", "R:",
                "&str", "=", ";"
            ]
        );
        assert_eq!(blanked(source, true).len(), source.len());
        let with_strings = blanked("let a = \"x::y\"; // z\n", false);
        assert!(with_strings.contains("x::y") && !with_strings.contains('z'));
        // A raw byte string and a raw string with a prefix end where they do.
        for prefix in ["br", "cr", "r"] {
            let text = alloc::format!("const A: &[u8] = {prefix}#\"a\\\"#; use url::X;");
            assert_eq!(texts(&path_roots(&text)), ["url"], "{prefix}");
        }
        // The items and statements a test-only `cfg` gates are left out,
        // whatever follows the attribute and wherever it stands.
        let gated = "use a::A;\n#[cfg(test)]\nuse ::der::Encode;\n#[cfg(any(\n    test,\n    feature = \"crl-differential\"\n))]\n/// doc\n#[allow(dead_code)]\npub(super) fn f(a: [u8; 4]) {\n    chrono::Utc::now();\n}\n#[cfg(feature = \"std\")]\nuse b::B;\nfn g() {\n    #[cfg(feature = \"crl-differential\")]\n    if x {\n        c::d();\n    }\n    #[cfg(test)]\n    let _ = e::f();\n    h::i();\n}\n#[cfg(not(test))]\nuse j::J;\n#[cfg(all(test, feature = \"std\"))]\nuse k::{K, L};\nuse m::M;\n";
        let kept = production_text(gated);
        for name in ["a::A", "b::B", "h::i", "j::J", "m::M"] {
            assert!(kept.contains(name), "{name}: {kept}");
        }
        for name in ["der", "chrono", "c::d", "e::f", "k::"] {
            assert!(!kept.contains(name), "{name}: {kept}");
        }
        let kept = production_text(
            "fn f() {\n    #[cfg(test)] // note\n    let x = if a { 1 } else { url::x() };\n    #[cfg(test)] let _ = p::q();\n    keep::it();\n}\n#[cfg(test)] // note\nuse gone::G;\nuse stay::S;\n",
        );
        for name in ["keep::it", "stay::S"] {
            assert!(kept.contains(name), "{name}: {kept}");
        }
        for name in ["url::", "p::q", "gone::G"] {
            assert!(!kept.contains(name), "{name}: {kept}");
        }
        // A gated last parameter or field leaves what follows the list.
        for text in [
            "fn f(a: u8, #[cfg(test)] b: u8) {}\nuse keep::K;",
            "struct S(u8, #[cfg(test)] u8);\nuse keep::K;",
            "const A: [u8; 2] = [1, #[cfg(test)] 2];\nuse keep::K;",
        ] {
            assert!(production_text(text).contains("keep::K"), "{text}");
        }
        // A gated field, variant or match arm ends at its comma.
        let kept = production_text(
            "enum E { A, #[cfg(test)] B(u8), C(keep::U) }\nstruct S { a: u8, #[cfg(test)] pub(crate) b: u8, c: keep::V }\nfn f() { match x { A => 1, #[cfg(test)] B => { gone::g() }, C => keep::w() } }\n",
        );
        for name in ["keep::U", "keep::V", "keep::w"] {
            assert!(kept.contains(name), "{name}: {kept}");
        }
        assert!(!kept.contains("gone"), "{kept}");
        // Paths and use trees, a tree directly after the prefix and a
        // nested one included, and a glob.
        let paths = paths_after(
            "use crate::domain::{ErrorCode as E,\n    Stage};\nuse crate::oid::exact_oid;\nfn f() { crate::domain::hex(x); crate::a::B::<T>::c; my_crate::y; }\nuse crate::{p::P, q::{Q, R}, s::*};\n",
            "crate::",
        );
        assert_eq!(
            texts(&paths),
            [
                "a::B",
                "domain::ErrorCode",
                "domain::Stage",
                "domain::hex",
                "oid::exact_oid",
                "p::P",
                "q::Q",
                "q::R",
                "s::*"
            ]
        );
        // The names a path starts with, which are crates or modules.
        let roots = path_roots(concat!(
            "use alloc::{boxed::Box, vec::Vec};\nuse anyhow::{self, Result};\nuse ::der::Encode;\n",
            "use serde_json;\nuse {core::time::Duration, rsa as r};\n",
            "use super::path::X;\nuse crate::a::B;\n",
            "fn f(_: ::x509_cert::Name) { let _ = u64::from(1u8); Self::A; Vec::<u8>::new();\n",
            "    let _ = a.collect::<Vec<_>>(); <T as Tr>::Assoc::v(); chrono ::Utc::now(); p::q::r::s(); }",
        ));
        assert_eq!(
            texts(&roots),
            [
                "alloc",
                "anyhow",
                "chrono",
                "core",
                "der",
                "p",
                "rsa",
                "serde_json",
                "x509_cert"
            ]
        );
        // A path from the crate root after `->`, `=>` or a keyword, and one
        // in a tree after `::`, is a root; a module a `use` brings in is not.
        for text in [
            "fn f() -> ::url::Url { 1 }",
            "fn f() { match x { A => ::url::x(), } }",
            "impl ::url::Tr for X {}",
            "fn f<T: ::url::Tr>() {}",
            "fn f(_: <T as ::url::Tr>::Out) {}",
            "fn f() { loop { break ::url::x(); } }",
            "fn f(_: &'a ::url::T) {}",
            concat!("use :", ":{url::Url};"),
        ] {
            assert_eq!(texts(&path_roots(text)), ["url"], "{text}");
        }
        for (text, expected) in [
            ("use core::fmt;\nfn f(_: fmt::Formatter) {}", &["core"][..]),
            (
                "use core::{slice, iter};\nfn f() { slice::from_ref(x); iter::once(y); }",
                &["core"],
            ),
            ("use super::crl_reading;\nfn f() { crl_reading::X; }", &[]),
            ("fn f(_: <T as Tr>::Out::V) {}", &[]),
            ("use core::fmt as f;\nfn g(_: f::Formatter) {}", &["core"]),
            (
                "use x509_cert::ext::pkix;\nfn f(_: pkix::Foo) {}",
                &["x509_cert"],
            ),
            (
                "use anyhow::anyhow;\nfn f() { anyhow::anyhow!(\"x\"); }",
                &["anyhow"],
            ),
            (
                "use x509_cert::der as xder;\nfn f() -> der::Result<()> { xder::x() }",
                &["der", "x509_cert"],
            ),
            ("use a::sha2;\nfn f() { ::sha2::X::new(); }", &["a", "sha2"]),
            (
                "use core::{fmt, ptr as p};\nfn f(_: fmt::Formatter, _: p::X) {}",
                &["core"],
            ),
            ("use a::{b, c as d};\nfn f() { b::x(); d::y(); }", &["a"]),
            (
                "use super::{rssig_path as p, crl_reading};\nfn g() { crl_reading::X; p::Y; }",
                &[],
            ),
            (
                "use x509_cert::der::{self as d};\nfn f() -> der::Result<()> { der::x() }",
                &["der", "x509_cert"],
            ),
            (
                "#[allow(clippy::too_many_arguments)]\n#[rustfmt::skip]\nfn f() {}",
                &[],
            ),
        ] {
            assert_eq!(texts(&path_roots(text)), expected, "{text}");
        }
        assert_eq!(
            dependency_names(
                "[package]\nname = \"x\"\n[dependencies.foo-bar]\nversion = \"1\"\n[dev-dependencies]\nbaz.workspace = true\n# c = 1\nqux = { workspace = true }\n"
            ),
            ["foo_bar", "baz", "qux"]
        );
        // How far a path climbs, and a module under another name.
        for (text, expected) in [
            ("pub(super) fn f() {}", 1),
            ("let _ = super::x;", 1),
            ("let _ = super::super::x;", 2),
            ("use super::{super::domain::X};", 2),
            ("use super::{a, super::{b}};", 2),
            ("use super::{a, b};", 1),
            ("let supers = 1;", 0),
        ] {
            assert_eq!(climb(text), expected, "{text}");
        }
        for (text, expected) in [
            ("use crate as c;", true),
            ("use crate::trust as t;", true),
            ("use crate::trust;", true),
            ("use super::{self as t};", true),
            ("use super::super as t;", true),
            ("use crate::{self};", true),
            ("use crate::domain::X;", false),
            ("use super::path::X;", false),
            ("use crate::trust::TrustStore;", false),
            ("use self::x::Y;", false),
        ] {
            assert_eq!(imports_a_root_module(text), expected, "{text}");
        }
        assert!(aliases("use super::rssig_path as p;", "rssig_path"));
        assert!(aliases("use super::rssig_path::{self as p};", "rssig_path"));
        assert!(!aliases(
            "use super::rssig_path::{a, selfish};",
            "rssig_path"
        ));
        assert!(!aliases("use super::rssig_path::X;", "rssig_path"));
        assert!(!aliases("use super::my_rssig_path as p;", "rssig_path"));
        // The unit check, on the real sources with one violation planted
        // each: a new `crate::` path, a new name from `trust`, a new crate
        // (in a use and in a path), an unreadable form, a climb past `trust`;
        // and the same in a test.
        let unit = &UNITS[0];
        let files = unit_files(unit);
        let mod_rs = files
            .iter()
            .find(|(n, _)| n == "rssig_path/mod.rs")
            .unwrap();
        let local = file_modules(&mod_rs.1);
        let listed = (unit.crate_paths, unit.trust_names, unit.externals);
        let check_in = |file: &str, plant: &str| {
            let mut planted = files.clone();
            let target = planted.iter_mut().find(|(name, _)| name == file).unwrap();
            target.1.push_str(plant);
            unit_findings(&planted, listed, &local)
        };
        let check = |plant: &str| check_in("rssig_path/mod.rs", plant);
        assert_eq!(unit_findings(&files, listed, &local), Vec::<String>::new());
        for (plant, expected) in [
            (
                "fn f() { let _ = crate::report::DecodedCertificate::decode; }",
                &["crate path named, not listed: report::DecodedCertificate::decode"][..],
            ),
            (
                "use crate::{domain::Code, oid::exact_oid};",
                &["crate path named, not listed: domain::Code"],
            ),
            (
                "use super::DecodedCertificate;",
                &["name from trust by super named, not listed: DecodedCertificate"],
            ),
            (
                "use chrono::Utc;",
                &["external crate named, not listed: chrono"],
            ),
            (
                "fn f() -> u8 { ::url::x() }",
                &["external crate named, not listed: url"],
            ),
            (
                "#[derive(serde::Deserialize)]\nstruct S;",
                &["external crate named, not listed: serde"],
            ),
            (
                "use super::*;",
                &[
                    "rssig_path/mod.rs: a glob import of a crate or module",
                    "name from trust by super named, not listed: *",
                ],
            ),
            (
                "use super::{super::domain::X};",
                &["rssig_path/mod.rs: a `super::` that leaves trust"],
            ),
            (
                "include!(\"x.rs\");",
                &["rssig_path/mod.rs: an include! macro"],
            ),
            ("mod inner {}", &["rssig_path/mod.rs: an inline module"]),
        ] {
            assert_eq!(check(&alloc::format!("\n{plant}\n")), expected, "{plant}");
        }
        // A name taken from `trust` by its path, and by a tree in a file of
        // the unit's own directory, is one too.
        assert_eq!(
            check("\nuse crate::trust::TrustStore;\nfn f() { crate::trust::policy::x(); }\n"),
            [
                "name from trust by super named, not listed: TrustStore",
                "name from trust by super named, not listed: policy"
            ]
        );
        assert_eq!(
            check_in("rssig_path/cert.rs", "\nuse super::{super::unlisted::X};\n"),
            ["name from trust by super named, not listed: unlisted"]
        );
        assert_eq!(
            check_in("rssig_path/cert.rs", "\nuse super::{super::super::X};\n"),
            ["rssig_path/cert.rs: a `super::` that leaves trust"]
        );
        assert_eq!(
            check("\nuse crate as c;\nfn f() { c::report::X::y(); }\n"),
            ["rssig_path/mod.rs: an import of the crate root, `super` or `trust` as a module"]
        );
        // `super::super` climbs to `trust` from the file of a nested module.
        let nested = [(
            "rssig_path/sub/mod.rs".to_owned(),
            "use super::super::x;".to_owned(),
        )];
        let found = unit_findings(&nested, (&[], &["x"], &[]), &[]);
        assert_eq!(found, Vec::<String>::new());
        // What a test-only `cfg` gates, a comment and a string do not count.
        assert_eq!(
            check(
                "\n#[cfg(test)]\nfn f() { chrono::Utc::now(); let _ = crate::report::X; let _ = super::Y; }\n// url::x\nconst S: &str = \"url::x\";\n"
            ),
            Vec::<String>::new()
        );
        // A listed entry no code names is stale.
        let stale = unit_findings(&files, (&["domain::hex", "gone::X"], &[], &[]), &local);
        assert!(
            stale
                .iter()
                .any(|f| f == "crate path listed, not named: gone::X"),
            "{stale:?}"
        );
    }
}

/// PATH-031, PATH-032: an accepted path's intermediate is reported from the
/// bytes of the embedded certificate the builder read it from, which it is
/// found by: the builder reads each embedded certificate as the file holds it.
#[cfg(test)]
mod reported_from_input_bytes {
    use super::*;

    /// The two embedded certificates of `good-intermediate-explicit-false.exe`,
    /// each written with `critical FALSE` on an extension, so each differs
    /// from its re-encoding.
    fn embedded() -> Vec<DecodedCertificate> {
        let pe = crate::parse::Pe::parse(include_bytes!(
            "../../tests/fixtures/good-intermediate-explicit-false.exe"
        ))
        .unwrap();
        let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
        let certificates: Vec<_> = sd
            .certificate_choices()
            .iter()
            .map(|choice| DecodedCertificate::decode(choice.as_der()).unwrap())
            .collect();
        for certificate in &certificates {
            // The premise: the file's bytes are not the re-encoding.
            assert_ne!(certificate.der(), certificate.to_der().unwrap());
        }
        certificates
    }

    /// CRL-T109: the evidence of `evaluate_crls` hashes and holds the bytes
    /// the certificate was decoded from, so the `certificate_sha256` of a
    /// revocation result and the reports of its lists are the `chain`'s, not
    /// those of the re-encoding.
    #[test]
    fn revocation_evidence_holds_the_bytes_the_certificate_was_decoded_from() {
        let certificates = embedded();
        let issuer = IssuerKey {
            spki: Vec::new(),
            key_id: None,
            certificates: Vec::new(),
            other_key_ids: Vec::new(),
            undisprovable: false,
            crl_sign: true,
            key_usage_malformed: None,
            key_usage_omits: false,
        };
        for certificate in &certificates {
            let reencoded = certificate.to_der().unwrap();
            let evidence = evaluate_crls(
                certificate,
                Position::Signer { signed_at: None },
                &issuer,
                &[],
                loading::RefusedCrls {
                    bodies: &[],
                    names: &Default::default(),
                },
                1_800_000_000,
                &mut |_, _| Ok(Some(true)),
            )
            .unwrap();
            let sha256 =
                |bytes: &[u8]| crate::domain::hex(&crate::crypto::Hash::Sha256.digest(bytes));
            assert_eq!(evidence.certificate.der(), certificate.der());
            assert_eq!(evidence.sha256, sha256(certificate.der()));
            assert_ne!(evidence.sha256, sha256(&reencoded));
            // A list's report is the certificate's report from the file.
            let evidence = [&evidence];
            let listed = reports(&evidence, |outcome| {
                matches!(outcome, Outcome::Missing(None))
            })
            .1;
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].sha256, sha256(certificate.der()));
            assert_eq!(listed[0].der_hex, crate::domain::hex(certificate.der()));
        }
    }

    fn path(intermediates: Vec<CertificateDer<'static>>) -> AcceptedPath {
        AcceptedPath {
            intermediates,
            anchor_roots: vec![0],
        }
    }

    fn held(certificate: &DecodedCertificate) -> CertificateDer<'static> {
        CertificateDer::from(certificate.der().to_vec())
    }

    fn store() -> TrustStore {
        let mut store = TrustStore::default();
        store
            .add_roots(include_bytes!("../../tests/fixtures/root.der"))
            .unwrap();
        store
    }

    #[test]
    fn an_intermediate_is_found_by_the_bytes_the_builder_read_and_reported_from_them() {
        let certificates = embedded();
        let found = embedded_certificate(&certificates, certificates[1].der()).unwrap();
        assert_eq!(found.der(), certificates[1].der());
        let chain = TrustStore::chain_report(
            certificates[0].report(),
            &path(vec![held(&certificates[1])]),
            &certificates,
            &TrustCache::default().roots(&store().roots),
        )
        .unwrap();
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0].der_hex, crate::domain::hex(certificates[0].der()));
        assert_eq!(chain[1].der_hex, crate::domain::hex(certificates[1].der()));
        assert_eq!(
            chain[1].sha256,
            crate::domain::hex(&crate::crypto::Hash::Sha256.digest(certificates[1].der()))
        );
        // The configured root, as configured.
        assert_eq!(
            chain[2].der_hex,
            crate::domain::hex(include_bytes!("../../tests/fixtures/root.der"))
        );
    }

    /// PATH-T054: a candidate whose anchor stands for no configured root
    /// fails PATH-007's rule for a signer without an extKeyUsage, as
    /// `anchor_key` fails it, so no such path is accepted with no root read.
    #[test]
    fn an_anchor_without_roots_fails_the_eku_free_rule() {
        let certificates = embedded();
        let budget = Budget::default();
        let evaluator = PathEvaluator {
            signer: &certificates[0],
            embedded: &certificates,
            eku_free: true,
            roots_with_eku: &[],
            anchor_certificates: &[],
            anchor_crl_sign: &[],
            crls: &[],
            refused: loading::RefusedCrls {
                bodies: &[],
                names: &Default::default(),
            },
            now: 1_800_000_000,
            revocation: false,
            lifetime_signed_at: None,
            signer_signed_at: None,
            fractional_at: None,
            policy_inputs: &PolicyInputs::RSSIG,
            policy_steps: Default::default(),
            budget: &budget,
            state: Default::default(),
        };
        let path = CandidatePath {
            intermediates: Vec::new(),
            anchor_roots: Vec::new(),
        };
        assert_eq!(
            evaluator.check_eku_free(&path, core::slice::from_ref(&certificates[0])),
            Err(PathRejection::AnchorWithoutRoot)
        );
    }

    /// The certificates of a candidate path, which the rejections that name
    /// one report (a CA issued after the signing time, a CA expired at a
    /// fractional signing time), are the embedded ones with their bytes.
    #[test]
    fn a_candidate_paths_certificates_keep_the_bytes_they_were_decoded_from() {
        let certificates = embedded();
        let budget = Budget::default();
        let evaluator = PathEvaluator {
            signer: &certificates[0],
            embedded: &certificates,
            eku_free: false,
            roots_with_eku: &[],
            anchor_certificates: &[],
            anchor_crl_sign: &[],
            crls: &[],
            refused: loading::RefusedCrls {
                bodies: &[],
                names: &Default::default(),
            },
            now: 1_800_000_000,
            revocation: false,
            lifetime_signed_at: None,
            signer_signed_at: None,
            fractional_at: None,
            policy_inputs: &PolicyInputs::RSSIG,
            policy_steps: Default::default(),
            budget: &budget,
            state: Default::default(),
        };
        let path = evaluator
            .path_certificates(&CandidatePath {
                intermediates: vec![held(&certificates[1])],
                anchor_roots: vec![0],
            })
            .unwrap();
        assert_eq!(path.len(), 2);
        assert_eq!(path[0].der(), certificates[0].der());
        assert_eq!(path[1].der(), certificates[1].der());
        // An intermediate no embedded certificate stands for is unreadable.
        assert!(matches!(
            evaluator.path_certificates(&CandidatePath {
                intermediates: vec![CertificateDer::from(vec![0x30, 0x00])],
                anchor_roots: vec![0],
            }),
            Err(PathRejection::Unreadable)
        ));
    }

    /// A path whose intermediate is no embedded certificate fails closed
    /// rather than reporting a certificate no input holds.
    #[test]
    fn an_intermediate_that_is_not_embedded_fails_the_chain_report() {
        let certificates = embedded();
        let foreign =
            CertificateDer::from(include_bytes!("../../tests/fixtures/path-issuer.der").to_vec());
        assert!(embedded_certificate(&certificates, foreign.as_ref()).is_none());
        let error = TrustStore::chain_report(
            certificates[0].report(),
            &path(vec![foreign]),
            &certificates,
            &TrustCache::default().roots(&store().roots),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("is not an embedded certificate"),
            "{error:#}"
        );
    }

    /// The re-encoding of an embedded certificate is not the certificate the
    /// builder read: it was given the bytes the file holds (PATH-032), so a
    /// path never names an intermediate by its re-encoding, and one that does
    /// is no embedded certificate.
    #[test]
    fn the_re_encoding_of_an_embedded_certificate_is_not_the_one_the_builder_read() {
        let certificates = embedded();
        let reencoded = certificates[1].to_der().unwrap();
        assert!(embedded_certificate(&certificates, &reencoded).is_none());
    }

    /// Copies that re-encode alike (the same certificate and signature, written
    /// two ways) are one candidate, the first in file order; a copy with
    /// another signature is another certificate and a candidate of its own
    /// (PATH-032, PATH-009).
    #[test]
    fn of_copies_that_re_encode_alike_only_the_first_is_a_candidate() {
        let certificates = embedded();
        let canonical = DecodedCertificate::decode(&certificates[1].to_der().unwrap()).unwrap();
        for copies in [
            [certificates[1].clone(), canonical.clone()],
            [canonical.clone(), certificates[1].clone()],
        ] {
            let candidates = builder_candidates(&copies).unwrap();
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].as_ref(), copies[0].der());
        }
        // The same intermediate with the signature its issuer made over the
        // canonical bytes is another certificate.
        let pe = crate::parse::Pe::parse(include_bytes!(
            "../../tests/fixtures/bad-explicit-false-intermediate.exe"
        ))
        .unwrap();
        let sd = crate::parse::SignedData::parse(pe.signature().unwrap()).unwrap();
        let other = DecodedCertificate::decode(sd.certificate_choices()[1].as_der()).unwrap();
        assert_ne!(other.der(), certificates[1].der());
        let two = [certificates[1].clone(), other.clone()];
        let candidates = builder_candidates(&two).unwrap();
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[1].as_ref(), other.der());
        // Byte-identical copies are one.
        assert_eq!(
            builder_candidates(&[other.clone(), other]).unwrap().len(),
            1
        );
    }
}
