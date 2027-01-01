//! A CRL that another certified key of a certificate's issuer signed (CRL-007):
//! which certificate a CRL names as its signer, and whether that one may sign
//! for the issuer.
//!
//! `evaluate_crls` asks the key of the certificate's issuer on the path first.
//! Of a CRL that key did not sign and that does not name the issuer, a
//! certificate is the signer when it has the issuer's name, the CRL's
//! authorityKeyIdentifier names it, its KeyUsage permits cRLSign, its key
//! verifies the CRL, and it is certified:
//!
//! - one above the issuer on the certificate's own path, the configured root
//!   included, by that path, which is accepted only when every certificate on
//!   it is good;
//! - an embedded one by a path of its own to the configured root the
//!   certificate's path ends at, valid at the validation time, on which every
//!   certificate is good. The CRLs that show that are signed by the keys of
//!   that path alone: no search is made within the search, as OpenSSL makes
//!   none (`check_crl_path`, `crypto/x509/x509_vfy.c`), so no signer needs
//!   itself to be good.
//!
//! The certificate's own key is never such a signer's, nor stands above it on
//! the path that certifies it, the configured root included. Keys are compared
//! by value (`key_value`): the same key written another way is the same.
//!
//! By OpenSSL's reading of the names ([`Reading::OpenSsl`]) a certificate whose
//! name only OpenSSL finds equal to the issuer's is one too, and the path that
//! certifies an embedded one must hold by that reading as well: only what the
//! path rssig accepts is judged by last (CRL-010, CRL-041).
use super::issuer_key::{IssuerKey, key_value};
use super::listed_points::Reading;
use super::loaded_crl::LoadedCrl;
use super::names::CanonicalName;
use super::path::{Decisive, PathBuilder, PathRejection, SearchFailure};
use super::path_check::{PathEvaluator, policy_error, revocation_rejection};
use super::policy::PolicyFailure;
use super::revocation::{
    AnotherKey, CertificateEvidence, CrlKeys, Outcome, Position, SignatureCheck,
    ambiguous_issuer_keys, names_signer,
};
use super::{Builder, rssig_path};
use crate::crypto::ALGORITHMS;
use crate::report::DecodedCertificate;
use crate::verify::budget::Counter;
#[cfg(test)]
use crate::verify::budget::Tally;
use alloc::{boxed::Box, collections::BTreeMap, rc::Rc, string::String, vec::Vec};
use core::cell::{Cell, OnceCell, RefCell};
use rustls_pki_types::CertificateDer;

/// At most this many CRL signers are tried in one path search, one under two
/// configured roots counted twice, and one searched for again apart from a
/// certificate's key once more for each such key, as is one tried again without
/// the bodies that did not load (LIMIT-011).
pub(super) const MAX_CRL_SIGNERS: usize = 8;

/// How many certificates of other keys an ask can reach of those a CRL names:
/// each certificate of another key an ask passes has taken a unit of
/// `CrlSigners::tried` first, in this ask or an earlier one, so the last it
/// reaches is the one whose try is refused.
const REACHED: usize = MAX_CRL_SIGNERS + 1;

/// At most this many CRL signatures are checked in one path search, those of
/// its CRL signers' own searches included: one for each CRL and key asked
/// about, however many paths ask (LIMIT-012).
const MAX_CRL_SIGNATURE_CHECKS: usize = 1_024;

/// The embedded certificates of one path search as CRL signers.
pub(super) struct CrlSigners<'a> {
    /// The embedded certificates the builder is given (`builder_candidates`).
    held: &'a [&'a DecodedCertificate],
    /// Their octets, as the builder is given them. The path search and those for
    /// its CRL signers' paths borrow them here, so that they are read once for
    /// all nine (LIMIT-T074).
    pub(super) candidates: rssig_path::Candidates<'a>,
    /// The configured roots as anchors, in configuration order.
    anchors: &'a [rssig_path::Anchor<'a>],
    /// Those of `held` that may sign CRLs, in order: read once, when a CRL
    /// first names one.
    may_sign: OnceCell<Vec<MaySign<'a>>>,
    /// Those each CRL names as its signer that an ask can reach, by CRL index
    /// and reading, as places in `may_sign` (`named_signers`): compared once in
    /// a search, however many paths and certificates ask.
    named: RefCell<Named>,
    /// The signers tried, each a unit (LIMIT-011).
    pub(super) tried: Counter,
    /// The pairs of a CRL and a key the search has asked about, whichever
    /// certificate has the key (LIMIT-012).
    pub(super) signature_checks: Counter,
    /// What is known of each signer tried; none until a CRL is found to be
    /// signed by its key.
    standings: RefCell<BTreeMap<Sought, Option<Standing>>>,
    /// The failure of the first search that ended at a limit of its own, or
    /// found no path after rejecting one for its policy tree (LIMIT-011): what
    /// its signer's CRLs list is not known.
    pub(super) unfinished: RefCell<Option<Box<SearchFailure>>>,
    /// Whether the search of a signer that no path certifies did not follow one
    /// for its depth, and failed for another reason (LIMIT-011): the
    /// verification made last fails for it.
    pub(super) too_deep: Cell<bool>,
    /// Whether the search made now for a signer's path met one whose status is
    /// unknown by either reading, which a body that did not load can make it (CRL-061).
    passed_unknown: Cell<bool>,
    /// Those whose search did, for [`Self::judge_again`].
    doubted: RefCell<Vec<Sought>>,
}

/// The places of the signers a CRL names, by its index and the reading.
type Named = BTreeMap<(usize, Reading), Rc<[u32]>>;

/// An embedded certificate that may sign CRLs.
struct MaySign<'a> {
    /// Its place in `CrlSigners::candidates`.
    at: u32,
    /// A number that those of equal keys (`key_value`) share.
    number: u32,
    certificate: &'a DecodedCertificate,
    key: Rc<IssuerKey>,
}

/// A place among the embedded certificates, or a number of them.
fn place(at: usize) -> u32 {
    // Two SignedData at most hold the certificates, an RFC 3161 token's own and
    // its signature's, and each no more than `MAX_CHILDREN` of them.
    const { assert!(2 * crate::der::MAX_CHILDREN <= u32::MAX as usize) };
    u32::try_from(at).expect("two SignedData hold at most 2 * MAX_CHILDREN certificates")
}

/// A signer by its place in `CrlSigners::candidates`, the first configured
/// root its path must end at, and the key (`key_value`) no certificate of the
/// path may have, if one is excluded.
type Sought = (usize, usize, Option<Vec<u8>>);

/// What the status of each certificate of a CRL signer's own path relied on,
/// for the result that relies on the signer (CRL-069, CRL-016).
pub(super) struct SignerPath {
    /// The signer's SHA-256.
    pub(super) signer: String,
    /// In path order, the signer's first.
    pub(super) statuses: Vec<GoodStatus>,
}

/// What a certificate's good status relied on.
#[derive(PartialEq, Eq)]
pub(super) struct GoodStatus {
    pub(super) sha256: String,
    /// The index of the CRL that decided it.
    pub(super) crl: usize,
    /// [`CertificateEvidence::released`].
    pub(super) released: bool,
    /// [`CertificateEvidence::ignored_listings`].
    pub(super) ignored_listings: usize,
}

impl SignerPath {
    /// That of the path whose certificates have `evidence`, each of them good.
    fn of(evidence: Vec<CertificateEvidence>) -> Self {
        let good = |on: CertificateEvidence| match on.outcome {
            Outcome::Good(crl) => Some(GoodStatus {
                sha256: on.sha256,
                crl,
                released: on.released,
                ignored_listings: on.ignored_listings,
            }),
            _ => None,
        };
        let statuses: Vec<_> = evidence.into_iter().filter_map(good).collect();
        Self {
            signer: statuses
                .first()
                .map(|first| first.sha256.clone())
                .unwrap_or_default(),
            statuses,
        }
    }
}

/// Whether an embedded certificate may sign CRLs for the issuer it names, on
/// a path to one configured root.
#[derive(Clone)]
enum Standing {
    /// It may, with the keys (`key_value`) of the certificates on its path,
    /// its own included, what rejects that path by OpenSSL's reading alone, and
    /// what it relied on.
    Certified(Rc<Vec<Vec<u8>>>, Option<PathRejection>, Rc<SignerPath>),
    /// No path that was looked for certifies it: whether on one of them it, or
    /// a certificate above it, is revoked, and whether one passes every other
    /// check and only lacks a status.
    Refused { revoked: bool, no_status: bool },
}

impl<'a> CrlSigners<'a> {
    pub(super) fn new(
        held: &'a [&'a DecodedCertificate],
        candidates: rssig_path::Candidates<'a>,
        anchors: &'a [rssig_path::Anchor<'a>],
    ) -> Self {
        Self {
            held,
            candidates,
            anchors,
            may_sign: OnceCell::new(),
            named: RefCell::default(),
            tried: Counter::new("crl_signers", MAX_CRL_SIGNERS),
            signature_checks: Counter::new("crl_signature_checks", MAX_CRL_SIGNATURE_CHECKS),
            standings: RefCell::default(),
            unfinished: RefCell::default(),
            too_deep: Cell::default(),
            passed_unknown: Cell::default(),
            doubted: RefCell::default(),
        }
    }

    /// Forget each signer whose standing a body that did not load may have
    /// changed. One asked about again is tried again, which counts as any try
    /// does (LIMIT-011).
    pub(super) fn judge_again(&self) {
        for sought in self.doubted.take() {
            self.standings.borrow_mut().remove(&sought);
        }
    }

    /// Those of `held` that may sign CRLs, equal keys numbered alike.
    fn read_may_sign(&self) -> Vec<MaySign<'a>> {
        let mut numbers = BTreeMap::new();
        let read = |(at, &certificate): (usize, &&'a DecodedCertificate)| {
            let identity = certificate.scope().identity(certificate).ok()?;
            let key = IssuerKey::of(certificate, false).ok()?;
            if !key.crl_sign {
                return None;
            }
            #[cfg(test)]
            super::counts::add(&super::counts::SIGNER_KEYS_READ, 1);
            let next = place(numbers.len());
            Some(MaySign {
                at: place(at),
                number: *numbers.entry(key_value(&identity.spki)).or_insert(next),
                certificate,
                key: Rc::new(key),
            })
        };
        self.held.iter().enumerate().filter_map(read).collect()
    }

    /// Those of `named` whose key is not `own`, in the order the file holds
    /// them. Those of `own` are passed over by its number once one is read.
    fn of_other_keys<'n>(
        &'n self,
        named: &'n [u32],
        own: &'n [u8],
    ) -> impl Iterator<Item = &'n MaySign<'a>> {
        let may_sign = self.may_sign.get().map_or(&[][..], Vec::as_slice);
        let mut own_number = None;
        let signers = named.iter().map(|&at| &may_sign[at as usize]);
        signers.filter(move |signer| {
            if own_number == Some(signer.number) {
                return false;
            }
            #[cfg(test)]
            super::counts::add(&super::counts::SIGNER_KEYS_READ, 1);
            let other = signer.key.value() != own;
            if !other {
                own_number = Some(signer.number);
            }
            other
        })
    }
}

/// A path as its certificates' CRLs are judged on it.
pub(super) struct JudgedPath<'p> {
    pub(super) certificates: &'p [DecodedCertificate],
    /// The key of each certificate's issuer on the path, the last one the
    /// configured root's.
    pub(super) issuers: &'p [Rc<IssuerKey>],
    /// The configured roots the path ends at (`CandidatePath::anchor_roots`).
    pub(super) anchor_roots: &'p [usize],
    /// Whether an embedded certificate off the path may be a CRL signer: not
    /// on a CRL signer's own path.
    pub(super) embedded_signers: bool,
}

/// The keys that may sign a CRL of the certificate at `depth` of `path`.
pub(super) struct PathKeys<'k, 'a, 'b> {
    pub(super) evaluator: &'k PathEvaluator<'a, 'b>,
    pub(super) path: &'k JudgedPath<'k>,
    pub(super) depth: usize,
    pub(super) reading: Reading,
}

impl PathKeys<'_, '_, '_> {
    /// Whether a CRL may wait for a source: not on a CRL signer's own path, nor
    /// where OpenSSL's reading judges, after which none is asked.
    fn may_wait(&self) -> bool {
        self.path.embedded_signers && self.reading == Reading::Own
    }

    /// [`CrlKeys::another`], with the signer named so by `names`. Its own path
    /// holds by the reading of this judgement either way.
    fn signer_by(&self, names: Reading, index: usize, crl: &LoadedCrl) -> AnotherKey {
        let path = self.path;
        let certificate = &path.certificates[self.depth];
        let name = certificate.scope().issuer(certificate);
        let Ok(own) = certificate.scope().identity(certificate) else {
            return AnotherKey::Unknown;
        };
        // Whether the certificate's own key is that of the certificate behind
        // the issuer at `at`, or of one above it: such a key does not count,
        // nor any when the root has it.
        let own = key_value(&own.spki);
        let through_own = |at: usize| path.issuers[at..].iter().any(|key| key.value() == own);
        if through_own(path.issuers.len() - 1) {
            return AnotherKey::Unknown;
        }
        // Those above the issuer: the subject of the certificate at `at` + 1,
        // or of the configured root, is the name of the issuer at `at`.
        for (at, key) in path.issuers.iter().enumerate().skip(self.depth + 1) {
            let named = match path.certificates.get(at + 1) {
                Some(above) => {
                    let subject = above.scope().subject(above);
                    self.evaluator.same_name(subject, name, names)
                }
                None => self.evaluator.root_has_name(path.anchor_roots, name, names),
            };
            if named
                && key.crl_sign
                && !through_own(at)
                && self.evaluator.names_signer(crl, key, names)
                && self.evaluator.crl_signature(index, crl, key) == Ok(Some(true))
            {
                return AnotherKey::Certified {
                    key: Rc::clone(key),
                    openssl_only: names == Reading::OpenSsl,
                    own_path: None,
                };
            }
        }
        if path.embedded_signers {
            self.evaluator
                .embedded_signer(index, crl, own, path.anchor_roots, names, self.reading)
        } else if self.evaluator.names_embedded_signer(index, crl, own, names) {
            AnotherKey::NotAsked
        } else {
            AnotherKey::Unknown
        }
    }
}

impl CrlKeys for PathKeys<'_, '_, '_> {
    fn path_issuer(&mut self, index: usize, crl: &LoadedCrl) -> SignatureCheck {
        self.evaluator
            .crl_signature(index, crl, &self.path.issuers[self.depth])
    }

    fn another(&mut self, index: usize, crl: &LoadedCrl) -> AnotherKey {
        // A signer that rssig's own reading finds first: beside it, it does not
        // matter which OpenSSL finds too.
        let signer = self.signer_by(Reading::Own, index, crl);
        if self.reading == Reading::Own || matches!(signer, AnotherKey::Certified { .. }) {
            return signer;
        }
        let named = matches!(signer, AnotherKey::Refused { revoked: true, .. });
        match self.signer_by(Reading::OpenSsl, index, crl) {
            // That one only OpenSSL finds is revoked fails nothing.
            AnotherKey::Refused { revoked, no_status } => AnotherKey::Refused {
                revoked: revoked && named,
                no_status,
            },
            signer => signer,
        }
    }

    fn set_aside(&self, index: usize, crl: &LoadedCrl) -> bool {
        let named = || {
            let mut above = self.path.issuers.iter().skip(self.depth + 1);
            above.any(|key| self.evaluator.names_signer(crl, key, self.reading))
                || !self
                    .evaluator
                    .named_signers(index, crl, self.reading)
                    .is_empty()
        };
        let trust = &self.evaluator.budget.trust;
        self.may_wait() && trust.sets_other_keys_aside(named)
    }

    // A source is asked about the certificates of the path alone (CRL-T150).
    fn awaits_own(&self, cert: &DecodedCertificate) -> bool {
        self.may_wait() && self.evaluator.budget.trust.awaits_own_crl(cert)
    }

    fn reading(&self) -> Reading {
        self.reading
    }
}

impl PathEvaluator<'_, '_> {
    /// [`names_signer`], and whether OpenSSL's reading alone finds it so.
    fn names_signer(&self, crl: &LoadedCrl, key: &IssuerKey, reading: Reading) -> bool {
        names_signer(crl, key, Reading::Own)
            || names_signer(crl, key, Reading::OpenSsl) && {
                self.reads_otherwise.set(true);
                reading == Reading::OpenSsl
            }
    }

    /// Whether the configured root behind `anchor_roots` has the name `name`.
    fn root_has_name(
        &self,
        anchor_roots: &[usize],
        name: &CanonicalName,
        reading: Reading,
    ) -> bool {
        anchor_roots
            .first()
            .and_then(|index| self.anchor_certificates.get(*index))
            .is_some_and(|root| self.same_name(root.scope().subject(root), name, reading))
    }

    /// The embedded certificates with the name of `crl`'s issuer that it names
    /// as its signer and that may sign CRLs, in the order the file holds them,
    /// as far as an ask can reach: `REACHED` of a key and twice as many in all,
    /// so that whichever key is a certificate's own, the first `REACHED` of
    /// other keys are among them. A store may hold any number of CRLs that name
    /// every certificate, so none keeps them all (LIMIT-T077).
    fn named_signers(&self, index: usize, crl: &LoadedCrl, reading: Reading) -> Rc<[u32]> {
        let signers = &self.crl_signers;
        let may_sign = signers.may_sign.get_or_init(|| signers.read_may_sign());
        let mut named = signers.named.borrow_mut();
        let named = named.entry((index, reading)).or_insert_with(|| {
            let mut kept: Vec<u32> = Vec::new();
            for (at, signer) in may_sign.iter().enumerate() {
                if kept.len() == 2 * REACHED {
                    break;
                }
                let of_its_key = |&&at: &&u32| may_sign[at as usize].number == signer.number;
                let certificate = signer.certificate;
                let subject = certificate.scope().subject(certificate);
                if self.names_signer(crl, &signer.key, reading)
                    && self.same_name(subject, &crl.issuer, reading)
                    && kept.iter().filter(of_its_key).count() < REACHED
                {
                    kept.push(place(at));
                }
            }
            kept.into()
        });
        Rc::clone(named)
    }

    /// Whether `crl` names an embedded certificate that may sign CRLs and whose
    /// key is not `own`, which says nothing of its own certificate. Its
    /// signature is not checked: that would cost a check for every key so named.
    fn names_embedded_signer(
        &self,
        index: usize,
        crl: &LoadedCrl,
        own: &[u8],
        reading: Reading,
    ) -> bool {
        let named = self.named_signers(index, crl, reading);
        self.crl_signers.of_other_keys(&named, own).next().is_some()
    }

    /// The embedded certificate that signed `crl`, for a certificate of the
    /// CRL's issuer whose key (`key_value`) is `own`, on a path that ends at `anchor_roots`.
    /// The first that is certified is taken, in the order the file holds them:
    /// named so by `names`, its own path judged by `reading`.
    fn embedded_signer(
        &self,
        index: usize,
        crl: &LoadedCrl,
        own: &[u8],
        anchor_roots: &[usize],
        names: Reading,
        reading: Reading,
    ) -> AnotherKey {
        let signers = &self.crl_signers;
        let Some(&root) = anchor_roots.first() else {
            return AnotherKey::Unknown;
        };
        let named = self.named_signers(index, crl, names);
        let (mut any_revoked, mut any_without_status) = (false, false);
        for signer in signers.of_other_keys(&named, own) {
            let key = &signer.key;
            // Any path first, which serves every certificate whose key is not
            // on it; for one whose key is, a path without that key.
            for apart_from in [None, Some(own)] {
                let sought = (signer.at as usize, root, apart_from.map(<[u8]>::to_vec));
                let tried = signers.standings.borrow().contains_key(&sought);
                if !tried {
                    // Each certificate of another key an ask passes has taken a
                    // unit of `tried` first, in this ask or an earlier one: what
                    // makes nine enough (`REACHED`). Past the bound no signer is
                    // tried, and the exhausted counter ends the verification after
                    // path building.
                    if signers.tried.charge(1).is_err() {
                        return AnotherKey::Unknown;
                    }
                    signers.standings.borrow_mut().insert(sought.clone(), None);
                }
                if self.crl_signature(index, crl, key) != Ok(Some(true)) {
                    break;
                }
                let known = signers.standings.borrow()[&sought].clone();
                let standing = known.unwrap_or_else(|| {
                    signers.passed_unknown.set(false);
                    let standing = self.standing(signer.certificate, anchor_roots, apart_from);
                    if signers.passed_unknown.get() {
                        signers.doubted.borrow_mut().push(sought.clone());
                    }
                    let mut standings = signers.standings.borrow_mut();
                    standings.insert(sought, Some(standing.clone()));
                    standing
                });
                match standing {
                    Standing::Certified(path, ..) if path.iter().any(|on| on == own) => continue,
                    // Final, as for the path of the file's own signer: no
                    // other path is looked for.
                    Standing::Certified(_, Some(rejected), _) if reading == Reading::OpenSsl => {
                        any_revoked |= rejected == PathRejection::Revoked;
                        any_without_status |= rejected != PathRejection::Revoked;
                    }
                    Standing::Certified(_, _, own_path) => {
                        return AnotherKey::Certified {
                            key: Rc::clone(key),
                            openssl_only: names == Reading::OpenSsl,
                            own_path: Some(own_path),
                        };
                    }
                    Standing::Refused { revoked, no_status } => {
                        any_revoked |= revoked;
                        any_without_status |= no_status;
                    }
                }
                break;
            }
        }
        if any_revoked || any_without_status {
            AnotherKey::Refused {
                revoked: any_revoked,
                no_status: any_without_status,
            }
        } else {
            AnotherKey::Unknown
        }
    }

    /// Search for a path from `signer` to the configured root behind
    /// `anchor_roots` that certifies it as a CRL signer, on which no
    /// certificate has the key `apart_from`: a whole path search.
    fn standing(
        &self,
        signer: &DecodedCertificate,
        anchor_roots: &[usize],
        apart_from: Option<&[u8]>,
    ) -> Standing {
        let unknown = Standing::Refused {
            revoked: false,
            no_status: false,
        };
        #[cfg(test)]
        Tally::add(&self.budget.tally.searches, 1);
        let der = CertificateDer::from(signer.der());
        let Ok(read) = Builder::signer(&der) else {
            return unknown;
        };
        // The roots of one anchor alone, so whichever the path ends at is it.
        let anchors: Vec<_> = anchor_roots
            .iter()
            .filter_map(|index| self.crl_signers.anchors.get(*index).cloned())
            .collect();
        let accepted = RefCell::new(None);
        // A search of its own, with the policy steps of one (PATH-029).
        let policy_steps = Cell::new(0);
        let found = rssig_path::search_crl_signer(
            &read,
            &anchors,
            &self.crl_signers.candidates,
            &rssig_path::CrlSignerRequest {
                time: self.now,
                algorithms: ALGORITHMS,
                #[cfg(test)]
                tally: &self.budget.tally,
            },
            &|path| {
                let certificates = self.path_certificates(signer, path)?;
                let keys = path_keys(&certificates)?;
                // Apart from a key, a path with it is not looked for: nothing
                // it lacks is a doubt.
                if keys.iter().any(|key| Some(key.as_slice()) == apart_from) {
                    return Err(PathRejection::Unreadable);
                }
                let checked = self.check_crl_signer(&certificates, anchor_roots, &policy_steps);
                if let Err(PathRejection::RevocationUnknown)
                | Ok((Some(PathRejection::RevocationUnknown), _)) = checked
                {
                    self.crl_signers.passed_unknown.set(true);
                }
                let (otherwise, relied) = checked?;
                accepted.replace(Some((keys, otherwise, relied)));
                Ok(())
            },
        );
        match (found, accepted.into_inner()) {
            (Ok(_), Some((keys, otherwise, relied))) => {
                Standing::Certified(Rc::new(keys), otherwise, Rc::new(relied))
            }
            (Err(failure), _) if failure.decisive == Decisive::SearchLimit => {
                let mut unfinished = self.crl_signers.unfinished.borrow_mut();
                unfinished.get_or_insert(failure);
                unknown
            }
            // A path that ran out of policy steps may be the one that
            // certifies the signer: which one does depends on the order they
            // are tried in (PATH-029). One over the node cap is reported
            // alike. Reported as a limit is, whatever other paths failed for.
            (Err(failure), _) if failure.rejections.iter().any(out_of_policy_steps) => {
                let mut unfinished = self.crl_signers.unfinished.borrow_mut();
                unfinished.get_or_insert(Box::new(SearchFailure {
                    decisive: Decisive::SearchLimit,
                    report: policy_error(PolicyFailure::TreeTooLarge, None),
                    ..*failure
                }));
                unknown
            }
            (Err(failure), _) => {
                if failure.too_deep {
                    self.crl_signers.too_deep.set(true);
                }
                Standing::Refused {
                    revoked: failure.rejections.contains(&PathRejection::Revoked),
                    no_status: failure
                        .rejections
                        .contains(&PathRejection::RevocationUnknown),
                }
            }
            _ => unknown,
        }
    }

    /// rssig's checks of `certificates`, a candidate path of the CRL signer
    /// that is its first, which ends at `anchor_roots`: those of a signer's
    /// path (`check`), with the CRL signer's own extensions judged as an
    /// issuer's are, but none that rests on what the file's signer signs: its
    /// extKeyUsage and its signing time. Of a path that passes, what rejects it
    /// by OpenSSL's reading of the names alone, and what it relied on, by that
    /// reading where it is judged by it and passes.
    fn check_crl_signer(
        &self,
        certificates: &[DecodedCertificate],
        anchor_roots: &[usize],
        policy_steps: &Cell<usize>,
    ) -> Result<(Option<PathRejection>, SignerPath), PathRejection> {
        self.check_extensions(certificates)?;
        let failure = self.path_check_failure(certificates, None, None, policy_steps)?;
        if let Some(failure) = failure {
            return Err(self.other_rejection(certificates, failure));
        }
        let position = Position::Signer { signed_at: None };
        let judge = |reading: Reading| {
            let judged = self.judge_crls(certificates, anchor_roots, position, false, reading);
            let (evidence, chosen) = judged?;
            if let Some(rejection) = revocation_rejection(&evidence) {
                return Err(rejection);
            }
            // CRL-008 on this path too, where no CRL of another key decided
            // (`judge_crls`): its status is not known.
            if ambiguous_issuer_keys(&chosen) {
                return Err(PathRejection::RevocationUnknown);
            }
            Ok(SignerPath::of(evidence))
        };
        let own = judge(Reading::Own)?;
        if self.reads_otherwise.get() && self.budget.trust.judges_last() {
            return Ok(match judge(Reading::OpenSsl) {
                Ok(relied) => (None, relied),
                Err(rejection) => (Some(rejection), own),
            });
        }
        Ok((None, own))
    }
}

/// Whether a path was rejected for the size of its policy tree or the policy
/// steps its search had left (PATH-029).
fn out_of_policy_steps(rejection: &PathRejection) -> bool {
    matches!(
        rejection,
        PathRejection::Policy(PolicyFailure::TreeTooLarge, _)
    )
}

/// The key of each of `certificates`, as `key_value` gives it.
fn path_keys(certificates: &[DecodedCertificate]) -> Result<Vec<Vec<u8>>, PathRejection> {
    let key = |certificate: &DecodedCertificate| match certificate.scope().identity(certificate) {
        Ok(identity) => Ok(key_value(&identity.spki).to_vec()),
        Err(_) => Err(PathRejection::Unreadable),
    };
    certificates.iter().map(key).collect()
}

#[cfg(test)]
mod tests;
