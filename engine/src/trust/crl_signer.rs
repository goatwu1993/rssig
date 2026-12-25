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
use super::issuer_key::{IssuerKey, key_value};
use super::loaded_crl::LoadedCrl;
use super::names::CanonicalName;
use super::path::{Decisive, PathBuilder, PathRejection, SearchFailure};
use super::path_check::{PathEvaluator, policy_error, revocation_rejection};
use super::policy::PolicyFailure;
use super::revocation::{
    AnotherKey, CrlKeys, Position, SignatureCheck, ambiguous_issuer_keys, names_signer,
};
use super::{Builder, rssig_path, rssig_path::PathError};
use crate::crypto::ALGORITHMS;
use crate::report::DecodedCertificate;
use crate::verify::budget::Counter;
use alloc::{boxed::Box, collections::BTreeMap, rc::Rc, vec::Vec};
use core::cell::{Cell, OnceCell, RefCell};
use rustls_pki_types::CertificateDer;

/// At most this many CRL signers are tried in one path search, one under two
/// configured roots counted twice, and one searched for again apart from a
/// certificate's key once more for each such key (LIMIT-011).
pub(super) const MAX_CRL_SIGNERS: usize = 8;

/// At most this many CRL signatures are checked in one path search, those of
/// its CRL signers' own searches included: one for each CRL and key asked
/// about, however many paths ask (LIMIT-012).
const MAX_CRL_SIGNATURE_CHECKS: usize = 1_024;

/// The embedded certificates of one path search as CRL signers.
pub(super) struct CrlSigners<'a> {
    /// The embedded certificates the builder is given (`builder_candidates`).
    held: &'a [&'a DecodedCertificate],
    /// Their octets, as the builder is given them.
    candidates: &'a [CertificateDer<'a>],
    /// The configured roots as anchors, in configuration order.
    anchors: &'a [rssig_path::Anchor<'a>],
    /// Those of `held` that may sign CRLs, in order: read once, when a CRL
    /// first names one.
    may_sign: OnceCell<Vec<MaySign<'a>>>,
    /// The certificates each CRL names as its signer, by CRL index: compared
    /// once in a search, however many paths and certificates ask.
    named: RefCell<BTreeMap<usize, Rc<[Named]>>>,
    /// The signers tried, each a unit (LIMIT-011).
    pub(super) tried: Counter,
    /// The pairs of a CRL and a key the search has asked about, whichever
    /// certificate has the key (LIMIT-012).
    pub(super) signature_checks: Counter,
    /// What is known of each signer tried; none until a CRL is found to be
    /// signed by its key.
    standings: RefCell<BTreeMap<Sought, Option<Standing>>>,
    /// The failure of the first search that ended at a limit of its own, found
    /// no path after refusing one for its depth, or
    /// found no path after rejecting one for its policy tree (LIMIT-011): what
    /// its signer's CRLs list is not known.
    pub(super) unfinished: RefCell<Option<Box<SearchFailure>>>,
}

/// An embedded certificate that may sign CRLs.
struct MaySign<'a> {
    /// Its place in `CrlSigners::candidates`.
    at: u32,
    /// A number that those of equal keys (`key_value`) share.
    number: u32,
    certificate: &'a DecodedCertificate,
    key: Rc<IssuerKey>,
}

/// A certificate a CRL names as its signer, in the list of them the CRL keeps,
/// in the order the file holds them. A file may hold any number of one key,
/// which an ask for a certificate of that key passes over together. The end of
/// each run of one key stands with its certificates and not in a list of its
/// own: a store may hold any number of CRLs that name every certificate, so
/// each takes 8 octets, whatever its key (LIMIT-T072).
#[derive(Clone, Copy)]
struct Named {
    /// Its place in `CrlSigners::may_sign`.
    place: u32,
    /// Where in the list the run of its key ends.
    end: u32,
}

/// A place among the embedded certificates, or a number of them.
fn place(at: usize) -> u32 {
    // Two SignedData at most hold the certificates, an RFC 3161 token's own and
    // its signature's, and each no more than `MAX_CHILDREN` of them.
    const { assert!(2 * crate::der::MAX_CHILDREN <= u32::MAX as usize) };
    u32::try_from(at).expect("two SignedData hold at most 2 * MAX_CHILDREN certificates")
}

/// The runs of one key of the certificates a CRL names.
fn runs(named: &[Named]) -> impl Iterator<Item = &[Named]> {
    let mut start = 0;
    core::iter::from_fn(move || {
        let end = named.get(start)?.end as usize;
        let run = &named[start..end];
        start = end;
        Some(run)
    })
}

/// A signer by its place in `CrlSigners::candidates`, the first configured
/// root its path must end at, and the key (`key_value`) no certificate of the
/// path may have, if one is excluded.
type Sought = (usize, usize, Option<Vec<u8>>);

/// Whether an embedded certificate may sign CRLs for the issuer it names, on
/// a path to one configured root.
#[derive(Clone)]
enum Standing {
    /// It may, with the keys (`key_value`) of the certificates on its path,
    /// its own included.
    Certified(Rc<Vec<Vec<u8>>>),
    /// No path that was looked for certifies it: whether on one of them it, or
    /// a certificate above it, is revoked, and whether one passes every other
    /// check and only lacks a status.
    Refused { revoked: bool, no_status: bool },
}

impl<'a> CrlSigners<'a> {
    pub(super) fn new(
        held: &'a [&'a DecodedCertificate],
        candidates: &'a [CertificateDer<'a>],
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
    /// them.
    fn of_other_keys<'n>(
        &'n self,
        named: &'n [Named],
        own: &'n [u8],
    ) -> impl Iterator<Item = &'n MaySign<'a>> {
        let may_sign = self.may_sign.get().map_or(&[][..], Vec::as_slice);
        let others = runs(named).filter(move |run| {
            #[cfg(test)]
            super::counts::add(&super::counts::SIGNER_KEYS_READ, 1);
            may_sign[run[0].place as usize].key.value() != own
        });
        others
            .flatten()
            .map(move |named| &may_sign[named.place as usize])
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
}

impl CrlKeys for PathKeys<'_, '_, '_> {
    fn path_issuer(&mut self, index: usize, crl: &LoadedCrl) -> SignatureCheck {
        self.evaluator
            .crl_signature(index, crl, &self.path.issuers[self.depth])
    }

    fn another(&mut self, index: usize, crl: &LoadedCrl) -> AnotherKey {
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
                Some(above) => above.scope().subject(above).matches(name),
                None => self.evaluator.root_has_name(path.anchor_roots, name),
            };
            if named
                && key.crl_sign
                && !through_own(at)
                && names_signer(crl, key)
                && self.evaluator.crl_signature(index, crl, key) == Ok(Some(true))
            {
                return AnotherKey::Certified(Rc::clone(key));
            }
        }
        if path.embedded_signers {
            self.evaluator
                .embedded_signer(index, crl, own, path.anchor_roots)
        } else if self.evaluator.names_embedded_signer(index, crl, own) {
            AnotherKey::NotAsked
        } else {
            AnotherKey::Unknown
        }
    }

    fn set_aside(&self, index: usize, crl: &LoadedCrl) -> bool {
        let named = || {
            let mut above = self.path.issuers.iter().skip(self.depth + 1);
            above.any(|key| names_signer(crl, key))
                || !self.evaluator.named_signers(index, crl).is_empty()
        };
        let trust = &self.evaluator.budget.trust;
        self.path.embedded_signers && trust.sets_other_keys_aside(named)
    }

    // A source is asked about the certificates of the path alone (CRL-T150).
    fn awaits_own(&self, cert: &DecodedCertificate) -> bool {
        self.path.embedded_signers && self.evaluator.budget.trust.awaits_own_crl(cert)
    }
}

impl PathEvaluator<'_, '_> {
    /// Whether the configured root behind `anchor_roots` has the name `name`.
    fn root_has_name(&self, anchor_roots: &[usize], name: &CanonicalName) -> bool {
        anchor_roots
            .first()
            .and_then(|index| self.anchor_certificates.get(*index))
            .is_some_and(|root| root.scope().subject(root).matches(name))
    }

    /// The embedded certificates with the name of `crl`'s issuer that it names
    /// as its signer and that may sign CRLs.
    fn named_signers(&self, index: usize, crl: &LoadedCrl) -> Rc<[Named]> {
        let signers = &self.crl_signers;
        let may_sign = signers.may_sign.get_or_init(|| signers.read_may_sign());
        let mut named = signers.named.borrow_mut();
        let named = named.entry(index).or_insert_with(|| {
            let names = |signer: &MaySign<'_>| {
                let certificate = signer.certificate;
                names_signer(crl, &signer.key)
                    && certificate
                        .scope()
                        .subject(certificate)
                        .matches(&crl.issuer)
            };
            let places = (0..may_sign.len()).filter(|&at| names(&may_sign[at]));
            let one = |at| Named {
                place: place(at),
                end: 0,
            };
            let mut list: Vec<_> = places.map(one).collect();
            let number = |named: &Named| may_sign[named.place as usize].number;
            let mut end = 0;
            for run in list.chunk_by_mut(|a, b| number(a) == number(b)) {
                end += run.len();
                run.iter_mut().for_each(|named| named.end = place(end));
            }
            list.into()
        });
        Rc::clone(named)
    }

    /// Whether `crl` names an embedded certificate that may sign CRLs and whose
    /// key is not `own`, which says nothing of its own certificate. Its
    /// signature is not checked: that would cost a check for every key so named.
    fn names_embedded_signer(&self, index: usize, crl: &LoadedCrl, own: &[u8]) -> bool {
        let named = self.named_signers(index, crl);
        self.crl_signers.of_other_keys(&named, own).next().is_some()
    }

    /// The embedded certificate that signed `crl`, for a certificate of the
    /// CRL's issuer whose key (`key_value`) is `own`, on a path that ends at `anchor_roots`.
    /// The first that is certified is taken, in the order the file holds them.
    fn embedded_signer(
        &self,
        index: usize,
        crl: &LoadedCrl,
        own: &[u8],
        anchor_roots: &[usize],
    ) -> AnotherKey {
        let signers = &self.crl_signers;
        let Some(&root) = anchor_roots.first() else {
            return AnotherKey::Unknown;
        };
        let named = self.named_signers(index, crl);
        let (mut any_revoked, mut any_without_status) = (false, false);
        for signer in signers.of_other_keys(&named, own) {
            let key = &signer.key;
            // Any path first, which serves every certificate whose key is not
            // on it; for one whose key is, a path without that key.
            for apart_from in [None, Some(own)] {
                let sought = (signer.at as usize, root, apart_from.map(<[u8]>::to_vec));
                let tried = signers.standings.borrow().contains_key(&sought);
                if !tried {
                    // Past the bound no signer is tried, and the exhausted
                    // counter ends the verification after path building.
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
                    let standing = self.standing(signer.certificate, anchor_roots, apart_from);
                    let mut standings = signers.standings.borrow_mut();
                    standings.insert(sought, Some(standing.clone()));
                    standing
                });
                match standing {
                    Standing::Certified(path) if path.iter().any(|on| on == own) => continue,
                    Standing::Certified(_) => return AnotherKey::Certified(Rc::clone(key)),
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
    /// certificate has the key `apart_from`: a whole path search, charged as
    /// one.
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
        if self.budget.path_searches.charge(1).is_err() {
            return unknown;
        }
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
            &rssig_path::CrlSignerRequest {
                candidates: self.crl_signers.candidates,
                time: self.now,
                budget: self.budget,
                algorithms: ALGORITHMS,
            },
            &|path| {
                let certificates = self.path_certificates(signer, path)?;
                let keys = path_keys(&certificates)?;
                // Apart from a key, a path with it is not looked for: nothing
                // it lacks is a doubt, but for one refused for its depth, whose
                // keys the builder does not ask about (LIMIT-011).
                if keys.iter().any(|key| Some(key.as_slice()) == apart_from) {
                    return Err(PathRejection::Unreadable);
                }
                self.check_crl_signer(&certificates, anchor_roots, &policy_steps)?;
                accepted.replace(Some(keys));
                Ok(())
            },
        );
        match (found, accepted.into_inner()) {
            (Ok(_), Some(keys)) => Standing::Certified(Rc::new(keys)),
            (Err(failure), _) => self.not_certified(*failure),
            _ => unknown,
        }
    }

    /// What the failure of a CRL signer's search says of the signer. One that
    /// ended at a limit, or did not follow a path for its depth, also fails the
    /// verification, once the file's own search is over (`unfinished`).
    fn not_certified(&self, failure: SearchFailure) -> Standing {
        let ended = failure.decisive == Decisive::SearchLimit;
        // A path that ran out of policy steps may be the one that certifies the
        // signer: which one does depends on the order they are tried in
        // (PATH-029). One over the node cap is reported alike. Reported as a
        // limit is, whatever other paths failed for.
        let out_of_steps = failure.rejections.iter().any(out_of_policy_steps);
        // What the paths that were judged say stands beside one that was too
        // deep, so that the file's search goes on as without it: one that then
        // meets a limit of the whole verification reports that (POLICY-001).
        let judged = !ended && !out_of_steps;
        let standing = Standing::Refused {
            revoked: judged && failure.rejections.contains(&PathRejection::Revoked),
            no_status: judged
                && failure
                    .rejections
                    .contains(&PathRejection::RevocationUnknown),
        };
        let report = if ended {
            failure.report
        } else if failure.too_deep {
            // Not judged, so it may certify the signer, whatever the others
            // failed for.
            PathError::MaximumPathDepthExceeded.report()
        } else if out_of_steps {
            policy_error(PolicyFailure::TreeTooLarge, None)
        } else {
            return standing;
        };
        let mut unfinished = self.crl_signers.unfinished.borrow_mut();
        unfinished.get_or_insert(Box::new(SearchFailure {
            decisive: Decisive::SearchLimit,
            report,
            ..failure
        }));
        standing
    }

    /// rssig's checks of `certificates`, a candidate path of the CRL signer
    /// that is its first, which ends at `anchor_roots`: those of a signer's
    /// path (`check`), with the CRL signer's own extensions judged as an
    /// issuer's are, but none that rests on what the file's signer signs: its
    /// extKeyUsage and its signing time.
    fn check_crl_signer(
        &self,
        certificates: &[DecodedCertificate],
        anchor_roots: &[usize],
        policy_steps: &Cell<usize>,
    ) -> Result<(), PathRejection> {
        self.check_extensions(certificates)?;
        let failure = self.path_check_failure(certificates, None, None, policy_steps)?;
        if let Some(failure) = failure {
            return Err(self.other_rejection(certificates, failure));
        }
        let position = if is_ca(&certificates[0]) {
            Position::Ca
        } else {
            Position::Signer { signed_at: None }
        };
        let (evidence, chosen) = self.judge_crls(certificates, anchor_roots, position, false)?;
        if let Some(rejection) = revocation_rejection(&evidence) {
            return Err(rejection);
        }
        // CRL-008 on this path too, where no CRL of another key decided
        // (`judge_crls`): its status is not known.
        if ambiguous_issuer_keys(&chosen) {
            return Err(PathRejection::RevocationUnknown);
        }
        Ok(())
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

/// Whether `certificate`'s basicConstraints says it is a CA, for a partition
/// by role (CRL-010).
fn is_ca(certificate: &DecodedCertificate) -> bool {
    certificate
        .tbs_certificate
        .get::<x509_cert::ext::pkix::BasicConstraints>()
        .ok()
        .flatten()
        .is_some_and(|(_, constraints)| constraints.ca)
}

#[cfg(test)]
mod tests;
