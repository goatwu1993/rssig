//! What one verification reads from the configured roots and CRLs, kept so
//! that each is read once however many path searches it runs (LIMIT-T029).
//!
//! The cache lives in the verification's `Budget`, so it ends with it. It
//! holds only what depends on the trust store alone, and which of the names the
//! path searches compared are one name (whose octets decide it), never a judgement of a path, and never
//! an error: work that fails is done again, and fails alike, each time it is
//! asked for. The exceptions say which verification is running
//! ([`TrustCache::before_requests`], `own_crls_first`). (That the prefilter cannot read a CRL's issuer
//! is no error but its reading, kept as any other: the CRL is then loaded
//! and judged.) What a store holds is known by the identity of
//! its `Arc`, of which the cache keeps a clone: the allocation is neither
//! freed (so its address stands for nothing else) nor changed
//! (`Arc::make_mut` copies a shared one) while an entry stands for it. A
//! store that grows between searches, as CRL retrieval's does, therefore
//! never meets what was read of another content; the entry of a CRL it drops
//! is never asked for again.
use super::{
    Builder, DecodedCertificate, PathBuilder,
    extensions::{roots_with_eku, undecodable_extension},
    issuer_key::RootCrlSign,
    listed_points::Numbers,
    loaded_crl::{LoadedCrl, crl_issuer, subject_name},
    loading::ClaimedNames,
    names::NameDigest,
    rssig_path::{Anchor, AnchorFields, Names, anchor_fields, anchors_from},
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    string::String,
    sync::Arc,
    vec::Vec,
};
use anyhow::{Context, Result};
use core::cell::{Cell, OnceCell, RefCell};
use rustls_pki_types::CertificateDer;

/// One verification's cache (see the module).
#[derive(Default)]
pub(crate) struct TrustCache {
    /// The configured roots last asked about: a verification has one store,
    /// whose roots nothing changes while it runs.
    roots: RefCell<Option<Rc<ReadRoots>>>,
    /// Each CRL asked about, by the address of its bytes.
    crls: RefCell<BTreeMap<usize, ReadCrl>>,
    /// The numbers of the CRLs it loads (LIMIT-T078).
    numbers: Numbers,
    /// The issuers the store's refused bodies claim.
    pub(super) claimed: ClaimedNames,
    /// The names its path searches compared, by class (LIMIT-T048).
    names: Rc<RefCell<Names>>,
    /// Whether the verification running is the one made before the first
    /// request ([`TrustCache::before_requests`]).
    before_requests: Cell<bool>,
    /// While a CRL source is asked, the certificates whose turn came, by
    /// SHA-256 (`own_crls_first`).
    asked: RefCell<Option<BTreeSet<String>>>,
    /// Those that wait for their turn in the last verification, by SHA-256
    /// ([`TrustCache::awaits_own_crl`]).
    awaited: RefCell<BTreeSet<String>>,
    /// While a CRL source is asked, whether the CRLs of other keys are still
    /// set aside ([`TrustCache::sets_other_keys_aside`]).
    own_keys_only: Cell<bool>,
    /// Whether the last verification set one aside so.
    set_aside: Cell<bool>,
    /// Whether this is the last verification ([`TrustCache::judge_last`]).
    judges_last: Cell<bool>,
    /// Whether an accepted path met a name that only OpenSSL finds equal, or a
    /// CRL signer's search the depth limit
    /// ([`TrustCache::met_otherwise`]).
    reads_otherwise: Cell<bool>,
    /// Whether a path was accepted beside a body that did not load
    /// ([`TrustCache::met_a_body`]).
    beside_a_body: Cell<bool>,
    /// Whether this is the verification without the bodies
    /// ([`TrustCache::without_bodies`]).
    judges_without_bodies: Cell<bool>,
}

impl core::fmt::Debug for TrustCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TrustCache").finish_non_exhaustive()
    }
}

impl TrustCache {
    /// Run `verify`, the verification without revocation made before the
    /// first request (CRL-011). Its result only allows the requests or stops
    /// the run, so its searches go on past a path that ends at an undecodable
    /// root: another path may be the one a CRL completes (CRL-017).
    #[cfg(feature = "retrieval")]
    pub(crate) fn before_requests<T>(&self, verify: impl FnOnce() -> T) -> T {
        self.before_requests.set(true);
        let result = verify();
        self.before_requests.set(false);
        result
    }

    /// Whether [`TrustCache::before_requests`] is running.
    pub(super) fn is_before_requests(&self) -> bool {
        self.before_requests.get()
    }

    /// Until [`TrustCache::every_crl_counts`], no CRL that another key of a
    /// certificate's issuer signed clears it on a path of the file's before
    /// the source's turn came for it ([`TrustCache::asked_about`]), as the
    /// issuer's own may list it (CRL-007). And until
    /// [`TrustCache::other_keys_count`] none is read, on a path of the file's,
    /// for a certificate without a usable CRL of its issuer's own: the source
    /// may have one, and what another key's costs to read would be spent for
    /// nothing.
    #[cfg(feature = "retrieval")]
    pub(crate) fn own_crls_first(&self) {
        self.asked.replace(Some(BTreeSet::new()));
        self.own_keys_only.set(true);
    }

    /// Read other keys' CRLs from now on. Whether the last verification set one
    /// aside, so that the input is to be verified once more.
    #[cfg(feature = "retrieval")]
    pub(crate) fn other_keys_count(&self) -> bool {
        self.own_keys_only.replace(false) && self.set_aside.get()
    }

    /// Whether a CRL of another key, of a certificate without a usable one of
    /// its issuer's own, is set aside for now; `may_count` says whether a
    /// certificate it names could have signed it.
    pub(super) fn sets_other_keys_aside(&self, may_count: impl FnOnce() -> bool) -> bool {
        let aside = self.own_keys_only.get();
        if aside && !self.set_aside.get() && may_count() {
            self.set_aside.set(true);
        }
        aside
    }

    /// The source's turn came for the certificate `sha256`: it is asked about
    /// it, or there is no room for an answer.
    #[cfg(feature = "retrieval")]
    pub(crate) fn asked_about(&self, sha256: &str) {
        if let Some(asked) = self.asked.borrow_mut().as_mut() {
            asked.insert(sha256.into());
        }
    }

    /// Whether, in the last verification, what decides the status of the
    /// certificate `sha256` is a CRL of another key, and the source is still to
    /// be asked about it.
    #[cfg(feature = "retrieval")]
    pub(crate) fn waits(&self, sha256: &str) -> bool {
        self.awaited.borrow().contains(sha256)
    }

    /// End [`TrustCache::own_crls_first`]. Whether the last verification set a
    /// CRL aside or a certificate waited in it, so that the input is to be
    /// verified once more.
    #[cfg(feature = "retrieval")]
    pub(crate) fn every_crl_counts(&self) -> bool {
        self.asked.replace(None);
        let set_aside = self.other_keys_count();
        !self.awaited.take().is_empty() || set_aside
    }

    /// This is the verification made last, of an input that rssig's own reading
    /// of the names accepts: each accepted path is judged with the names equal
    /// too that OpenSSL alone finds equal (CRL-010, CRL-041), and fails where a
    /// CRL signer's search met the depth limit (LIMIT-011).
    pub(crate) fn judge_last(&self) {
        self.judges_last.set(true);
    }

    /// The cache of the verification made last after this one. A CRL of another
    /// key that still waited for a source's answer waits there too, so that by
    /// rssig's own reading each signature verifies there only if it did here.
    /// What this one read is let go: two hold twice as much.
    pub(crate) fn for_the_last(&self) -> Self {
        self.roots.take();
        self.crls.take();
        self.claimed.take();
        self.names.take();
        let last = Self {
            asked: self.asked.clone(),
            own_keys_only: self.own_keys_only.clone(),
            ..Self::default()
        };
        last.judge_last();
        last
    }

    /// Whether [`TrustCache::judge_last`] was called.
    pub(super) fn judges_last(&self) -> bool {
        self.judges_last.get()
    }

    /// On an accepted path a name was met that only OpenSSL finds equal, or a
    /// CRL signer's search met the depth limit (LIMIT-011), so that the input is
    /// to be verified last ([`TrustCache::judge_last`]).
    pub(super) fn met_otherwise(&self) {
        self.reads_otherwise.set(true);
    }

    /// Whether [`TrustCache::met_otherwise`] was called in the last
    /// verification.
    pub(crate) fn reads_otherwise(&self) -> bool {
        self.reads_otherwise.get()
    }

    /// A path was accepted beside a body that did not load (CRL-061), so that
    /// the input is to be verified without it ([`TrustCache::without_bodies`]).
    pub(super) fn met_a_body(&self) {
        self.beside_a_body.set(true);
    }

    /// Whether [`TrustCache::met_a_body`] was called in the last verification.
    pub(crate) fn beside_a_body(&self) -> bool {
        self.beside_a_body.get()
    }

    /// This is the verification made after every other, the one made last
    /// included: a path accepted fails where only a body that did not load kept
    /// it from being rejected (CRL-061).
    pub(crate) fn without_bodies(&self) {
        self.judges_without_bodies.set(true);
    }

    /// Whether [`TrustCache::without_bodies`] was called.
    pub(super) fn judges_without_bodies(&self) -> bool {
        self.judges_without_bodies.get()
    }

    /// Another verification of the input starts.
    #[cfg(feature = "retrieval")]
    pub(crate) fn verifies_again(&self) {
        self.awaited.borrow_mut().clear();
        self.set_aside.set(false);
        self.reads_otherwise.set(false);
        self.beside_a_body.set(false);
    }

    /// Whether the source is still to be asked about `certificate`.
    pub(crate) fn awaits_own_crl(&self, certificate: &DecodedCertificate) -> bool {
        let sha256 = certificate.scope().sha256(certificate);
        let asked = self.asked.borrow();
        let awaits = asked.as_ref().is_some_and(|asked| !asked.contains(sha256));
        if awaits {
            self.awaited.borrow_mut().insert(sha256.into());
        }
        awaits
    }

    /// The names its path searches compared so far, to give more to.
    pub(super) fn names(&self) -> Rc<RefCell<Names>> {
        self.names.clone()
    }

    /// What this verification has read of `roots`, to read the rest from.
    pub(super) fn roots(&self, roots: &Arc<Vec<CertificateDer<'static>>>) -> Rc<ReadRoots> {
        let mut held = self.roots.borrow_mut();
        if let Some(read) = held.as_ref().filter(|read| Arc::ptr_eq(&read.key, roots)) {
            return read.clone();
        }
        let read = Rc::new(ReadRoots::new(roots.clone()));
        *held = Some(read.clone());
        read
    }

    /// The CRLs of `crls`, in order, whose issuer `applies` accepts, loaded.
    /// `applies` is given `None` for one whose issuer the prefilter cannot
    /// read. Fails at the first that does not load.
    pub(super) fn applicable_crls(
        &self,
        crls: &[Arc<[u8]>],
        applies: impl Fn(Option<&NameDigest>) -> bool,
    ) -> Result<Vec<LoadedCrl>> {
        let mut held = self.crls.borrow_mut();
        let mut applicable = Vec::new();
        for crl in crls {
            let address = Arc::as_ptr(crl).cast::<u8>() as usize;
            let read = held
                .entry(address)
                .and_modify(|read| {
                    if !Arc::ptr_eq(&read.key, crl) {
                        *read = ReadCrl::new(crl.clone());
                    }
                })
                .or_insert_with(|| ReadCrl::new(crl.clone()));
            if applies(read.issuer.as_ref()) {
                applicable.push(
                    kept(&read.loaded, || {
                        LoadedCrl::load_as(&read.key, self.numbers.next())
                    })?
                    .clone(),
                );
            }
        }
        Ok(applicable)
    }

    /// `crl` as this verification loaded it, if a search found it applicable.
    pub(super) fn loaded_crl(&self, crl: &Arc<[u8]>) -> Option<LoadedCrl> {
        let held = self.crls.borrow();
        let address = Arc::as_ptr(crl).cast::<u8>() as usize;
        let read = held.get(&address)?;
        let loaded = read.loaded.get()?;
        Arc::ptr_eq(&read.key, crl).then(|| loaded.clone())
    }

    /// Whether it holds roots and CRLs, for tests.
    #[cfg(all(test, feature = "retrieval"))]
    pub(crate) fn holds(&self) -> [bool; 2] {
        [
            self.roots.borrow().is_some(),
            !self.crls.borrow().is_empty(),
        ]
    }

    /// How many CRL signature outcomes the CRLs loaded so far keep
    /// (LIMIT-T038), for tests.
    #[cfg(test)]
    pub(super) fn crl_signature_outcomes(&self) -> usize {
        self.crls
            .borrow()
            .values()
            .filter_map(|read| read.loaded.get())
            .map(|crl| crl.signatures.borrow().len())
            .sum()
    }
}

/// The value `cell` holds, made by `read` when it holds none; a failure is
/// returned and not kept.
fn kept<T>(cell: &OnceCell<T>, read: impl FnOnce() -> Result<T>) -> Result<&T> {
    if let Some(value) = cell.get() {
        return Ok(value);
    }
    let value = read()?;
    Ok(cell.get_or_init(|| value))
}

/// A CRL a search asked about.
struct ReadCrl {
    key: Arc<[u8]>,
    /// The digest of the issuer as the prefilter reads it.
    issuer: Option<NameDigest>,
    /// The CRL decoded in full, once a search has found it applicable.
    loaded: OnceCell<LoadedCrl>,
}

impl ReadCrl {
    fn new(key: Arc<[u8]>) -> Self {
        Self {
            issuer: crl_issuer(&key).map(|issuer| issuer.openssl_digest()),
            key,
            loaded: OnceCell::new(),
        }
    }
}

/// What has been read of the configured roots `key`, each part when it is
/// first asked for. Every part is by index in configuration order.
pub(super) struct ReadRoots {
    key: Arc<Vec<CertificateDer<'static>>>,
    /// Where each root's anchor stands in its DER.
    anchors: OnceCell<Vec<AnchorFields>>,
    decoded: OnceCell<Vec<DecodedCertificate>>,
    crl_sign: OnceCell<Vec<RootCrlSign>>,
    with_eku: OnceCell<Vec<Option<DecodedCertificate>>>,
    subjects: OnceCell<Vec<NameDigest>>,
    /// The certificate of each root a path has ended at, by index.
    objects: RefCell<BTreeMap<usize, crate::x509::Certificate>>,
    /// [`ReadRoots::undecodable`] of each root a path has ended at and of its
    /// copies, by index.
    undecodable: RefCell<BTreeMap<usize, Option<UndecodableRoot>>>,
}

/// A configured root and its extension that does not decode (PATH-013).
pub(super) type UndecodableRoot = (DecodedCertificate, ::der::asn1::ObjectIdentifier);

impl ReadRoots {
    fn new(key: Arc<Vec<CertificateDer<'static>>>) -> Self {
        Self {
            key,
            anchors: OnceCell::new(),
            decoded: OnceCell::new(),
            crl_sign: OnceCell::new(),
            with_eku: OnceCell::new(),
            subjects: OnceCell::new(),
            objects: RefCell::default(),
            undecodable: RefCell::default(),
        }
    }

    /// Every root as the path builder's anchor (`PathBuilder::anchors`).
    pub(super) fn anchors(&self) -> Result<Vec<Anchor<'_>>> {
        let fields = kept(&self.anchors, || {
            #[cfg(test)]
            super::counts::add(&super::counts::ANCHORS, self.key.len());
            anchor_fields(&self.key, &Builder::anchors(&self.key)?)
        })?;
        Ok(anchors_from(&self.key, fields))
    }

    /// Every root, decoded. Loading has already decoded each one (`validate`
    /// in `loading.rs`), so this fails only if that check and this decoding
    /// disagree.
    pub(super) fn decoded(&self) -> Result<&[DecodedCertificate]> {
        let decoded = kept(&self.decoded, || {
            #[cfg(test)]
            super::counts::add(&super::counts::DECODES, self.key.len());
            self.key
                .iter()
                .map(|root| DecodedCertificate::decode(root.as_ref()).map_err(Into::into))
                .collect()
        })?;
        Ok(decoded)
    }

    /// Whether each root permits cRLSign (CRL-015, CRL-053).
    pub(super) fn crl_sign(&self) -> Result<&[RootCrlSign]> {
        let crl_sign = kept(&self.crl_sign, || {
            #[cfg(test)]
            super::counts::add(&super::counts::ROOT_READINGS, 1);
            Ok(self
                .decoded()?
                .iter()
                .map(|root| RootCrlSign::of(root))
                .collect())
        })?;
        Ok(crl_sign)
    }

    /// [`roots_with_eku`] of every root (PATH-007).
    pub(super) fn with_eku(&self) -> Result<&[Option<DecodedCertificate>]> {
        let with_eku = kept(&self.with_eku, || {
            #[cfg(test)]
            super::counts::add(&super::counts::ROOT_READINGS, 1);
            Ok(roots_with_eku(self.decoded()?))
        })?;
        Ok(with_eku)
    }

    /// The digest of each root's subject, for the CRL prefilter.
    pub(super) fn subjects(&self) -> Result<&[NameDigest]> {
        let subjects = kept(&self.subjects, || {
            #[cfg(test)]
            super::counts::add(&super::counts::ROOT_READINGS, 1);
            let subject = |root| Ok(subject_name(root)?.openssl_digest());
            self.decoded()?.iter().map(subject).collect()
        })?;
        Ok(subjects)
    }

    /// The configured root `index` as a result gives it, or `None` when
    /// there is no such root, built once for a verification: every path
    /// that ends at it shares the object (LIMIT-T039), whose digest is made
    /// once. The root is decoded alone: a search without revocation, of a
    /// signer with an extKeyUsage ([`ReadRoots::with_eku`]), decodes no
    /// other but those of its key ([`ReadRoots::undecodable`]).
    pub(super) fn object(&self, index: usize) -> Result<Option<crate::x509::Certificate>> {
        let Some(root) = self.key.get(index) else {
            return Ok(None);
        };
        if let Some(held) = self.objects.borrow().get(&index) {
            return Ok(Some(held.clone()));
        }
        let object = DecodedCertificate::decode(root.as_ref())?.object();
        self.objects.borrow_mut().insert(index, object.clone());
        Ok(Some(object))
    }

    /// PATH-013 for the configured root `index`, which a path ends at: the
    /// first configured root of its subject and key, itself among them, with
    /// an extension that does not decode. Subjects compare as CRL-053
    /// compares those of an anchor's roots, and keys as encoded, whatever the
    /// roots' name constraints. Only the roots of that key are decoded, and one
    /// reading of them answers for every root of the subject and key.
    pub(super) fn undecodable(&self, index: usize) -> Result<Option<UndecodableRoot>> {
        if let Some(read) = self.undecodable.borrow().get(&index) {
            return Ok(read.clone());
        }
        let anchors = self.anchors()?;
        let anchor = anchors
            .get(index)
            .context("a path's anchor is no configured root")?;
        // Decoded alone, unless a search has had every root decoded.
        let root = |at: usize| match self.decoded.get().and_then(|roots| roots.get(at)) {
            Some(root) => Ok(root.clone()),
            None => DecodedCertificate::decode(&self.key[at]).map_err(crate::compat_error),
        };
        let ended_at = root(index)?;
        let mut found: Option<UndecodableRoot> = None;
        let mut copies = Vec::new();
        for (at, other) in anchors.iter().enumerate() {
            if !other.same_key(anchor) {
                continue;
            }
            #[cfg(test)]
            super::counts::add(&super::counts::ROOT_COPIES_READ, 1);
            let copy = if at == index {
                ended_at.clone()
            } else {
                let copy = root(at)?;
                let subject = ended_at.scope().subject(&ended_at);
                anyhow::ensure!(
                    !subject.der().is_empty(),
                    "a root's subject has no encoding"
                );
                if !subject.matches(copy.scope().subject(&copy)) {
                    continue;
                }
                copy
            };
            copies.push(at);
            if found.is_none()
                && let Some(extension) = undecodable_extension(&copy)
            {
                found = Some((copy, extension));
            }
        }
        let mut kept = self.undecodable.borrow_mut();
        for at in copies {
            kept.insert(at, found.clone());
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests;
