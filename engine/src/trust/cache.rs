//! What one verification reads from the configured roots and CRLs, kept so
//! that each is read once however many path searches it runs (LIMIT-T029).
//!
//! The cache lives in the verification's `Budget`, so it ends with it. It
//! holds only what depends on the trust store alone, and which of the names the
//! path searches compared are one name (whose octets decide it), never a judgement of a path, and never
//! an error: work that fails is done again, and fails alike, each time it is
//! asked for. (That the prefilter cannot read a CRL's issuer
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
    extensions::roots_with_eku,
    issuer_key::RootCrlSign,
    loaded_crl::{LoadedCrl, crl_issuer, subject_name},
    loading::ClaimedNames,
    names::NameDigest,
    rssig_path::{Anchor, AnchorFields, Names, anchor_fields, anchors_from},
};
use crate::domain::CertificateReport;
use alloc::{collections::BTreeMap, rc::Rc, sync::Arc, vec::Vec};
use anyhow::Result;
use core::cell::{OnceCell, RefCell};
use rustls_pki_types::CertificateDer;

/// One verification's cache (see the module).
#[derive(Default)]
pub(crate) struct TrustCache {
    /// The configured roots last asked about: a verification has one store,
    /// whose roots nothing changes while it runs.
    roots: RefCell<Option<Rc<ReadRoots>>>,
    /// Each CRL asked about, by the address of its bytes.
    crls: RefCell<BTreeMap<usize, ReadCrl>>,
    /// The issuers the store's refused bodies claim.
    pub(super) claimed: ClaimedNames,
    /// The names its path searches compared, by class (LIMIT-T048).
    names: RefCell<Names>,
}

impl core::fmt::Debug for TrustCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TrustCache").finish_non_exhaustive()
    }
}

impl TrustCache {
    /// The names its path searches compared so far, to give more to.
    pub(super) fn names(&self) -> &RefCell<Names> {
        &self.names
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
                applicable.push(kept(&read.loaded, || LoadedCrl::load(&read.key))?.clone());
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
            issuer: crl_issuer(&key).map(|issuer| issuer.digest()),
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
    /// The report of each root a path has ended at, by index.
    reports: RefCell<BTreeMap<usize, Arc<CertificateReport>>>,
}

impl ReadRoots {
    fn new(key: Arc<Vec<CertificateDer<'static>>>) -> Self {
        Self {
            key,
            anchors: OnceCell::new(),
            decoded: OnceCell::new(),
            crl_sign: OnceCell::new(),
            with_eku: OnceCell::new(),
            subjects: OnceCell::new(),
            reports: RefCell::default(),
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
                .map(|root| DecodedCertificate::decode(root.as_ref()).map_err(crate::compat_error))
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
            let subject = |root| Ok(subject_name(root)?.digest());
            self.decoded()?.iter().map(subject).collect()
        })?;
        Ok(subjects)
    }

    /// The report of root `index`, or `None` when there is no such root:
    /// every path that ends at it lists this one (LIMIT-T039). The root is
    /// decoded alone, as a search without revocation decodes no other.
    pub(super) fn report(&self, index: usize) -> Result<Option<Arc<CertificateReport>>> {
        let Some(root) = self.key.get(index) else {
            return Ok(None);
        };
        if let Some(report) = self.reports.borrow().get(&index) {
            return Ok(Some(Arc::clone(report)));
        }
        let report = DecodedCertificate::decode(root.as_ref())
            .map_err(crate::compat_error)?
            .report();
        self.reports.borrow_mut().insert(index, Arc::clone(&report));
        Ok(Some(report))
    }
}

#[cfg(test)]
mod tests;
