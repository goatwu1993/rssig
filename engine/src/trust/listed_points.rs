//! What the trust checks read of a certificate, kept with the certificate
//! (LIMIT-T018, LIMIT-T048).
//!
//! Every CRL of a certificate's issuer is judged for it on every path a
//! search offers, and again in every search, and asks which of the
//! certificate's cRLDistributionPoints it names (CRL-010). What answers that
//! depends on the certificate alone, or on it and the CRL: both are read once
//! and shared by every clone of the [`DecodedCertificate`]. Of a CRL it keeps
//! four octets, and only of one with an issuingDistributionPoint (LIMIT-T078).
//! OpenSSL 3a3f1356 likewise decodes the points once and keeps them with the certificate
//! (`crypto/x509/v3_purp.c:380-393`, `setup_crldp`, called at `:817`).
//!
//! So is what each offered path asks of a certificate on it: its names,
//! whether it is self-issued (OpenSSL's `EXFLAG_SI`, `:781`), its digest, and
//! its key as the issuer of the one below. The path builder keeps what it
//! reads of a candidate for one path search and those for its CRL signers'
//! paths only (`rssig_path::Issuers`, LIMIT-T036, LIMIT-T074), as it borrows
//! the octets it is handed; these are asked by rssig's own check of a path, of
//! the decoded certificate, in every search.
//!
//! That the points or the issuerAltName cannot be read is a reading like any
//! other: it is kept, and each judgement finds the same.
//!
//! A name that does not encode is kept as one of no bytes, which every caller
//! of `issuer` and `subject` fails closed on
//! (`a_name_that_does_not_encode_fails_every_caller_closed`), and makes its
//! certificate not self-issued. A failure of `subject_digest`, `identity` or
//! `reencoded` is not kept: it is met again, and fails alike.
//!
//! What is kept is no longer than a few times the certificate
//! (`no_certificate_keeps_more_than_eight_times_its_octets`): each name is
//! held prepared once, in one run of octets for the certificate's names of a
//! kind, and an issuer-relative one as the RDN it adds to its issuer's name,
//! which is held once. OpenSSL makes a copy of the issuer's name for each and
//! frees them after each check of a certificate (`crypto/x509/x509_vfy.c`,
//! `:1407-1441` and `:1534`).
use crate::der::Node;
use crate::set_order::extension;

use super::{
    CanonicalName, DecodedCertificate,
    alternative_names::AlternativeNames,
    extensions::{CertificateDefect, certificate_defect, has_extension},
    issuer_key::{IssuerIdentity, issuer_identity},
    loaded_crl::{
        CrlScope, IssuingPoint, LoadedCrl, PointName, ScopeNames, comparable, point_names,
        read_name, subject_name,
    },
    names::{NameDigest, NameDigests, Sorted, rdns_apart},
    path_check::same_name,
    rssig_path::name_header,
    written_names::{issuer_alt_names, relative_name},
};
use crate::x509_model::extensions::{
    CrlDistributionPoints, DistributionPoint, DistributionPointName, GeneralName,
};
use ::der::oid::AssociatedOid;
use alloc::{boxed::Box, rc::Rc, string::String, vec, vec::Vec};
use anyhow::Result;
use core::cell::{Cell, OnceCell, RefCell};

/// The most issuer-relative points a certificate may list for a CRL's
/// issuingDistributionPoint to be matched with it (CRL-010; owner,
/// LIMIT-T018): each is compared as a copy of the issuer's name with an RDN
/// more. OpenSSL 3a3f1356's `MAX_DP_NAMES` (`crypto/x509/x509_vfy.c:34-38`).
pub(super) const MAX_RELATIVE_POINTS: usize = 16;

/// The CRLs one verification's cache has numbered (LIMIT-T078): how many, in a
/// cell that is the cache's own. No number is given twice, so a number and the
/// cell name one CRL as long as the cell is held.
#[derive(Clone, Default)]
pub(super) struct Numbers(Rc<Cell<u32>>);

/// A CRL's number among those of the cache that loaded it.
pub(super) struct Number {
    of: Numbers,
    at: u32,
}

/// The bits of an answer below the CRL's number: six for each role.
const ANSWER_BITS: u32 = 12;

impl Numbers {
    /// The next number; `None` once an answer has no room for another.
    pub(super) fn next(&self) -> Option<Number> {
        let at = self.0.get();
        if at >> (u32::BITS - ANSWER_BITS) != 0 {
            return None;
        }
        self.0.set(at + 1);
        Some(Number {
            of: self.clone(),
            at,
        })
    }

    fn are(&self, others: &Self) -> bool {
        Rc::ptr_eq(&self.0, &others.0)
    }
}

/// What the CRLs of one cache say of a certificate (LIMIT-T078): for each, in
/// the order of their numbers, its number and an answer for each role.
///
/// Every CRL of a certificate's issuer is counted in LIMIT-012 before it is
/// asked, in the store's order, and one path search counts 1,024 at most. So
/// only the first 1,024 of them are asked, however many searches judge the
/// certificate, and what it keeps is at most 4 KB
/// (`a_certificate_keeps_at_most_1024_answers`).
#[derive(Default)]
struct Answers {
    /// The numbers they are by. Held, so that no other cache's cell can stand
    /// at its address.
    of: Option<Numbers>,
    kept: Vec<u32>,
}

impl Answers {
    /// Where a role's answer stands in an entry.
    fn shift(end_entity: bool) -> u32 {
        if end_entity { 0 } else { ANSWER_BITS / 2 }
    }

    fn place(&self, number: &Number) -> core::result::Result<usize, usize> {
        self.kept
            .binary_search_by_key(&number.at, |kept| kept >> ANSWER_BITS)
    }

    fn find(&self, number: &Number, end_entity: bool) -> Option<Coverages> {
        if !self.of.as_ref()?.are(&number.of) {
            return None;
        }
        let kept = self.kept[self.place(number).ok()?];
        Coverages::of_code(kept >> Self::shift(end_entity) & 0x3f)
    }

    fn keep(&mut self, number: &Number, end_entity: bool, coverage: Coverages) {
        if !self.of.as_ref().is_some_and(|of| of.are(&number.of)) {
            *self = Self {
                of: Some(number.of.clone()),
                kept: Vec::new(),
            };
        }
        let answer = coverage.code() << Self::shift(end_entity);
        match self.place(number) {
            Ok(at) => self.kept[at] |= answer,
            Err(at) => {
                self.kept.insert(at, number.at << ANSWER_BITS | answer);
                #[cfg(test)]
                if self.kept.len() == super::counts::MANY_ANSWERS {
                    super::counts::add(&super::counts::CERTIFICATES_OF_MANY_ANSWERS, 1);
                }
            }
        }
    }
}

/// What one certificate has been read as.
#[derive(Default)]
pub(crate) struct CertificateScope {
    issuer: OnceCell<Rc<CanonicalName>>,
    /// The issuer's digests, by which it is compared with each CRL's.
    issuer_digests: OnceCell<NameDigests>,
    /// [`Self::signer_issuer_digest`].
    signer_issuer_digest: OnceCell<NameDigest>,
    subject: OnceCell<CanonicalName>,
    /// The subject's digest, for one of the many candidates whose name no
    /// path asks for.
    subject_digest: OnceCell<NameDigest>,
    /// Likewise, as OpenSSL reads the name.
    openssl_subject_digest: OnceCell<NameDigest>,
    self_issued: OnceCell<bool>,
    sha256: OnceCell<String>,
    identity: OnceCell<IssuerIdentity>,
    /// The SHA-256 of its encoding.
    reencoded: OnceCell<Vec<u8>>,
    alternative_names: OnceCell<AlternativeNames>,
    lists_points: OnceCell<bool>,
    points: OnceCell<ListedPoints>,
    /// The issuerAltName's names, none for a certificate without one; `None`
    /// when it is malformed or repeated (`super::written_names`).
    alternatives: OnceCell<Option<ScopeNames>>,
    /// [`Self::plain`].
    plain: OnceCell<bool>,
    defect: OnceCell<Option<CertificateDefect>>,
    /// What each CRL with an issuingDistributionPoint it was judged by says
    /// of the certificate.
    answers: RefCell<Answers>,
}

impl core::fmt::Debug for CertificateScope {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CertificateScope").finish_non_exhaustive()
    }
}

/// A certificate's cRLDistributionPoints, in order, and their names.
#[derive(Default)]
struct ListedPoints {
    /// Whether the extension is there and does not decode.
    unreadable: bool,
    /// `None` for a certificate without the extension, or one that does not
    /// decode.
    points: Option<Vec<ListedPoint>>,
    /// The directoryNames of the points' fullNames, prepared
    /// ([`CanonicalName::octets`]), and their other names' encodings.
    directories: Numbered,
    others: Numbered,
    /// The directoryNames of the points' cRLIssuers, prepared.
    crl_issuers: Numbered,
    /// The names of the fullNames, and of the cRLIssuers, that OpenSSL
    /// compares otherwise than rssig ([`PointName::openssl`]).
    openssl: Numbered,
    openssl_crl_issuers: Numbered,
    /// How many points are named relative to the CRL issuer, whatever else
    /// they hold, as OpenSSL counts them.
    relative_count: usize,
    /// Those points' names; none of a certificate of more than
    /// [`MAX_RELATIVE_POINTS`].
    relative: Vec<RelativeName>,
}

/// One point, but for its names.
#[derive(Clone, Copy)]
struct ListedPoint {
    has_reasons: bool,
    has_crl_issuer: bool,
    name: ListedName,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListedName {
    /// A point without a distributionPoint.
    Absent,
    Full,
    /// A nameRelativeToCRLIssuer.
    Relative,
}

/// Names, sorted, each with the place of the point that holds it.
#[derive(Default)]
struct Numbered {
    names: Sorted,
    points: Vec<usize>,
}

impl Numbered {
    fn of(mut names: Vec<(Vec<u8>, usize)>) -> Self {
        names.sort_unstable();
        names.dedup();
        #[cfg(test)]
        super::counts::add(&super::counts::CERT_NAMES_READ, names.len());
        Self {
            names: Sorted::of(names.iter().map(|(name, _)| name.as_slice())),
            points: names.iter().map(|(_, point)| *point).collect(),
        }
    }

    /// Give `found` each point that holds `name`.
    fn find(&self, name: &[&[u8]], found: &mut impl FnMut(usize)) {
        let Some(first) = self.names.find(name) else {
            return;
        };
        for at in
            (first..self.names.len()).take_while(|at| self.names.get(*at) == self.names.get(first))
        {
            found(self.points[at]);
        }
    }

    /// Give `found` each point that holds one of `names`: the shorter list's
    /// are looked up in the longer.
    fn meet(&self, names: &Sorted, found: &mut impl FnMut(usize)) {
        if self.names.len() <= names.len() {
            for (name, point) in self.names.iter().zip(&self.points) {
                if names.find(&[name]).is_some() {
                    found(*point);
                }
            }
        } else {
            for name in names.iter() {
                self.find(&[name], found);
            }
        }
    }
}

/// A nameRelativeToCRLIssuer: the RDN it adds to a name.
struct RelativeName {
    /// The place of the point it names.
    point: usize,
    /// The first directoryName of the point's cRLIssuer, which it is relative
    /// to; `None` for the certificate's issuer (OpenSSL `crldp_full_name`).
    base: Option<CanonicalName>,
    /// The RDN's encoding, and its prepared form when it has one.
    rdn: Vec<u8>,
    prepared: Option<Box<[u8]>>,
    /// The form OpenSSL gives it, where that is another: each attribute an RDN.
    openssl: Option<Box<[u8]>>,
}

impl RelativeName {
    fn of(
        point: usize,
        base: Option<CanonicalName>,
        rdn: &crate::x509_model::extensions::RelativeDistinguishedName,
        written: Option<&[u8]>,
    ) -> Option<Self> {
        use ::der::Encode;
        #[cfg(test)]
        super::counts::add(&super::counts::CERT_NAMES_READ, 1);
        let rdn = rdn.to_der().ok()?;
        let alone = CanonicalName::new([&name_header(rdn.len())[..], &rdn].concat());
        let prepared: Option<Box<[u8]>> = alone.prepared_octets().map(Into::into);
        let openssl = written.and_then(rdns_apart).map(Into::into);
        Some(Self {
            point,
            base,
            rdn,
            openssl: openssl.filter(|form| prepared.as_ref().is_some_and(|own| own != form)),
            prepared,
        })
    }

    /// Whether OpenSSL finds the name, expanded as in [`Self::is_in`], equal
    /// to one of `scope`.
    fn is_in_openssl(&self, scope: &ScopeNames, issuer: &CanonicalName) -> bool {
        let base = self.base.as_ref().unwrap_or(issuer).openssl_form();
        let rdn = self.openssl.as_ref().or(self.prepared.as_ref());
        base.zip(rdn).is_some_and(|(base, rdn)| {
            let form: &[&[u8]] = &[&[0], base, rdn];
            scope.openssl.find(form).is_some()
                || !scope.apart && scope.directories.sorted().find(form).is_some()
        })
    }

    /// Whether the name, expanded under `issuer` or its cRLIssuer's, is one of
    /// `directories`. A name is prepared RDN by RDN, so the expanded one's
    /// form is its base's and then its RDN's; when either does not decode, nor
    /// does the whole, which is then its octets: only a value under the octet
    /// that stands for a UniversalString is read so (PATH-034).
    fn is_in(&self, directories: &Sorted, issuer: &CanonicalName) -> bool {
        let base = self.base.as_ref().unwrap_or(issuer);
        if let (Some(base), Some(rdn)) = (base.prepared_octets(), &self.prepared) {
            return directories.find(&[&[0], base, rdn]).is_some();
        }
        let Ok(base) = crate::der::one(base.der(), 0x30) else {
            return false;
        };
        let header = name_header(base.body.len() + self.rdn.len());
        directories
            .find(&[&[1], &header, base.body, &self.rdn])
            .is_some()
    }
}

/// Which names a CRL is judged by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Reading {
    /// Those equal as CRL-041 compares names.
    Own,
    /// Those too that only OpenSSL finds equal: only to fail closed
    /// (CRL-T147, owner, 2026-12-24).
    OpenSsl,
}

/// What a CRL says of a certificate, by each [`Reading`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Coverages {
    pub(super) own: Coverage,
    /// `own` with what OpenSSL's reading adds: a revocation counts by either,
    /// the CRL decides only by both, and the points are too many by either.
    pub(super) openssl: Coverage,
}

impl Coverages {
    pub(super) fn by(self, reading: Reading) -> Coverage {
        match reading {
            Reading::Own => self.own,
            Reading::OpenSsl => self.openssl,
        }
    }
}

/// What a CRL's issuingDistributionPoint says of a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Coverage {
    /// Whether the CRL decides the certificate's status alone
    /// ([`authority_for`]).
    pub(super) authority: Option<bool>,
    /// Whether a revocation the CRL lists counts ([`listing_in_scope`]).
    pub(super) covers: bool,
    /// That neither is known, as the certificate lists more issuer-relative
    /// points than are matched ([`asks_too_many_names`]).
    pub(super) too_many: bool,
}

/// How a CRL's issuer compares with a certificate's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct IssuerNames {
    /// The two are one name as CRL-041 compares them.
    pub(super) same: bool,
    /// They are, or OpenSSL finds them equal.
    pub(super) openssl: bool,
    /// They are the same octets.
    pub(super) alike: bool,
}

impl CertificateScope {
    /// The certificate's issuer as CRL-041 compares it ([`read_name`]); no
    /// bytes for one that does not encode.
    pub(crate) fn issuer<'c>(&'c self, cert: &DecodedCertificate) -> &'c Rc<CanonicalName> {
        self.issuer.get_or_init(|| {
            #[cfg(test)]
            super::counts::add(&super::counts::CERT_NAMES_ENCODED, 1);
            Rc::new(read_name(&cert.tbs_certificate.issuer))
        })
    }

    /// The digest of the certificate's issuer as a SignerInfo's is compared
    /// with it ([`NameDigest::of_signer`]). The name is not kept for it.
    pub(crate) fn signer_issuer_digest(&self, cert: &DecodedCertificate) -> Result<&NameDigest> {
        if let Some(digest) = self.signer_issuer_digest.get() {
            return Ok(digest);
        }
        #[cfg(test)]
        super::counts::add(&super::counts::CERT_NAMES_ENCODED, 1);
        let issuer = crate::universal_string::name_der(&cert.tbs_certificate.issuer)
            .map_err(crate::compat_error)?;
        let digest = NameDigest::of_signer(&issuer);
        Ok(self.signer_issuer_digest.get_or_init(|| digest))
    }

    /// The certificate's subject, likewise. No certificate that decodes has
    /// one that does not encode, as every encoding is no longer than what was
    /// read (`what_is_kept_of_a_path_certificate_is_what_a_fresh_reading_gives`
    /// encodes those of every committed file); a caller fails closed on it.
    pub(crate) fn subject<'c>(&'c self, cert: &DecodedCertificate) -> &'c CanonicalName {
        self.subject.get_or_init(|| {
            #[cfg(test)]
            super::counts::add(&super::counts::CERT_NAMES_ENCODED, 1);
            read_name(&cert.tbs_certificate.subject)
        })
    }

    /// The digest of the certificate's subject, which fails for one that does
    /// not encode. The name is not kept for it.
    pub(crate) fn subject_digest(&self, cert: &DecodedCertificate) -> Result<&NameDigest> {
        if let Some(digest) = self.subject_digest.get() {
            return Ok(digest);
        }
        #[cfg(test)]
        super::counts::add(&super::counts::CERT_NAMES_ENCODED, 1);
        let digest = subject_name(cert)?.digest();
        Ok(self.subject_digest.get_or_init(|| digest))
    }

    /// [`Self::subject_digest`] of the subject as OpenSSL reads it, by which the
    /// CRLs are chosen that may be for a path.
    pub(super) fn openssl_subject_digest(&self, cert: &DecodedCertificate) -> Result<&NameDigest> {
        if let Some(digest) = self.openssl_subject_digest.get() {
            return Ok(digest);
        }
        #[cfg(test)]
        super::counts::add(&super::counts::CERT_NAMES_ENCODED, 1);
        let digest = subject_name(cert)?.openssl_digest();
        Ok(self.openssl_subject_digest.get_or_init(|| digest))
    }

    /// The certificate's subjectAltNames, as TSA-006 compares them.
    pub(crate) fn alternative_names(&self, cert: &DecodedCertificate) -> &AlternativeNames {
        self.alternative_names
            .get_or_init(|| AlternativeNames::of(cert))
    }

    /// Whether the certificate's subject and issuer are one name
    /// ([`same_name`]). The two are prepared for this alone and not kept: a
    /// prepared name is as long as the name again.
    pub(super) fn self_issued(&self, cert: &DecodedCertificate) -> bool {
        *self.self_issued.get_or_init(|| {
            #[cfg(test)]
            super::counts::add(&super::counts::CERT_NAMES_ENCODED, 2);
            same_name(
                crate::universal_string::name_der(&cert.tbs_certificate.subject),
                crate::universal_string::name_der(&cert.tbs_certificate.issuer),
            )
        })
    }

    /// The SHA-256, in hex, of the bytes the certificate was decoded from.
    pub(crate) fn sha256(&self, cert: &DecodedCertificate) -> &str {
        self.sha256.get_or_init(|| {
            #[cfg(test)]
            super::counts::add(&super::counts::CERT_HASHES, 1);
            crate::domain::hex(&crate::crypto::Hash::Sha256.digest(cert.der()))
        })
    }

    /// [`issuer_identity`] of the certificate.
    pub(super) fn identity(&self, cert: &DecodedCertificate) -> Result<&IssuerIdentity> {
        if let Some(identity) = self.identity.get() {
            return Ok(identity);
        }
        #[cfg(test)]
        super::counts::add(&super::counts::CERT_KEYS, 1);
        let identity = issuer_identity(cert)?;
        Ok(self.identity.get_or_init(|| identity))
    }

    /// The SHA-256 of the certificate encoded again, which is what tells two
    /// copies of one apart (`builder_candidates`).
    pub(super) fn reencoded(&self, cert: &DecodedCertificate) -> Result<&[u8]> {
        if let Some(digest) = self.reencoded.get() {
            return Ok(digest);
        }
        #[cfg(test)]
        super::counts::add(&super::counts::CERT_ENCODINGS, 1);
        let der = crate::universal_string::read_certificate_der(cert, cert.der())
            .map_err(crate::compat_error)?;
        let digest = crate::crypto::Hash::Sha256.digest(&der);
        Ok(self.reencoded.get_or_init(|| digest))
    }

    /// How the issuer of `crl` compares with the certificate's. Every path asks
    /// it of every CRL, and a name may be as long as a certificate: each keeps
    /// digests of its own, and nothing is kept of the two (LIMIT-T078).
    pub(super) fn issuer_names(&self, cert: &DecodedCertificate, crl: &LoadedCrl) -> IssuerNames {
        let own = self.issuer_digests.get_or_init(|| {
            #[cfg(test)]
            super::counts::add(&super::counts::ISSUERS_DIGESTED, 1);
            self.issuer(cert).digests()
        });
        let of_crl = crl.issuer_digests();
        IssuerNames {
            same: own.name == of_crl.name,
            openssl: own.openssl == of_crl.openssl,
            alike: own.octets == of_crl.octets,
        }
    }

    /// Whether the certificate has a cRLDistributionPoints, readable or not.
    pub(super) fn lists_points(&self, cert: &DecodedCertificate) -> bool {
        *self
            .lists_points
            .get_or_init(|| has_extension(cert, "2.5.29.31"))
    }

    /// Whether the certificate's cRLDistributionPoints cannot be read.
    pub(super) fn points_unreadable(&self, cert: &DecodedCertificate) -> bool {
        self.points(cert).unreadable
    }

    /// How many of its points are named relative to the CRL issuer.
    pub(super) fn relative_points(&self, cert: &DecodedCertificate) -> usize {
        self.points(cert).relative_count
    }

    /// [`certificate_defect`] of the certificate.
    pub(super) fn defect(&self, cert: &DecodedCertificate) -> Option<CertificateDefect> {
        self.defect.get_or_init(|| certificate_defect(cert)).clone()
    }

    fn points(&self, cert: &DecodedCertificate) -> &ListedPoints {
        self.points.get_or_init(|| ListedPoints::of(cert))
    }

    fn alternatives(&self, cert: &DecodedCertificate) -> Option<&ScopeNames> {
        use crate::x509_model::extensions::IssuerAltName;
        self.alternatives
            .get_or_init(|| {
                let tbs = &cert.tbs_certificate;
                let names: ScopeNames = match extension::<IssuerAltName>(tbs) {
                    Ok(names) => names
                        .iter()
                        .flat_map(|(_, names)| &names.0)
                        .filter_map(PointName::of)
                        .collect(),
                    // A name x509-cert does not decode, or a malformed or
                    // repeated extension.
                    Err(_) => issuer_alt_names::<ScopeNames>(tbs)?.written(),
                };
                #[cfg(test)]
                super::counts::add(&super::counts::CERT_NAMES_READ, names.len());
                Some(names)
            })
            .as_ref()
    }

    /// Whether each name of the certificate's issuer and of its points is
    /// [`PointName::plain`].
    fn plain(&self, cert: &DecodedCertificate) -> bool {
        use crate::x509_model::extensions::CrlDistributionPoints;
        *self.plain.get_or_init(|| {
            let points = extension::<CrlDistributionPoints>(&cert.tbs_certificate);
            let points = points.ok().flatten();
            let mut points = points.iter().flat_map(|(_, points)| &points.0);
            self.issuer(cert).plain()
                && points.all(|point| {
                    // A relative name as one RDN of its own.
                    let named = point.distribution_point.iter();
                    let named = named.flat_map(|name| point_names(name, &[0x30, 0]));
                    let issuers = point.crl_issuer.iter().flatten().filter_map(PointName::of);
                    named.chain(issuers).all(|name| name.plain())
                })
        })
    }

    /// Whether `crl`, whose scope reads and is not for the certificate, is
    /// known not to be: it names a point, and is not for it by its role, or as each name of its point and of the
    /// certificate's issuer, points and issuerAltName is one OpenSSL finds
    /// equal only when it matches here ([`PointName::plain`]).
    pub(super) fn known_apart(
        &self,
        cert: &DecodedCertificate,
        crl: &LoadedCrl,
        end_entity: bool,
    ) -> bool {
        match &crl.scope().point {
            IssuingPoint::Read {
                only_user_certs,
                only_ca_certs,
                indirect: _,
                named: Some(names),
            } => {
                let role = *only_ca_certs && end_entity || *only_user_certs && !end_entity;
                role || names.plain
                    && self.plain(cert)
                    && self.alternatives(cert).is_some_and(|names| names.plain)
            }
            // Scoped by role alone (CRL-006): what it lists of another role
            // is doubt enough (CRL-007).
            IssuingPoint::Read { named: None, .. } => false,
            _ => true,
        }
    }

    /// What `crl` says of the certificate, judged as an end entity or a CA:
    /// asked of the two once for a verification, where its cache numbered the
    /// CRL.
    pub(super) fn coverage(
        &self,
        cert: &DecodedCertificate,
        crl: &LoadedCrl,
        end_entity: bool,
    ) -> Coverages {
        let of = || Coverages::of(crl.scope(), &crl.issuer, cert, end_entity);
        // Nothing of the certificate is read for a CRL without one.
        if matches!(crl.scope().point, IssuingPoint::Absent) {
            return of();
        }
        let Some(number) = &crl.number else {
            return of();
        };
        if let Some(coverage) = self.answers.borrow().find(number, end_entity) {
            return coverage;
        }
        let coverage = of();
        let mut answers = self.answers.borrow_mut();
        answers.keep(number, end_entity, coverage);
        coverage
    }
}

impl ListedPoints {
    fn of(cert: &DecodedCertificate) -> Self {
        #[cfg(test)]
        super::counts::add(&super::counts::CERT_POINTS_READ, 1);
        let points = match extension::<CrlDistributionPoints>(&cert.tbs_certificate) {
            Ok(Some((_, points))) => points.0,
            Ok(None) => return Self::default(),
            // One unsupported name fails the whole extension.
            Err(_) => {
                return Self {
                    unreadable: true,
                    ..Self::default()
                };
            }
        };
        let as_written = points_with_x400_addresses(cert, &points);
        let (mut directories, mut others, mut crl_issuers) = (vec![], vec![], vec![]);
        let (mut openssl, mut openssl_crl_issuers) = (vec![], vec![]);
        let mut relative = Vec::new();
        let mut read = Vec::with_capacity(points.len());
        for (at, point) in points.iter().enumerate() {
            let mut issuers = point
                .crl_issuer
                .iter()
                .flatten()
                .filter_map(|name| match name {
                    GeneralName::DirectoryName(name) => Some(comparable(name)),
                    _ => None,
                });
            let first = issuers.next();
            crl_issuers.extend(
                first
                    .iter()
                    .cloned()
                    .chain(issuers)
                    // One that does not encode matches nothing.
                    .filter(|name| !name.der().is_empty())
                    .inspect(|name| {
                        let form = name.openssl().map(|form| [&[0], form].concat());
                        openssl_crl_issuers.extend(form.map(|form| (form, at)));
                    })
                    .map(|name| (name.octets(), at)),
            );
            let name = match &point.distribution_point {
                None => ListedName::Absent,
                Some(DistributionPointName::FullName(names)) => {
                    for name in full_name(names, as_written.get(at)) {
                        openssl.extend(name.openssl().map(|form| (form, at)));
                        match name {
                            PointName::Directory(name) if name.der().is_empty() => {}
                            PointName::Directory(name) => directories.push((name.octets(), at)),
                            PointName::Other(name) => others.push((name, at)),
                        }
                    }
                    ListedName::Full
                }
                Some(DistributionPointName::NameRelativeToCRLIssuer(rdn)) => {
                    relative.push((at, first, rdn));
                    ListedName::Relative
                }
            };
            read.push(ListedPoint {
                has_reasons: point.reasons.is_some(),
                has_crl_issuer: point.crl_issuer.is_some(),
                name,
            });
        }
        let relative_count = relative.len();
        if relative_count > MAX_RELATIVE_POINTS {
            relative.clear();
        }
        // The points as written, for the order of a relative name's attributes.
        let written = match relative.is_empty() {
            true => Vec::new(),
            false => written_points(cert),
        };
        Self {
            unreadable: false,
            points: Some(read),
            directories: Numbered::of(directories),
            others: Numbered::of(others),
            crl_issuers: Numbered::of(crl_issuers),
            openssl: Numbered::of(openssl),
            openssl_crl_issuers: Numbered::of(openssl_crl_issuers),
            relative_count,
            relative: relative
                .into_iter()
                .filter_map(|(at, base, rdn)| {
                    let written = written.get(at).and_then(|point| relative_name(point.body));
                    RelativeName::of(at, base, rdn, written)
                })
                .collect(),
        }
    }

    /// The points, by their places, that are for a CRL of `crl_issuer`,
    /// itself the certificate's issuer: one with a cRLIssuer only when a
    /// directoryName in it is the CRL's issuer (OpenSSL
    /// `crldp_check_crlissuer`); Bouncy Castle also asks for an indirect CRL,
    /// which rejects more and is left to the CRL's use, not to whether its
    /// listing counts.
    fn for_crls_of(&self, crl_issuer: &CanonicalName, reading: Reading) -> Vec<bool> {
        let points = self.points.iter().flatten();
        let mut for_it: Vec<bool> = points.map(|point| !point.has_crl_issuer).collect();
        if !crl_issuer.der().is_empty() && !self.crl_issuers.points.is_empty() {
            self.crl_issuers
                .find(&[&crl_issuer.octets()], &mut |at| for_it[at] = true);
            if reading == Reading::OpenSsl {
                let form = &crl_issuer.openssl_parts();
                for names in [&self.crl_issuers, &self.openssl_crl_issuers] {
                    names.find(form, &mut |at| for_it[at] = true);
                }
            }
        }
        for_it
    }

    /// The points, by their places, that name the scope `scope` of a CRL of
    /// `crl_issuer`, the certificate's issuer (CRL-010), as OpenSSL's
    /// `crl_crldp_check` matches it:
    /// - the point is for the CRL ([`Self::for_crls_of`]);
    /// - its reasons do not keep it from matching: they narrow what the CRL
    ///   covers (6.3.3 (d)), never what it revokes;
    /// - a point without a name matches: with a cRLIssuer, as OpenSSL's
    ///   `idp_check_dp` matches no name; with neither field, which RFC 5280
    ///   4.2.1.13 forbids, as rssig's own fail-closed rule, though PATH-038
    ///   fails such a certificate's path before its revocation is judged
    ///   (OpenSSL rejects the certificate too, `setup_dp`), so no path
    ///   reaches it;
    /// - otherwise one of its names, an issuer-relative one expanded, is one
    ///   of `scope`. An issuer-relative one of more than
    ///   [`MAX_RELATIVE_POINTS`] is not known, and matches none; it is asked
    ///   only once an earlier point has matched ([`asks_too_many_names`]).
    ///
    /// By [`Reading::OpenSsl`], those too that only OpenSSL's reading of the
    /// names finds.
    fn matching(
        &self,
        scope: &ScopeNames,
        crl_issuer: &CanonicalName,
        issuer: &CanonicalName,
        reading: Reading,
    ) -> Vec<bool> {
        let points = self.points.iter().flatten();
        let mut named: Vec<bool> = points
            .map(|point| point.name == ListedName::Absent)
            .collect();
        let found = &mut |at: usize| named[at] = true;
        self.directories.meet(scope.directories.sorted(), found);
        self.others.meet(&scope.others, found);
        for name in &self.relative {
            if name.is_in(scope.directories.sorted(), issuer) {
                found(name.point);
            }
        }
        if reading == Reading::OpenSsl {
            // An otherName it compares otherwise is one on both sides.
            self.openssl.meet(&scope.openssl, found);
            self.directories.meet(&scope.openssl, found);
            if !scope.apart {
                self.openssl.meet(scope.directories.sorted(), found);
            }
            for name in &self.relative {
                if name.is_in_openssl(scope, issuer) {
                    found(name.point);
                }
            }
        }
        let for_it = self.for_crls_of(crl_issuer, reading);
        named
            .iter()
            .zip(for_it)
            .map(|(named, for_it)| *named && for_it)
            .collect()
    }
}

impl ListedPoint {
    /// Whether a match with the point makes a CRL decide alone: it has a
    /// name and neither reasons nor a cRLIssuer ([`authority_for`]).
    fn is_plain(self) -> bool {
        !self.has_reasons && !self.has_crl_issuer && self.name != ListedName::Absent
    }
}

impl Coverages {
    /// The answer as a number a certificate keeps in six bits, never 0, which
    /// is a role that was not asked. The OpenSSL reading adds to `covers` and
    /// `too_many`, and only takes an `authority` of `Some(true)` away
    /// ([`Self::of`]).
    const fn code(self) -> u32 {
        const fn either(own: bool, openssl: bool) -> u32 {
            match (own, openssl) {
                (true, _) => 2,
                (false, true) => 1,
                (false, false) => 0,
            }
        }
        let Self { own, openssl } = self;
        let authority = match (own.authority, openssl.authority) {
            (None, _) => 0,
            (Some(false), _) => 1,
            (Some(true), Some(true)) => 2,
            (Some(true), _) => 3,
        };
        let covers = either(own.covers, openssl.covers);
        1 + authority + 4 * covers + 12 * either(own.too_many, openssl.too_many)
    }

    /// The answer of a [`Self::code`]; `None` of 0.
    fn of_code(code: u32) -> Option<Self> {
        let code = code.checked_sub(1)?;
        let (own, openssl) = match code % 4 {
            0 => (None, None),
            1 => (Some(false), Some(false)),
            2 => (Some(true), Some(true)),
            _ => (Some(true), Some(false)),
        };
        let (covers, too_many) = (code / 4 % 3, code / 12);
        Some(Self {
            own: Coverage {
                authority: own,
                covers: covers == 2,
                too_many: too_many == 2,
            },
            openssl: Coverage {
                authority: openssl,
                covers: covers > 0,
                too_many: too_many > 0,
            },
        })
    }

    /// What a CRL of `crl_issuer` whose extensions say `scope` says of
    /// `cert`.
    pub(super) fn of(
        scope: &CrlScope,
        crl_issuer: &CanonicalName,
        cert: &DecodedCertificate,
        end_entity: bool,
    ) -> Self {
        let by = |reading| Coverage::of(scope, crl_issuer, cert, end_entity, reading);
        let own = by(Reading::Own);
        if !reads_otherwise(scope, crl_issuer, cert) {
            return Self { own, openssl: own };
        }
        let read = by(Reading::OpenSsl);
        Self {
            own,
            openssl: Coverage {
                authority: match own.authority {
                    Some(true) if read.authority != Some(true) => Some(false),
                    authority => authority,
                },
                covers: own.covers || read.covers,
                too_many: own.too_many || read.too_many,
            },
        }
    }
}

/// Whether OpenSSL reads a name otherwise than rssig that was compared to judge
/// a CRL of `crl_issuer` whose extensions say `scope` for `cert`: with none,
/// both readings say the same.
fn reads_otherwise(
    scope: &CrlScope,
    crl_issuer: &CanonicalName,
    cert: &DecodedCertificate,
) -> bool {
    let IssuingPoint::Read { named, .. } = &scope.point else {
        return false;
    };
    let kept = cert.scope();
    let listed = kept.points(cert);
    // The issuerAltName's names were read only if they were compared.
    let alternatives = kept.alternatives.get().and_then(Option::as_ref);
    [crl_issuer, kept.issuer(cert)]
        .iter()
        .any(|name| name.openssl().is_some())
        || [&listed.openssl, &listed.openssl_crl_issuers]
            .iter()
            .any(|names| names.names.len() > 0)
        || listed.relative.iter().any(|name| {
            let base = name.base.as_ref().and_then(CanonicalName::openssl);
            name.openssl.is_some() || base.is_some()
        })
        || named
            .iter()
            .chain(alternatives)
            .any(|names| names.openssl.len() > 0)
}

impl Coverage {
    /// What a CRL of `crl_issuer` whose extensions say `scope` says of
    /// `cert`, by the names `reading` finds equal.
    fn of(
        scope: &CrlScope,
        crl_issuer: &CanonicalName,
        cert: &DecodedCertificate,
        end_entity: bool,
        reading: Reading,
    ) -> Self {
        #[cfg(test)]
        super::counts::add(&super::counts::COVERAGES, 1);
        let says = |authority, covers| Self {
            authority,
            covers,
            too_many: false,
        };
        let (only_user_certs, only_ca_certs, named) = match &scope.point {
            IssuingPoint::Absent => return says(Some(true), true),
            IssuingPoint::Unreadable => return says(None, false),
            IssuingPoint::Read {
                only_user_certs,
                only_ca_certs,
                indirect: _,
                named,
            } => (*only_user_certs, *only_ca_certs, named),
        };
        #[cfg(test)]
        super::counts::add(&super::counts::CRLS_MATCHED, 1);
        if only_ca_certs && end_entity || only_user_certs && !end_entity {
            return says(Some(false), false);
        }
        let listed = cert.scope().points(cert);
        // Which points the CRL names; every one that is for it, for a CRL that
        // names none.
        let matching = match named {
            Some(names) => listed.matching(names, crl_issuer, cert.scope().issuer(cert), reading),
            None => listed.for_crls_of(crl_issuer, reading),
        };
        if asks_too_many_names(listed, crl_issuer, &matching, reading) {
            return Self {
                authority: None,
                covers: false,
                too_many: true,
            };
        }
        says(
            authority_for(named.as_ref(), cert, listed, &matching, reading),
            listing_in_scope(named.as_ref(), cert, listed, &matching, reading),
        )
    }
}

const _: () = {
    const fn says(authority: bool) -> Coverage {
        Coverage {
            authority: Some(authority),
            covers: true,
            too_many: true,
        }
    }
    let highest = Coverages {
        own: says(true),
        openssl: says(false),
    };
    assert!(highest.code() < 1 << (ANSWER_BITS / 2));
};

/// Whether matching a CRL's issuingDistributionPoint with the points
/// `listed` of a certificate asks for the name of an issuer-relative one, of
/// more than [`MAX_RELATIVE_POINTS`] it lists (CRL-010). None of them is
/// expanded then, and the certificate's revocation check fails.
///
/// As OpenSSL 3a3f1356 asks (`crl_crldp_check`, `x509_vfy.c:2146-2189`): of a
/// CRL that has an issuingDistributionPoint, whether or not it names a point,
/// and whose role admits the certificate; and of the points in order, those
/// that are for the CRL, up to the first that matches. Past a match rssig
/// reads on for a plain point that decides ([`authority_for`]); an
/// issuer-relative one of such a certificate is none, so the CRL covers it
/// and does not decide, as OpenSSL leaves it.
fn asks_too_many_names(
    listed: &ListedPoints,
    crl_issuer: &CanonicalName,
    matching: &[bool],
    reading: Reading,
) -> bool {
    if listed.relative_count <= MAX_RELATIVE_POINTS {
        return false;
    }
    let for_it = listed.for_crls_of(crl_issuer, reading);
    let points = listed.points.iter().flatten();
    points
        .zip(for_it.iter().zip(matching))
        .filter(|(_, (for_it, _))| **for_it)
        .find(|(point, (_, matches))| point.name == ListedName::Relative || **matches)
        .is_some_and(|(point, _)| point.name == ListedName::Relative)
}

/// Whether a revocation listed in a CRL whose issuingDistributionPoint reads
/// and admits the role of `cert` applies to it, as OpenSSL
/// (`crl_crldp_check`) and Bouncy Castle (processCRLB2) decide which CRLs to
/// read entries from (CRL-010); one without the extension covers it, and one
/// that is malformed (OpenSSL refuses the CRL; Bouncy Castle skips it) or
/// whose role flags exclude it does not ([`Coverage::of`]):
/// - one that names no point: yes (`crl->idp->distpoint == NULL` is in
///   scope);
/// - one that names a point: yes when one of its names matches a name of one
///   of the certificate's points, as RFC 5280 section 6.3.3 (b)(2)(i) matches
///   them ([`ListedPoints::matching`], whose answer is `matching`), or names
///   the certificate's issuer or one of its issuerAltName entries, the point
///   section 6.3.3 assumes for a CRL no point lists ([`names_issuer`]).
///
/// A certificate whose own points cannot be read fails closed: the listing
/// counts, since a match cannot be ruled out.
fn listing_in_scope(
    named: Option<&ScopeNames>,
    cert: &DecodedCertificate,
    listed: &ListedPoints,
    matching: &[bool],
    reading: Reading,
) -> bool {
    let Some(names) = named else {
        return true;
    };
    listed.unreadable
        || matching.contains(&true)
        // Fails closed: a match that cannot be ruled out counts the listing.
        || names_issuer(names, cert, reading).unwrap_or(true)
}

/// Whether one of `scope` is the certificate's issuer or one of its
/// issuerAltName entries: the point RFC 5280 section 6.3.3 assumes for a CRL
/// of the issuer that no point of the certificate lists (OpenSSL
/// `idp_check_issuer`; Bouncy Castle's fallback point names the issuer only).
/// `None` when no name matches and the certificate's issuerAltName is malformed
/// (`super::written_names`) or repeated: whether one of its entries matches is
/// not known. Nor is it when x509-cert does not decode the issuerAltName and a
/// name on either side is not [`PointName::plain`]: OpenSSL may match it, and
/// such a certificate's listing counted before its names were read (CRL-T130).
pub(super) fn names_issuer(
    scope: &ScopeNames,
    cert: &DecodedCertificate,
    reading: Reading,
) -> Option<bool> {
    let openssl = reading == Reading::OpenSsl;
    let issuer = cert.scope().issuer(cert);
    if scope.names(issuer) || openssl && scope.openssl_names(issuer) {
        return Some(true);
    }
    let alternatives = cert.scope().alternatives(cert)?;
    if alternatives.meets(scope) || openssl && alternatives.openssl_meets(scope) {
        return Some(true);
    }
    let plain = || alternatives.plain && scope.plain && cert.scope().plain(cert);
    (!alternatives.written || plain()).then_some(false)
}

/// Whether a CRL whose issuingDistributionPoint reads and admits the role of
/// `cert` is authoritative for it, that is, whether it alone decides the
/// certificate's status (CRL-010, CRL-009); one without the extension is, one
/// whose role flags exclude it is not, and one that is malformed has no
/// answer ([`Coverage::of`]):
/// - one that names a point, by a fullName or relative to its issuer: yes
///   when one of its names matches a name of one of the certificate's points
///   that carries neither reasons nor a cRLIssuer, by any name form RFC 5280
///   section 6.3.3 matches ([`ListedPoints::matching`], whose answer is
///   `matching`); or, when no point of the certificate matches it at all, names
///   the certificate's issuer or one of its issuerAltName entries, whether or
///   not the certificate lists points, as OpenSSL's `crl_crldp_check` decides.
///   When x509-cert does not decode a name of it, or the issuerAltName whose
///   entry it names, it decides only where each name compared is plain
///   ([`PointName::plain`]). A point with
///   reasons covers only those (6.3.3 (d)), and one with a cRLIssuer is an
///   indirect CRL's, which Bouncy Castle and RFC 5280 6.3.3 (b)(1) ask to
///   assert indirectCRL; neither makes a CRL decide alone.
///
/// - one that names no point, whose role flag alone scopes it (CRL-006): yes,
///   unless each point of the certificate that is for the CRL carries reasons,
///   or is an issuer-relative one of more than [`MAX_RELATIVE_POINTS`].
///
/// `None` when the certificate's points cannot be read.
fn authority_for(
    named: Option<&ScopeNames>,
    cert: &DecodedCertificate,
    listed: &ListedPoints,
    matching: &[bool],
    reading: Reading,
) -> Option<bool> {
    // The certificate's points cannot be read, so whether a point matches is
    // not known: never a silent mismatch.
    if listed.unreadable {
        return None;
    }
    // What is newly read decides only where OpenSSL finds no more of the names
    // equal than CRL-041 does ([`PointName::plain`]): else a point that
    // matches there alone may keep it from deciding. Names x509-cert decodes
    // are asked again with those OpenSSL finds equal ([`Reading::OpenSsl`]).
    let plain = |names: &ScopeNames| names.plain && cert.scope().plain(cert);
    if named.is_some_and(|names| names.written && !plain(names)) {
        return Some(false);
    }
    let points = listed.points.iter().flatten().zip(matching);
    let mut matched = points.filter(|(_, matches)| **matches).peekable();
    // A point that matches with reasons or a cRLIssuer limits what the CRL
    // covers, and the point RFC 5280 6.3.3 assumes for the issuer is only for
    // a CRL that no point of the certificate names (OpenSSL reaches
    // `idp_check_issuer` only when no point matched).
    if matched.peek().is_some() {
        return Some(matched.any(|(point, _)| match named {
            Some(_) => point.is_plain(),
            None => {
                !point.has_reasons
                    && (point.name != ListedName::Relative
                        || listed.relative_count <= MAX_RELATIVE_POINTS)
            }
        }));
    }
    let Some(names) = named else {
        return Some(true);
    };
    let openssl = reading == Reading::OpenSsl;
    let entry = |alternatives: &ScopeNames| {
        (alternatives.meets(names) || openssl && alternatives.openssl_meets(names))
            && (!alternatives.written || plain(names))
    };
    // An issuerAltName that cannot be read fails closed: the CRL does not
    // decide on it.
    let alternatives = || cert.scope().alternatives(cert);
    let issuer = cert.scope().issuer(cert);
    Some(
        names.names(issuer)
            || openssl && names.openssl_names(issuer)
            || alternatives().is_some_and(entry),
    )
}

/// The DistributionPoints of `cert`, as written: none of a list longer than
/// `children` reads, which no certificate on a path has. A point there has four
/// octets or more, as PATH-038 fails an empty one, and the path builder refuses
/// a value of [`SIZE_LIMIT`] octets.
///
/// [`SIZE_LIMIT`]: super::rssig_path::reader::SIZE_LIMIT
fn written_points(cert: &crate::x509_model::Certificate) -> Vec<Node<'_>> {
    let mut extensions = cert.tbs_certificate.extensions.iter().flatten();
    extensions
        .find(|extension| extension.extn_id == CrlDistributionPoints::OID)
        .and_then(|points| crate::der::one(points.extn_value.as_bytes(), 0x30).ok())
        .and_then(|points| points.children().ok())
        .unwrap_or_default()
}

/// [`written_points`] when a name of `points`, as decoded, may be
/// an x400Address, which stands there as an iPAddress
/// (`crate::set_order::readable`); none otherwise.
pub(super) fn points_with_x400_addresses<'a>(
    cert: &'a crate::x509_model::Certificate,
    points: &[DistributionPoint],
) -> Vec<Node<'a>> {
    let may_hold_one = |point: &DistributionPoint| match &point.distribution_point {
        Some(DistributionPointName::FullName(names)) => names
            .iter()
            .any(|name| matches!(name, GeneralName::IpAddress(_))),
        _ => false,
    };
    match points.iter().any(may_hold_one) {
        true => written_points(cert),
        false => Vec::new(),
    }
}

/// The names of a point's fullName, an x400Address as `written`, the point,
/// has it, and so never equal to an iPAddress of its contents (CRL-010).
pub(super) fn full_name<'a>(
    names: &'a [GeneralName],
    written: Option<&Node<'a>>,
) -> impl Iterator<Item = PointName> + 'a {
    // distributionPoint `[0]`, and the fullName `[0]` in it.
    let mut written = written
        .and_then(|point| {
            crate::der::take(&mut { point.body })
                .ok()?
                .expect(0xa0)
                .ok()
        })
        .and_then(|name| crate::der::one(name.body, 0xa0).ok())
        .map_or(&[][..], |names| names.body);
    names.iter().filter_map(move |name| {
        let as_written = crate::der::take(&mut written).ok();
        match as_written.filter(|name| name.tag == 0xa3) {
            Some(x400_address) => Some(PointName::Other(x400_address.full.to_vec())),
            None => PointName::of(name),
        }
    })
}

const _: () = assert!(crate::der::MAX_CHILDREN * 4 >= super::rssig_path::reader::SIZE_LIMIT);

#[cfg(test)]
impl CertificateScope {
    /// Keep both names as ones that did not encode, which no certificate that
    /// decodes has.
    pub(crate) fn without_names(&self) {
        self.without_subject();
        let none = Rc::new(CanonicalName::new(Vec::new()));
        assert!(self.issuer.set(none).is_ok());
    }

    /// [`Self::without_names`] of the subject alone.
    pub(super) fn without_subject(&self) {
        let none = CanonicalName::new(Vec::new());
        assert!(self.subject.set(none).is_ok());
    }

    /// The octets it holds, but for what it holds of each CRL, and the CRLs it
    /// has room for something of, for a test that bounds both.
    pub(super) fn kept(&self) -> (usize, usize) {
        let name = |name: &CanonicalName| name.kept();
        let points = self.points.get().map_or(0, |listed| {
            let numbered = |names: &Numbered| {
                names.names.kept() + names.points.capacity() * size_of::<usize>()
            };
            let relative = listed.relative.iter().map(|relative| {
                size_of::<RelativeName>()
                    + relative.base.as_ref().map_or(0, name)
                    + relative.rdn.capacity()
                    + [&relative.prepared, &relative.openssl]
                        .map(|rdn| rdn.as_ref().map_or(0, |rdn| rdn.len()))
                        .iter()
                        .sum::<usize>()
            });
            let points = listed.points.as_ref().map_or(0, Vec::capacity);
            points * size_of::<ListedPoint>()
                + [
                    &listed.directories,
                    &listed.others,
                    &listed.crl_issuers,
                    &listed.openssl,
                    &listed.openssl_crl_issuers,
                ]
                .map(numbered)
                .iter()
                .sum::<usize>()
                + relative.sum::<usize>()
        });
        let alternatives = self.alternatives.get().and_then(Option::as_ref);
        let alternatives = alternatives.map_or(0, |names| {
            names.directories.sorted().kept() + names.others.kept() + names.openssl.kept()
        });
        let identity = self.identity.get().map_or(0, |identity| {
            identity.spki.len() + identity.key_id.as_ref().map_or(0, Vec::capacity)
        });
        let digests = [
            self.reencoded.get().map(Vec::capacity),
            self.issuer_digests.get().map(NameDigests::kept),
            self.alternative_names.get().map(AlternativeNames::kept),
        ];
        let kept = size_of::<Self>()
            + self.issuer.get().map_or(0, |issuer| name(issuer))
            + self.subject.get().map_or(0, name)
            + self.sha256.get().map_or(0, String::capacity)
            + identity
            + digests.iter().flatten().sum::<usize>()
            + points
            + alternatives;
        (kept, self.answers.borrow().kept.capacity())
    }

    /// The octets of what it holds of one CRL.
    pub(super) const PER_CRL: usize = size_of::<u32>();

    /// The numbers of the CRLs it holds an answer of.
    pub(super) fn answered(&self) -> Vec<u32> {
        let answers = self.answers.borrow();
        let number = |kept: &u32| kept >> ANSWER_BITS;
        answers.kept.iter().map(number).collect()
    }
}

#[cfg(test)]
pub(super) mod tests;
