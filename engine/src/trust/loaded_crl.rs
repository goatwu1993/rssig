//! A CRL a verification judges, decoded once, and what the rules read of it:
//! its issuer, its scope, its entries by serial number and its signature.
#[cfg(test)]
use super::counts;
use super::crl_reading::{CrlDefect, CrlReading, Unjudged};
use super::issuer_key::Spki;
use super::listed_points::Number;
use super::names::{CanonicalName, NameDigest, NameDigests, NameIndex, Sorted, bits};
use super::revocation::SignedAt;
use super::rssig_crl;
use crate::crypto::ALGORITHMS;
use crate::domain::NamedCrl;
use crate::early_time::{self, CrlDates};
use crate::report::DecodedCertificate;
use crate::set_order;
use crate::x509_model::extensions::AuthorityKeyIdentifier;
use crate::x509_model::{Oid, RevokedCert};
use ::der::oid::AssociatedOid;
use ::der::{Decode, Encode};
use alloc::{collections::BTreeSet, rc::Rc, string::String, sync::Arc, vec, vec::Vec};
use anyhow::{Context, Result};
use core::cell::OnceCell;

/// A supplied or retrieved CRL, decoded once per verification
/// (`TrustCache`): a clone shares what was decoded.
#[derive(Clone)]
pub(super) struct LoadedCrl(pub(super) Rc<CrlContent>);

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
pub(super) struct FailureListing {
    /// The first `report::FAILURE_CRL_ENTRIES`.
    pub(super) entries: Vec<crate::domain::RevokedCertificateReport>,
    /// How many more there are.
    pub(super) omitted: usize,
}

/// What a [`LoadedCrl`] holds.
pub(super) struct CrlContent {
    pub(super) bytes: Vec<u8>,
    /// Its dates may be stand-ins: `dates` and `entries_at` have them.
    pub(super) tbs: crate::x509_model::TbsCertList,
    /// Its thisUpdate and nextUpdate (CRL-071).
    pub(super) dates: CrlDates,
    /// The original tbsCertList bytes, never a re-encoding.
    pub(super) signed: Vec<u8>,
    pub(super) algorithm: Oid,
    /// Whether the complete signature AlgorithmIdentifier is one the webpki
    /// algorithm adapter accepts.
    pub(super) algorithm_accepted: bool,
    pub(super) signature: ::der::asn1::BitString,
    /// The issuer, prepared once for comparison (CRL-041).
    pub(super) issuer: CanonicalName,
    /// The issuer's digests, made for the first certificate it is compared
    /// with (LIMIT-T078).
    issuer_digests: OnceCell<NameDigests>,
    /// Its number in the cache that loaded it, by which a certificate keeps
    /// what the CRL says of it (LIMIT-T078). `None` for one that no cache
    /// loaded, or none could number: nothing is kept of that one.
    pub(super) number: Option<Number>,
    /// The authorityKeyIdentifier keyIdentifier; `Err` when malformed.
    pub(super) authority_key: core::result::Result<Option<Vec<u8>>, ()>,
    /// The authorityKeyIdentifier's authorityCertIssuer (its directoryNames)
    /// and authorityCertSerialNumber, when well formed.
    pub(super) authority_cert: Option<AuthorityCert>,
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
    /// it holds the digest of a large issuer, so a file's other failures do
    /// not hash it again (LIMIT-T045).
    failure_name: OnceCell<NamedCrl>,
    /// The entries of a serial as a failure names them (CRL-065), by the
    /// place of its first entry in the index: made for the first failure that
    /// names them, as they hold the digests of large values too, each of
    /// which may be nearly as long as the CRL (LIMIT-T045).
    failure_listings: core::cell::RefCell<alloc::collections::BTreeMap<usize, Rc<FailureListing>>>,
    /// The CRL reader's verdict (`rssig_crl::read`), apart from a missing
    /// nextUpdate. It is not used to check revocation; its defects name the
    /// CRL features rssig does not support (delta, indirect, unknown
    /// critical extensions), reported as `invalid_crl`.
    pub(super) reading: CrlReading,
    /// What [`signed_by`] said of this CRL under each issuer key it was
    /// checked under, by the SHA-256 of the key's SubjectPublicKeyInfo DER, which
    /// may be as long as the file (`Spki`): the outcome
    /// depends on the key and on this CRL alone, which is decoded once per
    /// verification (`TrustCache`), so a verification checks each pair once
    /// however many path searches ask (LIMIT-T038).
    pub(super) signatures:
        core::cell::RefCell<alloc::collections::BTreeMap<[u8; 32], Option<bool>>>,
    /// Whether the CRL is refused for being a delta or an indirect CRL and for
    /// nothing else, so that what its entries say can be told
    /// ([`lists_apart`]).
    entries_read: bool,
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

/// The deltaCRLIndicator CRL extension (RFC 5280 section 5.2.4).
const DELTA_CRL_INDICATOR: ::der::asn1::ObjectIdentifier =
    ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.27");

/// CRL-052 test inputs: marks the CRL's one cRLNumber critical. Shared by the
/// unit tests and the fixture generator so both build the same shape.
#[cfg(test)]
pub(crate) fn mark_crl_number_critical(tbs: &mut crate::x509_model::TbsCertList) {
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
pub(super) enum Rejection<'a> {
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
    /// The same, certificateIssuer apart (`lists_apart`).
    critical_beside_issuer: bool,
    /// The position of each entry that has a certificateIssuer, in the CRL's
    /// order: an entry without one takes that of the last before it
    /// (RFC 5280, section 5.3.3).
    naming_issuer: Vec<usize>,
    /// The position of each entry whose revocationDate is before 1970, in
    /// order (CRL-071).
    early: Vec<usize>,
}

impl EntryIndex {
    /// The index of `entries`, those of the CRL `der`.
    fn of(entries: &[RevokedCert], der: &[u8]) -> Self {
        #[cfg(test)]
        counts::add(&counts::CRL_ENTRIES_INDEXED, entries.len());
        let mut by_serial: Vec<usize> = (0..entries.len()).collect();
        // A stable sort: entries of one serial stay in the CRL's order.
        by_serial.sort_by(|&a, &b| {
            let serial = |at: usize| entries[at].serial_number.as_bytes();
            serial(a).cmp(serial(b))
        });
        let mut index = Self {
            by_serial,
            early: early_time::early_entries(der),
            critical_extension: false,
            critical_beside_issuer: false,
            naming_issuer: Vec::new(),
        };
        for (at, entry) in entries.iter().enumerate() {
            for extension in entry.crl_entry_extensions.iter().flatten() {
                let issuer = extension.extn_id == CERTIFICATE_ISSUER;
                index.critical_extension |= extension.critical;
                index.critical_beside_issuer |= extension.critical && !issuer;
                if issuer {
                    index.naming_issuer.push(at);
                }
            }
        }
        index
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
    /// Whether no entry revokes a certificate of the CRL's own issuer
    /// (`lists_apart`, CRL-016).
    apart: bool,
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
    /// What `entries`, each with its revocationDate, in a CRL issued at
    /// `issued`, say; `None` when there is none, or one revokes whatever the
    /// signing time.
    fn of<'a>(entries: impl Iterator<Item = (&'a RevokedCert, i64)>, issued: i64) -> Option<Self> {
        let mut read: Option<Self> = None;
        for (entry, revoked_at) in entries {
            let entry = DiscountedEntry::read(entry, revoked_at, issued)?;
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
pub(super) struct CrlScope {
    /// The first issuingDistributionPoint; the reader rejects a CRL that has
    /// two (CRL-060).
    pub(super) point: IssuingPoint,
    /// Whether any issuingDistributionPoint carries a `[0]`
    /// distributionPoint, or is no SEQUENCE that could say so.
    pub(super) names_point: bool,
    /// CRL-052: whether a cRLNumber is marked critical, which RFC 5280
    /// section 5.2.3 forbids. The reader reads the number whatever the flag;
    /// OpenSSL and Bouncy Castle find an unhandled critical extension.
    critical_number: bool,
}

/// A CRL's issuingDistributionPoint, as `authority_for` and
/// `listing_in_scope` read it.
pub(super) enum IssuingPoint {
    /// The CRL has none.
    Absent,
    /// It is malformed (`super::written_names`).
    Unreadable,
    Read {
        only_user_certs: bool,
        only_ca_certs: bool,
        /// indirectCRL.
        indirect: bool,
        /// The names of its distributionPoint, if it has one.
        named: Option<ScopeNames>,
    },
}

impl CrlScope {
    /// Whether an issuingDistributionPoint that names no point scopes the CRL,
    /// as the reader admits one by its role (CRL-006).
    pub(super) fn by_role_alone(&self) -> bool {
        matches!(self.point, IssuingPoint::Read { named: None, .. })
    }

    /// What the extensions of `tbs`, a CRL of `issuer`, say.
    pub(super) fn of(tbs: &crate::x509_model::TbsCertList, issuer: &CanonicalName) -> Self {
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
        use super::written_names::{issuing_point, relative_name};
        use crate::x509_model::extensions::DistributionPointName;
        #[cfg(test)]
        counts::add(&counts::CRL_POINTS_READ, 1);
        let relative = crate::der::one(value, 0x30)
            .ok()
            .and_then(|point| relative_name(point.body));
        // The one name of a relative point, as OpenSSL reads it too.
        let relative_to_issuer = |names: Vec<PointName>| -> ScopeNames {
            let names = names.into_iter().map(|name| match (name, relative) {
                (PointName::Directory(name), Some(rdn)) => {
                    PointName::Directory(name.relative_to(issuer, rdn))
                }
                (name, _) => name,
            });
            let names: ScopeNames = names.collect();
            ScopeNames {
                apart: names.openssl.len() > 0,
                ..names
            }
        };
        let expanded = |rdn| {
            let name = DistributionPointName::NameRelativeToCRLIssuer(rdn);
            relative_to_issuer(point_names(&name, issuer.der()))
        };
        let (point, named) = match set_order::issuing_point(value, PointName::of, expanded) {
            Ok(read) => read,
            // A name x509-cert does not decode, or a malformed point.
            Err(_) => {
                let read = match relative {
                    Some(_) => issuing_point(value, issuer.der())
                        .map(|(point, names)| (point, relative_to_issuer(names))),
                    None => issuing_point(value, issuer.der()),
                };
                match read {
                    Some((point, names)) => (point, Some(names.written())),
                    None => return Self::Unreadable,
                }
            }
        };
        #[cfg(test)]
        counts::add(
            &counts::CRL_NAMES_READ,
            named.as_ref().map_or(0, |names: &ScopeNames| names.len()),
        );
        Self::Read {
            only_user_certs: point.only_contains_user_certs,
            only_ca_certs: point.only_contains_ca_certs,
            indirect: point.indirect_crl,
            named,
        }
    }
}

impl CrlContent {
    /// What the rules read of the CRL's extensions, read the first time.
    pub(super) fn scope(&self) -> &CrlScope {
        self.scope
            .get_or_init(|| CrlScope::of(&self.tbs, &self.issuer))
    }

    /// The SHA-256 of the CRL's DER, in hex.
    pub(super) fn sha256(&self) -> &str {
        self.sha256.get_or_init(|| {
            #[cfg(test)]
            counts::add(&counts::CRL_HASHES, 1);
            crate::domain::hex(&crate::crypto::Hash::Sha256.digest(&self.bytes))
        })
    }

    /// The CRL as a result gives it (CRL-065), from its loaded form and
    /// sharing `der`, the store's octets of it: `load` decoded `bytes`
    /// with the reader [`crate::x509::Crl::from_der`] uses and holds what
    /// that gave, not the copy with a stand-in nextUpdate that
    /// `rssig_crl::read` judges and drops, so it is the object of the
    /// CRL's own bytes.
    pub(super) fn object(&self, der: Arc<[u8]>) -> crate::x509::Crl {
        crate::x509::Crl::of(
            der,
            &self.tbs,
            self.dates,
            &self.algorithm,
            self.sha256().into(),
        )
    }

    /// The CRL as a failure names it (CRL-065): its digest, issuer and dates, bounded
    /// whatever the CRL holds. The issuer's length and digest are of its
    /// bytes in the CRL.
    pub(super) fn failure_name(&self) -> &NamedCrl {
        self.failure_name.get_or_init(|| {
            #[cfg(test)]
            counts::add(&counts::CRL_FAILURE_REPORTS, 1);
            // `load` read the same fields, so a loaded CRL always has an
            // issuer there: the re-encoding is never reached, and stands in
            // so that this cannot panic.
            let issuer = crate::der::tbs_issuer(&self.bytes, 0x02, 1);
            NamedCrl::of(
                &self.tbs.issuer,
                self.dates,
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
            self.entries
                .get_or_init(|| EntryIndex::of(entries, &self.bytes)),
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
    pub(super) fn place_of(&self, serial: &[u8]) -> Option<usize> {
        let (entries, index) = self.indexed_entries();
        let place = index
            .by_serial
            .partition_point(|&at| Self::serial_of(&entries[at]) < serial);
        let &at = index.by_serial.get(place)?;
        (Self::serial_of(&entries[at]) == serial).then_some(place)
    }

    /// The entry at `place` in the index and every later one of its serial,
    /// in the CRL's order: all the CRL holds for the serial when `place` is
    /// one [`Self::place_of`] gave. Each has its revocationDate beside it.
    fn entries_at(&self, place: usize) -> impl Iterator<Item = (&RevokedCert, i64)> {
        let (entries, index) = self.indexed_entries();
        let mut listed = index
            .by_serial
            .iter()
            .skip(place)
            .map(|&at| {
                let early = index.early.binary_search(&at).is_ok();
                (
                    &entries[at],
                    early_time::revocation_date(&entries[at], early),
                )
            })
            .peekable();
        let serial = listed
            .peek()
            .map(|(entry, _)| entry.serial_number.as_bytes());
        listed.take_while(move |(entry, _)| Some(Self::serial_of(entry)) == serial)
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
    pub(super) fn failure_listing(&self, place: usize) -> Rc<FailureListing> {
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
            .flat_map(|place| self.entries_at(place).map(|(entry, _)| entry))
    }

    /// Whether the CRL holds an entry for `serial`.
    pub(super) fn lists(&self, serial: &[u8]) -> bool {
        self.place_of(serial).is_some()
    }

    /// What the rules read of the entries the CRL holds for `serial`, if it
    /// holds one: read from them once (`listings`).
    fn listing(&self, serial: &[u8]) -> Option<Listing> {
        let place = self.place_of(serial)?;
        if let Some(listing) = self.listings.borrow().get(&place) {
            return Some(*listing);
        }
        let listing = Listing {
            releases: self
                .entries_at(place)
                .all(|(entry, _)| removed_from_crl(entry)),
            apart: self.entries_read && self.none_revokes_its_own(place),
            dated: DatedListing::of(self.entries_at(place), self.dates.this_update),
        };
        self.listings.borrow_mut().insert(place, listing);
        Some(listing)
    }

    /// Whether each entry at `place` names another CA than the CRL's issuer,
    /// or takes the certificate off a delta CRL's base, in a CRL whose entries
    /// are read (`entries_read`) and carry nothing critical but
    /// certificateIssuer.
    fn none_revokes_its_own(&self, place: usize) -> bool {
        let (entries, index) = self.indexed_entries();
        // A critical cRLNumber and a malformed authorityKeyIdentifier are
        // defects of their own (CRL-052, CRL-005).
        if index.critical_beside_issuer
            || self.scope().critical_number
            || self.authority_key.is_err()
        {
            return false;
        }
        let delta = (self.tbs.crl_extensions.iter().flatten())
            .any(|extension| extension.extn_id == DELTA_CRL_INDICATOR);
        let indirect = matches!(
            self.scope().point,
            IssuingPoint::Read { indirect: true, .. }
        );
        // Only an indirect CRL's entry may name an issuer.
        if !indirect && !index.naming_issuer.is_empty() {
            return false;
        }
        // The entries of one serial stand in the CRL's order, so those of one
        // named issuer follow each other, and its names are read once.
        let mut last: Option<(usize, bool)> = None;
        let listed = self.entries_at(place).count();
        index.by_serial[place..place + listed].iter().all(|&at| {
            if delta && removed_from_crl(&entries[at]) {
                return true;
            }
            let before = index.naming_issuer.partition_point(|&naming| naming <= at);
            let Some(naming) = before.checked_sub(1).map(|i| index.naming_issuer[i]) else {
                return false;
            };
            match last {
                Some((held, other)) if held == naming => other,
                _ => {
                    let other = self.names_another_ca(&entries[naming]);
                    last = Some((naming, other));
                    other
                }
            }
        })
    }

    /// Whether the certificateIssuer of `entry`, which has a directoryName
    /// ([`names_an_issuer`]), has none that is the CRL's issuer, as CRL-041
    /// compares names or OpenSSL. A certificate the CRL is judged for has that
    /// issuer by OpenSSL's comparison at least, which finds equal whatever
    /// CRL-041's does.
    fn names_another_ca(&self, entry: &RevokedCert) -> bool {
        #[cfg(test)]
        counts::add(&counts::CRL_ENTRY_ISSUERS_READ, 1);
        entry
            .crl_entry_extensions
            .iter()
            .flatten()
            .find(|extension| extension.extn_id == CERTIFICATE_ISSUER)
            .and_then(|e| super::written_names::general_names(e.extn_value.as_bytes()))
            .is_some_and(|names: ScopeNames| {
                !names.names(&self.issuer) && !names.openssl_names(&self.issuer)
            })
    }

    /// Whether any entry of the CRL, whatever its serial, has a critical
    /// extension.
    fn has_critical_entry_extension(&self) -> bool {
        self.indexed_entries().1.critical_extension
    }

    /// [`signed_by`] for this CRL under `spki`, checked once for this CRL
    /// and key (`signatures`). The caller counts the check first and reads
    /// `algorithm_accepted`.
    pub(super) fn signed_under(&self, spki: &Spki) -> Option<bool> {
        if let Some(outcome) = self.signatures.borrow().get(&spki.sha256) {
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
        self.signatures.borrow_mut().insert(spki.sha256, outcome);
        outcome
    }

    /// Whether the reader admits the CRL, or its stand-in copy with a
    /// nextUpdate, and rssig's own rule (CRL-052) does not reject it.
    #[cfg(test)]
    pub(super) fn admits(&self) -> bool {
        self.rejection().is_none()
    }

    /// Whether the reader admits the CRL apart from a missing nextUpdate, so its
    /// issuingDistributionPoint can be trusted to set it aside: CRL-052's
    /// rule is about the cRLNumber, not scope.
    pub(super) fn scope_trusted(&self) -> bool {
        matches!(self.rejection(), None | Some(Rejection::CriticalCrlNumber))
    }

    /// Why the CRL is unusable, other than a missing nextUpdate: the reader's
    /// rejection first, then rssig's own (CRL-052).
    pub(super) fn rejection(&self) -> Option<Rejection<'_>> {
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
    pub(super) fn same_bytes(&self, other: &Self) -> bool {
        self.bytes.len() == other.bytes.len() && self.order(other).is_eq()
    }

    /// How this CRL's bytes compare with `other`'s, which orders CRLs that
    /// nothing else tells apart (CRL-058, CRL-059): compared the first time
    /// two CRLs meet (`orders`), and never of a CRL with itself.
    pub(super) fn order(&self, other: &Self) -> core::cmp::Ordering {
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

    /// The issuer's digests, made once.
    pub(super) fn issuer_digests(&self) -> &NameDigests {
        self.issuer_digests.get_or_init(|| {
            #[cfg(test)]
            counts::add(&counts::ISSUERS_DIGESTED, 1);
            self.issuer.digests()
        })
    }

    /// The CRL that no cache loads: it has no number.
    #[cfg(test)]
    pub(super) fn load(bytes: &[u8]) -> Result<Self> {
        Self::load_as(bytes, None)
    }

    /// The CRL `bytes`, as `number` of the cache that loads it.
    pub(super) fn load_as(bytes: &[u8], number: Option<Number>) -> Result<Self> {
        #[cfg(test)]
        counts::add(&counts::LOADS, 1);
        let crl = crate::oid::crl_from_der(bytes).map_err(crate::compat_error)?;
        let reading = rssig_crl::read(&crl, bytes);
        let entries_read = rssig_crl::entries_are_read(&crl, bytes, &reading)
            && (crl.tbs_cert_list.revoked_certificates.iter().flatten())
                .flat_map(|entry| entry.crl_entry_extensions.iter().flatten())
                .filter(|extension| extension.extn_id == CERTIFICATE_ISSUER)
                .all(names_an_issuer);
        let signed = crate::der::one(bytes, 0x30)
            .and_then(|outer| outer.children())
            .map_err(crate::compat_error)?
            .first()
            .map(|tbs| tbs.full.to_vec())
            .context("CRL lacks tbsCertList")?;
        let tbs = crl.tbs_cert_list;
        let dates = early_time::crl_dates(&tbs, bytes);
        let issuer = CanonicalName::new(
            crate::universal_string::name_der(&tbs.issuer).map_err(crate::compat_error)?,
        );
        // Without the check of a certificate's extension that each field stands
        // once and in order: a CRL with a field `der` skips is used (CRL-005).
        let aki = tbs
            .crl_extensions
            .iter()
            .flatten()
            .find(|e| e.extn_id == AuthorityKeyIdentifier::OID)
            .map(|e| {
                set_order::authority_key::<_, ScopeNames>(e.extn_value.as_bytes(), |name| {
                    PointName::Directory(CanonicalName::new(name.to_vec()))
                })
            });
        let authority_key = match &aki {
            None => Ok(None),
            Some(Ok((aki, _))) => Ok(aki.key_identifier.as_ref().map(|k| k.as_bytes().to_vec())),
            Some(Err(_)) => Err(()),
        };
        let authority_cert = match aki {
            Some(Ok((aki, issuers))) => Some(AuthorityCert {
                issuers: issuers.unwrap_or_else(|| core::iter::empty().collect()),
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
            entries_read,
            signed,
            algorithm_accepted,
            algorithm: crl.signature_algorithm.oid,
            signature: crl.signature,
            issuer,
            issuer_digests: OnceCell::new(),
            number,
            authority_key,
            authority_cert,
            tbs,
            dates,
            entries: OnceCell::new(),
            listings: Default::default(),
            sha256: OnceCell::new(),
            scope: OnceCell::new(),
            orders: Default::default(),
            failure_name: OnceCell::new(),
            failure_listings: Default::default(),
            signatures: Default::default(),
            digests: Default::default(),
        })))
    }
}

/// The certificate an authorityKeyIdentifier names: the directoryNames of its
/// issuer (any may be the one) and its serial, each when present.
pub(super) struct AuthorityCert {
    /// By their prepared form, as a CRL may name any number of them and each
    /// issuer it is judged under asks for its own (LIMIT-T046).
    pub(super) issuers: ScopeNames,
    pub(super) serial: Option<Vec<u8>>,
}

/// A certificate's subject, re-encoded, for the CRL prefilter.
pub(super) fn subject_name(certificate: &DecodedCertificate) -> Result<CanonicalName> {
    crate::universal_string::name_der(&certificate.tbs_certificate.subject)
        .map(CanonicalName::new)
        .map_err(crate::compat_error)
}

/// A supplied CRL's issuer, read from its top-level fields without decoding
/// it in full, and re-encoded as the chain's names are; `None` when it cannot
/// be read that way.
pub(super) fn crl_issuer(bytes: &[u8]) -> Option<CanonicalName> {
    #[cfg(test)]
    counts::add(&counts::ISSUERS, 1);
    crate::der::tbs_issuer(bytes, 0x02, 1)
        .and_then(|raw| crate::universal_string::name_from_der(raw).ok())
        .and_then(|name| crate::universal_string::name_der(&name).ok())
        .map(CanonicalName::new)
}

/// Whether a supplied CRL whose [`crl_issuer`] has the digest `issuer` could
/// be on the chain, by the digests of the names on it: names that match, or
/// that only OpenSSL finds equal, share one, and each CRL kept is judged by its
/// name (`evaluate_crls`).
/// One whose issuer cannot be read is kept, to be decoded and judged.
pub(super) fn crl_may_apply(
    issuer: Option<&NameDigest>,
    issuer_names: &BTreeSet<&NameDigest>,
) -> bool {
    issuer.is_none_or(|issuer| {
        #[cfg(test)]
        counts::add(&counts::CRLS_LOOKED_UP, 1);
        issuer_names.contains(issuer)
    })
}

/// A CRL entry TIME-015 reads as dated after the signing time: its
/// revocationDate, reasonCode and invalidityDate, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DiscountedEntry {
    pub(super) revoked_at: u64,
    pub(super) reason: u8,
    pub(super) invalid_at: Option<u64>,
}

/// A name of a distribution point, as RFC 5280 section 6.3.3 compares it: a
/// directoryName (an issuer-relative name expanded to one) compares as
/// CRL-041 compares names, any other GeneralName by its DER encoding, as
/// OpenSSL's `GENERAL_NAME_cmp` and Bouncy Castle's `GeneralName.equals`
/// compare it (a URI byte for byte).
#[cfg_attr(test, derive(Clone))]
pub(super) enum PointName {
    Directory(CanonicalName),
    Other(Vec<u8>),
}

impl PointName {
    pub(super) fn of(name: &crate::x509_model::extensions::GeneralName) -> Option<Self> {
        use crate::x509_model::extensions::GeneralName;
        match name {
            GeneralName::DirectoryName(name) => Some(Self::Directory(comparable(name))),
            other => other.to_der().ok().map(Self::Other),
        }
    }

    /// Whether OpenSSL finds this name equal to another only when they match
    /// here (CRL-010): a directoryName that is [`CanonicalName::plain`], and
    /// any other name but an otherName whose value is a BIT STRING, compared
    /// there without its count of unused bits, or an EXTERNAL, EMBEDDED PDV or
    /// CHARACTER STRING, without the tags in it (`GENERAL_NAME_cmp`).
    pub(super) fn plain(&self) -> bool {
        let Self::Other(name) = self else {
            return matches!(self, Self::Directory(name) if name.plain());
        };
        let value = || {
            let mut fields = crate::der::one(name, 0xa0).ok()?.body;
            crate::der::take(&mut fields).ok()?;
            crate::der::one(fields, 0xa0).ok()?.body.first().copied()
        };
        !matches!(value(), Some(0x03 | 0x28 | 0x2b | 0x3d))
    }

    /// The name as OpenSSL compares it, where rssig compares it otherwise, in
    /// octets equal exactly for two names `GENERAL_NAME_cmp`
    /// (`crypto/x509/v3_genn.c:99-164`) finds equal: a directoryName's
    /// [`CanonicalName::openssl`] after its mark, and an otherName's type and
    /// the [`bits`] of its BIT STRING after an octet that begins neither a
    /// name's form nor a GeneralName.
    pub(super) fn openssl(&self) -> Option<Vec<u8>> {
        match self {
            Self::Directory(name) => Some([&[0], name.openssl()?].concat()),
            Self::Other(name) => {
                let mut fields = crate::der::one(name, 0xa0).ok()?.body;
                let kind = crate::der::take(&mut fields).ok()?;
                let mut value = crate::der::one(fields, 0xa0).ok()?.body;
                let value = crate::der::take_any(&mut value).ok()?;
                Some([&[0xff], kind.full, bits(value)?.as_slice()].concat())
            }
        }
    }

    /// Whether [`Self::matches`], or OpenSSL finds the two equal.
    #[cfg(test)]
    pub(super) fn openssl_matches(&self, other: &Self) -> bool {
        let form = |name: &Self| {
            name.openssl().or_else(|| match name {
                Self::Directory(name) => Some([&[0], name.prepared_octets()?].concat()),
                Self::Other(name) => Some(name.clone()),
            })
        };
        self.matches(other) || form(self).is_some_and(|own| Some(own) == form(other))
    }

    /// A name that could not be encoded (`comparable`, `read_name`, an
    /// expansion that failed) is held as no bytes and matches nothing, not
    /// even another such name. [`ScopeNames`] looks a name up by this rule,
    /// which the tests hold it to.
    #[cfg(test)]
    pub(super) fn matches(&self, other: &Self) -> bool {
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
pub(super) struct ScopeNames {
    pub(super) directories: NameIndex,
    /// The encodings of the other names, sorted.
    pub(super) others: Sorted,
    /// The names OpenSSL compares otherwise than rssig, as it does
    /// ([`PointName::openssl`]).
    pub(super) openssl: Sorted,
    /// Whether they are one name relative to the CRL's issuer that OpenSSL
    /// reads otherwise, as one whose RDN has several attributes: it never
    /// holds that one as `directories` does.
    pub(super) apart: bool,
    /// Whether each name is [`PointName::plain`].
    pub(super) plain: bool,
    /// Whether `super::written_names` read them, since x509-cert does not
    /// decode one of them.
    pub(super) written: bool,
}

impl FromIterator<PointName> for ScopeNames {
    fn from_iter<T: IntoIterator<Item = PointName>>(names: T) -> Self {
        let (mut others, mut openssl) = (Sorted::default(), Sorted::default());
        let mut plain = true;
        let directories = names
            .into_iter()
            .inspect(|name| {
                plain &= name.plain();
                if let Some(form) = name.openssl() {
                    openssl.push(&form);
                }
            })
            .filter_map(|name| match name {
                // One that could not be encoded, which matches nothing.
                PointName::Directory(name) if name.der().is_empty() => None,
                PointName::Directory(name) => Some(name),
                PointName::Other(name) => {
                    others.push(&name);
                    None
                }
            })
            .collect();
        Self {
            directories,
            others: others.sorted(),
            openssl: openssl.sorted(),
            apart: false,
            plain,
            written: false,
        }
    }
}

impl ScopeNames {
    /// These, which `super::written_names` read.
    pub(super) fn written(self) -> Self {
        Self {
            written: true,
            ..self
        }
    }

    /// Whether the directoryName `name` is one of them.
    pub(super) fn names(&self, name: &CanonicalName) -> bool {
        self.directories.holds(name)
    }

    /// Whether one of them is one of `other`'s.
    pub(super) fn meets(&self, other: &Self) -> bool {
        self.directories.sorted().meets(other.directories.sorted())
            || self.others.meets(&other.others)
    }

    /// Whether OpenSSL finds `name` equal to one, asked where [`Self::names`]
    /// does not: so of `directories` only for a name it reads otherwise.
    pub(super) fn openssl_names(&self, name: &CanonicalName) -> bool {
        let form = &name.openssl_parts();
        self.openssl.find(form).is_some()
            || !self.apart
                && name.openssl().is_some()
                && self.directories.sorted().find(form).is_some()
    }

    /// Whether OpenSSL finds one of them equal to one of `other`'s, asked where
    /// [`Self::meets`] does not.
    pub(super) fn openssl_meets(&self, other: &Self) -> bool {
        // An otherName it compares otherwise is one on both sides.
        let own = |names: &Self, forms| !names.apart && names.directories.sorted().meets(forms);
        self.openssl.meets(&other.openssl) || own(self, &other.openssl) || own(other, &self.openssl)
    }

    /// How many names there are, for tests.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.directories.sorted().len() + self.others.len()
    }
}

/// `name`, read from an extension, as a name CRL-041 compares. A name that
/// does not re-encode is held as no bytes, which `PointName::matches` and
/// the cRLIssuer check let match nothing.
/// A decoded extension holds no UniversalString (PATH-034), so a value tagged
/// as its placeholder stays what it is, and matches only its own bytes.
pub(super) fn comparable(name: &crate::x509_model::extensions::Name) -> CanonicalName {
    CanonicalName::new(name.to_der().unwrap_or_default())
}

/// A certificate's or CRL's issuer, whose UniversalString values the reader
/// holds as placeholders (PATH-034), restored as `evaluate_crls` restores
/// them, as a name CRL-041 compares.
pub(super) fn read_name(name: &crate::x509_model::Name) -> CanonicalName {
    CanonicalName::new(crate::universal_string::name_der(name).unwrap_or_default())
}

/// The names of a distribution point name: a fullName's GeneralNames, or a
/// nameRelativeToCRLIssuer appended to `base`, the DER name of the CRL issuer
/// it is relative to (OpenSSL `crldp_full_name` and the CRL's cached
/// `dpname`; Bouncy Castle `checkDistributionPointName`). The RDN is appended
/// to `base` as given, so an issuer's restored UniversalString (`read_name`)
/// stays restored and nothing of the extension is.
pub(super) fn point_names(
    name: &crate::x509_model::extensions::DistributionPointName,
    base: &[u8],
) -> Vec<PointName> {
    use crate::x509_model::extensions::DistributionPointName;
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

/// [`point_names`] of a certificate's distribution point, by its octets
/// (`set_order::written_points`).
pub(super) fn written_point_names(name: crate::der::Node<'_>, base: &[u8]) -> Vec<PointName> {
    if name.tag == 0xa0 {
        return written_names_of(name).collect();
    }
    let expanded = crate::der::one(base, 0x30).ok().and_then(|base| {
        let body = [base.body, &written_rdn(name)].concat();
        let name = ::der::asn1::AnyRef::new(::der::Tag::Sequence, &body).ok()?;
        name.to_der().ok()
    });
    vec![PointName::Directory(CanonicalName::new(
        expanded.unwrap_or_default(),
    ))]
}

/// The RDN that a nameRelativeToCRLIssuer, whose `[1]` stands for its SET, is.
pub(super) fn written_rdn(name: crate::der::Node<'_>) -> Vec<u8> {
    let mut rdn = name.full.to_vec();
    if let Some(tag) = rdn.first_mut() {
        *tag = 0x31;
    }
    rdn
}

/// The names of a GeneralNames, under any tag, that is judged to decode, by
/// their octets.
pub(super) fn written_names_of(names: crate::der::Node<'_>) -> impl Iterator<Item = PointName> {
    let mut rest = names.body;
    core::iter::from_fn(move || {
        let name = crate::der::take(&mut rest).ok()?;
        Some(match super::directory_name(name) {
            Some(name) => PointName::Directory(CanonicalName::new(name.to_vec())),
            None => PointName::Other(name.full.to_vec()),
        })
    })
}

/// Whether the CRL signature verifies under `spki`. `None` when the signature
/// algorithm is not one we can map to a digest: the CRL is then unsupported,
/// not forged. A signature that is not whole octets does not verify.
/// `digest` gives the tbsCertList's digest under a digest algorithm, which
/// the signature is verified over, as over the tbsCertList itself
/// (`crypto::verify_spki_digest`, LIMIT-T028).
pub(super) fn signed_by(
    spki: &[u8],
    algorithm: &Oid,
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
/// no usable CRL has (CRL-090); Bouncy Castle checks only the matched entry. Failing closed, the listing then revokes. webpki and
/// BoringSSL revoke on any entry. Used where a usable CRL decides alone
/// (CRL-016), and by the test-only cross-check.
pub(super) fn lists_releasing(crl: &CrlContent, serial: &[u8]) -> bool {
    !crl.has_critical_entry_extension()
        && crl.listing(serial).is_some_and(|listing| listing.releases)
}

/// Whether the CRL lists `serial` and no entry for it revokes a certificate of
/// the CRL's own issuer: each is a delta CRL's removeFromCRL, or an indirect
/// CRL's entry of another CA (RFC 5280, section 5.3.3), and nothing else is
/// wrong with the CRL. Such a CRL is never usable, so it clears nothing; what
/// it lists does not count beside one that is (CRL-016).
pub(super) fn lists_apart(crl: &CrlContent, serial: &[u8]) -> bool {
    crl.entries_read && crl.listing(serial).is_some_and(|listing| listing.apart)
}

/// Whether the names of a certificateIssuer read and one is a directoryName,
/// the form a CA's name has.
fn names_an_issuer(issuer: &crate::x509_model::Extension) -> bool {
    super::written_names::general_names(issuer.extn_value.as_bytes()).is_some_and(
        |names: Vec<PointName>| {
            names
                .iter()
                .any(|name| matches!(name, PointName::Directory(_)))
        },
    )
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
pub(super) fn lists_revoking(crl: &CrlContent, serial: &[u8]) -> bool {
    crl.lists(serial) && !lists_releasing(crl, serial)
}

/// The certificateIssuer CRL entry extension (RFC 5280, 5.3.3).
const CERTIFICATE_ISSUER: ::der::asn1::ObjectIdentifier =
    ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.29");

/// The invalidityDate CRL entry extension (RFC 5280, 5.3.2).
const INVALIDITY_DATE: ::der::asn1::ObjectIdentifier =
    ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.24");

/// TIME-015: when the CRL lists `serial` and every entry for it is dated
/// after `signed.at`, a timestamped signer's signing time, with a reason in
/// `DatedRevocationReason` (affiliationChanged, superseded and
/// cessationOfOperation, each a statement that the key was not
/// compromised; for a TSA's own certificate, at its token's time,
/// unspecified too, TIME-017), the first such entry: the warning names the
/// reason by the same type, so the rule and TIME-016 cannot drift apart.
/// Every other reason, and none, revokes whatever the date.
///
/// An entry is dated after `at` when its revocationDate and its
/// invalidityDate, if present, are both later than `at` and neither is later
/// than the CRL's own thisUpdate. Anything that cannot be read as such
/// (another reason, none, a value of another shape, a critical or repeated
/// extension) is no such listing, so it revokes.
pub(super) fn listed_after_signing(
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
    /// `entry`, revoked at `revoked_at`, of a CRL issued at `issued`, as
    /// TIME-015 reads it: its dates
    /// and its reasonCode, whichever that is. `None` for an entry that
    /// revokes whatever the signing time, as it cannot be read so, or has a
    /// date before 1970, which is after no signing time (CRL-071).
    fn read(entry: &RevokedCert, revoked_at: i64, issued: i64) -> Option<Self> {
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
                // `der` reads none before 1970.
                let time =
                    ::der::asn1::GeneralizedTime::from_der(extension.extn_value.as_bytes()).ok()?;
                invalid_at = Some(time.to_unix_duration().as_secs());
            }
        }
        let reason = reason?;
        let (revoked_at, issued) = (u64::try_from(revoked_at).ok()?, u64::try_from(issued).ok()?);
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

#[cfg(test)]
pub(super) mod tests;
