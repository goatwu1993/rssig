//! Revocation: the CRL that decides a certificate's status on a path, and the
//! failure reported when one is revoked or its status is unknown.
use super::crl_reading::CrlDefect;
use super::crl_signer::SignerPath;
use super::error::RevocationFailure;
use super::extensions::with_extension_defect;
use super::issuer_key::{IssuerKey, Spki};
use super::listed_points::{self, Coverage, Reading};
use super::loaded_crl::{
    AuthorityCert, DiscountedEntry, LoadedCrl, Rejection, listed_after_signing, lists_apart,
    lists_releasing, lists_revoking,
};
use super::loading;
use super::names::CanonicalName;
use crate::asked::{ByGap, Gap};
use crate::domain::{ErrorCode, Stage, VerificationError};
use crate::early_time::is_after;
use crate::report::DecodedCertificate;
use alloc::{format, rc::Rc, string::String, vec::Vec};

/// CRL signature results by (CRL index, issuer SPKI): `Ok(None)` when the
/// algorithm is unsupported, `Err` when the search's count is spent (LIMIT-012).
pub(super) type SignatureCheck = core::result::Result<Option<bool>, ()>;

/// Which key of a certificate's issuer signed a CRL, as [`evaluate_crls`]
/// asks it.
pub(super) trait CrlKeys {
    /// Whether the key that issued the certificate on this path signed it.
    fn path_issuer(&mut self, index: usize, crl: &LoadedCrl) -> SignatureCheck;
    /// Whether another certified key of the issuer did: asked only of a CRL
    /// that names another certificate than the path's issuer and that its key
    /// did not sign (CRL-007).
    fn another(&mut self, index: usize, crl: &LoadedCrl) -> AnotherKey;
    /// Whether that is not to be asked yet, as a CRL source may still have a
    /// CRL of the issuer's own key and none is usable (CRL-007).
    fn set_aside(&self, _index: usize, _crl: &LoadedCrl) -> bool {
        false
    }
    /// Whether a CRL source is still to be asked for a CRL of the issuer's own
    /// key, so that no other key's clears `cert`, the certificate judged, yet
    /// (CRL-007).
    fn awaits_own(&self, cert: &DecodedCertificate) -> bool;
    /// Which names are equal.
    fn reading(&self) -> Reading {
        Reading::Own
    }
}

/// What is known of the certificate a CRL names as its signer, when it is not
/// the path's issuer (`crl_signer.rs`).
#[derive(Clone)]
pub(super) enum AnotherKey {
    /// It signed the CRL and may sign for the issuer; `openssl_only`: only
    /// OpenSSL finds it named so; `own_path`: what its own path relied on, for
    /// one that does not stand on the certificate's.
    Certified {
        key: Rc<IssuerKey>,
        openssl_only: bool,
        own_path: Option<Rc<SignerPath>>,
    },
    /// It signed the CRL, but no path certifies it: on one, it or a
    /// certificate above it is revoked (CRL-068), or passes every other check
    /// and has no status.
    Refused { revoked: bool, no_status: bool },
    /// On a CRL signer's own path: no certificate above the issuer signed it,
    /// and it names an embedded one, whose own path is not searched for, so
    /// whether that one may sign for the issuer is not known.
    NotAsked,
    /// No certificate that may sign for the issuer signed it.
    Unknown,
}

/// A test that has only the path issuer's key answers with a closure.
#[cfg(test)]
impl<F: FnMut(usize, &LoadedCrl) -> SignatureCheck> CrlKeys for F {
    fn path_issuer(&mut self, index: usize, crl: &LoadedCrl) -> SignatureCheck {
        self(index, crl)
    }
    fn another(&mut self, _: usize, _: &LoadedCrl) -> AnotherKey {
        AnotherKey::Unknown
    }
    fn awaits_own(&self, _: &DecodedCertificate) -> bool {
        false
    }
}

/// The CRL that decided one certificate's status on the accepted path.
pub(super) struct ChosenCrl {
    /// Its index among the loaded CRLs.
    pub(super) index: usize,
    /// Whether another certified key of the issuer signed it (CRL-007).
    pub(super) by_another: bool,
    /// Whether its authorityKeyIdentifier names, by key identifier, the key it
    /// was authenticated under: the issuer's, or another certified key of the
    /// issuer (CRL-007).
    pub(super) names_issuer: bool,
    /// The CRLs of the certificate's issuer that another certified key of it
    /// signed, by index, with that key's subjectPublicKeyInfo: this one is
    /// among them when such a key signed it. The test-only cross-check reads
    /// them.
    #[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
    pub(super) by_another_key: Vec<(usize, Spki)>,
    /// The subjectPublicKeyInfo of the certificate's issuer on the path,
    /// whichever key signed the CRL: CRL-008 asks of the path's issuers.
    pub(super) issuer_spki: Spki,
    /// The certificate's issuer name, re-encoded, compared as a CRL is
    /// matched to an issuer by name (CRL-041): the ambiguity CRL-008 guards
    /// against is a CRL matched by name to the other issuer, so two
    /// certificates have issuers of one name to it whenever CRL-041 cannot
    /// tell the names apart, which includes every pair the path builder takes
    /// as one name (PATH-037; CRL-T035).
    pub(super) issuer_name: CanonicalName,
}

/// Whether the accepted path has two issuers of one name with different
/// keys whose CRLs cannot be told apart: at least one of the two CRLs chosen
/// for them does not name the key that signed it, by key identifier, in an
/// authorityKeyIdentifier.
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
pub(super) fn ambiguous_issuer_keys(chosen: &[ChosenCrl]) -> bool {
    same_name_different_keys(chosen)
        .any(|(first, second)| !(first.names_issuer && second.names_issuer))
}

/// Pairs of CRLs chosen for a path whose issuers have one name and different
/// keys, in path order.
pub(super) fn same_name_different_keys(
    chosen: &[ChosenCrl],
) -> impl Iterator<Item = (&ChosenCrl, &ChosenCrl)> {
    chosen
        .iter()
        .enumerate()
        .flat_map(move |(position, first)| {
            chosen[position + 1..]
                .iter()
                .filter(move |second| {
                    // The issuers' names on the path, compared as CRL-041
                    // matches a CRL's issuer (CRL-T035), not the CRLs' issuer
                    // fields, which CRL-041 lets differ in encoding: neither a
                    // CRL nor a certificate can escape this rule by spelling
                    // an issuer differently. The two may have one CRL that,
                    // for one of them, another key signed (CRL-007); one that
                    // verifies under both issuers' own keys, as when their
                    // certificates write one key two ways, leaves nothing to
                    // tell apart.
                    first.issuer_name.matches(&second.issuer_name)
                        && first.issuer_spki != second.issuer_spki
                        && (first.index != second.index || first.by_another || second.by_another)
                })
                .map(move |second| (first, second))
        })
}

/// What one certificate's CRLs established on one candidate path.
pub(super) struct CertificateEvidence {
    /// The candidate path it was evaluated on, in the order the path builder
    /// offered them.
    pub(super) path: usize,
    /// Whether that path passes every path check but revocation, so that a
    /// CRL for it could still make it verify.
    pub(super) path_viable: bool,
    /// Authenticated CRLs that list the certificate but did not count: not
    /// current, older than the deciding CRL, or not covering it.
    pub(super) ignored_listings: usize,
    /// Whether the deciding CRL listed the certificate only with reasonCode
    /// removeFromCRL and released it (CRL-016).
    pub(super) released: bool,
    /// The listing TIME-015 discounted on a good status (TIME-016).
    pub(super) revoked_after_signing: Option<Discounted>,
    /// Other CRLs, as new as the deciding one, whose listing TIME-015
    /// discounted beside the named one.
    pub(super) other_discounted: usize,
    pub(super) sha256: String,
    pub(super) certificate: DecodedCertificate,
    pub(super) outcome: Outcome,
    /// Whether, with no usable CRL of the issuer's own, one scoped by role
    /// alone was set aside, its own or a revoked signer's (CRL-006): no reason
    /// to ask a source beside a stuck CRL (CRL-032).
    pub(super) role_set_aside: bool,
    /// Whether a CRL says otherwise of the certificate where names are read as
    /// OpenSSL reads them ([`Reading::OpenSsl`]).
    pub(super) reads_otherwise: bool,
    /// The CRL the outcome's error is about, if it has one. Its report is
    /// made once, for the error returned ([`reported`]).
    pub(super) named: Option<CrlPlace>,
    /// The CRLs another certified key of the issuer signed, with that key
    /// (CRL-007).
    pub(super) by_another_key: Vec<(usize, Rc<IssuerKey>)>,
    /// On a good status, what the own path of the embedded certificate that
    /// signed the deciding CRL relied on, if one did (CRL-069, CRL-007).
    pub(super) crl_signer: Option<Rc<SignerPath>>,
    /// On a good status, the most specific reason a CRL could not be used, and
    /// that CRL: the outcome where the deciding CRL, another key's, is not
    /// used after all (CRL-008).
    pub(super) unused: Option<(CrlPlace, (u8, VerificationError))>,
}

impl CertificateEvidence {
    /// The status without the CRL of another key that made it good: what it
    /// was with no usable CRL.
    pub(super) fn without_another_key(&mut self) {
        let (named, failure) = self.unused.take().unzip();
        self.named = named;
        self.outcome = Outcome::Missing(failure);
        self.released = false;
        self.crl_signer = None;
    }
}

/// The CRL a rejected path's evidence names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CrlPlace {
    /// Its index among the loaded CRLs.
    pub(super) index: usize,
    /// The entries that list a revoked certificate, by their place in the
    /// CRL's index (`CrlContent::place_of`).
    pub(super) listed_at: Option<usize>,
}

/// A listing of the timestamped signer that TIME-015 discounted: its CRL and
/// its first entry.
#[derive(Clone, Copy)]
pub(super) struct Discounted {
    pub(super) crl: usize,
    pub(super) entry: DiscountedEntry,
}

/// The order in which [`evaluate_crls`] judges a certificate's CRLs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// Those the issuer's key on the path signed, or that are judged as its.
    Own,
    /// Those that name another certificate, but for the next.
    Another,
    /// Those of them older than the issuer's own CRL that decides, unless
    /// that one only releases the certificate.
    Older,
}

pub(super) enum Outcome {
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

/// Whether `certificate`'s basicConstraints says it is a CA, which is what a
/// partition by role goes by, a signer's too (CRL-010, PATH-003).
fn is_ca(certificate: &DecodedCertificate) -> bool {
    certificate
        .tbs_certificate
        .get::<x509_cert::ext::pkix::BasicConstraints>()
        .ok()
        .flatten()
        .is_some_and(|(_, constraints)| constraints.ca)
}

/// Where a certificate sits on a candidate path, for its CRL check.
#[derive(Clone, Copy)]
pub(super) enum Position {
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
///
/// The CRLs the issuer's key on this path signed are judged first. Then those
/// that name another certificate, where another certified key of the issuer
/// signed them (CRL-007), as the issuer's own are but for these rules. A usable
/// CRL of the issuer's own key decides over any of theirs, whatever its age,
/// as OpenSSL scores a CRL of the certificate's issuer above every other
/// (`crl_akid_check`), so beside one another key's is looked for only where it
/// can keep the certificate from being cleared. A listing under the issuer's
/// own key counts beside a deciding CRL of another key however old it is. One
/// in a CRL of its own that does not count so, unless the CRL names a point that
/// makes it one for other certificates, one in a CRL that may be its own and whose
/// signature algorithm is unsupported, and a body that did not load keep the
/// certificate from being cleared there. So no other key clears a certificate
/// its issuer lists.
///
/// By OpenSSL's reading of the names ([`CrlKeys::reading`]) a CRL that names
/// the certificate's issuer, or its point, only so counts what it lists and
/// never decides (CRL-010, CRL-041).
pub(super) fn evaluate_crls(
    cert: &DecodedCertificate,
    position: Position,
    issuer: &IssuerKey,
    crls: &[LoadedCrl],
    refused: loading::RefusedCrls<'_>,
    now: u64,
    keys: &mut dyn CrlKeys,
) -> Option<CertificateEvidence> {
    let reading = keys.reading();
    // The bytes the certificate was decoded from, not its re-encoding: they
    // are what the path names and what a source is asked about, for a
    // certificate that does not re-encode to itself as for one that does
    // (PATH-031, CRL-T109).
    let (end_entity, signed_at) = match position {
        Position::Signer { signed_at } => (!is_ca(cert), signed_at),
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
    // The usable CRL that decides among those the issuer's own key signed.
    let mut own_usable: Option<(usize, i64)> = None;
    // The CRLs that name another certificate and that the issuer's own key
    // did not sign, judged after all others.
    let mut naming_another: Vec<usize> = Vec::new();
    let mut by_another_key: Vec<(usize, Rc<IssuerKey>)> = Vec::new();
    // The own paths of the embedded certificates among those signers, by CRL.
    let mut signer_paths: Vec<(usize, Rc<SignerPath>)> = Vec::new();
    // Every usable CRL: the deciding one releases a removeFromCRL listing
    // only when no other is usable (CRL-016, CRL-T022).
    let mut usable_crls: Vec<usize> = Vec::new();
    let mut role_set_aside = false;
    // Every listing that would count beside a usable CRL (current and
    // covering), with its CRL's thisUpdate: compared with the deciding CRL
    // once it is known, whatever the order of the CRLs. The newest usable CRL
    // decides, and a listing counts only from a CRL at least as new.
    let mut counting_listings: Vec<(usize, i64)> = Vec::new();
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
    // Whether the serial is listed in a CRL of the issuer's own key where the
    // listing does not count (not current, or not known to cover the
    // certificate), unless the CRL names a point that makes it one for other
    // certificates (`known_apart`),
    // or in one that may be its own and whose algorithm is unsupported: no CRL
    // of another key clears the certificate beside it (CRL-007).
    let mut own_unread = false;
    // Of the current CRLs whose signer may be a certified one, as far as is
    // known: whether there is one, and the newest that lists the serial. On a
    // CRL signer's own path, those that name an embedded signer that is not
    // asked for; on any other, where no CRL of the issuer's own is usable,
    // those a signer without a status signed.
    let mut in_doubt = false;
    let mut doubted_listing: Option<i64> = None;
    // The CRL whose issuingDistributionPoint asks for the names of more
    // issuer-relative points of the certificate than are matched (CRL-010):
    // of several, the one with the smallest encoding (as CRL-059).
    let mut too_many_names: Option<usize> = None;
    // Authenticated CRLs that list the serial, whether or not they count:
    // one that does not is logged, never dropped silently.
    let mut listings: Vec<usize> = Vec::new();
    let mut reads_otherwise = refused.claims_otherwise(issuer_name);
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
    let every = 0..crls.len();
    for (pass, index) in [Pass::Own, Pass::Another, Pass::Older]
        .into_iter()
        .flat_map(|pass| every.clone().map(move |index| (pass, index)))
    {
        let crl = &crls[index];
        let another_key = pass != Pass::Own;
        if another_key && !naming_another.contains(&index) {
            continue;
        }
        let names = cert.scope().issuer_names(cert, crl);
        // A CRL whose issuer, or below whose signer, only OpenSSL finds to be
        // this one's.
        let mut openssl_only = names.openssl && !names.same;
        reads_otherwise |= openssl_only;
        if !names.same && !(openssl_only && reading == Reading::OpenSsl) {
            continue;
        }
        // Authenticate under this path's issuer key first: what an
        // authenticated CRL lists counts whatever else is wrong with it.
        // A CRL that names another key and is signed neither by this one nor
        // by another certified key of the issuer is not this issuer's: it is
        // set aside without a failure.
        let named_key = crl.authority_key.as_ref().ok().and_then(Option::as_ref);
        // A CRL whose issuer equals the certificate's only under CRL-041
        // (another ASCII case, ASCII spacing or string type), and whose
        // authorityKeyIdentifier does not claim this issuer, is another CA's
        // unless its signature proves otherwise: set aside, so it neither
        // forges a result nor stops retrieval (CRL-018), though a listing in
        // one of an unsupported algorithm keeps another key's CRL from
        // clearing (CRL-007). One that claims this issuer's key or certificate
        // is judged like an exactly named CRL.
        let named_cert = crl.authority_cert.as_ref();
        let claims = |reading| claims_issuer(named_key, named_cert, issuer, reading);
        let own = names.alike || claims(Reading::Own);
        let claims_otherwise = !own && claims(Reading::OpenSsl);
        reads_otherwise |= claims_otherwise;
        let loose = !(own || claims_otherwise && reading == Reading::OpenSsl);
        let this_update = crl.dates.this_update;
        let current = crl.dates.current(now);
        let signed = if another_key {
            // Beside a usable CRL of the issuer's own key, only a current one
            // is looked for: one with a listing at least as new, and any where
            // the issuer's own only releases the certificate, which it does
            // alone (CRL-016). Then one with an older listing, where a listing
            // that counts may be discounted for the signing time (TIME-015,
            // TIME-017), which the older one can keep it from.
            let older = own_usable.is_some_and(|(own, decided)| {
                this_update < decided && !lists_releasing(&crls[own], serial)
            });
            if older != (pass == Pass::Older) {
                continue;
            }
            let matters = own_usable.is_none_or(|(own, decided)| {
                current
                    && if older {
                        let counts = |&(_, listed): &(usize, i64)| listed >= decided;
                        signed_at.is_some()
                            && crl.lists(serial)
                            && counting_listings.iter().any(counts)
                    } else {
                        crl.lists(serial) || lists_releasing(&crls[own], serial)
                    }
            });
            let mut doubt = |this_update: i64| {
                if current {
                    in_doubt = true;
                    if crl.lists(serial) {
                        doubted_listing = doubted_listing.max(Some(this_update));
                    }
                }
            };
            let signer = if matters && !(own_usable.is_none() && keys.set_aside(index, crl)) {
                keys.another(index, crl)
            } else {
                AnotherKey::Unknown
            };
            match signer {
                AnotherKey::Certified {
                    key,
                    openssl_only: signer,
                    own_path,
                } => {
                    openssl_only |= signer;
                    by_another_key.push((index, key));
                    signer_paths.extend(own_path.map(|path| (index, path)));
                    Ok(Some(true))
                }
                // Beside what such a CRL gets without a signer, below.
                AnotherKey::Refused { revoked, no_status } => {
                    // Not for a CRL that is set aside for its scope whoever
                    // signed it, as below (CRL-013, CRL-006).
                    let by_role = crl.scope().by_role_alone();
                    let for_others = || {
                        let scope = cert.scope().coverage(cert, crl, end_entity).own;
                        (lists_points || by_role)
                            && crl.scope_trusted()
                            && scope.authority == Some(false)
                    };
                    let signer_revoked = revoked && !openssl_only;
                    if signer_revoked && for_others() {
                        role_set_aside |= by_role;
                    } else if signer_revoked {
                        fail(index, REPLACEABLE, &|| {
                            revocation_error(
                                cert,
                                ErrorCode::InvalidCrl,
                                "the certificate whose key signed the CRL, or one on its path, \
                                 is revoked",
                            )
                            .detail("reason", "crl_signer_revoked")
                        });
                    }
                    if no_status && own_usable.is_none() {
                        doubt(this_update);
                    }
                    Ok(Some(false))
                }
                AnotherKey::NotAsked => {
                    doubt(this_update);
                    Ok(Some(false))
                }
                AnotherKey::Unknown => Ok(Some(false)),
            }
        } else {
            keys.path_issuer(index, crl)
        };
        // Whether it names, with no key identifier, a certificate other than
        // the path's issuer: asked once.
        let names_certificate = signed == Ok(Some(false))
            && named_key.is_none()
            && (another_key
                || names_another_certificate(named_key, crl.authority_cert.as_ref(), issuer));
        // One that names a certificate other than the path's issuer, by that
        // or by a key identifier the issuer does not have (one it cannot
        // disprove included, CRL-042), waits for the other keys. One that
        // names no certificate is used under the path issuer's key only
        // (CRL-007).
        if !another_key
            && signed == Ok(Some(false))
            && crl.authority_key.is_ok()
            && (names_certificate || named_key.is_some_and(|named| !issuer.names(named)))
        {
            naming_another.push(index);
            continue;
        }
        match signed {
            Ok(Some(true)) => {}
            // It fails nothing of its own, but what it lists of the serial
            // cannot be read here either.
            Ok(verified) if openssl_only => {
                unjudged_listing |= !loose && crl.lists(serial);
                own_unread |= verified.is_none() && crl.lists(serial);
                continue;
            }
            Ok(Some(false))
                if loose || names_certificate || names_another_key(named_key, issuer) =>
            {
                // A CRL of this issuer's name that names another of its keys
                // or certificates (CRL-018), none of which is known to have
                // signed it for this issuer: what it lists of the serial
                // cannot be read here, so TIME-015 discounts nothing beside
                // it.
                unjudged_listing |= !loose && crl.lists(serial);
                continue;
            }
            // Nor is a CRL that cannot be verified, and is loosely named or
            // names another key (CRL-003), this issuer's unsupported CRL; but
            // nor is it known not to be.
            Ok(None) if loose || names_another_key(named_key, issuer) => {
                unjudged_listing |= !loose && crl.lists(serial);
                own_unread |= crl.lists(serial);
                continue;
            }
            Ok(Some(false)) => {
                unjudged_listing |= crl.lists(serial);
                fail(index, FORGED, &|| {
                    reported_revocation_error(cert, RevocationFailure::InvalidCrlSignature)
                });
                continue;
            }
            // An algorithm the engine cannot verify: unsupported, not forged.
            Ok(None) => {
                unjudged_listing |= crl.lists(serial);
                own_unread |= crl.lists(serial);
                fail(index, UNUSABLE, &|| {
                    revocation_error(
                        cert,
                        ErrorCode::InvalidCrl,
                        "CRL signature algorithm is unsupported",
                    )
                    .detail("reason", "unsupported_signature_algorithm")
                });
                continue;
            }
            // The search's count (LIMIT-012) is spent: the
            // run ends with that error.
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
        // answer in CRL-T098).
        // Nor does one in a CRL that does not cover this certificate (a
        // partition for another point or role): OpenSSL gives it no scope
        // score and Bouncy Castle's processCRLB2 rejects it, so neither reads
        // its entries.
        let coverages = cert.scope().coverage(cert, crl, end_entity);
        reads_otherwise |= coverages.own != coverages.openssl;
        let Coverage {
            authority,
            covers,
            too_many,
        } = coverages.by(reading);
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
        // asked about (CRL-016, CRL-052).
        if current && covers && lists {
            counting_listings.push((index, this_update));
        }
        // One that does not count this way is still the issuer's word, unless
        // the CRL is known to be for other certificates and is set aside for
        // it below: not where OpenSSL may match a name that differs here.
        let for_others = || {
            crl.scope_trusted()
                && authority == Some(false)
                && !covers
                && lists_points
                && cert.scope().known_apart(cert, crl, end_entity)
        };
        own_unread |= !another_key && lists && !(current && covers) && !for_others();
        // What it lists counts, and nothing else of it.
        if openssl_only {
            continue;
        }
        // An issuer without cRLSign signs no usable CRL, whatever else is
        // wrong with this one: recorded first, so that the certificate is
        // not offered to a source for it. Another key signs only with cRLSign
        // (`crl_signer.rs`).
        if !another_key && !issuer.crl_sign {
            fail(index, NO_CRL_SIGN, &|| {
                let error = reported_revocation_error(cert, RevocationFailure::IssuerNotCrlSigner);
                // A root's KeyUsage that does not decode, not one that omits
                // cRLSign, as PATH-013 reports a path certificate's (CRL-054).
                match issuer.malformed_key_usage() {
                    Some(root) => {
                        with_extension_defect(error, root, "malformed_extension", "2.5.29.15")
                    }
                    None => error,
                }
            });
            continue;
        }
        if crl.authority_key.is_err() {
            fail(index, REPLACEABLE, &|| {
                revocation_error(
                    cert,
                    ErrorCode::InvalidCrl,
                    "CRL authorityKeyIdentifier is malformed",
                )
                .detail("reason", "malformed_authority_key_identifier")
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
                revocation_error(
                    cert,
                    ErrorCode::InvalidCrl,
                    "CRL is scoped to a distribution point that the certificate does not list",
                )
                .detail("reason", "distribution_point_scope")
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
            role_set_aside |= crl.scope().by_role_alone();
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
                let error =
                    revocation_error(cert, ErrorCode::InvalidCrl, message).detail("reason", reason);
                extra
                    .into_iter()
                    .fold(error, |error, (key, value)| error.detail(key, value))
            });
            continue;
        }
        if is_after(this_update, now) {
            fail(index, NOT_YET_VALID, &|| {
                revocation_error(
                    cert,
                    ErrorCode::CrlNotYetValid,
                    "CRL thisUpdate is in the future",
                )
                .detail("validation_time", now)
            });
            continue;
        }
        // A missing nextUpdate is no defect (CRL-002): to OpenSSL, BoringSSL
        // and Bouncy Castle such a CRL never expires, so it is usable here
        // and, as they would, nothing is asked to replace it.
        if !current {
            fail(index, EXPIRED, &|| {
                revocation_error(cert, ErrorCode::CrlExpired, "CRL has expired")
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
            // One of the issuer's own key, if any, decides over every one of
            // another key.
            Some(true) => {
                usable_crls.push(index);
                let names_its_key = |crl: &LoadedCrl| {
                    if another_key {
                        names_a_key(crl)
                    } else {
                        names_issuer_key(crl, issuer)
                    }
                };
                if own_usable.is_none_or(|_| !another_key)
                    && usable.is_none_or(|(held, newest): (usize, i64)| {
                        this_update > newest
                            || (this_update == newest
                                && tie_order(crl, &crls[held], names_its_key).is_lt())
                    })
                {
                    usable = Some((index, this_update));
                }
                if !another_key {
                    own_usable = usable;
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
                revocation_error(
                    cert,
                    ErrorCode::InvalidCrl,
                    "certificate cRLDistributionPoints cannot be read, so the CRL's \
                         distribution point cannot be matched",
                )
                .detail("reason", "certificate_distribution_points")
            }),
            None => fail(index, REPLACEABLE, &|| {
                revocation_error(
                    cert,
                    ErrorCode::InvalidCrl,
                    "CRL issuingDistributionPoint cannot be read",
                )
                .detail("reason", "issuing_distribution_point")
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
    // (CRL-061 judges such a body only against a deciding CRL of the issuer's
    // own key).
    // So does an authenticated, current listing it would not discount in a
    // CRL whose scope does not cover the certificate or cannot be read. The
    // refused bodies are read last, and only when the rest allows it.
    let unread_listing =
        || unjudged_listing || refused.could_count(issuer_name, i64::MIN, now, reading);
    let discounted: Vec<(usize, i64)> = if !counting_listings.is_empty()
        && !blocking_listing
        && counting_listings
            .iter()
            .all(|(j, _)| qualifying.contains(j) && usable_crls.contains(j))
        && !unread_listing()
    {
        core::mem::take(&mut counting_listings)
    } else {
        Vec::new()
    };
    // Beside a deciding CRL of the issuer's own key that does not list the
    // certificate, a delta CRL's removeFromCRL and an indirect CRL's entry of
    // another CA do not count (CRL-016). They count beside any other, so that
    // none is discounted, released or cleared for them.
    if own_usable.is_some_and(|(own, _)| !listings.contains(&own)) {
        counting_listings.retain(|&(j, _)| !lists_apart(&crls[j], serial));
    }
    // Whether a listing in a CRL of this thisUpdate counts beside a deciding
    // CRL from `decided`: one at least as new, or, where another key's CRL
    // decides, any the issuer's own key signed.
    let counts = |j: usize, listed: i64, decided: i64| {
        listed >= decided
            || (own_usable.is_none() && !by_another_key.iter().any(|(other, _)| *other == j))
    };
    // The newest listing that counts; of equally new ones the smaller
    // encoding, not the first loaded (CRL-059).
    let counting = usable.and_then(|(_, decided)| {
        counting_listings
            .iter()
            .filter(|&&(j, listed)| counts(j, listed, decided))
            .max_by(|&&(a, a_listed), &&(b, b_listed)| {
                a_listed
                    .cmp(&b_listed)
                    .then_with(|| crls[b].order(&crls[a]))
            })
            .map(|&(j, _)| j)
    });
    let own_unread = own_unread && own_usable.is_none();
    let mut released = false;
    let mut named = None;
    let outcome = match (usable, counting) {
        // A current authoritative CRL makes the status known; a listing in
        // a current, authenticated CRL that covers the certificate then
        // revokes, unless the deciding CRL is newer: a superseded CRL's entry
        // may be a hold that was since released. The
        // one exception: the deciding CRL alone lists the certificate, only
        // with removeFromCRL, and no other CRL is usable (CRL-016).
        (Some((index, decided)), Some(listing)) => {
            let other = |j: usize| !crls[j].same_bytes(&crls[index]);
            let alone = !own_unread
                && !usable_crls.iter().any(|&j| other(j))
                && !counting_listings
                    .iter()
                    .any(|&(j, listed)| other(j) && counts(j, listed, decided));
            if alone && lists_releasing(&crls[index], serial) {
                released = true;
                Outcome::Good(index)
            } else {
                // The newest counting listing that revokes is named, if
                // any: beside it, a removeFromCRL listing is not the cause.
                // One TIME-015 would have discounted is named only when no
                // other listing that counts here revokes: the other is the
                // cause.
                let revoking = counting_listings
                    .iter()
                    .filter(|&&(j, listed)| {
                        counts(j, listed, decided) && lists_revoking(&crls[j], serial)
                    })
                    .max_by(|&&(a, a_listed), &&(b, b_listed)| {
                        let rank = |j, listed| (!qualifying.contains(&j), listed);
                        rank(a, a_listed)
                            .cmp(&rank(b, b_listed))
                            .then_with(|| crls[b].order(&crls[a]))
                    })
                    .map_or(listing, |&(j, _)| j);
                // The entries that list it are named beside the CRL, which is
                // named by digest, issuer and dates (CRL-065): both once,
                // for the error returned (`reported`), so only their place
                // is kept per candidate path.
                named = Some(CrlPlace {
                    index: revoking,
                    listed_at: crls[revoking].place_of(serial),
                });
                Outcome::Revoked(reported_revocation_error(cert, RevocationFailure::Revoked))
            }
        }
        (Some((index, _)), None) if !own_unread => Outcome::Good(index),
        // Without one the status is unknown, even if a CRL lists it, as it is
        // beside another key's CRL where the issuer's own lists it unread.
        _ => {
            named = failure.is_some().then_some(CrlPlace {
                index: failing,
                listed_at: None,
            });
            Outcome::Missing(failure.take())
        }
    };
    // Whether another key's CRL clears the certificate before the source's
    // turn came for it.
    let waits =
        matches!(outcome, Outcome::Good(_)) && own_usable.is_none() && keys.awaits_own(cert);
    // Named as one without a CRL, whatever another of its CRLs failed for or a
    // body did not load, so that the source is asked about it, but where one
    // asks for the names of too many points, below.
    let outcome = match outcome {
        Outcome::Good(_) if waits => {
            released = false;
            named = None;
            Outcome::Missing(None)
        }
        outcome => outcome,
    };
    // A body a source returned that did not load, and claims this issuer, is
    // read as a CRL with a listing that cannot be read: it makes the status
    // unknown unless the deciding CRL is newer than it (CRL-061). It cannot
    // say which key signed it, so a deciding CRL of another key supersedes
    // none of them, current or not, as it clears no listing of the issuer's
    // own key, and the status is what it was with no usable CRL. A revocation
    // stays one.
    let outcome = match (outcome, usable) {
        (Outcome::Good(_), Some((_, decided)))
            if (own_usable.is_none() && refused.any_claims(issuer_name, reading))
                || refused.could_count(issuer_name, decided, now, reading)
                // A signer that only lacks a status may be certified: its
                // listing might count, and its CRL beside one that releases
                // might keep that one from doing so (CRL-016).
                || doubted_listing.is_some_and(|listed| listed >= decided)
                || (released && in_doubt) =>
        {
            released = false;
            let failure = failure.take().filter(|_| own_usable.is_none());
            named = failure.is_some().then_some(CrlPlace {
                index: failing,
                listed_at: None,
            });
            Outcome::Missing(failure)
        }
        (outcome, _) => outcome,
    };
    // CRL-010: a certificate one of whose CRLs asks for the names of too many
    // issuer-relative points fails its revocation check, whatever another CRL
    // says of it but that it is revoked, as OpenSSL ends the certificate's
    // check there (`get_crl_sk`, `check_cert_crl`). A source is not asked:
    // beside one of the issuer's own key no CRL clears it, and one of another
    // key is read only once other keys' CRLs count (CRL-007). A CRL failure
    // ranked above this one is reported where no usable CRL cleared the
    // certificate.
    let outcome = match (too_many_names, outcome) {
        (Some(_), Outcome::Missing(Some((rank, error)))) if rank > UNUSABLE => {
            Outcome::Missing(Some((rank, error)))
        }
        (Some(index), Outcome::Good(_) | Outcome::Missing(_)) => {
            released = false;
            let relative = cert.scope().relative_points(cert);
            let limit = listed_points::MAX_RELATIVE_POINTS;
            let error = revocation_error(
                cert,
                ErrorCode::InvalidCrl,
                format!(
                    "certificate cRLDistributionPoints has {relative} points named relative to \
                     the CRL issuer, more than the {limit} that are matched with a CRL's \
                     distribution point"
                ),
            )
            .detail("reason", "certificate_distribution_points")
            .detail("relative_points", relative)
            .detail("limit", limit);
            named = Some(CrlPlace {
                index,
                listed_at: None,
            });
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
            .filter(|&&(j, listed)| counts(j, listed, decided))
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
                if counts(j, listed, decided)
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
    let unused = failure
        .filter(|_| matches!(outcome, Outcome::Good(_)))
        .map(|failure| {
            let named = CrlPlace {
                index: failing,
                listed_at: None,
            };
            (named, failure)
        });
    let crl_signer = match outcome {
        Outcome::Good(index) => signer_paths
            .into_iter()
            .find_map(|(by, path)| (by == index).then_some(path)),
        _ => None,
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
        role_set_aside: role_set_aside && own_usable.is_none() && !waits,
        reads_otherwise,
        named,
        by_another_key,
        crl_signer,
        unused,
    })
}

/// Whether a CRL's authorityKeyIdentifier names the certificate `key` is of,
/// by key identifier or, with none, by issuer and serial number, the issuer
/// compared by `reading`.
pub(super) fn names_signer(crl: &LoadedCrl, key: &IssuerKey, reading: Reading) -> bool {
    match &crl.authority_key {
        Ok(Some(named)) => key.names(named),
        Ok(None) => {
            let named = crl.authority_cert.as_ref();
            named.and_then(|named| names_issuer_certificate(named, key, reading)) == Some(true)
        }
        Err(_) => false,
    }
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
        && named.and_then(|named| names_issuer_certificate(named, issuer, Reading::Own))
            == Some(false)
}

/// Whether an authorityKeyIdentifier claims this issuer: it names a key
/// identifier the issuer cannot disprove (one of its own, or any when it has
/// none, as CRL-042 holds), or one of its certificates by issuer and serial,
/// the issuer compared by `reading`. The test-only cross-check reads it too.
pub(super) fn claims_issuer(
    crl_key: Option<&Vec<u8>>,
    named: Option<&AuthorityCert>,
    issuer: &IssuerKey,
    reading: Reading,
) -> bool {
    match crl_key {
        Some(key) => !names_another_key(Some(key), issuer),
        None => {
            named.and_then(|named| names_issuer_certificate(named, issuer, reading)) == Some(true)
        }
    }
}

/// Whether an authorityKeyIdentifier's issuer and serial name one of this
/// issuer's certificates; `None` when it does not carry both, which RFC 5280
/// requires together, or holds no directoryName to compare. By
/// [`Reading::OpenSsl`] it is asked where rssig's own finds none. OpenSSL compares
/// the first directoryName alone (`X509_check_akid`, `v3_purp.c:1367-1383`).
fn names_issuer_certificate(
    named: &AuthorityCert,
    issuer: &IssuerKey,
    reading: Reading,
) -> Option<bool> {
    let serial = named
        .serial
        .as_ref()
        .filter(|_| !named.issuers.directories.is_empty())?;
    Some(issuer.certificates.iter().any(|certificate| {
        let (names, issuer) = (&named.issuers, &certificate.issuer);
        *serial == certificate.serial
            && match reading {
                Reading::Own => names.names(issuer),
                Reading::OpenSsl => names.openssl_names(issuer),
            }
    }))
}

/// A CRL that fails under this issuer's key, or that cannot be verified for its
/// algorithm (CRL-003), is set aside as another key's only when both
/// identifiers are present and differ: an issuer without a subjectKeyIdentifier
/// cannot disprove a match, so the CRL counts as forged, or as the issuer's
/// unsupported one.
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
pub(super) fn names_issuer_key(crl: &LoadedCrl, issuer: &IssuerKey) -> bool {
    matches!(crl.authority_key.as_ref(), Ok(Some(named)) if issuer.names(named))
}

/// Whether a CRL names its signer by key identifier: of one another key signed,
/// which it names (`names_signer`), whether by that and not by issuer and
/// serial number alone.
pub(super) fn names_a_key(crl: &LoadedCrl) -> bool {
    matches!(crl.authority_key, Ok(Some(_)))
}

/// How usable CRLs with one thisUpdate are told apart, the smallest first
/// (CRL-058, CRL-059): one that does not name the key that signed it (the
/// safe side of `ambiguous_issuer_keys`), then one without nextUpdate (so the
/// warning shows the reliance on a CRL that never expires), then the smaller
/// DER encoding. Every field is the CRL's own, so the order the CRLs were
/// loaded in never decides (CRL-T101).
fn tie_order(
    crl: &LoadedCrl,
    held: &LoadedCrl,
    names_its_key: impl Fn(&LoadedCrl) -> bool,
) -> core::cmp::Ordering {
    let rank = |crl: &LoadedCrl| (names_its_key(crl), crl.tbs.next_update.is_some());
    rank(crl).cmp(&rank(held)).then_with(|| crl.order(held))
}

/// The error for a revocation rejection, from what the candidate paths
/// established: a revocation first, then the most specific reason a CRL could
/// not be used, else unknown status naming every certificate that lacked a
/// usable CRL. Only paths that pass every other path check decide, unless
/// none does.
pub(super) fn revocation_failure(
    outcomes: &[CertificateEvidence],
    crls: &[LoadedCrl],
) -> Option<VerificationError> {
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
        return first_revocation(&all, crls)
            .or_else(|| unknown_status(&all, Asking::Nothing, crls));
    }
    let revoked_paths: Vec<usize> = viable
        .iter()
        .filter(|o| matches!(o.outcome, Outcome::Revoked(_)))
        .map(|o| o.path)
        .collect();
    if let Some(mut revoked) = first_revocation(&viable, crls) {
        // A revocation decides. Another path that passes every other path
        // checks and has certificates with no CRL at all, or whose only CRLs
        // have expired or are otherwise replaceable (not yet valid, malformed,
        // an unsupported feature), could still verify with a current one:
        // they are
        // named, so that a CRL source can be asked about them, as Bouncy
        // Castle tries every path and fetches past an expired CRL. Only a
        // path a source could complete is named: one with a CRL that cannot
        // be replaced (forged, no cRLSign) is not completed by the CRLs that
        // would be asked for, so nothing on it is asked about.
        let open: Vec<&CertificateEvidence> = viable
            .iter()
            .copied()
            .filter(|o| !revoked_paths.contains(&o.path))
            .collect();
        revoked.ask_about(gaps(&completable(&open)));
        return Some(revoked);
    }
    unknown_status(&viable, Asking::Gaps, crls)
}

/// The paths with a CRL that no source can replace (forged, no cRLSign,
/// unreadable certificate points): the CRLs a source is asked for do not
/// complete them.
fn stuck_paths(outcomes: &[&CertificateEvidence]) -> Vec<usize> {
    outcomes
        .iter()
        .filter(|o| matches!(&o.outcome, Outcome::Missing(Some((rank, _))) if *rank > REPLACEABLE))
        .map(|o| o.path)
        .collect()
}

/// The outcomes of the paths a source could complete: those not stuck.
fn completable<'a>(outcomes: &[&'a CertificateEvidence]) -> Vec<&'a CertificateEvidence> {
    let stuck = stuck_paths(outcomes);
    outcomes
        .iter()
        .copied()
        .filter(|o| !stuck.contains(&o.path))
        .collect()
}

/// Whether a certificate on these paths has no usable CRL.
fn has_gap(outcomes: &[&CertificateEvidence]) -> bool {
    outcomes
        .iter()
        .any(|o| matches!(o.outcome, Outcome::Missing(_)))
}

fn first_revocation(
    outcomes: &[&CertificateEvidence],
    crls: &[LoadedCrl],
) -> Option<VerificationError> {
    outcomes.iter().find_map(|o| match &o.outcome {
        Outcome::Revoked(error) => Some(reported(error, o.named, crls)),
        _ => None,
    })
}

/// The status of a path that passes every path check, has no revocation
/// and only lacks CRLs or has only ones a source's CRL could replace
/// (expired, not yet valid, or another replaceable failure), if any path is
/// like that.
pub(super) fn completable_path(
    outcomes: &[CertificateEvidence],
    crls: &[LoadedCrl],
) -> Option<VerificationError> {
    let revoked_paths: Vec<usize> = outcomes
        .iter()
        .filter(|o| matches!(o.outcome, Outcome::Revoked(_)))
        .map(|o| o.path)
        .collect();
    let open: Vec<&CertificateEvidence> = outcomes
        .iter()
        .filter(|o| o.path_viable && !revoked_paths.contains(&o.path))
        .collect();
    let open = completable(&open);
    // What a CRL source could still supply: a CRL for a certificate that
    // has none, or one replacing CRLs that are expired or otherwise
    // replaceable. Any other
    // failure is not completable, and the other path's error stands.
    if !has_gap(&open) {
        return None;
    }
    unknown_status(&open, Asking::Gaps, crls)
}

/// The certificates on these paths a CRL source could be asked about, by why.
fn gaps(outcomes: &[&CertificateEvidence]) -> ByGap<Vec<DecodedCertificate>> {
    Gap::ALL.map(|gap| match gap {
        Gap::WithoutCrl => without_crl(outcomes),
        Gap::Expired => with_expired_crl(outcomes),
        Gap::Replaceable => with_replaceable_crl(outcomes),
    })
}

/// The certificates with no CRL at all, once each.
fn without_crl(outcomes: &[&CertificateEvidence]) -> Vec<DecodedCertificate> {
    reports(outcomes, |o| matches!(o, Outcome::Missing(None)))
}

/// The certificates whose only CRLs have expired, once each: a source can
/// refresh them, as Bouncy Castle drops expired CRLs and then fetches from
/// the certificate's points.
fn with_expired_crl(outcomes: &[&CertificateEvidence]) -> Vec<DecodedCertificate> {
    reports(outcomes, |o| {
        matches!(o, Outcome::Missing(Some((EXPIRED, _))))
    })
}

/// The certificates whose only CRLs are unusable for another reason a
/// source's CRL could replace (not yet valid, an issuingDistributionPoint that
/// cannot be used, an unsupported feature), once each. A CRL known to cover
/// another scope is set aside without a failure, and its certificate is
/// named as one without a CRL.
fn with_replaceable_crl(outcomes: &[&CertificateEvidence]) -> Vec<DecodedCertificate> {
    reports(
        outcomes,
        |o| matches!(o, Outcome::Missing(Some((rank, _))) if *rank > EXPIRED && *rank <= REPLACEABLE),
    )
}

/// The certificates an error reports for the outcomes `wanted` takes, once
/// each: each as it was judged, with the bytes it was decoded from (PATH-031),
/// so its `sha256` is the one the path has.
pub(super) fn reports(
    outcomes: &[&CertificateEvidence],
    wanted: impl Fn(&Outcome) -> bool,
) -> Vec<DecodedCertificate> {
    let mut seen: Vec<&str> = Vec::new();
    let mut listed = Vec::new();
    for outcome in outcomes {
        if wanted(&outcome.outcome) && !seen.contains(&outcome.sha256.as_str()) {
            seen.push(&outcome.sha256);
            listed.push(outcome.certificate.clone());
        }
    }
    listed
}

/// The detail under which a `certificate_revoked` error names the entries
/// that list the certificate in the CRL it reports (CRL-065), the first
/// `report::FAILURE_CRL_ENTRIES` of them.
pub(super) const CRL_ENTRIES: &str = "crl_entries";

/// The detail that counts the entries [`CRL_ENTRIES`] leaves out, itself left
/// out when that is none (CRL-065).
pub(super) const CRL_ENTRIES_OMITTED: &str = "crl_entries_omitted";

/// `error` as it is returned, with the CRL `named`, its digest, issuer and
/// dates, as `crl`, and for a revocation the first of the entries that
/// list the certificate and the number of the others, all bounded whatever
/// the CRL holds (CRL-065). With no CRL at the index, `crl` is left out, never
/// `null` (LIB-T012). A report that does not serialize is recorded as
/// `{"serialization_error": <serde_json's message>}` (LIB-T025).
pub(super) fn reported(
    error: &VerificationError,
    named: Option<CrlPlace>,
    crls: &[LoadedCrl],
) -> VerificationError {
    reported_with(error, named, crls, |crl| crl.failure_name())
}

/// [`reported`] with the maker of a CRL's report given, so a test can
/// supply a report that does not serialize.
fn reported_with<'a, R: serde::Serialize>(
    error: &VerificationError,
    named: Option<CrlPlace>,
    crls: &'a [LoadedCrl],
    report: impl Fn(&'a LoadedCrl) -> R,
) -> VerificationError {
    let error = error.clone();
    let Some((named, crl)) = named.and_then(|named| Some((named, crls.get(named.index)?))) else {
        return error;
    };
    let error = error.detail("crl", crate::domain::detail_value(&report(crl)));
    let Some(place) = named.listed_at else {
        return error;
    };
    let listing = crl.failure_listing(place);
    error
        .detail(CRL_ENTRIES, crate::domain::detail_value(&listing.entries))
        .detail_if_some(
            CRL_ENTRIES_OMITTED,
            (listing.omitted > 0).then_some(listing.omitted),
        )
}

// The ranks of unusable-CRL failures; the highest among a certificate's
// CRLs is reported. Up to `REPLACEABLE`, a CRL from a source can replace
// the unusable one: it has expired, is not yet valid, has an
// issuingDistributionPoint that cannot be used, uses a feature that is not
// supported, or is malformed. OpenSSL and BoringSSL score such a CRL below a
// valid one, or drop it when decoding, and then look the issuer's CRLs up
// in the store (`get_crl_delta`, `get_crl`), and Bouncy Castle fetches after
// any CRL failure. Above it, a source is not asked for the failure, by
// decision (it is where another key's CRL makes the certificate wait for the
// source, CRL-007): a fetched usable CRL would still decide if supplied, but OpenSSL and BoringSSL do
// not score the signature and report its failure (or an unsupported
// signature algorithm) without another lookup (BoringSSL decides the tie
// with Bouncy Castle); an issuer without cRLSign signs no usable CRL; and a
// certificate whose own points cannot be read, or that lists more
// issuer-relative ones than a CRL of the issuer's own key may ask for
// (CRL-010), is itself at fault. (A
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

/// Stuck, a source is not asked for it: a CRL signed with an algorithm the engine
/// cannot verify that does not name another key, or a certificate whose own
/// points cannot be matched with a CRL's, as they cannot be read or more of them
/// are issuer-relative than [`listed_points::MAX_RELATIVE_POINTS`].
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

/// Whether an error names the certificates a CRL source could be asked about.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asking {
    Gaps,
    /// No CRL could make any of the paths verify, so nothing is named.
    Nothing,
}

/// The failure for paths without a revocation: unknown status naming every
/// certificate without any CRL, else the most specific unusable CRL.
///
/// With [`Asking::Gaps`], where a path that is not stuck has a gap, only such
/// paths decide, over a stuck path's more specific failure, so that their
/// certificates are named. Where none has, every path decides, and the gaps of
/// stuck ones are named beside a certificate without any CRL: an answer about
/// one may still bring a CRL in place of the bad one, or decide another
/// signature or usage (CRL-032). With [`Asking::Nothing`] every path decides
/// and none is named.
fn unknown_status(
    outcomes: &[&CertificateEvidence],
    asking: Asking,
    crls: &[LoadedCrl],
) -> Option<VerificationError> {
    let completable = completable(outcomes);
    let outcomes = if asking == Asking::Gaps && has_gap(&completable) {
        &completable
    } else {
        outcomes
    };
    // Each certificate in full, so that a CRL source can be asked about it
    // whichever candidate path it was on.
    let gaps = gaps(outcomes);
    let named = |mut error: VerificationError| {
        error.ask_about(match asking {
            Asking::Gaps => gaps,
            Asking::Nothing => Default::default(),
        });
        error
    };
    let mut best: Option<(u8, &VerificationError, Option<CrlPlace>)> = None;
    for outcome in outcomes {
        if let Outcome::Missing(Some((rank, error))) = &outcome.outcome
            && best.is_none_or(|(held, ..)| *rank > held)
        {
            best = Some((*rank, error, outcome.named));
        }
    }
    let unusable = best.map(|(_, error, crl)| reported(error, crl, crls));
    // One whose CRL of its role alone was set aside does not open a stuck path
    // to a source (CRL-032).
    let stuck = best.is_some_and(|(rank, ..)| rank > REPLACEABLE);
    let any_without = outcomes
        .iter()
        .any(|o| matches!(o.outcome, Outcome::Missing(None)) && !(stuck && o.role_set_aside));
    // A certificate with no CRL at all makes the result unknown, so that it
    // can be retrieved; the most specific unusable CRL is still reported
    // with it. Only when no certificate simply lacks one does that failure
    // decide.
    match (best, unusable) {
        // Every failure is one a source's CRL could replace: the error
        // stands, and names the certificates to ask about.
        (Some((rank, ..)), Some(error)) if !any_without && rank <= REPLACEABLE => {
            Some(named(error))
        }
        (_, Some(error)) if !any_without => Some(error),
        (_, unusable) => Some(
            named(VerificationError::new(
                ErrorCode::RevocationUnknown,
                Stage::Revocation,
                "no usable authoritative CRL for a certificate on the path",
            ))
            .with_unusable_crl(unusable),
        ),
    }
}

/// A revocation error naming the affected certificate.
pub(super) fn revocation_error(
    certificate: &DecodedCertificate,
    code: ErrorCode,
    message: impl Into<String>,
) -> VerificationError {
    VerificationError::new(code, Stage::Revocation, message).affecting(certificate)
}

/// A revocation failure reported as webpki's own check reported it
/// (`RevocationFailure`), naming the affected certificate.
fn reported_revocation_error(
    certificate: &DecodedCertificate,
    failure: RevocationFailure,
) -> VerificationError {
    failure.report().affecting(certificate)
}

#[cfg(test)]
pub(super) mod tests;
