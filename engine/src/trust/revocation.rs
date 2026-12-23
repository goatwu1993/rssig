//! Revocation: the CRL that decides a certificate's status on a path, and the
//! failure reported when one is revoked or its status is unknown.
use super::crl_reading::CrlDefect;
use super::error::RevocationFailure;
use super::extensions::with_extension_defect;
use super::issuer_key::IssuerKey;
use super::listed_points::{self, Coverage};
use super::loaded_crl::{
    AuthorityCert, DiscountedEntry, LoadedCrl, Rejection, listed_after_signing, lists_releasing,
    lists_revoking,
};
use super::loading;
use super::names::CanonicalName;
use crate::domain::{CertificateReport, ErrorCode, Stage, VerificationError};
use crate::report::DecodedCertificate;
use alloc::{format, string::String, vec::Vec};

/// CRL signature results by (CRL index, issuer SPKI): `Ok(None)` when the
/// algorithm is unsupported, `Err` when the work budget is spent.
pub(super) type SignatureCheck = core::result::Result<Option<bool>, ()>;

/// The CRL that decided one certificate's status on the accepted path.
pub(super) struct ChosenCrl {
    pub(super) index: usize,
    /// Whether its authorityKeyIdentifier names the key of the issuer it was
    /// authenticated under.
    pub(super) names_issuer: bool,
    /// That issuer's subjectPublicKeyInfo.
    pub(super) issuer_spki: Vec<u8>,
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
}

/// A listing of the timestamped signer that TIME-015 discounted: its CRL and
/// its first entry.
#[derive(Clone, Copy)]
pub(super) struct Discounted {
    pub(super) crl: usize,
    pub(super) entry: DiscountedEntry,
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
pub(super) fn evaluate_crls(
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
/// The test-only cross-check reads it too.
pub(super) fn claims_issuer(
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
pub(super) fn names_issuer_key(crl: &LoadedCrl, issuer: &IssuerKey) -> bool {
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
pub(super) fn revocation_failure(outcomes: &[CertificateEvidence]) -> Option<VerificationError> {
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
pub(super) fn completable_path(outcomes: &[CertificateEvidence]) -> Option<VerificationError> {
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

pub(super) fn reports(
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
pub(super) const CRL_INDEX: &str = "crl_index";

/// The detail under which a `certificate_revoked` error names the entries
/// that list the certificate in the CRL it reports (CRL-065), the first
/// `report::FAILURE_CRL_ENTRIES` of them.
pub(super) const CRL_ENTRIES: &str = "crl_entries";

/// The detail that counts the entries [`CRL_ENTRIES`] leaves out, itself left
/// out when that is none (CRL-065).
pub(super) const CRL_ENTRIES_OMITTED: &str = "crl_entries_omitted";

/// The detail under which a rejected path's `certificate_revoked` names those
/// entries by their place in the CRL's index (`CrlContent::place_of`), until
/// the returned error is built.
pub(super) const CRL_LISTED_AT: &str = "crl_listed_at";

/// Replace each CRL index in the error to be returned, and in the unusable
/// CRL it reports, with that CRL's report, its digest and header, and the
/// place of the entries that list a revoked certificate with the first of
/// those entries and the number of the others, all bounded whatever the CRL
/// holds (CRL-065). With no CRL at the index, `crl` is left out, never `null`
/// (LIB-T012). A report that does not serialize is recorded as
/// `{"serialization_error": <serde_json's message>}` (LIB-T025).
pub(super) fn report_crls(error: &mut VerificationError, crls: &[LoadedCrl]) {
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
pub(super) fn revocation_error(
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

#[cfg(test)]
pub(super) mod tests;
