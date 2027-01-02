//! Test-only revocation cross-check (CRL-T011), compiled only with the
//! `revocation-crosscheck` feature, which only the test targets and the
//! detached `limbo/` and `pkits/` crates enable, and with debug assertions.
//!
//! rssig decides revocation alone. This module re-runs webpki's own
//! revocation check on the accepted path with the CRLs rssig chose, the check
//! rssig ran in production before CRL-T011, and panics if the two disagree. It
//! guards the parts webpki can judge independently: serial lookup, the CRL
//! signature under the adapter, scope and expiry (for a certificate with a
//! predicted difference all three are proved here instead, the scope apart
//! from rssig's matcher, as is that of any partition of a certificate that lists no point, its cRLDistributionPoints absent, which
//! webpki takes for authoritative whatever it names, or empty, CRL-T136),
//! and the cRLSign bit of an issuer inside a run
//! (webpki reads no anchor's keyUsage, so the cRLSign bit of a configured
//! root, or of the issuer made the anchor of a run, is not compared; where a
//! run's certificates are judged one by one, it is read here).
//! It cannot judge which CRL rssig chose. For a timestamped signer or a TSA
//! that a counting CRL lists, it also proves TIME-015's conditions across the
//! issuer's CRLs and refused bodies ([`confirm_discount`], TIME-T015).
//!
//! Every certificate on the path is judged with an unknown status denied
//! (CRL-T100), each by its own chosen CRL and no other: webpki matches a CRL
//! to a certificate by its issuer's exact bytes, so it is handed only the
//! CRLs of a run of certificates in which no two certificates of one issuer
//! name have different chosen CRLs ([`runs`]). A run is checked from the
//! certificate above it, made the anchor, down to the certificate below it,
//! whose signature check stops webpki ([`Watch`]).
//!
//! Where rssig decides a certificate's status otherwise than webpki can, on
//! purpose, the difference is typed (`PredictedDifference`): webpki's
//! outcome for that certificate is predicted exactly, and anything else
//! panics. There is no allowlist.
//!
//! It never changes a result: nothing it does is counted or logged. What it compared is counted
//! ([`crate::RevocationCrosscheckCounts`]).
use super::issuer_key::{IssuerKey, Spki};
use super::listed_points::{Reading, full_name, points_with_x400_addresses};
use super::loaded_crl::{LoadedCrl, PointName, listed_after_signing, lists_apart, lists_releasing};
use super::loading::RefusedCrls;
use super::path::AcceptedPath;
use super::revocation::{ChosenCrl, SignedAt, claims_issuer};
use super::{CanonicalName, NameKey, webpki_crl};
use crate::RevocationCrosscheckCounts as Counts;
use crate::crypto::ALGORITHMS;
use crate::early_time::{crl_from_1970, is_after};
use crate::report::DecodedCertificate;
use crate::set_order::{extension, extension_value};
use alloc::vec::Vec;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, SignatureVerificationAlgorithm, UnixTime,
};

/// The issuingDistributionPoint extension (RFC 5280, 5.2.5).
const ISSUING_DISTRIBUTION_POINT: ::der::asn1::ObjectIdentifier =
    ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28");

/// Every panic message starts with this.
const DISAGREES: &str = "CRL-T011 revocation cross-check";

/// A certificate's status that rssig decides on purpose otherwise than
/// webpki 0.103.16 can, with webpki's outcome for that certificate predicted
/// exactly, but for its limit of signature checks where it has another path
/// ([`another_path`]). Each is read from the CRL data rssig chose, never from rssig's
/// verdict, so a wrong verdict cannot hide itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PredictedDifference {
    /// CRL-002, CRL-T098: the certificate's chosen CRL has no nextUpdate,
    /// which rssig counts as current and webpki cannot parse. Predicted:
    /// webpki rejects the CRL's octets exactly as rssig's reader does
    /// (`rssig_crl::webpki_reading`), so it has no CRL to judge the certificate
    /// with, and is handed none.
    WithoutNextUpdate,
    /// CRL-010, CRL-056 (CRL-T132): the chosen CRL has a nextUpdate and names
    /// its point relative to its issuer, which rssig expands and webpki cannot
    /// parse. Predicted: webpki rejects the CRL's octets as naming no point
    /// (`rssig_crl::webpki_reading`), so it has no CRL to judge the certificate
    /// with, and is handed none. That the CRL covers the certificate is proved
    /// here, by [`scope_name_holds`], as it is of such a CRL without
    /// nextUpdate.
    IssuerRelativePoint,
    /// CRL-006: the chosen CRL has a nextUpdate and names no point, its role
    /// flag alone scoping it, which webpki cannot parse. Predicted, and its
    /// scope proved, as for `IssuerRelativePoint`.
    RoleWithoutPoint,
    /// CRL-071: the chosen CRL has a nextUpdate and a date before 1970, which
    /// webpki does not read. Predicted as for `IssuerRelativePoint`.
    EarlyCrlDate,
    /// CRL-076: the chosen CRL has a nextUpdate and a value longer than webpki
    /// takes. Predicted as for `IssuerRelativePoint`.
    LongCrlValue,
    /// CRL-077: the chosen CRL has a nextUpdate and is v1 or has no extensions.
    /// Predicted as for `IssuerRelativePoint`.
    WithoutCrlExtensions,
    /// CRL-041: the chosen CRL's issuer is the certificate's issuer under
    /// CRL-041's comparison but not in the same bytes, which webpki compares.
    /// Predicted: handed that CRL alone, webpki finds no CRL for the
    /// certificate, `UnknownRevocationStatus`.
    IssuerEncoding,
    /// CRL-016: the chosen CRL lists the certificate only with reasonCode
    /// removeFromCRL, which releases it; webpki revokes on any entry.
    /// Predicted: handed that CRL alone, webpki returns `CertRevoked`.
    RemoveFromCrl,
    /// PATH-037: the certificate, or one below it on the path, has an issuer
    /// written otherwise than the subject of the certificate above it (or of
    /// the root the path ends at), which rssig's builder matched as OpenSSL
    /// compares names ([`spelled_from`]). webpki finds an issuer by its exact
    /// bytes and builds the run's chain from the signer up before it judges
    /// any status, so it cannot build it. Predicted: handed the
    /// certificate's CRL alone, webpki returns `UnknownIssuer`, or what another
    /// path ends in ([`another_path`]). That CRL's
    /// scope is then proved here (CRL-T135), by [`webpki_scope_holds`] or
    /// [`scope_name_holds`], as webpki never reaches it; of a certificate that
    /// lists no points, by the latter as well (CRL-T136).
    IssuerNameSpelling,
    /// PATH-004: the certificate, or one below it on the path, is an issuer
    /// whose pathLenConstraint webpki finds exceeded and rssig does not, which
    /// exempts the self-issued issuers below it ([`too_long_from`]). webpki
    /// judges a path's length before any status. Predicted: handed the
    /// certificate's CRL alone, webpki returns `PathLenConstraintViolated`, or
    /// what another path ends in ([`another_path`]). As webpki need not have judged that CRL, its scope is
    /// proved here, as for `IssuerNameSpelling`.
    PathLength,
    /// PATH-003: the path's signer is a CA, which webpki refuses before it
    /// looks for an issuer, so it judges no certificate of the path.
    /// Predicted: `CaUsedAsEndEntity` for each. What webpki then does not judge
    /// is proved here, as for `IssuerNameSpelling`, the signer's validity and
    /// extKeyUsage with it.
    CaSigner,
    /// CRL-010, CRL-009 (CRL-T126): the chosen CRL is a partition whose
    /// scope rssig matches as RFC 5280 6.3.3 does, by a name that is not a
    /// URI of a point without reasons or cRLIssuer, or by the issuer's name
    /// or an issuerAltName entry, for a certificate that lists points. webpki
    /// 0.103.16 (`IssuingDistributionPoint::authoritative_for`) matches only
    /// such URIs. Predicted: handed that CRL alone, webpki finds no
    /// authoritative CRL, `UnknownRevocationStatus`.
    ScopeName,
    /// CRL-007: the chosen CRL is signed by another certified key of the
    /// certificate's issuer than the path's. webpki verifies a CRL under the
    /// key of the certificate above alone. That the CRL is signed by the key
    /// rssig recorded, and not by the path's issuer, is proved here.
    /// Predicted: handed that CRL alone, webpki returns
    /// `InvalidCrlSignatureForPublicKey`, or what another path ends in
    /// ([`another_path`]).
    AnotherKey,
    /// TIME-015: the chosen CRL lists the timestamped signer (or the TSA,
    /// TIME-017) only with entries dated after its signing time (a TSA's
    /// token's time), for a reason that states no compromise (for the TSA,
    /// RFC 3161's four, unspecified included), which do not revoke it;
    /// webpki revokes on any entry.
    /// Read from the CRL and the signing time the request carries.
    /// Predicted: handed that CRL alone, webpki returns `CertRevoked`. That
    /// the issuer's other CRLs and refused bodies let the listing be
    /// discounted is proved apart ([`confirm_discount`]).
    RevokedAfterSigning,
}

impl PredictedDifference {
    /// The predicted difference of the certificate `at`, if any, from the
    /// CRL rssig chose for it (`crl`, read by webpki as `parsed`).
    fn of(
        at: &PathCertificate<'_>,
        crl: &LoadedCrl,
        by_another_key: bool,
        parsed: Option<&webpki::OwnedCertRevocationList>,
        signed_at: Option<SignedAt>,
    ) -> Option<Self> {
        let Some(parsed) = parsed else {
            return Some(match crl.tbs.next_update {
                None => Self::WithoutNextUpdate,
                Some(_) if crl_from_1970(&crl.bytes).is_some() => Self::EarlyCrlDate,
                Some(_) if super::rssig_crl::named_in_full(&crl.bytes).is_some() => {
                    Self::IssuerRelativePoint
                }
                Some(_) if super::rssig_crl::without_role(&crl.bytes).is_some() => {
                    Self::RoleWithoutPoint
                }
                Some(_) if super::rssig_crl::completed(&crl.bytes).is_some() => {
                    Self::WithoutCrlExtensions
                }
                Some(_) => Self::LongCrlValue,
            });
        };
        let issuer = webpki::CertRevocationList::from(parsed.clone())
            .issuer()
            .to_vec();
        if issuer != at.issuer
            && crl
                .issuer
                .matches(&CanonicalName::new(at.issuer_name.clone()))
        {
            return Some(Self::IssuerEncoding);
        }
        // The reason is proved from the CRL and the certificate, apart from
        // rssig's matcher: a partition webpki cannot match and this reading
        // cannot either is no predicted difference, and webpki's
        // `UnknownRevocationStatus` then fails the run.
        if !webpki_authoritative(&crl.tbs, &at.certificate) {
            return scope_name_holds(&crl.tbs, &at.certificate).then_some(Self::ScopeName);
        }
        // webpki verifies the signature before it looks for the serial.
        if by_another_key {
            return Some(Self::AnotherKey);
        }
        if signed_at.is_some_and(|time| listed_after_signing(crl, &at.serial, time).is_some()) {
            return Some(Self::RevokedAfterSigning);
        }
        lists_releasing(crl, &at.serial).then_some(Self::RemoveFromCrl)
    }

    /// webpki's predicted outcome for a run of the certificate alone.
    fn predicted(self) -> webpki::Error {
        match self {
            Self::WithoutNextUpdate
            | Self::IssuerRelativePoint
            | Self::RoleWithoutPoint
            | Self::EarlyCrlDate
            | Self::LongCrlValue
            | Self::WithoutCrlExtensions => unreachable!("webpki is handed no CRL for it"),
            Self::IssuerEncoding | Self::ScopeName => webpki::Error::UnknownRevocationStatus,
            Self::AnotherKey => webpki::Error::InvalidCrlSignatureForPublicKey,
            Self::RemoveFromCrl | Self::RevokedAfterSigning => webpki::Error::CertRevoked,
            Self::IssuerNameSpelling => webpki::Error::UnknownIssuer,
            Self::PathLength => webpki::Error::PathLenConstraintViolated,
            Self::CaSigner => webpki::Error::CaUsedAsEndEntity,
        }
    }
}

/// The lowest position on the path whose certificate's issuer is not, in
/// the same bytes, the subject of the certificate above it, or of the root
/// the path ends at (PATH-037): from there up webpki cannot build a run's
/// chain ([`PredictedDifference::IssuerNameSpelling`]).
fn spelled_from(certificates: &[PathCertificate<'_>], top: &[u8]) -> Option<usize> {
    certificates
        .iter()
        .enumerate()
        .position(|(at, certificate)| {
            let above = certificates
                .get(at + 1)
                .map_or(top, |above| above.subject.as_slice());
            certificate.issuer != above
        })
}

/// The lowest position on the path of an issuer whose pathLenConstraint webpki
/// finds exceeded, counting every issuer below it, and that holds with the
/// self-issued ones left out (PATH-004): from there up webpki builds no run's
/// chain ([`PredictedDifference::PathLength`]). One exceeded either way panics
/// here, since webpki's failure of a lower one would hide it.
fn too_long_from(certificates: &[PathCertificate<'_>]) -> Option<usize> {
    use x509_cert::ext::pkix::BasicConstraints;
    let self_issued = |at: usize| {
        let tbs = &certificates[at].certificate.tbs_certificate;
        let subject = crate::universal_string::name_der(&tbs.subject).expect("a subject");
        CanonicalName::new(subject)
            .matches(&CanonicalName::new(certificates[at].issuer_name.clone()))
    };
    let mut lowest = None;
    for (at, issuer) in certificates.iter().enumerate().skip(1) {
        let tbs = &issuer.certificate.tbs_certificate;
        let Ok(Some((_, constraints))) = tbs.get::<BasicConstraints>() else {
            continue;
        };
        let Some(limit) = constraints.path_len_constraint.map(usize::from) else {
            continue;
        };
        let counted = (1..at).filter(|&below| !self_issued(below)).count();
        assert!(
            counted <= limit,
            "{DISAGREES}: rssig accepts certificate {at} with {counted} issuers below it that \
             count against its path length of {limit}",
        );
        if at - 1 > limit {
            lowest = lowest.or(Some(at));
        }
    }
    lowest
}

/// Whether webpki can take another path through the certificates up to the
/// position `at`: the issuer of one is, in the same bytes, the subject of a
/// later one than the next, as below a self-issued issuer. Such a path can leave
/// certificates out or take them in another order, and reach what webpki cannot
/// on the path itself.
fn another_path(certificates: &[PathCertificate<'_>], top: &[u8], at: usize) -> bool {
    let subject = |position: usize| {
        certificates
            .get(position)
            .map_or(top, |above| above.subject.as_slice())
    };
    (0..=at)
        .any(|below| (below + 2..=at + 1).any(|above| certificates[below].issuer == subject(above)))
}

/// Whether webpki 0.103.16 finds `tbs` authoritative for `cert`, its role
/// flags not read. In `PredictedDifference::of` they need not be: a CRL
/// whose role leaves the certificate out is one webpki does not find
/// authoritative either, and no prediction matches that in either branch.
/// Where this returns false, `scope_name_holds` checks the role and predicts
/// nothing; where it returns true (a matching URI), `of` predicts nothing,
/// `RevokedAfterSigning` or `RemoveFromCrl`, which webpki's
/// `UnknownRevocationStatus` fails. So the run fails as it should. Under
/// `IssuerNameSpelling` webpki does not get that far, so
/// [`webpki_scope_holds`] reads the role there.
/// Authoritative here means:
/// no issuingDistributionPoint, a certificate without cRLDistributionPoints
/// (whatever the partition names, so `confirm` proves that apart, CRL-T136),
/// or a
/// fullName URI of the issuingDistributionPoint equal byte for byte to a
/// fullName URI of a point without reasons or cRLIssuer
/// (`IssuingDistributionPoint::authoritative_for`, src/crl/types.rs:590-648).
fn webpki_authoritative(
    tbs: &crate::x509_model::TbsCertList,
    cert: &crate::x509_model::Certificate,
) -> bool {
    use crate::x509_model::extensions::{
        CrlDistributionPoints, DistributionPointName, GeneralName, IssuingDistributionPoint,
    };
    let Some(idp) = tbs
        .crl_extensions
        .iter()
        .flatten()
        .find(|extension| extension.extn_id == ISSUING_DISTRIBUTION_POINT)
    else {
        return true;
    };
    let Ok(Some((_, points))) = extension::<CrlDistributionPoints>(&cert.tbs_certificate) else {
        return true;
    };
    let uris = |name: &Option<DistributionPointName>| -> Vec<Vec<u8>> {
        match name {
            Some(DistributionPointName::FullName(names)) => names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::UniformResourceIdentifier(uri) => Some(uri.as_bytes().to_vec()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    };
    let value = idp.extn_value.as_bytes();
    let scope = match extension_value::<IssuingDistributionPoint>(value) {
        Ok(idp) => uris(&idp.distribution_point),
        // webpki compares a URI beside a name x509-cert does not decode.
        Err(_) => written_scope(tbs, value)
            .into_iter()
            .flat_map(|(_, names)| names)
            .filter_map(|name| match name {
                PointName::Other(name) => Some(crate::der::one(&name, 0x86).ok()?.body.to_vec()),
                PointName::Directory(_) => None,
            })
            .collect(),
    };
    points
        .0
        .iter()
        .filter(|point| point.reasons.is_none() && point.crl_issuer.is_none())
        .flat_map(|point| uris(&point.distribution_point))
        .any(|uri| scope.contains(&uri))
}

/// The issuingDistributionPoint `value` of `tbs`, which x509-cert does not
/// decode, as rssig reads it: the reading of it, not the matching, is rssig's
/// own here (`written_names`), so a wrong one hides from this check (TEST-T041);
/// its tests hold it to OpenSSL's reading.
fn written_scope(
    tbs: &crate::x509_model::TbsCertList,
    value: &[u8],
) -> Option<(
    crate::x509_model::extensions::IssuingDistributionPoint,
    Vec<PointName>,
)> {
    let issuer = crate::universal_string::name_der(&tbs.issuer).ok()?;
    super::written_names::issuing_point(value, &issuer)
}

/// Whether `tbs`'s issuingDistributionPoint covers `cert` as webpki 0.103.16
/// matches it ([`webpki_authoritative`]), its role flags included, which
/// webpki reads by the certificate's position: the signer (`end_entity`, but
/// not one that is a CA, PATH-003) or a CA above it. The issuers' names are compared in `confirm`, not here. It
/// serves a certificate whose CRL webpki need not have judged (any predicted
/// difference), so
/// under an issuingDistributionPoint, one that does not decode, or
/// cRLDistributionPoints that do not, prove nothing: stricter than webpki,
/// which skips a point it cannot read. Of a certificate without the extension
/// it proves the role alone: `confirm` asks for the name too (CRL-T136).
fn webpki_scope_holds(
    tbs: &crate::x509_model::TbsCertList,
    cert: &crate::x509_model::Certificate,
    end_entity: bool,
) -> bool {
    use crate::x509_model::extensions::{CrlDistributionPoints, IssuingDistributionPoint};
    let Some(idp) = tbs
        .crl_extensions
        .iter()
        .flatten()
        .find(|extension| extension.extn_id == ISSUING_DISTRIBUTION_POINT)
    else {
        return true;
    };
    let value = idp.extn_value.as_bytes();
    let Some(idp) = extension_value::<IssuingDistributionPoint>(value)
        .ok()
        .or_else(|| written_scope(tbs, value).map(|(idp, _)| idp))
    else {
        return false;
    };
    let left_out = if end_entity {
        idp.only_contains_ca_certs
    } else {
        idp.only_contains_user_certs
    };
    !left_out
        && extension::<CrlDistributionPoints>(&cert.tbs_certificate).is_ok()
        && webpki_authoritative(tbs, cert)
}

/// Whether `tbs`'s issuingDistributionPoint names `cert`'s scope by a name
/// webpki does not compare (`ScopeName`), proved here apart from rssig's
/// matcher (`ListedPoints`), a directoryName compared as CRL-041 compares
/// names (`CanonicalName`) and any other GeneralName by its DER encoding,
/// taking each point as RFC 5280 section 6.3.3 and that matcher take it:
/// - a partition whose onlyContainsUserCerts or onlyContainsCACerts leaves
///   the certificate out (by its basicConstraints cA) covers it by no name;
/// - a point with a cRLIssuer is this CRL's only when a directoryName in it
///   is the CRL's issuer; its issuer-relative name expands under the first
///   directoryName in it, a point without one under the certificate's
///   issuer; a point without a name matches;
/// - the partition is proved when one of its names, one relative to the
///   CRL's issuer expanded under that issuer, equals a name of a point that
///   has a name and neither reasons nor a cRLIssuer; or,
///   when no point matches it at all, when one equals the certificate's
///   issuer or an entry of its issuerAltName (OpenSSL `idp_check_issuer`);
/// - one that names no point is proved by its role flag (CRL-006), when a point
///   without reasons is its own or no point is.
///
/// The certificate's and the CRL's issuer are compared with their
/// UniversalString values restored (PATH-034), as rssig's `read_name`
/// compares them; names from extensions as written. The names of an
/// issuingDistributionPoint or issuerAltName x509-cert does not decode are
/// read as rssig reads them ([`written_scope`]) and compared here.
fn scope_name_holds(
    tbs: &crate::x509_model::TbsCertList,
    cert: &crate::x509_model::Certificate,
) -> bool {
    use crate::x509_model::extensions::{
        CrlDistributionPoints, DistributionPointName, GeneralName, IssuerAltName,
        IssuingDistributionPoint,
    };
    use ::der::Encode;
    let Some(idp) = tbs
        .crl_extensions
        .iter()
        .flatten()
        .find(|extension| extension.extn_id == ISSUING_DISTRIBUTION_POINT)
    else {
        return false;
    };
    let value = idp.extn_value.as_bytes();
    let (point, written) = match extension_value::<IssuingDistributionPoint>(value) {
        Ok(point) => (point, Vec::new()),
        Err(_) => match written_scope(tbs, value) {
            Some(read) => read,
            None => return false,
        },
    };
    // A partition whose role flags leave the certificate out covers it by no
    // name (webpki rejects it on its role too, with the same error, so the
    // role is checked here rather than assumed from rssig's choice). A CA is
    // a certificate whose basicConstraints asserts cA, as OpenSSL's
    // `EXFLAG_CA` reads it, a signer that is one too (PATH-003).
    let ca = says_ca(cert);
    if point.only_contains_ca_certs && !ca || point.only_contains_user_certs && ca {
        return false;
    }
    /// A GeneralName as this proof compares it.
    #[derive(PartialEq)]
    enum Compared {
        Directory(NameKey),
        Other(Vec<u8>),
    }
    // A directoryName holding the Name `name` (DER).
    let directory = |name: Vec<u8>| Compared::Directory(CanonicalName::new(name).key());
    let compared = |name: &GeneralName| match name {
        GeneralName::DirectoryName(name) => name.to_der().ok().map(directory),
        other => other.to_der().ok().map(Compared::Other),
    };
    let as_written = |name: PointName| match name {
        PointName::Directory(name) => Compared::Directory(name.key()),
        PointName::Other(name) => Compared::Other(name),
    };
    let (Ok(issuer), Ok(crl_issuer)) = (
        crate::universal_string::name_der(&cert.tbs_certificate.issuer),
        crate::universal_string::name_der(&tbs.issuer),
    ) else {
        return false;
    };
    // `base` (a Name, DER) with `rdn` appended, as a directoryName.
    let expanded = |base: &[u8], rdn: &crate::x509_model::extensions::RelativeDistinguishedName| {
        let body = [crate::der::one(base, 0x30).ok()?.body, &rdn.to_der().ok()?].concat();
        let name = ::der::asn1::AnyRef::new(::der::Tag::Sequence, &body)
            .ok()?
            .to_der()
            .ok()?;
        Some(directory(name))
    };
    let names = |point: &DistributionPointName, base: &[u8]| -> Vec<Compared> {
        match point {
            DistributionPointName::FullName(names) => names.iter().filter_map(compared).collect(),
            DistributionPointName::NameRelativeToCRLIssuer(rdn) => {
                expanded(base, rdn).into_iter().collect()
            }
        }
    };
    let decoded = point.distribution_point.iter();
    let scope: Vec<Compared> = decoded
        .flat_map(|name| names(name, &crl_issuer))
        .chain(written.into_iter().map(as_written))
        .collect();
    // It names no point, and covers its role (CRL-006).
    let unnamed = point.distribution_point.is_none() && scope.is_empty();
    if unnamed && !(point.only_contains_ca_certs || point.only_contains_user_certs) {
        return false;
    }
    let of_crl_issuer = directory(crl_issuer);
    // Points that do not decode are not "no points": rssig never lets a
    // partition decide for such a certificate, by any name.
    let points = match extension::<CrlDistributionPoints>(&cert.tbs_certificate) {
        Ok(Some((_, points))) => points.0,
        Ok(None) => Vec::new(),
        Err(_) => return false,
    };
    let written_points = points_with_x400_addresses(cert, &points);
    let named = |(at, point): (usize, &crate::x509_model::extensions::DistributionPoint)| {
        let base = match &point.crl_issuer {
            None => issuer.clone(),
            Some(names) => {
                let directories: Vec<Vec<u8>> = names
                    .iter()
                    .filter_map(|name| match name {
                        GeneralName::DirectoryName(name) => name.to_der().ok(),
                        _ => None,
                    })
                    .collect();
                if !directories
                    .iter()
                    .any(|name| directory(name.clone()) == of_crl_issuer)
                {
                    return false;
                }
                directories[0].clone()
            }
        };
        point.distribution_point.as_ref().is_none_or(|name| {
            let names = match name {
                DistributionPointName::FullName(names) => full_name(names, written_points.get(at))
                    .map(as_written)
                    .collect(),
                relative => names(relative, &base),
            };
            unnamed || names.iter().any(|name| scope.contains(name))
        })
    };
    // One of too many issuer-relative points does not decide (CRL-010).
    let relative = |point: &&crate::x509_model::extensions::DistributionPoint| {
        let name = &point.distribution_point;
        matches!(
            name,
            Some(DistributionPointName::NameRelativeToCRLIssuer(_))
        )
    };
    let too_many =
        points.iter().filter(relative).count() > super::listed_points::MAX_RELATIVE_POINTS;
    if points
        .iter()
        .enumerate()
        .filter(|(_, point)| {
            point.reasons.is_none()
                && !(too_many && relative(point))
                && (unnamed || point.crl_issuer.is_none() && point.distribution_point.is_some())
        })
        .any(named)
    {
        return true;
    }
    if points.iter().enumerate().any(named) {
        return false;
    }
    if unnamed {
        return true;
    }
    let alternatives: Vec<Compared> = match extension::<IssuerAltName>(&cert.tbs_certificate) {
        Ok(names) => names
            .iter()
            .flat_map(|(_, names)| &names.0)
            .filter_map(compared)
            .collect(),
        Err(_) => super::written_names::issuer_alt_names::<Vec<PointName>>(&cert.tbs_certificate)
            .into_iter()
            .flatten()
            .map(as_written)
            .collect(),
    };
    [directory(issuer)]
        .into_iter()
        .chain(alternatives)
        .any(|name| scope.contains(&name))
}

/// A certificate on the accepted path, as the cross-check needs it.
struct PathCertificate<'a> {
    der: &'a CertificateDer<'a>,
    /// The certificate decoded, for its distribution points (CRL-010).
    certificate: crate::x509_model::Certificate,
    /// The issuer, in the exact bytes webpki compares with a CRL's issuer
    /// (the Name's contents, without its SEQUENCE header).
    issuer: Vec<u8>,
    /// The subject, in the same form, which webpki compares with the issuer
    /// of the certificate below (PATH-037).
    subject: Vec<u8>,
    /// The issuer as a DER Name, for CRL-041's comparison.
    issuer_name: Vec<u8>,
    serial: Vec<u8>,
    /// The tbsCertificate as signed, which webpki hands an algorithm when it
    /// checks this certificate's signature.
    tbs: Vec<u8>,
}

impl<'a> PathCertificate<'a> {
    fn read(der: &'a CertificateDer<'a>) -> Self {
        use ::der::{Decode, Reader};
        let webpki = webpki::EndEntityCert::try_from(der).expect("a path certificate");
        let certificate = crate::oid::certificate_from_der(der).expect("a path certificate");
        let tbs = ::der::SliceReader::new(der)
            .and_then(|mut reader| {
                ::der::Header::decode(&mut reader)?;
                reader.tlv_bytes().map(<[u8]>::to_vec)
            })
            .expect("a path certificate");
        Self {
            der,
            certificate: certificate.clone(),
            issuer: webpki.issuer().to_vec(),
            subject: webpki.subject().to_vec(),
            issuer_name: crate::universal_string::name_der(&certificate.tbs_certificate.issuer)
                .expect("a path certificate's issuer re-encodes"),
            serial: certificate
                .tbs_certificate
                .serial_number
                .as_bytes()
                .to_vec(),
            tbs,
        }
    }
}

/// Panic unless webpki judges every certificate on the accepted path as
/// rssig did, and rejects the path exactly when rssig does. `rejects` is
/// rssig's decision for the path after its per-certificate evaluation
/// accepted every certificate on it (`ambiguous_issuer_keys`). The path is
/// the seam's (`path.rs`): the signer, its intermediates, and the configured
/// roots its anchor stands for, the first of which is the anchor webpki is
/// given.
///
/// webpki judges CRL freshness at `validation_time`, rssig at `now`. They
/// cannot disagree on freshness: a timestamp later than `now` is rejected
/// (`timestamp_in_future`, pinned in `tests/cases.json`), so
/// `validation_time <= now`, and a CRL current at `now` is current at any
/// earlier time.
///
/// `refused` holds the bodies a source returned that did not load (CRL-061),
/// which [`confirm_discount`] reads with every CRL of the signer's issuer.
#[allow(clippy::too_many_arguments)]
pub(super) fn confirm(
    signer: &CertificateDer<'_>,
    path: &AcceptedPath,
    roots: &[CertificateDer<'static>],
    validation_time: u64,
    signer_signed_at: Option<SignedAt>,
    eku: &'static [u8],
    chosen: &[ChosenCrl],
    crls: &[LoadedCrl],
    refused: RefusedCrls<'_>,
    now: u64,
    rejects: bool,
) {
    // A root with a unique identifier, which webpki refuses, stands without it
    // (PATH-045).
    let roots = &*super::rssig_path::webpki_roots(roots);
    let ders: Vec<&CertificateDer<'_>> = core::iter::once(signer)
        .chain(path.intermediates.iter())
        .collect();
    // A path with a certificate webpki cannot read by design, for a critical
    // policy extension (PATH-027), a unique identifier (PATH-045) or a date
    // before 1970 (PATH-020), the path differential's predicted differences,
    // gives webpki nothing to check: it is not cross-checked, and is counted
    // apart.
    if ders
        .iter()
        .any(|der| super::rssig_path::has_predicted_difference(der.as_ref()))
    {
        add(Counts {
            unreadable_paths: 1,
            ..Counts::default()
        });
        return;
    }
    assert!(
        chosen.len() == ders.len(),
        "{DISAGREES}: an accepted path has {} certificates and {} chosen CRLs",
        ders.len(),
        chosen.len(),
    );
    let certificates: Vec<PathCertificate<'_>> =
        ders.into_iter().map(PathCertificate::read).collect();
    // webpki's own parse of each chosen CRL's original bytes
    // (`webpki_crl::parsed`). Apart from one without nextUpdate, one whose
    // point is named relative to its issuer (CRL-056), one scoped by role
    // alone (CRL-006), one with a date before 1970 (CRL-071), one with a
    // long value (CRL-076), and a v1 CRL or one without extensions (CRL-077),
    // rssig never chooses a
    // CRL that webpki cannot parse (it reports it as `invalid_crl` and sets it
    // aside); if rssig starts to accept other CRL features
    // webpki lacks (CRL-T006), each needs a predicted difference.
    let parsed: Vec<Option<webpki::OwnedCertRevocationList>> = chosen
        .iter()
        .map(|choice| {
            let crl = &crls[choice.index];
            if crl.tbs.next_update.is_none()
                || super::rssig_crl::named_in_full(&crl.bytes).is_some()
                || super::rssig_crl::without_role(&crl.bytes).is_some()
                || crl_from_1970(&crl.bytes).is_some()
                || super::rssig_crl::has_long_value(&crl.bytes)
                || super::rssig_crl::completed(&crl.bytes).is_some()
            {
                expect_unreadable(&crl.bytes);
                return None;
            }
            Some(webpki_crl::parsed(&crl.bytes).unwrap_or_else(|error| {
                panic!("{DISAGREES}: webpki cannot parse a chosen CRL: {error:?}")
            }))
        })
        .collect();
    // The root the path ends at, whose subject the top certificate's issuer
    // is compared with (PATH-037).
    let top = path
        .anchor_roots
        .first()
        .and_then(|index| roots.get(*index))
        .map(|root| {
            webpki::anchor_from_trusted_cert(root)
                .expect("a configured root loads as an anchor")
                .subject
                .as_ref()
                .to_vec()
        })
        .expect("the accepted path's anchor stands for a configured root");
    let spelled = spelled_from(&certificates, &top);
    let too_long = too_long_from(&certificates);
    let ca_signer = says_ca(&certificates[0].certificate);
    // Only the signer's own listing is judged against the signing time
    // (TIME-015), a TSA's against its token's time (TIME-017).
    let signed_at = |position: usize| signer_signed_at.filter(|_| position == 0);
    // What each certificate's own CRL gives, whether or not webpki builds the
    // chain above it.
    let own: Vec<Option<PredictedDifference>> = certificates
        .iter()
        .zip(chosen)
        .zip(&parsed)
        .enumerate()
        .map(|(position, ((at, choice), parsed))| {
            PredictedDifference::of(
                at,
                &crls[choice.index],
                signed_by_another(choice).is_some(),
                parsed.as_ref(),
                signed_at(position),
            )
        })
        .collect();
    let differences: Vec<Option<PredictedDifference>> = own
        .iter()
        .enumerate()
        .map(|(position, &of)| {
            match of {
                // No CRL is handed to webpki for it at all.
                Some(
                    PredictedDifference::WithoutNextUpdate
                    | PredictedDifference::IssuerRelativePoint
                    | PredictedDifference::RoleWithoutPoint
                    | PredictedDifference::EarlyCrlDate
                    | PredictedDifference::LongCrlValue
                    | PredictedDifference::WithoutCrlExtensions,
                ) => of,
                // webpki fails at the signer, before any issuer.
                _ if ca_signer => Some(PredictedDifference::CaSigner),
                // webpki fails where the first of the two stands.
                _ if too_long.is_some_and(|from| {
                    position >= from && spelled.is_none_or(|spelled| spelled >= from)
                }) =>
                {
                    Some(PredictedDifference::PathLength)
                }
                _ if spelled.is_some_and(|from| position >= from) => {
                    Some(PredictedDifference::IssuerNameSpelling)
                }
                _ => of,
            }
        })
        .collect();
    // Whatever webpki says of a CRL another key signed, the key that did is
    // the one rssig recorded, and not the path issuer's (CRL-007).
    for (position, choice) in chosen.iter().enumerate() {
        if let Some(key) = signed_by_another(choice) {
            let crl = &crls[choice.index];
            assert!(
                crl.algorithm_accepted
                    && crl.signed_under(key) == Some(true)
                    && crl.signed_under(&choice.issuer_spki) != Some(true),
                "{DISAGREES}: rssig judges certificate {position} with a CRL that the other key \
                 it recorded did not sign, or that its issuer's own key did",
            );
        }
    }
    // webpki says nothing of the status of a certificate whose CRL it is not
    // handed (no nextUpdate, a relative point, no point, a date before 1970, a long
    // value, version 1, no extensions), cannot match (the issuer's encoding) or cannot authenticate (another key), and what it says of any
    // other with a predicted difference may be its limit of signature checks,
    // so the CRL's issuer is compared here and the
    // listing is read from the CRL itself: rssig clears the certificate, so
    // the CRL must not list it unless a removeFromCRL listing releases it
    // (CRL-016) or every listing is dated after the signing time (TIME-015).
    for (position, ((at, choice), difference)) in certificates
        .iter()
        .zip(chosen)
        .zip(&differences)
        .enumerate()
    {
        if difference.is_some() {
            let crl = &crls[choice.index];
            assert!(
                crl.issuer
                    .matches(&CanonicalName::new(at.issuer_name.clone())),
                "{DISAGREES}: rssig clears a certificate with a CRL ({difference:?}) of another \
                 issuer",
            );
            // webpki says it of the other two, which are a listing's own.
            assert!(
                matches!(
                    difference,
                    Some(
                        PredictedDifference::RemoveFromCrl
                            | PredictedDifference::RevokedAfterSigning
                    )
                ) || !has_entry(crl, &at.serial)
                    || lists_releasing(crl, &at.serial)
                    || signed_at(position)
                        .is_some_and(|time| listed_after_signing(crl, &at.serial, time).is_some()),
                "{DISAGREES}: rssig clears a certificate its chosen CRL ({difference:?}) lists \
                 as revoked",
            );
        }
    }
    let context = Context {
        certificates: &certificates,
        chosen,
        crls,
        parsed: &parsed,
        path,
        roots,
        time: UnixTime::since_unix_epoch(Duration::from_secs(validation_time)),
        eku,
    };
    let mut tally = Counts {
        paths: 1,
        ..Counts::default()
    };
    // A certificate a removeFromCRL listing releases is a run of its own,
    // judged as predicted; every other run is checked as on any path.
    for run in runs(&certificates, chosen, &differences) {
        let size = run.high - run.low + 1;
        match run.difference {
            Some(
                PredictedDifference::WithoutNextUpdate
                | PredictedDifference::IssuerRelativePoint
                | PredictedDifference::RoleWithoutPoint
                | PredictedDifference::EarlyCrlDate
                | PredictedDifference::LongCrlValue
                | PredictedDifference::WithoutCrlExtensions,
            ) => {}
            Some(difference) => {
                let mut expected = alloc::vec![Outcome::Failed(difference.predicted())];
                let unbuilt = matches!(
                    difference,
                    PredictedDifference::IssuerNameSpelling | PredictedDifference::PathLength
                );
                if another_path(&certificates, &top, run.low) {
                    // Whatever webpki found first, its limit of signature
                    // checks, reached on the other paths, ends the search.
                    expected.push(Outcome::Failed(
                        webpki::Error::MaximumSignatureChecksExceeded,
                    ));
                    // On another path webpki may judge the certificate, to
                    // what its own CRL gives, or fail for the chain. Every
                    // other difference's error outranks a chain's.
                    if unbuilt || difference == PredictedDifference::AnotherKey {
                        expected.extend(own[run.low].map(|own| Outcome::Failed(own.predicted())));
                        expected.extend(Outcome::of_no_status());
                    }
                }
                context.expect(&run, &[run.low], &expected);
            }
            None => {
                // Where webpki refuses a run's names and has another path, what
                // it ends in there would outrank its answer for this one, so
                // each certificate is judged alone, with no other path.
                let refused = (run.low == 0)
                    .then(|| context.names_refused(&run))
                    .flatten();
                let around = refused.is_some() && another_path(&certificates, &top, run.high);
                let parts = if around {
                    (0..=run.high)
                        .map(|at| Run {
                            low: at,
                            high: at,
                            difference: None,
                        })
                        .collect()
                } else {
                    alloc::vec![run]
                };
                for part in parts {
                    // webpki does not read the keyUsage of a part's anchor.
                    if part.high != run.high {
                        assert!(
                            signs_crls(&certificates[part.high + 1].certificate),
                            "{DISAGREES}: rssig judges certificate {} with a CRL of an issuer \
                             whose keyUsage has no cRLSign",
                            part.high,
                        );
                    }
                    let handed: Vec<usize> = distinct(chosen, part.low..=part.high).collect();
                    // The part ends at the signer, or webpki is stopped at the
                    // signature check of the certificate below it. webpki
                    // judges every status of a path before its names, so an
                    // error of those says it cleared each (PATH-022).
                    let expected = if part.low != 0 {
                        Outcome::Stopped
                    } else {
                        let refused = if around {
                            context.names_refused(&part)
                        } else {
                            refused.clone()
                        };
                        refused.map_or(Outcome::Accepted, Outcome::Failed)
                    };
                    context.expect(&part, &handed, &[expected]);
                }
            }
        }
        *tally.of(run.difference) += size;
    }
    // Issuers of one name with different keys whose CRLs cannot be told
    // apart (`ambiguous_issuer_keys`): rssig rejects the path, as OpenSSL
    // does. That rssig's verdict matches the chosen CRLs is asserted from
    // them (the same rule, so it guards the wiring, not the rule). webpki,
    // which picks a CRL by its issuer's name alone, confirms the rejection on
    // the whole path where it can pair the CRLs as rssig's rule describes:
    // given every chosen CRL, it checks one of those issuers' certificates
    // with the other's CRL, whose signature fails under that issuer's key.
    // That needs every chosen CRL read by webpki, matched by its issuer's
    // exact bytes and unscoped (an issuingDistributionPoint can leave a
    // certificate out of its scope), and two of those issuers whose names the
    // certificates write in the same bytes (CRL-T129), since CRL-008 compares
    // them as CRL-041 matches names (CRL-T035) and webpki gives issuers
    // spelled otherwise, a SET OF in another order included, a CRL each. A
    // path with a predicted difference, a scoped CRL or no such pair, or where
    // another failure of webpki's hides it (`hidden`), is
    // counted as unconfirmed instead: rssig rejects it by rule, and webpki
    // has no failure to show
    // (`crl-008-self-issued-rollover-whose-issuers-differ-in-case-with-crls-spelled-as-their-issuers-is-rejected`).
    let pairs = || {
        super::revocation::same_name_different_keys(chosen)
            .filter(|(first, second)| !(first.names_issuer && second.names_issuer))
    };
    let ambiguous = pairs().next().is_some();
    // Read from the certificate, not `ChosenCrl.issuer_name`, which is
    // re-encoded and so has its SET OFs sorted.
    let written = |choice: &ChosenCrl| {
        chosen
            .iter()
            .zip(&certificates)
            .find(|(other, _)| core::ptr::eq(*other, choice))
            .map(|(_, certificate)| certificate.issuer.as_slice())
            .expect("a pair is of the chosen CRLs")
    };
    let in_bytes = pairs().any(|(first, second)| written(first) == written(second));
    assert!(
        ambiguous == rejects,
        "{DISAGREES}: the chosen CRLs of the path {} issuers of one name with keys they do not \
         tell apart, and rssig {} the path",
        if ambiguous { "leave" } else { "do not leave" },
        if rejects { "rejects" } else { "accepts" },
    );
    if ambiguous {
        let scoped = chosen
            .iter()
            .any(|choice| is_partition(&crls[choice.index].tbs));
        if scoped || differences.iter().any(Option::is_some) || !in_bytes {
            tally.unconfirmed_rejections += 1;
        } else {
            let handed: Vec<usize> = distinct(chosen, 0..=chosen.len() - 1).collect();
            let whole = Run {
                low: 0,
                high: certificates.len() - 1,
                difference: None,
            };
            let outcome = context.run(&whole, &handed, webpki::UnknownStatusPolicy::Allow);
            // Where the issuers' keys are of different algorithms, a chain's
            // failure on another path, or the limit of signature checks,
            // outranks the CRL's, and confirms nothing.
            let hidden = matches!(
                outcome,
                Outcome::Failed(
                    webpki::Error::InvalidSignatureForPublicKey
                        | webpki::Error::PathLenConstraintViolated
                        | webpki::Error::MaximumSignatureChecksExceeded
                )
            );
            tally.unconfirmed_rejections += usize::from(hidden);
            assert!(
                hidden
                    || outcome == Outcome::Failed(webpki::Error::InvalidCrlSignatureForPublicKey),
                "{DISAGREES}: rssig rejects the path for issuers of one name with keys their \
                 CRLs do not tell apart, webpki {outcome:?}",
            );
        }
    }
    // webpki takes any partition for a certificate without
    // cRLDistributionPoints, so neither its run nor `webpki_scope_holds` says
    // which one rssig may choose (CRL-T136). An empty list lists no point
    // either, so it needs the proof too. A partition covers such a certificate
    // by its issuer's name or an issuerAltName entry (CRL-009), or by its role
    // where it names no point (CRL-006). That one, and one that names its
    // point relative to its issuer, is never handed to webpki, so it needs the
    // proof for every certificate (CRL-T132). Last, so that a failure webpki
    // shows is reported first.
    for (position, ((at, choice), difference)) in certificates
        .iter()
        .zip(chosen)
        .zip(&differences)
        .enumerate()
    {
        let tbs = &crls[choice.index].tbs;
        let lists_points = matches!(
            extension::<crate::x509_model::extensions::CrlDistributionPoints>(
                &at.certificate.tbs_certificate
            ),
            Ok(Some((_, points))) if !points.0.is_empty()
        );
        assert!(
            !is_partition(tbs)
                || lists_points && names_point_in_full(tbs)
                || scope_name_holds(tbs, &at.certificate),
            "{DISAGREES}: rssig judges certificate {position} ({difference:?}) with a CRL \
             whose scope is not proved to cover it",
        );
    }
    // The failure predicted, or what webpki ends in on another path, can come
    // before it judges the rest, so all it would is proved here: that an issuer
    // may issue (`may_issue`; its path length above, `too_long_from`), that the key
    // above signed the certificate and, but for CRL-007's (above), the CRL, that its
    // keyUsage lets it, but for a root's, which webpki does not read, and
    // the CRL's expiry and scope (CRL-T135). Everywhere else its answer says it,
    // but for a name under a constraint above the run (TEST-T041).
    for (position, ((at, choice), difference)) in certificates
        .iter()
        .zip(chosen)
        .zip(&differences)
        .enumerate()
    {
        if difference.is_none() {
            continue;
        }
        let crl = &crls[choice.index];
        let certificate = &at.certificate;
        assert!(
            position == 0 && !ca_signer || may_issue(at, eku, validation_time),
            "{DISAGREES}: rssig accepts certificate {position}, which is no CA, not valid or \
             not for the usage, as an issuer or a CA signer",
        );
        assert!(
            context.signed_from_above(
                position,
                &at.tbs,
                &certificate.signature_algorithm.oid,
                &certificate.signature
            ),
            "{DISAGREES}: rssig accepts certificate {position}, which the one above it did not sign",
        );
        assert!(
            signed_by_another(choice).is_some()
                || context.signed_from_above(position, &crl.signed, &crl.algorithm, &crl.signature),
            "{DISAGREES}: rssig judges certificate {position} ({difference:?}) with a CRL that \
             its issuer did not sign",
        );
        assert!(
            signed_by_another(choice).is_some()
                || certificates
                    .get(position + 1)
                    .is_none_or(|issuer| signs_crls(&issuer.certificate)),
            "{DISAGREES}: rssig judges certificate {position} ({difference:?}) with a CRL of an \
             issuer whose keyUsage has no cRLSign",
        );
        assert!(
            crl.dates
                .next_update
                .is_none_or(|next| is_after(next, validation_time)),
            "{DISAGREES}: rssig judges certificate {position} ({difference:?}) with an expired CRL",
        );
        assert!(
            webpki_scope_holds(&crl.tbs, &at.certificate, position == 0 && !ca_signer)
                || scope_name_holds(&crl.tbs, &at.certificate),
            "{DISAGREES}: rssig judges certificate {position} ({difference:?}) with a CRL whose \
             scope is not proved to cover it",
        );
    }
    if let Some(signed_at) = signed_at(0) {
        let issuers: Vec<&CertificateDer<'_>> = match path.intermediates.first() {
            Some(issuer) => alloc::vec![issuer],
            None => path
                .anchor_roots
                .iter()
                .map(|&index| &roots[index])
                .collect(),
        };
        let signer = &certificates[0];
        confirm_discount(signer, &issuers, &chosen[0], crls, refused, signed_at, now);
    }
    add(tally);
}

/// The key that signed the chosen CRL, when it is another than the path
/// issuer's (CRL-007).
fn signed_by_another(choice: &ChosenCrl) -> Option<&Spki> {
    let signed = |(index, _): &&(usize, Spki)| *index == choice.index;
    let (_, key) = choice.by_another_key.iter().find(signed)?;
    Some(key)
}

/// Whether `crl` holds an entry for `serial`, read entry by entry, apart from
/// the index rssig's own lookups use (`CrlContent::place_of`, `listing`).
fn has_entry(crl: &LoadedCrl, serial: &[u8]) -> bool {
    crl.tbs
        .revoked_certificates
        .iter()
        .flatten()
        .any(|entry| entry.serial_number.as_bytes() == serial)
}

/// Panic unless rssig may clear the path's first certificate, a signer signed
/// at `signed_at` or a TSA at its token's time, with the CRL `chosen`, though
/// one of `crls` lists it (TIME-015, TIME-017). `issuers` is the certificate
/// above it, or every configured root the path's anchor stands for.
///
/// A listing counts in a CRL that is authenticated, under the issuer's key or
/// another certified one that rssig recorded (CRL-007), current at `now`,
/// covers the certificate and is at least as new as `chosen` (CRL-016), or of
/// any age under the issuer's own key when another signed `chosen`. With none there is nothing to discount, nor with none
/// but that of `chosen`, or of a copy, when it releases the certificate; that
/// no other CRL is usable beside a release is CRL-T144. Otherwise rssig
/// discounted the listing, which it may do only when, whatever the age of
/// what lists the certificate:
/// - every authenticated, current listing is dated after the signing time for
///   a reason that states no compromise, whether or not its CRL covers the
///   certificate;
/// - every such listing in a CRL that covers it is in a usable CRL;
/// - no CRL of the issuer's name that cannot be authenticated lists it, but
///   for one whose issuer is the certificate's only as CRL-041 compares names
///   and that does not claim this issuer: another CA's (CRL-018);
/// - no current refused body claims the issuer (CRL-061).
///
/// The conditions are asserted here apart from `evaluate_crls`; what one CRL
/// says is read with rssig's own helpers (TEST-T041).
fn confirm_discount(
    signer: &PathCertificate<'_>,
    issuers: &[&CertificateDer<'_>],
    choice: &ChosenCrl,
    crls: &[LoadedCrl],
    refused: RefusedCrls<'_>,
    signed_at: SignedAt,
    now: u64,
) {
    let chosen = &crls[choice.index];
    let serial = signer.serial.as_slice();
    let issuer_name = CanonicalName::new(signer.issuer_name.clone());
    let listing: Vec<&LoadedCrl> = crls
        .iter()
        .filter(|crl| crl.issuer.matches(&issuer_name) && has_entry(crl, serial))
        .collect();
    if listing.is_empty() {
        return;
    }
    let decoded = |der: &CertificateDer<'_>| {
        DecodedCertificate::decode(der).expect("a path certificate or a configured root")
    };
    let certificate = decoded(signer.der);
    // The roots of one anchor share its key. Each is read as an anchor, so
    // that its keyUsage is not: `chosen` is usable, so the issuer signs CRLs.
    let issuers: Vec<IssuerKey> = issuers
        .iter()
        .map(|der| IssuerKey::of(&decoded(der), true).expect("an issuer's key and name"))
        .collect();
    let own = |crl: &LoadedCrl| crl.signed_under(&issuers[0].spki) == Some(true);
    let another = |crl: &LoadedCrl| {
        let signed = |(index, key): &(usize, Spki)| {
            core::ptr::eq(&crls[*index], crl) && crl.signed_under(key) == Some(true)
        };
        choice.by_another_key.iter().any(signed)
    };
    let authenticated = |crl: &LoadedCrl| crl.algorithm_accepted && (own(crl) || another(crl));
    let issued = |crl: &LoadedCrl| crl.dates.this_update;
    let current = |crl: &LoadedCrl| crl.dates.current(now);
    // By its cA, as `scope_name_holds` judges it (PATH-003).
    let end_entity = !says_ca(&signer.certificate);
    let scope = certificate.scope();
    let coverage = |crl: &LoadedCrl| scope.coverage(&certificate, crl, end_entity).own;
    let released = lists_releasing(chosen, serial);
    // CRL-016: what does not count beside a CRL of the issuer's own key that
    // does not list the certificate.
    let apart =
        |crl: &LoadedCrl| own(chosen) && !has_entry(chosen, serial) && lists_apart(crl, serial);
    let discounted = listing.iter().any(|crl| {
        authenticated(crl)
            && current(crl)
            && !apart(crl)
            && coverage(crl).covers
            && (issued(crl) >= issued(chosen) || own(crl) && !own(chosen))
            && !(released && crl.same_bytes(chosen))
    });
    if !discounted {
        return;
    }
    let refuse = |why: &str| -> ! {
        panic!("{DISAGREES}: rssig clears a signer that a CRL lists, against TIME-015: {why}")
    };
    for crl in listing {
        if !authenticated(crl) {
            let key = crl.authority_key.as_ref().ok().and_then(Option::as_ref);
            let claims =
                |issuer| claims_issuer(key, crl.authority_cert.as_ref(), issuer, Reading::Own);
            if crl.issuer.der() == issuer_name.der() || issuers.iter().any(claims) {
                refuse("a CRL of its issuer that cannot be authenticated lists it");
            }
            continue;
        }
        if !current(crl) || apart(crl) {
            continue;
        }
        let coverage = coverage(crl);
        let qualifies = listed_after_signing(crl, serial, signed_at).is_some();
        if !qualifies && coverage.covers {
            refuse("a CRL that covers it lists it otherwise than after the signing time");
        }
        if !qualifies && !coverage.covers {
            refuse("a CRL not known to cover it lists it otherwise than after the signing time");
        }
        let usable = coverage.authority == Some(true)
            && crl.authority_key.is_ok()
            && crl.rejection().is_none();
        if coverage.covers && !usable {
            refuse("a CRL that covers it and is not usable lists it");
        }
    }
    if refused.could_count(&issuer_name, i64::MIN, now, Reading::Own) {
        refuse("a current body that did not load claims its issuer");
    }
    #[cfg(test)]
    tests::note_discount(now, refused.bodies.len());
}

/// Whether `tbs` has an issuingDistributionPoint.
fn is_partition(tbs: &crate::x509_model::TbsCertList) -> bool {
    tbs.crl_extensions
        .iter()
        .flatten()
        .any(|extension| extension.extn_id == ISSUING_DISTRIBUTION_POINT)
}

/// Whether the issuingDistributionPoint of `tbs` reads and names its point by
/// a fullName, the only name webpki reads (CRL-056).
fn names_point_in_full(tbs: &crate::x509_model::TbsCertList) -> bool {
    use crate::x509_model::extensions::{DistributionPointName, IssuingDistributionPoint};
    tbs.crl_extensions
        .iter()
        .flatten()
        .find(|extension| extension.extn_id == ISSUING_DISTRIBUTION_POINT)
        .and_then(|idp| extension_value::<IssuingDistributionPoint>(idp.extn_value.as_bytes()).ok())
        .is_some_and(|idp| {
            matches!(
                idp.distribution_point,
                Some(DistributionPointName::FullName(_))
            )
        })
}

/// Panic unless webpki cannot read `der`, a CRL without nextUpdate, one that
/// names its point relative to its issuer or none, one with a date before 1970,
/// one with a long value, a v1 CRL or one without extensions,
/// exactly as rssig's reader predicts without rssig's own rules ([`PredictedDifference::WithoutNextUpdate`],
/// [`PredictedDifference::IssuerRelativePoint`],
/// [`PredictedDifference::RoleWithoutPoint`],
/// [`PredictedDifference::EarlyCrlDate`],
/// [`PredictedDifference::LongCrlValue`],
/// [`PredictedDifference::WithoutCrlExtensions`]).
fn expect_unreadable(der: &[u8]) {
    let predicted = super::rssig_crl::webpki_reading(der);
    let theirs = webpki_crl::verdict(der);
    assert!(
        matches!(predicted, super::crl_reading::CrlReading::Rejected(_)) && predicted == theirs,
        "{DISAGREES}: a chosen CRL without nextUpdate, with a relative point or none, with a date \
         before 1970, with a long value, of version 1 or without extensions, predicted as {predicted:?}, webpki read as {theirs:?}",
    );
}

/// A run of consecutive certificates on the path, `low` to `high` (the
/// signer is 0), judged in one webpki check; a certificate with a predicted
/// difference is a run of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Run {
    low: usize,
    high: usize,
    difference: Option<PredictedDifference>,
}

/// The runs that cover the path, from the signer up. A certificate without
/// a predicted difference joins the run below it unless one in that run has
/// an issuer of the same bytes and a different chosen CRL: webpki takes the
/// first CRL whose issuer matches, so it would judge one of the two with
/// the other's CRL. That is the case on a key rollover (CRL-007), where an
/// issuer and the root it replaces share a name.
fn runs(
    certificates: &[PathCertificate<'_>],
    chosen: &[ChosenCrl],
    differences: &[Option<PredictedDifference>],
) -> Vec<Run> {
    let mut runs: Vec<Run> = Vec::new();
    for (position, difference) in differences.iter().enumerate() {
        let joins = |run: &Run| {
            difference.is_none()
                && run.difference.is_none()
                && (run.low..=run.high).all(|other| {
                    certificates[other].issuer != certificates[position].issuer
                        || chosen[other].index == chosen[position].index
                })
        };
        match runs.last_mut() {
            Some(run) if joins(run) => run.high = position,
            _ => runs.push(Run {
                low: position,
                high: position,
                difference: *difference,
            }),
        }
    }
    runs
}

/// Whether webpki would take the certificate `at` for an issuer by what it reads of it
/// alone (`check_issuer_independent_properties`, src/verify_cert.rs:360-386),
/// but for its path length: valid at `time`, its basicConstraints cA, and its
/// extKeyUsage, when it has one, listing `eku` (the identifier's contents).
fn may_issue(at: &PathCertificate<'_>, eku: &[u8], time: u64) -> bool {
    use crate::x509_model::extensions::ExtendedKeyUsage;
    use ::der::oid::AssociatedOid;
    use x509_cert::ext::pkix::BasicConstraints;
    let tbs = &at.certificate.tbs_certificate;
    let [not_before, not_after] = crate::early_time::dates(&at.certificate, at.der);
    let time = i64::try_from(time).unwrap_or(i64::MAX);
    let lists = |value: &[u8]| {
        crate::der::one(value, 0x30)
            .and_then(|purposes| purposes.children())
            .is_ok_and(|purposes| {
                purposes
                    .into_iter()
                    .any(|purpose| crate::der::oid(purpose, eku))
            })
    };
    (not_before..=not_after).contains(&time)
        && tbs
            .get::<BasicConstraints>()
            .is_ok_and(|read| read.is_some_and(|(_, constraints)| constraints.ca))
        && tbs
            .extensions
            .iter()
            .flatten()
            .filter(|extension| extension.extn_id == ExtendedKeyUsage::OID)
            .all(|extension| lists(extension.extn_value.as_bytes()))
}

/// Whether `certificate`'s basicConstraints says cA.
fn says_ca(certificate: &crate::x509_model::Certificate) -> bool {
    certificate
        .tbs_certificate
        .get::<x509_cert::ext::pkix::BasicConstraints>()
        .ok()
        .flatten()
        .is_some_and(|(_, constraints)| constraints.ca)
}

/// Whether the keyUsage of `certificate`, when it has one, includes cRLSign.
fn signs_crls(certificate: &crate::x509_model::Certificate) -> bool {
    certificate
        .tbs_certificate
        .get::<x509_cert::ext::pkix::KeyUsage>()
        .is_ok_and(|usage| usage.is_none_or(|(_, usage)| usage.crl_sign()))
}

/// The positions in `positions` whose chosen CRL no earlier one there has,
/// so that each CRL is handed to webpki once.
fn distinct(
    chosen: &[ChosenCrl],
    positions: core::ops::RangeInclusive<usize>,
) -> impl Iterator<Item = usize> + '_ {
    let low = *positions.start();
    positions.filter(move |&position| {
        !chosen[low..position]
            .iter()
            .any(|earlier| earlier.index == chosen[position].index)
    })
}

/// How one webpki check of a run ended.
#[derive(Clone, Debug, PartialEq)]
enum Outcome {
    /// webpki accepted: the run ends at the signer.
    Accepted,
    /// webpki judged every certificate of the run and was stopped at the
    /// signature check of the certificate below it ([`Watch`]).
    Stopped,
    /// webpki's error otherwise; `InvalidCrlSignatureForPublicKey` for a
    /// handed CRL whose signature failed, which webpki ranks with the stop
    /// and may report as the stop where it tries more than one path
    /// (`Error::most_specific`).
    Failed(webpki::Error),
}

impl Outcome {
    /// Each failure of a chain on another path, which says nothing of a
    /// certificate's status.
    /// What webpki finds of a status (a listing, no CRL that covers it, an
    /// expired one, a CRL's signature) is not among them.
    fn of_no_status() -> [Self; 3] {
        [
            Self::Stopped,
            Self::Failed(webpki::Error::PathLenConstraintViolated),
            Self::Failed(webpki::Error::InvalidSignatureForPublicKey),
        ]
    }
}

/// What every webpki check of one path shares.
struct Context<'a> {
    certificates: &'a [PathCertificate<'a>],
    chosen: &'a [ChosenCrl],
    crls: &'a [LoadedCrl],
    parsed: &'a [Option<webpki::OwnedCertRevocationList>],
    path: &'a AcceptedPath,
    roots: &'a [CertificateDer<'static>],
    time: UnixTime,
    eku: &'static [u8],
}

impl Context<'_> {
    /// The certificate above `run`, or the root the path ends at.
    fn above(&self, run: &Run) -> &CertificateDer<'_> {
        match self.certificates.get(run.high + 1) {
            Some(issuer) => issuer.der,
            None => self
                .path
                .anchor_roots
                .first()
                .and_then(|index| self.roots.get(*index))
                .expect("the accepted path's anchor stands for a configured root"),
        }
    }

    /// Whether the key of the certificate above the one at `position`, or of
    /// the root the path ends at, made `signature` over `message` with an
    /// algorithm of the identifier `made_with`.
    fn signed_from_above(
        &self,
        position: usize,
        message: &[u8],
        made_with: &crate::x509_model::Oid,
        signature: &::der::asn1::BitString,
    ) -> bool {
        use ::der::{Encode, Header, Tag};
        let above = webpki::anchor_from_trusted_cert(self.above(&Run {
            low: position,
            high: position,
            difference: None,
        }))
        .expect("a path certificate or a configured root loads as an anchor");
        // webpki gives the subjectPublicKeyInfo without its header.
        let key = above.subject_public_key_info.as_ref();
        let mut der = Header::new(Tag::Sequence, key.len())
            .and_then(|header| header.to_der())
            .expect("a key's length encodes");
        der.extend_from_slice(key);
        let key = der.into();
        let key = webpki::RawPublicKeyEntity::try_from(&key).expect("a key webpki read");
        let made_with = made_with.to_der().expect("an identifier encodes");
        ALGORITHMS.iter().any(|&algorithm| {
            algorithm
                .signature_alg_id()
                .as_ref()
                .starts_with(&made_with)
                && key
                    .verify_signature(algorithm, message, signature.raw_bytes())
                    .is_ok()
        })
    }

    /// webpki's error for the names of `run`, which ends at the signer, where
    /// rssig finds them within the constraints above it (an rfc822Name, a
    /// URI or a directoryName, PATH-022, or a wildcard dNSName, PATH-023) or exempts them (PATH-005).
    fn names_refused(&self, run: &Run) -> Option<webpki::Error> {
        use super::rssig_path::PathError;
        let below: Vec<&[u8]> = self.certificates[..=run.high]
            .iter()
            .rev()
            .map(|certificate| certificate.der.as_ref())
            .collect();
        let refused = super::rssig_path::webpki_refuses_names(self.above(run), &below)?;
        Some(match refused {
            PathError::NameConstraintViolation => webpki::Error::NameConstraintViolation,
            PathError::MalformedDnsIdentifier => webpki::Error::MalformedDnsIdentifier,
            PathError::MalformedNameConstraint => webpki::Error::MalformedNameConstraint,
            PathError::InvalidNetworkMaskConstraint => webpki::Error::InvalidNetworkMaskConstraint,
            PathError::BadDer => webpki::Error::BadDer,
            PathError::MaximumNameConstraintComparisonsExceeded => {
                webpki::Error::MaximumNameConstraintComparisonsExceeded
            }
            other => panic!("{DISAGREES}: webpki has no such error of names: {other:?}"),
        })
    }

    /// Panic unless webpki, judging `run` with an unknown status denied and
    /// the chosen CRLs of the positions `handed`, ends as one of `expected`.
    fn expect(&self, run: &Run, handed: &[usize], expected: &[Outcome]) {
        let outcome = self.run(run, handed, webpki::UnknownStatusPolicy::Deny);
        assert!(
            expected.contains(&outcome),
            "{DISAGREES}: rssig judges certificates {} to {} (the signer is 0{}), predicting \
             webpki {expected:?}; webpki {outcome:?}",
            run.low,
            run.high,
            match run.difference {
                Some(difference) => alloc::format!(", a predicted difference: {difference:?}"),
                None => alloc::string::String::new(),
            },
        );
    }

    /// webpki's revocation check of `run`, with the chosen CRLs of the
    /// positions `handed`. The certificate above the run (or the path's
    /// anchor) is the anchor, so webpki judges the run's top first; the
    /// signature check of the certificate below the run is stopped
    /// ([`Watch`]), so webpki judges none below it. webpki does not read an
    /// anchor's keyUsage, so the cRLSign bit of the top's issuer is not
    /// checked.
    fn run(&self, run: &Run, handed: &[usize], policy: webpki::UnknownStatusPolicy) -> Outcome {
        let crls: Vec<webpki::CertRevocationList<'_>> = handed
            .iter()
            .map(|&position| {
                webpki::CertRevocationList::from(
                    self.parsed[position]
                        .clone()
                        .expect("only a CRL webpki parsed is handed to it"),
                )
            })
            .collect();
        let crl_refs: Vec<&webpki::CertRevocationList<'_>> = crls.iter().collect();
        let options = webpki::RevocationOptionsBuilder::new(&crl_refs)
            .expect("at least one CRL")
            .with_depth(webpki::RevocationCheckDepth::Chain)
            .with_status_policy(policy)
            .with_expiration_policy(webpki::ExpirationPolicy::Enforce)
            .build();
        let anchor = [webpki::anchor_from_trusted_cert(self.above(run))
            .expect("a path certificate or a configured root loads as an anchor")];
        let watch = Watch {
            path: self.certificates[..=run.high]
                .iter()
                .enumerate()
                .map(|(position, certificate)| {
                    let issuer = if position == run.high {
                        self.above(run)
                    } else {
                        self.certificates[position + 1].der
                    };
                    let octets = issuer.as_ptr_range();
                    let octets = octets.start.addr()..octets.end.addr();
                    (certificate.tbs.clone(), octets)
                })
                .collect(),
            low: run.low,
            crls: handed
                .iter()
                .map(|&position| self.crls[self.chosen[position].index].signed.clone())
                .collect(),
            stopped: AtomicBool::new(false),
            crl_signature_failed: AtomicBool::new(false),
        };
        let watched: Vec<Watched<'_>> = ALGORITHMS
            .iter()
            .map(|&inner| Watched {
                inner,
                watch: &watch,
            })
            .collect();
        let algorithms: Vec<&dyn SignatureVerificationAlgorithm> = watched
            .iter()
            .map(|watched| watched as &dyn SignatureVerificationAlgorithm)
            .collect();
        let leaf = webpki::EndEntityCert::try_from(self.certificates[0].der)
            .expect("the signer the search accepted");
        let verified = leaf.verify_for_usage(
            &algorithms,
            &anchor,
            &self.path.intermediates[..run.high],
            self.time,
            webpki::KeyUsage::required_if_present(self.eku),
            Some(options),
            None,
        );
        let crl_signature_failed = watch.crl_signature_failed.load(Ordering::Relaxed);
        match verified {
            Ok(_) => Outcome::Accepted,
            Err(
                webpki::Error::InvalidSignatureForPublicKey
                | webpki::Error::InvalidCrlSignatureForPublicKey
                | webpki::Error::MaximumSignatureChecksExceeded,
            ) if crl_signature_failed => {
                Outcome::Failed(webpki::Error::InvalidCrlSignatureForPublicKey)
            }
            // A CRL's algorithm the key is not one for: the key did not sign
            // it.
            Err(webpki::Error::UnsupportedCrlSignatureAlgorithmForPublicKeyContext(_)) => {
                Outcome::Failed(webpki::Error::InvalidCrlSignatureForPublicKey)
            }
            // Stopped, webpki tries each other path, up to its limit of
            // signature checks.
            Err(
                webpki::Error::InvalidSignatureForPublicKey
                | webpki::Error::MaximumSignatureChecksExceeded,
            ) if watch.stopped.load(Ordering::Relaxed) => Outcome::Stopped,
            // A key of another algorithm than the signature's did not make it
            // either.
            Err(webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_)) => {
                Outcome::Failed(webpki::Error::InvalidSignatureForPublicKey)
            }
            Err(error) => Outcome::Failed(error),
        }
    }
}

/// What the algorithms webpki is given watch for, in one webpki check.
#[derive(Debug)]
struct Watch {
    /// The tbsCertificate of each certificate from the signer to the run's
    /// highest, with where the octets of the certificate above it lie.
    path: Vec<(Vec<u8>, Range<usize>)>,
    /// The run's lowest position: webpki is stopped below it.
    low: usize,
    /// The signed tbsCertList of each CRL handed to webpki.
    crls: Vec<Vec<u8>>,
    /// Whether the stop was reached.
    stopped: AtomicBool,
    /// Whether the signature of a handed CRL failed.
    crl_signature_failed: AtomicBool,
}

impl Watch {
    /// Whether a good signature over `message` stands: one over a certificate
    /// of the path does only under the key of the certificate above it, itself
    /// and not one of the same name and key. webpki hands an algorithm the key
    /// where it lies in that certificate, and checks a path from its anchor
    /// down, so it judges the run on the path rssig accepted and on no other,
    /// though a name and key stand twice there or a key is written in two point
    /// forms (CRL-T156), and nothing below it.
    fn lets_through(&self, message: &[u8], key: &[u8]) -> bool {
        let Some(position) = self.path.iter().position(|(tbs, _)| tbs == message) else {
            return true;
        };
        if !self.path[position].1.contains(&key.as_ptr().addr()) {
            return false;
        }
        if position < self.low {
            self.stopped.store(true, Ordering::Relaxed);
            return false;
        }
        true
    }
}

/// One of [`ALGORITHMS`], watched ([`Watch`]).
#[derive(Debug)]
struct Watched<'a> {
    inner: &'static dyn SignatureVerificationAlgorithm,
    watch: &'a Watch,
}

impl SignatureVerificationAlgorithm for Watched<'_> {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.inner.public_key_alg_id()
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.inner.signature_alg_id()
    }
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let result = self.inner.verify_signature(public_key, message, signature);
        if result.is_ok() && !self.watch.lets_through(message, public_key) {
            return Err(InvalidSignature);
        }
        if result.is_err() && self.watch.crls.iter().any(|tbs| tbs == message) {
            self.watch
                .crl_signature_failed
                .store(true, Ordering::Relaxed);
        }
        result
    }
}

#[cfg(feature = "std")]
std::thread_local! {
    /// What the cross-check compared on this thread.
    static THREAD: core::cell::Cell<Counts> = const { core::cell::Cell::new(Counts::ZERO) };
}

/// What the cross-check compared in this process, one atomic per field of
/// [`Counts::to_array`].
static PROCESS: [AtomicUsize; Counts::FIELDS] = [const { AtomicUsize::new(0) }; Counts::FIELDS];

/// Add `tally`, process-wide and, with `std`, on this thread.
fn add(tally: Counts) {
    for (total, value) in PROCESS.iter().zip(tally.to_array()) {
        total.fetch_add(value, Ordering::Relaxed);
    }
    #[cfg(feature = "std")]
    THREAD.with(|counts| {
        let mut sum = counts.get().to_array();
        for (total, value) in sum.iter_mut().zip(tally.to_array()) {
            *total += value;
        }
        counts.set(Counts::from_array(sum));
    });
}

/// The comparisons made so far in this process.
pub(crate) fn counts() -> Counts {
    Counts::from_array(
        PROCESS
            .each_ref()
            .map(|total| total.load(Ordering::Relaxed)),
    )
}

/// The comparisons made so far on this thread.
#[cfg(feature = "std")]
pub(crate) fn thread_counts() -> Counts {
    THREAD.with(core::cell::Cell::get)
}

impl Counts {
    const FIELDS: usize = 18;
    #[cfg(feature = "std")]
    const ZERO: Self = Self::from_array([0; Self::FIELDS]);

    const fn from_array(
        [
            paths,
            confirmed,
            without_next_update,
            issuer_relative_point,
            role_without_point,
            early_crl_date,
            long_crl_value,
            without_crl_extensions,
            issuer_encoding,
            remove_from_crl,
            issuer_name_spelling,
            path_length,
            ca_signer,
            scope_name,
            another_key,
            revoked_after_signing,
            unreadable_paths,
            unconfirmed_rejections,
        ]: [usize; Self::FIELDS],
    ) -> Self {
        Self {
            paths,
            confirmed,
            without_next_update,
            issuer_relative_point,
            role_without_point,
            early_crl_date,
            long_crl_value,
            without_crl_extensions,
            issuer_encoding,
            remove_from_crl,
            issuer_name_spelling,
            path_length,
            ca_signer,
            scope_name,
            another_key,
            revoked_after_signing,
            unreadable_paths,
            unconfirmed_rejections,
        }
    }

    fn to_array(self) -> [usize; Self::FIELDS] {
        let Self {
            paths,
            confirmed,
            without_next_update,
            issuer_relative_point,
            role_without_point,
            early_crl_date,
            long_crl_value,
            without_crl_extensions,
            issuer_encoding,
            remove_from_crl,
            issuer_name_spelling,
            path_length,
            ca_signer,
            scope_name,
            another_key,
            revoked_after_signing,
            unreadable_paths,
            unconfirmed_rejections,
        } = self;
        [
            paths,
            confirmed,
            without_next_update,
            issuer_relative_point,
            role_without_point,
            early_crl_date,
            long_crl_value,
            without_crl_extensions,
            issuer_encoding,
            remove_from_crl,
            issuer_name_spelling,
            path_length,
            ca_signer,
            scope_name,
            another_key,
            revoked_after_signing,
            unreadable_paths,
            unconfirmed_rejections,
        ]
    }

    /// The count of certificates judged with `difference`, or confirmed.
    fn of(&mut self, difference: Option<PredictedDifference>) -> &mut usize {
        match difference {
            None => &mut self.confirmed,
            Some(PredictedDifference::WithoutNextUpdate) => &mut self.without_next_update,
            Some(PredictedDifference::IssuerRelativePoint) => &mut self.issuer_relative_point,
            Some(PredictedDifference::RoleWithoutPoint) => &mut self.role_without_point,
            Some(PredictedDifference::EarlyCrlDate) => &mut self.early_crl_date,
            Some(PredictedDifference::LongCrlValue) => &mut self.long_crl_value,
            Some(PredictedDifference::WithoutCrlExtensions) => &mut self.without_crl_extensions,
            Some(PredictedDifference::IssuerEncoding) => &mut self.issuer_encoding,
            Some(PredictedDifference::RemoveFromCrl) => &mut self.remove_from_crl,
            Some(PredictedDifference::IssuerNameSpelling) => &mut self.issuer_name_spelling,
            Some(PredictedDifference::PathLength) => &mut self.path_length,
            Some(PredictedDifference::CaSigner) => &mut self.ca_signer,
            Some(PredictedDifference::ScopeName) => &mut self.scope_name,
            Some(PredictedDifference::AnotherKey) => &mut self.another_key,
            Some(PredictedDifference::RevokedAfterSigning) => &mut self.revoked_after_signing,
        }
    }
}

#[cfg(test)]
mod tests;
